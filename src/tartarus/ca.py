"""SSH + X509 CA, implemented natively (no helper scripts, no nixcfg).

This is the Python port of the three legacy CA scripts (PLAN.md §4 Phase 4):
``microvm-ssh-setup.sh``, ``tartarus-x509-setup.sh`` and
``microvm-ssh-setup-user.sh``. Everything runs **on demand from the CLI**
(before the build/start that needs a key), never at rebuild time.

Public surface (kept stable from Phase 3):

* :func:`ensure_user_ssh`            -- the shared client key + ``known_hosts_trs``.
* :func:`ensure_ssh_host_key`        -- per-guest SSH host keypair + CA certificate.
* :func:`ensure_x509_client_cert`    -- per-guest X509 client keypair + cert.
* :func:`ensure_clipboard_admin_cert` -- the optional clipboard admin client cert.
* :func:`ensure_vm_certs`            -- the composite used by ``vm start``.
* :func:`ensure_ctn_certs`           -- the container composite used by ``ctn start``.

Only stdlib and the ``ssh-keygen`` / ``openssl`` binaries are used. Paths are
resolved through :class:`~tartarus.config.Config`, never ``$HOME`` directly.
Idempotency mirrors the scripts exactly: keys and certificates are reused
unless a file is missing (or a public key is newer than its certificate).
"""

from __future__ import annotations

import filecmp
import grp
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

from . import privilege, ssh
from .config import Config
from .errors import TartarusError
from .output import info

# --- SSH CA ---------------------------------------------------------------

SSH_CA_NAME = "tartarus"
SSH_CA_COMMENT = "tartarus"
SSH_HOST_KEY_NAME = "ssh_host_ed25519_key"
SSH_HOST_DOMAIN = "trs"
# OpenSSH relative validity, exactly as the legacy script passed it.
SSH_CERT_VALIDITY = "+52w"

# --- X509 CA --------------------------------------------------------------

X509_CA_KEY_NAME = "tartarus.key"
X509_CA_CRT_NAME = "tartarus.crt"
X509_HOST_KEY_NAME = "server.key"
X509_HOST_CRT_NAME = "server.crt"
X509_CA_SUBJECT = "/C=US/O=Tartarus/CN=tartarus-ca"
X509_CA_DAYS = "3650"
X509_CERT_DAYS = "365"
X509_RSA_BITS = "4096"
X509_LEAF_RSA_BITS = "2048"

# Extended Key Usage OIDs (private enterprise number 99999), nominally per
# service. NOTE (audit A4): the names are aspirational only. This CA mints the
# host certificate with **all three server OIDs** and a guest client
# certificate with **all three client OIDs** (see `_ensure_x509_host_cert` /
# `_ensure_x509_client_cert`), so an OID check distinguishes the *server* from
# the *client* role but does **not** isolate one service from another. In
# particular, any guest's CA-chained client certificate is valid for
# sudo-auth-proxy (and for the other tartarus services). Per-service
# isolation is future work; the threat model documents this shared-identity
# reality rather than the isolation the OID names suggest.
#
# The one deliberate exception is ``OID_CLIPBOARD_ADMIN``: the optional admin
# client certificate (see :func:`_ensure_x509_admin_cert`) carries *only*
# ``clientAuth`` plus this admin OID. Guest certificates never carry it, so an
# admin mTLS listener can require it without also accepting a guest identity.
OID_CLIPBOARD_SERVER = "1.3.6.1.4.1.99999.3.1"
OID_CLIPBOARD_CLIENT = "1.3.6.1.4.1.99999.3.2"
OID_CLIPBOARD_ADMIN = "1.3.6.1.4.1.99999.3.3"
OID_SSHAGENT_SERVER = "1.3.6.1.4.1.99999.2.1"
OID_SSHAGENT_CLIENT = "1.3.6.1.4.1.99999.2.2"
OID_SUDO_SERVER = "1.3.6.1.4.1.99999.1.1"
OID_SUDO_CLIENT = "1.3.6.1.4.1.99999.1.2"


def _run(cmd: list[str]) -> None:
    """Run a helper binary, raising :class:`TartarusError` with its output."""
    result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "(no output)"
        raise TartarusError(f"command failed ({result.returncode}): {' '.join(cmd)}\n{detail}")


def _chgrp_kvm(path: Path) -> None:
    """Best-effort ``chgrp kvm`` for the unprivileged qemu reader (Linux)."""
    try:
        gid = grp.getgrnam("kvm").gr_gid
    except KeyError:
        return
    try:
        os.chown(path, -1, gid)
    except OSError:
        # Not a member / not permitted: the script ignored this too.
        pass


# --- path helpers ---------------------------------------------------------


def ssh_machine_dir(config: Config, kind: str, name: str) -> Path:
    """Where a guest's SSH host key material lives (``microvm``/``containers``)."""
    return config.ssh_ca_dir / "machines" / kind / name


def x509_machine_dir(config: Config, kind: str, name: str) -> Path:
    """Where a guest's X509 client material lives (``microvm``/``containers``)."""
    return config.x509_ca_dir / "machines" / kind / name


def ssh_ca_pub(config: Config) -> Path:
    """The tartarus SSH CA public key used to build ``known_hosts_trs``."""
    return config.ssh_ca_dir / "ca" / f"{SSH_CA_NAME}.pub"


def _ssh_ca_key(config: Config) -> Path:
    return config.ssh_ca_dir / "ca" / SSH_CA_NAME


def _x509_ca_key(config: Config) -> Path:
    return config.x509_ca_dir / "ca" / X509_CA_KEY_NAME


def _x509_ca_crt(config: Config) -> Path:
    return config.x509_ca_dir / "ca" / X509_CA_CRT_NAME


def _x509_host_key(config: Config) -> Path:
    return config.x509_ca_dir / "host" / X509_HOST_KEY_NAME


def _x509_host_crt(config: Config) -> Path:
    return config.x509_ca_dir / "host" / X509_HOST_CRT_NAME


def _mkdir_owned(path: Path, root: Path) -> None:
    """Create ``path`` and hand it, and every ancestor it created, to the user.

    ``sudo tartarus ...`` runs this code as root, so ``mkdir`` produces a
    ``root:root`` directory inside the invoking user's tree. That is the same
    defect as a root-owned key file, one level up: the generated unprivileged
    ``ExecStartPre`` cannot create or ``chmod`` anything beneath a directory it
    does not own, so the guest is never created. The directory is therefore
    handed over as soon as it exists, not only by the trailing adoption pass.

    ``parents=True`` may create several intermediate directories at once
    (``ssh-ca/machines/<kind>/<name>`` adds three), so the walk repairs the
    whole chain up to and including ``root``. Everything above ``root`` belongs
    to the user already and is never touched. ``privilege.chown_invoking`` is
    the only ownership helper used: it is a no-op unless the process is sudoed
    root, it keeps a non-root group, and it never follows a symlink.

    Args:
        path: The directory to create, with any missing parents.
        root: The CA tree the directory lives in (``config.ssh_ca_dir`` or
            ``config.x509_ca_dir``); the ownership repair stops here.
    """
    path.mkdir(parents=True, exist_ok=True)

    if path != root and root not in path.parents:
        privilege.chown_invoking(path)
        return

    for directory in [path, *path.parents]:
        privilege.chown_invoking(directory)
        if directory == root:
            break


# --- SSH CA ---------------------------------------------------------------


def _ensure_ssh_ca(config: Config) -> Path:
    """Create the shared Ed25519 SSH CA keypair if missing; return the key."""
    ca_key = _ssh_ca_key(config)
    ca_pub = ssh_ca_pub(config)
    _mkdir_owned(ca_key.parent, config.ssh_ca_dir)

    if not ca_key.exists():
        info(f"Generating shared guest SSH CA key: {ca_key}")
        _run(
            [
                "ssh-keygen",
                "-t",
                "ed25519",
                "-f",
                str(ca_key),
                "-N",
                "",
                "-C",
                SSH_CA_COMMENT,
            ]
        )
        ca_pub.chmod(0o644)
    # Re-apply the mode on *every* call, not only when generating: a private key
    # that predates the fix (or was loosened) must be tightened on the next
    # `ensure` (audit A11).
    ca_key.chmod(0o600)
    return ca_key


def _sign_ssh_host_key(config: Config, kind: str, name: str) -> None:
    """Ensure a signed Ed25519 host key/cert for one guest, mirroring sign_guest."""
    ca_key = _ssh_ca_key(config)
    guest_dir = ssh_machine_dir(config, kind, name)
    _mkdir_owned(guest_dir, config.ssh_ca_dir)

    host_key = guest_dir / SSH_HOST_KEY_NAME
    host_pub = guest_dir / f"{SSH_HOST_KEY_NAME}.pub"
    host_cert = guest_dir / f"{SSH_HOST_KEY_NAME}-cert.pub"

    if not host_key.exists():
        info(f"Generating host key for {name}...")
        _run(
            [
                "ssh-keygen",
                "-t",
                "ed25519",
                "-f",
                str(host_key),
                "-N",
                "",
                "-C",
                f"host key for {name}",
            ]
        )
        host_pub.chmod(0o644)

    # Group-readable (not world) by kvm: qemu reads this straight off disk via
    # an unprivileged share. Containers bind-mount the same directory.
    _chgrp_kvm(host_key)
    host_key.chmod(0o640)

    # Sign only if the certificate is missing or the public key is newer.
    if not host_cert.exists() or host_pub.stat().st_mtime > host_cert.stat().st_mtime:
        info(f"Signing host certificate for {name} ({name}.{SSH_HOST_DOMAIN})...")
        _run(
            [
                "ssh-keygen",
                "-s",
                str(ca_key),
                "-I",
                name,
                "-h",
                "-n",
                f"{name},{name}.{SSH_HOST_DOMAIN}",
                "-V",
                SSH_CERT_VALIDITY,
                str(host_pub),
            ]
        )
        host_cert.chmod(0o644)
    else:
        info(f"Certificate up-to-date for {name}.")


# --- X509 CA --------------------------------------------------------------


def _write_extfile(path: Path, eku: str) -> None:
    path.write_text(f"[v3_ext]\nextendedKeyUsage = {eku}\n")


def _ensure_x509_ca(config: Config) -> None:
    ca_key = _x509_ca_key(config)
    ca_crt = _x509_ca_crt(config)
    _mkdir_owned(ca_key.parent, config.x509_ca_dir)

    if not ca_key.exists():
        info("Generating X509 root CA...")
        _run(["openssl", "genrsa", "-out", str(ca_key), X509_RSA_BITS])

    # Re-apply the mode on every call: a pre-existing 0644 CA key left by an
    # older version must be remediated, not only newly generated keys (audit
    # A11). This runs before the certificate step, which needs the key anyway.
    ca_key.chmod(0o600)

    if not ca_crt.exists():
        info("Generating X509 root CA certificate...")
        # -addext keyUsage is required: OpenSSL 3.x's strict chain validation
        # (on by default for Python's ssl.create_default_context) rejects a CA
        # cert with no keyUsage extension at all.
        _run(
            [
                "openssl",
                "req",
                "-new",
                "-x509",
                "-key",
                str(ca_key),
                "-sha256",
                "-days",
                X509_CA_DAYS,
                "-subj",
                X509_CA_SUBJECT,
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-out",
                str(ca_crt),
            ]
        )
        ca_crt.chmod(0o644)


def _ensure_x509_host_cert(config: Config) -> None:
    """Ensure the host's own server certificate exists (all server OIDs)."""
    host_dir = config.x509_ca_dir / "host"
    _mkdir_owned(host_dir, config.x509_ca_dir)
    host_key = _x509_host_key(config)
    host_crt = _x509_host_crt(config)

    if host_key.exists():
        # The key already exists; still tighten it so an upgrade from a version
        # that left it 0644 (or an operator loosening it) is remediated (audit
        # A11). Nothing else to do: the certificate is left as-is.
        host_key.chmod(0o600)
        return

    info("Generating host server certificate...")
    _run(["openssl", "genrsa", "-out", str(host_key), X509_LEAF_RSA_BITS])
    host_key.chmod(0o600)

    csr = host_dir / "server.csr"
    _run(
        [
            "openssl",
            "req",
            "-new",
            "-key",
            str(host_key),
            "-subj",
            f"/C=US/O=Tartarus/CN={socket.gethostname()}",
            "-out",
            str(csr),
        ]
    )

    extfile = host_dir / "extfile.cnf"
    _write_extfile(
        extfile,
        f"serverAuth,{OID_CLIPBOARD_SERVER},{OID_SSHAGENT_SERVER},{OID_SUDO_SERVER}",
    )
    _run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(csr),
            "-CA",
            str(_x509_ca_crt(config)),
            "-CAkey",
            str(_x509_ca_key(config)),
            "-CAcreateserial",
            "-sha256",
            "-days",
            X509_CERT_DAYS,
            "-extfile",
            str(extfile),
            "-extensions",
            "v3_ext",
            "-out",
            str(host_crt),
        ]
    )
    host_crt.chmod(0o644)
    csr.unlink(missing_ok=True)
    extfile.unlink(missing_ok=True)


def _ensure_x509_client_cert(config: Config, kind: str, name: str) -> None:
    """Ensure one guest's client keypair/cert and its local ``ca.crt`` copy."""
    ca_crt = _x509_ca_crt(config)
    guest_dir = x509_machine_dir(config, kind, name)
    _mkdir_owned(guest_dir, config.x509_ca_dir)

    client_key = guest_dir / "client.key"
    client_crt = guest_dir / "client.crt"

    if not client_key.exists():
        info(f"Generating client key for {name} ({kind})...")
        _run(["openssl", "genrsa", "-out", str(client_key), X509_LEAF_RSA_BITS])

    # Sign whenever the certificate is missing, not only when the key is: a
    # previous run may have generated the key but failed before signing, and
    # the clients require `client.crt`. Gating only on the key left such a
    # half-provisioned machine dir forever.
    if not client_crt.exists():
        csr = guest_dir / "client.csr"
        _run(
            [
                "openssl",
                "req",
                "-new",
                "-key",
                str(client_key),
                "-subj",
                f"/C=US/O=Tartarus/CN={name}",
                "-out",
                str(csr),
            ]
        )

        extfile = guest_dir / "extfile.cnf"
        _write_extfile(
            extfile,
            f"clientAuth,{OID_CLIPBOARD_CLIENT},{OID_SSHAGENT_CLIENT},{OID_SUDO_CLIENT}",
        )
        _run(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                str(csr),
                "-CA",
                str(ca_crt),
                "-CAkey",
                str(_x509_ca_key(config)),
                "-CAcreateserial",
                "-sha256",
                "-days",
                X509_CERT_DAYS,
                "-extfile",
                str(extfile),
                "-extensions",
                "v3_ext",
                "-out",
                str(client_crt),
            ]
        )
        client_crt.chmod(0o644)
        csr.unlink(missing_ok=True)
        extfile.unlink(missing_ok=True)
        info(f"Client cert generated for {name}: {client_crt}")
    else:
        info(f"Client cert already exists for {name}.")

    # Private key: `0600`, never `0644` (doc §9.2; review log F12; audit A11).
    # Applied unconditionally, not only when the key is newly generated, so a
    # pre-existing 0644 key is remediated on the next ensure. This process runs
    # as the invoking host user, and the guest uid equals the host uid, so the
    # guest's own user can still read the key over the share while no other
    # local user can. The matching *certificate* stays `0644` (it is public).
    client_key.chmod(0o600)

    # Copy (not symlink) the CA cert into the machine directory: that
    # directory is exported whole to the guest, so a symlink pointing outside
    # it cannot resolve. The CA cert is public, so a copy needs no upkeep.
    ca_copy = guest_dir / "ca.crt"
    if ca_copy.is_symlink():
        ca_copy.unlink()
    if not (ca_copy.exists() and filecmp.cmp(ca_crt, ca_copy, shallow=False)):
        shutil.copyfile(ca_crt, ca_copy)
        ca_copy.chmod(0o644)


def _ensure_x509_admin_cert(config: Config) -> None:
    """Ensure the optional clipboard-bridge **admin** client cert exists.

    The admin certificate is deliberately distinct from a guest client
    certificate: it carries only ``clientAuth`` plus
    :data:`OID_CLIPBOARD_ADMIN`, never the guest service OIDs and never a
    server OID. An admin mTLS listener can therefore require the admin OID and
    reject a guest certificate, while the default host admin path stays the
    local Unix socket (no certificate at all).

    Material lives in ``x509/machines/host/admin/`` so it mirrors the guest
    layout and can be installed next to a client:

    * ``client.key`` -- 2048-bit RSA private key, always ``0600``;
    * ``client.crt`` -- CA-signed certificate, ``0644``;
    * ``ca.crt``     -- a copy of the CA certificate, ``0644``.

    Idempotency matches :func:`_ensure_x509_client_cert`: an existing key and
    certificate are reused, a missing certificate is signed from the existing
    key, and the key mode is re-applied on every call.
    """
    _ensure_x509_ca(config)
    ca_crt = _x509_ca_crt(config)
    admin_dir = x509_machine_dir(config, "host", "admin")
    _mkdir_owned(admin_dir, config.x509_ca_dir)

    client_key = admin_dir / "client.key"
    client_crt = admin_dir / "client.crt"

    if not client_key.exists():
        info("Generating clipboard admin client key...")
        _run(["openssl", "genrsa", "-out", str(client_key), X509_LEAF_RSA_BITS])

    if not client_crt.exists():
        csr = admin_dir / "client.csr"
        _run(
            [
                "openssl",
                "req",
                "-new",
                "-key",
                str(client_key),
                "-subj",
                "/C=US/O=Tartarus/CN=admin",
                "-out",
                str(csr),
            ]
        )

        extfile = admin_dir / "extfile.cnf"
        # Only the admin OID: no guest client OIDs and no server OIDs.
        _write_extfile(extfile, f"clientAuth,{OID_CLIPBOARD_ADMIN}")
        _run(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                str(csr),
                "-CA",
                str(ca_crt),
                "-CAkey",
                str(_x509_ca_key(config)),
                "-CAcreateserial",
                "-sha256",
                "-days",
                X509_CERT_DAYS,
                "-extfile",
                str(extfile),
                "-extensions",
                "v3_ext",
                "-out",
                str(client_crt),
            ]
        )
        client_crt.chmod(0o644)
        csr.unlink(missing_ok=True)
        extfile.unlink(missing_ok=True)
        info(f"Clipboard admin cert generated: {client_crt}")
    else:
        info("Clipboard admin cert already exists.")

    # Re-apply on every call so a loosened key (or one generated by an older
    # version) is remediated, exactly like the guest client path.
    client_key.chmod(0o600)

    ca_copy = admin_dir / "ca.crt"
    if ca_copy.is_symlink():
        ca_copy.unlink()
    if not (ca_copy.exists() and filecmp.cmp(ca_crt, ca_copy, shallow=False)):
        shutil.copyfile(ca_crt, ca_copy)
        ca_copy.chmod(0o644)


# --- public entry points --------------------------------------------------


def _adopt(config: Config) -> None:
    """Repair root ownership of the CA trees before (and after) an ``ensure``.

    ``sudo tartarus ...`` creates these files as root, and the unprivileged
    ``ExecStartPre`` cannot ``chmod`` what root owns. Called first and last by
    every public ``ensure``: first so a pre-existing root-owned tree is fixed
    before the first ``chmod``, last so the files this call created are adopted
    too.
    """
    privilege.adopt_artifacts(config.ssh_ca_dir, config.x509_ca_dir)


def _adopt_after(config: Config) -> None:
    """Adopt the CA trees after an ``ensure`` body without hiding its error.

    Every public ``ensure`` calls this from its ``finally``, so it runs whether
    the body succeeded or raised. A raise from here would otherwise replace the
    body's exception and hide the real cause, which is exactly the failure mode
    that is hard to diagnose.

    When the body raised, a failure here is swallowed: the leading :func:`_adopt`
    has already reported any tree it could not repair, and the body's error is
    the one worth surfacing. When the body succeeded, the failure is reported,
    because nothing else would mention that the freshly written material stayed
    root-owned.

    Args:
        config: The configuration whose CA trees are adopted.

    Raises:
        TartarusError: If the body succeeded and the adoption failed. The message
            names both trees that could not be adopted.
    """
    if sys.exc_info()[0] is not None:
        try:
            _adopt(config)
        except TartarusError:
            # never mask the body's exception: it is the real cause
            pass
        return

    try:
        _adopt(config)
    except TartarusError as error:
        raise TartarusError(
            "CA material was written but could not be adopted in "
            f"{config.ssh_ca_dir} and {config.x509_ca_dir}: {error}"
        ) from error


def ensure_user_ssh(config: Config) -> None:
    """Create the shared ``~/.ssh/tartarus`` key and ``known_hosts_trs``."""
    _adopt(config)
    try:
        ssh.ensure_user_ssh_key(config)
        ssh.ensure_known_hosts_trs(config, ssh_ca_pub(config))
    finally:
        # the trailing pass must run even when the body fails: a half-created
        # root-owned file would otherwise stay unrepairable for the user
        _adopt_after(config)


def ensure_ssh_host_key(config: Config, kind: str, name: str) -> None:
    """Ensure a CA-signed SSH host keypair exists for the guest."""
    _adopt(config)
    try:
        _ensure_ssh_ca(config)
        _sign_ssh_host_key(config, kind, name)
    finally:
        _adopt_after(config)


def ensure_x509_client_cert(config: Config, kind: str, name: str) -> None:
    """Ensure the X509 CA, host server cert and a signed client cert exist."""
    _adopt(config)
    try:
        _ensure_x509_ca(config)
        _ensure_x509_host_cert(config)
        _ensure_x509_client_cert(config, kind, name)
    finally:
        _adopt_after(config)


def ensure_clipboard_admin_cert(config: Config) -> None:
    """Ensure the optional clipboard admin certificate material is ready.

    This is the ``tartarus ca admin`` entry point. It does not require a guest:
    the admin certificate identifies the control-plane client, not a machine.
    The default host admin path is the local Unix socket, so issuing this
    certificate is optional and only needed for a certificate-auth admin
    listener.
    """
    _adopt(config)
    try:
        _ensure_x509_ca(config)
        _ensure_x509_admin_cert(config)
    finally:
        _adopt_after(config)


def ensure_vm_certs(config: Config, name: str) -> None:
    """SSH + X509 material for a MicroVM's canonical instance (base name)."""
    _adopt(config)
    try:
        ensure_ssh_host_key(config, "microvm", name)
        ensure_user_ssh(config)
        ensure_x509_client_cert(config, "microvm", name)
    finally:
        _adopt_after(config)


def ensure_ctn_certs(config: Config, name: str) -> None:
    """SSH + X509 material for a container's canonical instance (base name).

    ``name`` may also be a spawned instance (``box-2``): a container's CA
    directories are keyed by the guest's own name
    (``machines/containers/<name>``), and an ad-hoc instance's registration binds
    exactly those, so issuing them under the instance name is what makes the
    inherited cert bind have a target. The material is adopted into the invoking
    user's ownership by :func:`_adopt_after`, exactly like the canonical path.
    """
    _adopt(config)
    try:
        ensure_ssh_host_key(config, "containers", name)
        ensure_user_ssh(config)
        ensure_x509_client_cert(config, "containers", name)
    finally:
        _adopt_after(config)
