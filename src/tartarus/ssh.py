"""Guest reachability and client SSH material.

Covers three things the original script kept together:

* the shared ``~/.ssh/tartarus`` client key and ``known_hosts_trs`` CA trust;
* locating a running VM (recorded VSOCK CID; Darwin: deterministic static IP,
  Linux: deterministic MAC -> ARP IP);
* the ``proxy`` / ``proxy-ip`` / ``ip`` actions consumed by nixcfg's
  ``modules/programs/user/ssh.nix`` as ``ProxyCommand`` targets.
"""

from __future__ import annotations

import os
import re
import shlex
import socket
import subprocess
import time
from pathlib import Path
from typing import NoReturn

from . import privilege, system
from .config import DEFAULT_SSH_RETRIES, DEFAULT_SSH_RETRY_DELAY, Config
from .errors import TartarusError
from .nix import flake
from .output import die, info, note
from .process import run_quiet

# ssh's conventional exit status for a transport/connection failure (also
# what a failing ProxyCommand such as socat/nc surfaces). A guest that is
# still booting resets the VSOCK/TCP connection and exits with this code.
SSH_CONNECTION_ERROR = 255

KNOWN_HOSTS_TRS_NAME = "known_hosts_trs"
USER_SSH_KEY_NAME = "tartarus"

# Linux only: a freshly started MicroVM needs a moment to bring up its
# interface; until then the host ARP table has no entry for its MAC. Poll
# instead of failing the first `ssh` that races the guest's boot. Darwin never
# probes -- it uses the deterministic static address directly (see
# resolve_running_ip).
ARP_WAIT_SECONDS = 20.0
ARP_POLL_INTERVAL = 0.5


def user_ssh_key(config: Config) -> Path:
    return config.ssh_dir / USER_SSH_KEY_NAME


def known_hosts_trs(config: Config) -> Path:
    return config.ssh_dir / KNOWN_HOSTS_TRS_NAME


def _ensure_client_key(config: Config, key: Path, comment: str, label: str) -> None:
    """Generate an Ed25519 client key (and ``.pub``) if missing."""
    if key.exists():
        return
    info(f"Generating {label} user SSH key...")
    key.parent.mkdir(parents=True, exist_ok=True)
    run_quiet(
        [
            "ssh-keygen",
            "-t",
            "ed25519",
            "-f",
            str(key),
            "-N",
            "",
            "-C",
            comment,
        ],
        check=True,
    )
    key.chmod(0o600)
    (key.parent / f"{key.name}.pub").chmod(0o644)


def ensure_user_ssh_key(config: Config) -> None:
    """Generate the shared client key if missing.

    Every guest kind (MicroVM, native container, nested container)
    authenticates with ``~/.ssh/tartarus``. The matching public key is baked
    into guest builds (``base.nix``), so it must exist before a guest is built.

    The key and its ``.pub`` live in the user's ``~/.ssh``, outside the CA
    trees, so they are adopted here: ``sudo tartarus ...`` would otherwise
    leave them ``root:root`` and the unprivileged ``chmod`` below (or ssh
    itself) would fail on the next run.
    """
    key = user_ssh_key(config)
    pub = key.parent / f"{key.name}.pub"
    privilege.adopt_artifacts(key, pub)
    host = socket.gethostname()
    _ensure_client_key(config, key, f"tartarus-{config.user}@{host}", "tartarus")
    privilege.adopt_artifacts(key, pub)


def ensure_known_hosts_trs(config: Config, ca_pub: Path) -> None:
    """Trust the tartarus CA for ``*.trs`` in ``~/.ssh/known_hosts_trs``.

    Idempotent -- the file is rewritten only when its content changes.
    Adopted first and last for the same reason as :func:`ensure_user_ssh_key`:
    a root-owned file left by ``sudo tartarus ...`` cannot be rewritten by the
    invoking user. The first pass runs before the ``ca_pub`` early return, so a
    missing CA still repairs a root-owned ``known_hosts_trs``.
    """
    target = known_hosts_trs(config)
    privilege.adopt_artifacts(target)
    if not ca_pub.exists():
        return

    pubkey = ca_pub.read_text().strip()
    content = f"@cert-authority *.trs {pubkey}\n"

    if not target.exists() or target.read_text() != content:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    privilege.adopt_artifacts(target)


def pid_alive(pidfile: Path) -> bool:
    if not pidfile.exists():
        return False
    try:
        pid = int(pidfile.read_text().strip())
    except ValueError:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # Process exists but isn't ours -- still alive.
        return True
    return True


def is_running(config: Config, name: str) -> bool:
    return pid_alive(config.state_dir(name) / "microvm.pid")


def used_cids(config: Config) -> set[int]:
    used: set[int] = set()
    if not config.state_root.is_dir():
        return used
    for entry in config.state_root.iterdir():
        if not entry.is_dir() or not is_running(config, entry.name):
            continue
        cid_file = entry / "cid"
        if cid_file.exists():
            used.add(int(cid_file.read_text().strip()))
    return used


def alloc_cid(config: Config) -> int:
    used = used_cids(config)
    for cid in range(system.VM_EPHEMERAL_CID_MIN, system.VM_EPHEMERAL_CID_MAX + 1):
        if cid not in used:
            return cid
    die(
        "no free ephemeral VSOCK CID left "
        f"({system.VM_EPHEMERAL_CID_MIN}-{system.VM_EPHEMERAL_CID_MAX} all in use)"
    )


def resolve_cid(config: Config, name: str) -> str:
    """Resolve an instance's VSOCK CID by name, with or without ``.trs``.

    Prefers a running instance's recorded cid file (correct for both the
    canonical instance and any spawned one) and otherwise falls back to the
    template's declarative id, so ``ssh <name>.trs`` resolves before the VM
    has ever been started.
    """
    if name.endswith(".trs"):
        name = name[: -len(".trs")]
    # Resolve from config.toml rather than the flake outputs: runtime-mount
    # commands call this without evaluating the user's flake.
    base = config.require_guest(name, "vm").name

    cid_file = config.state_dir(name) / "cid"
    if cid_file.exists():
        return cid_file.read_text().strip()

    if name != base:
        die(f"'{name}' has never been started -- no recorded VSOCK CID (spawn it first)")

    return str(flake.guest_id(config, "vm", base))


def normalize_mac(mac: str) -> str:
    # "2:0:0:0:0:7" (macOS `arp -a`) == "02:00:00:00:00:07" (qemu): strip
    # leading zeros per octet and lowercase so both spellings match.
    return ":".join(f"{int(octet, 16):x}" for octet in mac.split(":") if octet)


def arp_ip_for_mac(arp_output: str, mac_want: str) -> str | None:
    """Find the IP listed for ``mac_want`` in ``arp -an`` output.

    Handles both the macOS format (``? (192.168.64.7) at 2:0:0:0:0:7 ...``)
    and the Linux format (``foo (10.200.0.7) at 02:00:00:00:00:07 ...``).
    """
    want = normalize_mac(mac_want)
    for line in arp_output.splitlines():
        match = re.search(r"\(([0-9.]+)\)\s+at\s+([0-9a-f:]+)", line, re.IGNORECASE)
        if not match:
            continue
        if normalize_mac(match.group(2)) == want:
            return match.group(1)
    return None


def _arp_table() -> str:
    # -n: skip reverse-DNS on every entry (plain `arp -a` blocks on lookups
    # that always fail for local bridge/vmnet addresses). Output format is
    # identical since none of these addresses have reverse DNS.
    result = subprocess.run(["arp", "-an"], capture_output=True, text=True)
    if result.returncode != 0:
        die(f"failed to run `arp -an`: {result.stderr.strip()}")
    return result.stdout


def _ping_once(ip: str) -> None:
    """Best-effort probe that populates the host ARP cache for ``ip``.

    ARP resolves at L2, so the entry appears even if the guest filters ICMP.
    """
    if system.is_darwin():
        cmd = ["ping", "-c", "1", "-t", "1", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def resolve_running_ip(config: Config, name: str) -> str:
    """Resolve the host-reachable IP of a running MicroVM.

    Guests are configured with a deterministic static address. On Darwin the
    address lives on the host's vmnet L2 segment, so it is authoritative and
    needs no lookup: ``nc`` resolves ARP itself when it connects. On Linux the
    address is on the ``trs0`` bridge; there we prefer whatever the host ARP
    table reports (covers a shifted subnet) and otherwise fall back to the
    deterministic address -- never failing with "no ARP entry": the caller
    (ssh/nc) surfaces a real connection error if the address is wrong.
    """
    if name.endswith(".trs"):
        name = name[: -len(".trs")]

    if not is_running(config, name):
        die(f"'{name}' is not running. Start it first: tartarus start {name}")

    state = config.state_dir(name)
    guest_id: int | None = None
    if (state / "cid").exists():
        try:
            guest_id = int((state / "cid").read_text().strip())
        except ValueError:
            guest_id = None

    if guest_id is None:
        base = config.require_guest(name, "vm").name
        guest_id = flake.guest_id(config, "vm", base)

    expected = system.guest_ip(guest_id)

    # Darwin: the deterministic static address is authoritative. Probing the
    # host ARP table here only stalled every `ssh` for up to ARP_WAIT_SECONDS
    # (and raced the guest's boot), so return it directly.
    if system.is_darwin():
        return expected

    mac = system.guest_mac(guest_id)

    ip = arp_ip_for_mac(_arp_table(), mac)
    if ip is not None:
        return ip

    deadline = time.monotonic() + ARP_WAIT_SECONDS
    announced = False
    while True:
        if not announced:
            note(f"probing '{name}' at {expected} (mac {mac})...")
            announced = True
        _ping_once(expected)
        ip = arp_ip_for_mac(_arp_table(), mac)
        if ip is not None:
            return ip
        if time.monotonic() >= deadline:
            return expected
        time.sleep(ARP_POLL_INTERVAL)


def refuse_nested_container(config: Config, name: str) -> None:
    """Raise for a nested container name, which has no host-reachable address.

    VMs (and native containers, which have their own IP) are left untouched.
    This is the guard behind ``cid``/``ip``/``proxy``/``proxy-ip``: a nested
    container lives on its host VM's inner bridge and is only reachable through
    the VM, so ``tartarus --container ssh`` (ProxyJump) is the correct entry.
    """
    candidate = name[: -len(".trs")] if name.endswith(".trs") else name
    guest = config.guest(candidate, "container")
    if guest is None:
        base = flake.base_name(config, "container", candidate)
        if base != candidate:
            guest = config.guest(base, "container")
    if guest is not None and guest.host is not None:
        raise TartarusError(
            f"'{candidate}' is a nested container inside container-host VM "
            f"'{guest.host}'; it has no host-reachable CID/IP. Use "
            f"`tartarus --container ssh {candidate}` instead."
        )


def action_cid(config: Config, name: str) -> None:
    refuse_nested_container(config, name)
    print(resolve_cid(config, name))


def action_ip(config: Config, name: str) -> None:
    refuse_nested_container(config, name)
    print(resolve_running_ip(config, name))


def action_proxy(config: Config, name: str) -> NoReturn:
    """Resolve ``name``'s VSOCK CID and exec socat (Linux ssh ProxyCommand)."""
    refuse_nested_container(config, name)
    cid = resolve_cid(config, name)
    os.execvp("socat", ["socat", "-", f"VSOCK-CONNECT:{cid}:22"])


def action_proxy_ip(config: Config, name: str) -> NoReturn:
    """Resolve ``name``'s host-reachable IP and proxy to port 22 (Darwin)."""
    refuse_nested_container(config, name)
    ip = resolve_running_ip(config, name)
    os.execvp("nc", ["nc", ip, "22"])


def run_ssh(
    argv: list[str],
    *,
    retries: int = DEFAULT_SSH_RETRIES,
    retry_delay: float = DEFAULT_SSH_RETRY_DELAY,
) -> NoReturn:
    """Run an ``ssh`` command, retrying transient connection failures.

    ``retries`` counts retries *after* the first attempt. Only ssh's connection
    error status (255) is retried: a guest that is still booting refuses or
    resets the VSOCK/TCP connection, while auth failures, a normal logout and a
    remote command's exit status are all returned immediately.

    The command runs in this process (no ``exec``) so a retry is possible;
    stdio stays inherited, preserving interactive sessions and remote commands.
    """
    attempt = 0
    while True:
        result = subprocess.run(argv)
        if result.returncode != SSH_CONNECTION_ERROR or attempt >= retries:
            raise SystemExit(result.returncode)
        attempt += 1
        note(
            f"ssh connection failed (exit {result.returncode}); "
            f"retrying in {retry_delay:g}s ({attempt}/{retries})..."
        )
        time.sleep(retry_delay)


def exec_ssh(
    config: Config,
    name: str,
    *,
    retries: int | None = None,
    retry_delay: float | None = None,
) -> NoReturn:
    """Run ``ssh`` into a running VM instance (with bounded retries).

    Canonical instances use the host's static ssh config entry; numbered
    instances route over VSOCK by hand with ``HostKeyAlias`` pinned to the
    base template (all instances share the template's host key/cert).
    """
    base = flake.base_name(config, "vm", name)
    flake.require_template(config, "vm", base)
    if not is_running(config, name):
        die(f"'{name}' is not running. Start it first: tartarus start {name}")

    retries = config.ssh_retries if retries is None else retries
    retry_delay = config.ssh_retry_delay if retry_delay is None else retry_delay

    if name == base:
        run_ssh(["ssh", name], retries=retries, retry_delay=retry_delay)

    cid = resolve_cid(config, name)
    known_hosts = config.ssh_dir / "known_hosts"
    static_hosts = config.ssh_dir / "known_hosts_static"
    run_ssh(
        [
            "ssh",
            "-o",
            f"ProxyCommand=socat - VSOCK-CONNECT:{cid}:22",
            "-o",
            f"HostKeyAlias={base}.trs",
            "-o",
            f"UserKnownHostsFile={known_hosts} {static_hosts} {known_hosts_trs(config)}",
            "-o",
            f"IdentityFile={user_ssh_key(config)}",
            "-o",
            "ControlMaster=auto",
            "-o",
            f"ControlPath={config.ssh_dir}/controlmaster/%r@%h:%p",
            "-o",
            "StreamLocalBindUnlink=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-l",
            "user",
            name,
        ],
        retries=retries,
        retry_delay=retry_delay,
    )


def run_remote(
    config: Config,
    name: str,
    argv: list[str],
    *,
    retries: int | None = None,
    retry_delay: float | None = None,
) -> subprocess.CompletedProcess:
    """Run a non-interactive remote command in a running VM.

    Uses the same VSOCK transport and CA-trust options as :func:`exec_ssh`,
    but captures stdout/stderr and returns the completed process instead of
    replacing the current process. Only ssh's connection error status (255) is
    retried; a remote command's own exit status is returned immediately.
    """
    if system.is_darwin():
        raise TartarusError(
            "remote runtime commands for MicroVMs are not supported on "
            "macOS/vfkit: vfkit has no device hotplug or runtime mounts. "
            "Use a Linux host instead."
        )

    base = config.require_guest(name, "vm").name
    if not is_running(config, name):
        raise TartarusError(
            f"'{name}' is not running. Start it first: tartarus start {name}"
        )

    retries = config.ssh_retries if retries is None else retries
    retry_delay = config.ssh_retry_delay if retry_delay is None else retry_delay

    cid = resolve_cid(config, name)
    known_hosts = config.ssh_dir / "known_hosts"
    static_hosts = config.ssh_dir / "known_hosts_static"
    command = [
        "ssh",
        "-o",
        f"ProxyCommand=socat - VSOCK-CONNECT:{cid}:22",
        "-o",
        f"HostKeyAlias={base}.trs",
        "-o",
        f"UserKnownHostsFile={known_hosts} {static_hosts} {known_hosts_trs(config)}",
        "-o",
        f"IdentityFile={user_ssh_key(config)}",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=8",
        "-l",
        "user",
        name,
        shlex.join(argv),
    ]

    attempt = 0
    while True:
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode != SSH_CONNECTION_ERROR or attempt >= retries:
            return result
        attempt += 1
        note(
            f"ssh connection failed (exit {result.returncode}); "
            f"retrying in {retry_delay:g}s ({attempt}/{retries})..."
        )
        time.sleep(retry_delay)


def exec_logs(config: Config, name: str) -> NoReturn:
    flake.require_template(config, "vm", flake.base_name(config, "vm", name))
    log = config.state_dir(name) / "console.log"
    if not log.exists():
        die(f"no console log for '{name}' (has it been started?)")
    os.execvp("tail", ["tail", "-f", str(log)])
