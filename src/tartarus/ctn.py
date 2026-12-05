"""Container actions: list/status/start/spawn/stop/destroy/restart/logs/ssh/build.

Containers are systemd-nspawn guests. Canonical instances are provisioned
host-side (``nixos-container`` registration, CA-signed host key, bind mounts)
while numbered/ad-hoc instances are created on the fly from the user's flake
(``nixosConfigurations.ctn-<name>``).
"""

from __future__ import annotations

import json
import os
import re
import shlex
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable, NoReturn

from . import ca, mounts, privilege, process, registry, ssh, system
from .config import Config
from .errors import TartarusError
from .fs import safe_rmtree
from .hooks import run_hooks
from .nix import eval as nix_eval
from .nix import flake
from .output import c, die, info, note, ok, print_table, warn
from .process import run_root, run_root_capture

# nixos-container's own config/state dirs once stateVersion >= 22.05: prefixed
# with "nixos-" to avoid colliding with podman/OCI's /etc/containers.
CTN_CONF_DIR = Path("/etc/nixos-containers")
_CTN_SKIP_CONF = {"libpod.conf", "containers.conf", "registries.conf"}

# nspawn's per-container state directory (the private rootfs/os-release, the
# overlays and the bind sources). A declarative container's unit and its
# `/etc/nixos-containers/<name>.conf` are generated from the NixOS
# configuration, so `destroy` deletes *this* directory only and lets the next
# start recreate it: deleting the registration instead would be undone by the
# next rebuild while leaving the state behind.
CTN_STATE_ROOT = Path("/var/lib/nixos-containers")

# Where a guest's persistent data lives, relative to the user's state root.
# `destroy` is the only command that wipes it. The host's `tartarus.dataRoot`
# option (`nix/host/options.nix`) defaults to exactly this directory, because
# this Python value is the authoritative one; the two must stay in lockstep or
# a declarative container's bind would point at a directory the CLI never
# creates or wipes.
DATA_SUBDIR = "instances"

# The guest mount point of the per-guest persistent data directory. The host
# source is `<dataRoot>/<name>`: writable, survives stop/start, wiped only by
# `destroy`.
PERSIST_MOUNT = "/var/lib/tartarus/persist"

# Where a legacy ad-hoc unit drop-in could still be found. A *declarative*
# container gets its binds from `nix/host/containers.nix`; an ad-hoc one inherits
# its template's whole `EXTRA_NSPAWN_FLAGS` into its own
# `/etc/nixos-containers/<name>.conf`, which the generated
# `container@.service` reads through `EnvironmentFile=`. An older tartarus wrote
# a drop-in here instead, and such a leftover must be removed: `EnvironmentFile=`
# values are applied *after* `Environment=`, so the registration wins, but the
# dangling file would still name a deleted bind source.
#
# The drop-in went in `/run/systemd/system`, not `/etc/systemd/system`: on NixOS
# the latter is a symlink into the immutable `/etc/static` store tree, so a write
# there fails with `EROFS` (`Read-only file system`). `/run` is a writable
# tmpfs, so it was runtime-only and disappeared at reboot.
RUNTIME_UNIT_DIR = Path("/run/systemd/system")

# The per-container profile the guest closure is linked into
# (`<profile>/system`), which is the path `nixos-container create` used to fill
# and the one the `container@.service` start script executes. Together with the
# registration file it is what `nixos-container start` reads, so it is one of
# the three things that make an instance startable
# (:func:`tartarus.registry.instance_is_stale`).
CTN_PROFILE_ROOT = Path("/nix/var/nix/profiles/per-container")

# The file a NixOS guest's sshd reads its authorized keys from: every entry of
# `users.users.<name>.openssh.authorizedKeys.keys` is compiled into it, and sshd
# refuses every publickey login when it is absent or empty. A guest built from a
# *pure* flake evaluation has no such file, so it is checked on the built
# closure before the unit is allowed to start
# (:func:`_require_guest_login_key`).
GUEST_AUTHORIZED_KEYS = Path("etc/ssh/authorized_keys.d/user")

# The network variables `nixos-container create` used to write into an ad-hoc
# registration, with the value this host gives them. A declarative registration
# need not declare all of them (the real `/etc/nixos-containers/dev.conf`
# declares only `PRIVATE_NETWORK` and `HOST_BRIDGE`), so each one is supplied
# from here when the template is silent: the start script derives
# `--network-veth` from an address and `--network-bridge` from the bridge, and a
# guest with neither is unreachable. A value the template *does* declare is
# never overridden -- the only exception is `LOCAL_ADDRESS`, which is always the
# instance's own (:func:`_instance_conf_overrides`).
_INSTANCE_NETWORK_DEFAULTS = (
    ("PRIVATE_NETWORK", "1"),
    ("HOST_ADDRESS", system.CTN_HOST_IP),
    ("HOST_BRIDGE", system.CTN_BRIDGE),
    ("HOST_PORT", ""),
)

# The variables `nixos-container create` wrote into `<name>.conf` (its script,
# lines 275-284). The CLI no longer calls `create`, so these are either supplied
# by the template's own registration or by :data:`_INSTANCE_NETWORK_DEFAULTS`;
# the set is still what tells a *bare* legacy registration apart from a derived
# one (:func:`_conf_is_bare`) and whose template copies are skipped when such a
# registration is healed. Every other variable the unit's start script expands is
# inherited from the template: `create` never wrote `PRIVATE_USERS` (which
# decides the id-mapped nspawn flags) nor `EXTRA_NSPAWN_FLAGS` (every bind the
# template declares).
_CREATED_CONF_VARS = frozenset(
    {
        "NIXOS_CONTAINER_NAME",
        "PRIVATE_NETWORK",
        "HOST_ADDRESS",
        "LOCAL_ADDRESS",
        "HOST_BRIDGE",
        "HOST_PORT",
        "AUTO_START",
        "FLAKE",
    }
)

# `SYSTEM_PATH` is deliberately *not* carried over: it names the closure of the
# guest whose registration it belongs to, and the instance boots its own
# per-container profile when the variable is unset. Copying the template's
# `SYSTEM_PATH` would boot the instance on the template's closure instead --
# which is exactly the guest with no `authorized_keys.d/user` that the spawn
# builds its own closure to avoid.
_NOT_CARRIED_CONF_VARS = frozenset({"SYSTEM_PATH"})

# One `KEY=value` line of a `nixos-container` registration file.
_CONF_LINE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")

# The host-path components a template's bind flags name after the template
# itself: the CA material (`machines/containers/<name>`), the optional shared
# folder and the persistent data directory.
_INSTANCE_PATH_PREFIXES = ("machines/containers", "shared", "instances")

# How long a spawned instance is given to reach `active`, and how often its unit
# is re-read while waiting.
START_TIMEOUT = 20.0
START_POLL_INTERVAL = 0.25

# The closed character set of a guest name. Names reach `container@<name>` unit
# strings, `nixos-container` argv, ssh destinations and state paths, so anything
# outside this set is refused before a child process is launched.
GUEST_NAME_RE = re.compile(r"[A-Za-z0-9_.-]+")

# The closed character set of an ssh destination: a hostname, an IPv4/IPv6
# literal or a config.toml host reference. `:` is allowed for IPv6, never a
# space or a leading `-` (which ssh would read as an option).
SSH_HOST_RE = re.compile(r"[A-Za-z0-9_.:-]+")

# Guards infinite recursion when a dependency cycle exists at runtime.
_STARTING: set[str] = set()


def validate_guest_name(name: str) -> str:
    """Return ``name`` after checking it is a safe guest identifier.

    A name is interpolated into ``container@<name>`` unit strings, into
    ``nixos-container`` arguments, into ``<state>/<name>`` paths and into
    commands sent over ssh, so its character set is closed to letters, digits,
    ``_``, ``.`` and ``-``. An empty name and a name starting with ``-`` (which
    a command-line parser would read as an option) are refused as well.

    Raises :class:`~tartarus.errors.TartarusError` otherwise. Every entry point
    that takes a name from the command line calls this before doing anything
    else, so a hostile name never reaches a state path or a child process.
    """
    if not name:
        raise TartarusError("guest name is empty")
    if name.startswith("-"):
        raise TartarusError(
            f"invalid guest name {name!r}: a name must not start with '-'"
        )
    if not GUEST_NAME_RE.fullmatch(name):
        raise TartarusError(
            f"invalid guest name {name!r}: only letters, digits, '_', '.' and "
            "'-' are allowed"
        )
    return name


def validate_ssh_destination(host: str) -> str:
    """Return ``host`` after checking it is a bare hostname or IP address.

    ``guest.host`` is read from the user-writable ``config.toml`` and is handed
    to ``ssh`` as the destination, so it must not be able to name an option
    (``-oProxyCommand=...``) nor smuggle whitespace or shell syntax into the
    argv. Letters, digits, ``_``, ``.``, ``:`` (IPv6) and ``-`` are accepted;
    an empty value or a leading ``-`` is refused.
    """
    if not host:
        raise TartarusError("ssh destination is empty")
    if host.startswith("-"):
        raise TartarusError(
            f"invalid ssh destination {host!r}: it must not start with '-'"
        )
    if not SSH_HOST_RE.fullmatch(host):
        raise TartarusError(
            f"invalid ssh destination {host!r}: only letters, digits, '_', "
            "'.', ':' and '-' are allowed"
        )
    return host


def _ensure_dependencies(config: Config, name: str) -> None:
    """Start any `requires` dependencies before ``name``."""
    guest = config.guest(name, "container")
    if guest is None:
        return
    for dep in guest.requires:
        if is_running(dep):
            continue
        if dep in _STARTING:
            continue
        dep_guest = config.require_guest(dep)
        if dep_guest.kind == "vm":
            from . import vm  # lazy to avoid a circular import

            vm.action_start(config, dep, mounts=[])
        else:
            action_start(config, dep)


def status_word(state: str) -> str:
    code = {"running": "32", "stopped": "90", "not provisioned": "33"}.get(state, "0")
    return c(code, state)


def list_templates(config: Config) -> list[str]:
    # `list` must enumerate only guests enabled on this host: config.toml is the
    # authoritative enabled set (the flake's outputs are generated from it).
    return [name for name in flake.list_templates(config, "container") if config.guest(name, "container") is not None]


def require_template(config: Config, name: str) -> None:
    flake.require_template(config, "container", name)


def base_name(config: Config, name: str) -> str:
    return flake.base_name(config, "container", name)


def adhoc_conf_exists(name: str) -> bool:
    """Whether ``name`` has a *writable* (ad-hoc) registration on this host.

    ``/etc/nixos-containers/<name>.conf`` exists for a declarative container too,
    but that one is generated by the NixOS configuration and resolves into the
    store, so it is never evidence of a spawned instance. ``nixos-container
    create`` leaves a plain file instead, which is what a leftover from a failed
    spawn looks like. The decision is the *resolution* only
    (:func:`_conf_resolves_into_configuration`), never ``access(W_OK)``: an
    unprivileged ``list`` cannot write a root-created ad-hoc conf either, so
    asking about writability would misreport every instance as declarative.
    Read-only (no child process).
    """
    conf = _conf_path(name)
    if not conf.exists() and not conf.is_symlink():
        return False
    return not _conf_resolves_into_configuration(name)


def instance_record(config: Config, name: str) -> registry.RegistryEntry | None:
    """The record of an instance name, or ``None`` when ``name`` is not one.

    Two sources, in order: the registry (authoritative, and the only one that
    knows the template of a spawned instance) and a leftover ad-hoc
    registration, which a spawn writes before it can reach the registry. The
    latter carries no template, so it is derived the way a hand-written entry's
    is (:data:`tartarus.nix.flake.INSTANCE_RE`): ``box-2`` -> ``box``, and a name
    that matches no instance pattern keeps itself, which only matters for the
    hook labels of a stale entry that `destroy` removes without starting it.
    """
    record = registry.load(config).get(name)
    if record is not None:
        return record
    if not adhoc_conf_exists(name):
        return None
    match = flake.INSTANCE_RE.match(name)
    return registry.RegistryEntry(
        name=name,
        template=match.group(1) if match else name,
        kind="container",
    )


def instance_kind(config: Config, name: str) -> str | None:
    """``"container"``/``"vm"`` for a recorded instance, or ``None``."""
    record = instance_record(config, name)
    return record.kind if record is not None else None


def _stale_message(name: str) -> str:
    """The refusal for a stale instance: name `destroy`, never the configuration.

    A stale instance has no generated declaration, so telling the user to set
    ``tartarus.guests.<name>.enable`` (the message a *declared* guest gets) sends
    them down a path that cannot work: the only way forward is to drop the
    leftover record, then spawn the name again.
    """
    return (
        f"'{name}' is a stale instance: its record still exists, but its "
        "container state directory and its systemd unit are both gone, so "
        "there is nothing to start. Remove the leftover record with "
        f"`tartarus destroy {name}`, then spawn it again."
    )


def list_conf_names() -> set[str]:
    if not CTN_CONF_DIR.is_dir():
        return set()
    return {f.stem for f in CTN_CONF_DIR.glob("*.conf") if f.name not in _CTN_SKIP_CONF}


def is_running(name: str) -> bool:
    """Whether the container's host unit is active.

    The binary is resolved through :func:`tartarus.process.host_bin`, so a
    ``PATH`` the caller controls can never decide which ``systemctl`` runs.
    """
    result = subprocess.run(
        [process.host_bin("systemctl"), "is-active", "--quiet", f"container@{name}"]
    )
    return result.returncode == 0


# The stable current-system symlink the container-host VM's root SSH login and
# this CLI use, so the command resolves without depending on root's non-login
# PATH (nix/guest/container-host.nix).
VM_SYSTEMCTL = "/run/current-system/sw/bin/systemctl"


def nested_host(config: Config, name: str) -> str | None:
    """The container-host VM name if `name` is a nested container, else None."""
    base = base_name(config, name)
    guest = config.guest(base, "container")
    if guest is not None and guest.host is not None:
        return guest.host
    return None


def _ssh_vm(
    config: Config, host: str, argv: list[str], user: str | None = None
) -> subprocess.CompletedProcess:
    """Run `argv` on the container-host VM `host` over SSH (non-interactive).

    BatchMode keeps a probe/start/stop from hanging on a password or host-key
    prompt: the host's ssh config already routes `<host>` (ProxyCommand), and
    the VM trusts the shared MicroVM client key for both the login user and
    root (nix/guest/container-host.nix), so mutating commands can run as `root`
    over key-only SSH.

    ``host`` comes from the user-writable ``config.toml``, so it is validated as
    a bare hostname/IP before use and passed after ``--``: a destination can
    then never be parsed as an option. The ssh binary itself is resolved through
    :func:`tartarus.process.host_bin`, because this runs as root for the
    start/stop paths and must not follow the caller's ``PATH``.

    ``argv`` is joined into the remote command by ssh itself, which concatenates
    every post-host argument with spaces. A bare command (``["systemctl", "x"]``)
    is therefore fine, but a shell *script* must be passed as a single element
    (``[script]``) -- ``["sh", "-c", script]`` would be sent as
    ``sh -c printf ...`` and the remote ``sh`` would keep only the first token.
    """
    destination = validate_ssh_destination(host)
    target = f"{user}@{destination}" if user else destination
    return subprocess.run(
        [
            process.host_bin("ssh"),
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=8",
            "--",
            target,
            *argv,
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def nested_state(config: Config, host: str, name: str) -> str:
    """The state of a nested container's own unit inside its host VM."""
    result = _ssh_vm(
        config,
        host,
        [VM_SYSTEMCTL, "is-active", f"container@{validate_guest_name(name)}"],
    )
    return "running" if result.stdout.strip() == "active" else "stopped"


def nested_states(config: Config, host: str, names: list[str]) -> dict[str, str]:
    """Batch `nested_state` for several containers in one SSH round-trip."""
    names = [n for n in sorted(names) if GUEST_NAME_RE.fullmatch(n)]
    if not names:
        return {}
    # Quoted into the remote script as defence in depth: the names are already
    # restricted to `GUEST_NAME_RE`, so the quoting can never change their
    # meaning, only prove that nothing else reaches the remote shell.
    script = "; ".join(
        f"printf \"%s \" {shlex.quote(n)}; "
        f"{VM_SYSTEMCTL} is-active {shlex.quote(f'container@{n}')} 2>/dev/null || true"
        for n in names
    )
    # One element: ssh joins argv with spaces and the remote login shell runs the
    # string, so wrapping it as ["sh", "-c", script] would truncate it after the
    # first token (dropping the first name's state).
    result = _ssh_vm(config, host, [script])
    states = {n: "stopped" for n in names}
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1] == "active":
            states[fields[0]] = "running"
    return states


def nested_systemctl(config: Config, host: str, verb: str, name: str) -> subprocess.CompletedProcess:
    """Run `systemctl <verb> container@<name>` as root inside the host VM.

    Root logs in over key-only SSH with the shared MicroVM client key
    (nix/guest/container-host.nix), so no passwordless-sudo grant is needed.
    """
    return _ssh_vm(
        config,
        host,
        [VM_SYSTEMCTL, verb, f"container@{validate_guest_name(name)}"],
        user="root",
    )


def read_local_address(name: str) -> str | None:
    """The address `nixos-container` recorded for ``name`` in its registration.

    Only a container created with an explicit ``--local-address`` has one: an
    ad-hoc instance gets it from :func:`_create_adhoc`, while a *declarative*
    container is declared with a ``hostBridge`` and no address
    (``nix/host/containers.nix``), so the bridge assigns it at start time and
    the file has nothing to report. :func:`container_address` covers that case.

    The recorded value carries the container subnet's prefix (``/24``) so that
    ``container-init``'s ``ip addr add`` does not fall back to a ``/32``; the
    bare address is returned here because that is what a caller connects to.
    """
    conf = CTN_CONF_DIR / f"{name}.conf"
    if not conf.exists():
        return None
    match = re.search(r"^LOCAL_ADDRESS=(.+)$", conf.read_text(), re.MULTILINE)
    if not match:
        return None
    # The value may carry the container subnet's prefix (`10.201.0.150/24`),
    # which `ip addr add` needs and :func:`_instance_conf_overrides` writes.
    # Every caller of this function wants the bare address, so drop it.
    return match.group(1).split("/", 1)[0].strip()


# The interface name the host bridge gives the guest. `nspawn` brings the
# bridged veth up under this name in every container
# (`--network-bridge`), so it is the device the guest's own address is read
# from. A guest that renames it reports no address, and `container_address`
# then fails with a message naming this device instead of inventing one.
CTN_BRIDGE_DEVICE = "eth0"

# `ip -4 -o addr show` renders one line per address:
# `2: eth0    inet 10.201.0.3/24 scope global eth0\       valid_lft ...`.
# Only the dotted quad is kept; the prefix length and the rest are irrelevant
# to a caller that wants to connect to the guest.
_INET_RE = re.compile(r"\binet (\d{1,3}(?:\.\d{1,3}){3})/")


def container_main_pid(name: str) -> int | None:
    """The container's main PID, or ``None`` when its unit reports none.

    A stopped or unknown unit has no ``MainPID``: ``systemctl show`` still
    exits 0 and prints ``0``, which is reported as ``None`` here so callers
    never ``nsenter`` into PID 0 (the kernel's idle task). The binary comes from
    :func:`tartarus.process.host_bin`, so the caller's ``PATH`` cannot decide
    which ``systemctl`` runs.
    """
    validate_guest_name(name)
    result = subprocess.run(
        [
            process.host_bin("systemctl"),
            "show",
            "-p",
            "MainPID",
            "--value",
            f"container@{name}.service",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    try:
        pid = int(result.stdout.strip())
    except ValueError:
        return None
    return pid if pid > 0 else None


def read_running_address(name: str) -> str | None:
    """The IPv4 address configured in the *running* container's netns.

    A declarative container is declared with a bridge and no explicit address,
    so the address the bridge handed it exists only at runtime: inside the
    guest's own network namespace. It is read with ``nsenter -t <pid> -n``,
    entering the network namespace *only* (not the mount namespace): the
    ``ip`` executed is then the host's own :func:`tartarus.process.host_bin`
    ``ip``, so the answer does not depend on the guest carrying an
    ``iproute2`` the CLI can name.

    Root-only: ``nsenter`` into another process's namespace needs
    ``CAP_SYS_ADMIN``, so the gate is re-asserted here rather than trusted from
    the caller (:func:`container_address` checks eligibility first, so it can
    word the refusal around the guest). Returns ``None`` when the namespace
    cannot be read or holds no IPv4 address on :data:`CTN_BRIDGE_DEVICE`; no
    address is ever guessed.
    """
    privilege.assert_root("reading a running container's address")
    pid = container_main_pid(name)
    if pid is None:
        return None
    result = subprocess.run(
        [
            process.host_bin("nsenter"),
            "-t",
            str(pid),
            "-n",
            "--",
            process.host_bin("ip"),
            "-4",
            "-o",
            "addr",
            "show",
            "dev",
            CTN_BRIDGE_DEVICE,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    match = _INET_RE.search(result.stdout)
    return match.group(1) if match else None


def derived_address(guest_id: int | None) -> str | None:
    """The IPv4 address this host assigns to the guest whose id is ``guest_id``.

    A native container's address is *not* handed out by DHCP: the guest's own
    platform configuration sets a static address derived from its id
    (``nix/guest/platform.nix``, ``else ids.mkCtnIP id``), the host derives the
    very same value for that guest (``nix/host/instances.nix``, ``else
    ids.mkCtnIP id``) and the executable form of that one formula lives in
    :func:`tartarus.system.ctn_ip` (``nix/lib/ids.nix``, ``mkCtnIP = id:
    "10.201.0.${toString id}"``). Feeding it the id the host itself recorded
    for the guest therefore reproduces the configured address exactly, without
    reading any kernel state, so it works unprivileged.

    The id must come from the generated ``config.toml``
    (``nix/host/config.nix``, ``id = ${tInt g.id}``, itself fed by
    ``assignIds`` in ``nix/host/instances.nix``), never from a guess: an id
    this function does not have (``None``) or one outside the bridge's usable
    host range returns ``None`` and the caller falls back to reading the live
    namespace or refuses, because a wrong id would silently name another
    guest's address.

    Args:
        guest_id: The id recorded for the guest, or ``None`` when unknown.

    Returns:
        The dotted-quad address, or ``None`` when no id is known.
    """
    if guest_id is None:
        return None
    # the bridge is a /24 with .1 as the host, so only 2-254 name a guest.
    if guest_id < 2 or guest_id > 254:
        return None
    return system.ctn_ip(guest_id)


def container_address(name: str, guest_id: int | None = None) -> tuple[str, str]:
    """The container's host-reachable IPv4 address and where it came from.

    Resolution order, each step answering only what the previous one cannot:

    1. the ``LOCAL_ADDRESS`` recorded in the ``nixos-container`` registration
       (what an ad-hoc instance gets at creation, so this stays authoritative
       when present);
    2. the address configured in the running container's network namespace
       (:func:`read_running_address`), read as root and preferred as the live
       truth when the caller has the privilege for it;
    3. the address derived from the guest id recorded by the host
       (:func:`derived_address`). This is the rootless path: the id comes from
       the generated ``config.toml``, so the value is the one the host and the
       guest both configure, not a guess about what the bridge agreed to;
    4. refusing, naming what is missing.

    ``guest_id`` is only meaningful for a *canonical* guest: an ad-hoc instance
    (``box-2``) has its own id-derived address recorded in its registration, so
    its caller passes ``None`` here and step 1 covers it.

    Returns:
        ``(address, source)`` -- ``source`` is a short human-readable
        description, printed on stderr so stdout stays the bare address.

    Raises:
        TartarusError: when no address is recorded, none can be read and no id
            is known (or the caller is unprivileged and has no id either).
    """
    recorded = read_local_address(name)
    if recorded is not None:
        return recorded, f"the registration file {_conf_path(name)}"
    if privilege.is_root():
        live = read_running_address(name)
        if live is not None:
            return live, "the running container's network namespace"
    derived = derived_address(guest_id)
    if derived is not None:
        return derived, (
            f"the guest id {guest_id} recorded in the host's config.toml "
            f"(id-derived static address {derived})"
        )
    if not privilege.is_root():
        raise TartarusError(
            f"'{name}' has no address recorded in {_conf_path(name)} and no "
            "guest id in config.toml to derive it from: it is on the host "
            "bridge, so reading the address from the running container needs "
            f"root. Re-run as `sudo tartarus ip {name}`"
        )
    raise TartarusError(
        f"cannot determine the address of '{name}': nothing is recorded in "
        f"{_conf_path(name)}, no guest id is recorded for it (so no static "
        "address can be derived), and the running container reports no IPv4 "
        f"address on {CTN_BRIDGE_DEVICE}"
    )


# ---- the runtime SSH config block of a spawned instance -------------------
#
# A *declared* guest's `Host` block is generated by the home-manager module
# (`nix/home/ssh/default.nix`) into `~/.ssh/config.d/tartarus`, the fragment the
# user's `~/.ssh/config` includes. A spawned instance has no Nix declaration, so
# it appears nowhere in that file and `ssh <instance>` used to resolve the bare
# name through DNS. The CLI therefore writes one fragment per *live instance*
# into `~/.ssh/config.d/runtime/<name>`, a directory the same module includes
# *after* the generated file: a declared guest keeps its generated block (which
# wins), and no name that is not a spawned instance ever gets a block here.
#
# The directives mirror, field for field, the block `mkContainerEntry` generates
# for a native container: the same names, the same values, rendered in the same
# byte-sorted order that `nix/lib/ssh-config.nix` (`mkBlock`) emits, two spaces
# indented with `Host <name>` first. The two must stay in lockstep; the order is
# what lets a generated block and a runtime one be diffed directly. No
# `CertificateFile` is involved: the shared key plus the CA-signed host cert
# pinned through `HostKeyAlias <name>.trs` is the whole authentication story.


def _instance_ssh_directives(name: str, address: str) -> dict[str, str]:
    """The directives of the Host block of instance ``name`` at ``address``.

    Returns the mapping as an ordered-by-key dict (the caller sorts it): every
    entry corresponds to one line of the block the home-manager module generates
    for a native container, `mkContainerEntry` in `nix/home/ssh/default.nix`.

    Args:
        name: The instance name, already validated as a guest identifier.
        address: The instance's host-reachable IPv4 address.

    Returns:
        Directive name to value, without the two-space indentation.
    """
    return {
        "ControlMaster": "auto",
        "ControlPath": "~/.ssh/controlmaster/%r@%h:%p",
        "ExitOnForwardFailure": "yes",
        "HostKeyAlias": f"{name}.trs",
        "IdentitiesOnly": "yes",
        "IdentityAgent": "none",
        "IdentityFile": "~/.ssh/tartarus",
        "StreamLocalBindUnlink": "yes",
        "StrictHostKeyChecking": "yes",
        "hostname": address,
        "port": "22",
        "user": "user",
    }


def instance_ssh_block(name: str, address: str) -> str:
    """Return the ``~/.ssh/config`` fragment that makes ``ssh <name>`` work.

    The text is the block ``mkBlock`` would render for the same directives: a
    ``Host <name>`` line, then every directive indented by two spaces, in
    byte-sorted key order (so the capitalised directives come before
    ``hostname``/``port``/``user``), and a trailing newline.

    Args:
        name: The instance name, already validated as a guest identifier.
        address: The instance's host-reachable IPv4 address.

    Returns:
        The complete file content of the instance's runtime fragment.

    Example:
        >>> instance_ssh_block("box-2", "10.201.0.150").splitlines()[0]
        'Host box-2'
    """
    directives = _instance_ssh_directives(name, address)
    body = "".join(f"  {key} {directives[key]}\n" for key in sorted(directives))
    return f"Host {name}\n{body}"


def instance_ssh_block_dir(config: Config) -> Path:
    """The directory holding one SSH config fragment per spawned instance.

    It is ``~/.ssh/config.d/runtime`` -- the directory the home-manager module
    includes after the generated fragment (``runtimeGlob`` in
    `nix/home/ssh/default.nix`), which is written home-relative there. The path
    is therefore derived from ``config.home_dir`` and deliberately *not* from
    ``config.ssh_dir``: the module's include names ``~/.ssh`` explicitly, so an
    overridden ``--ssh-dir`` must not move the fragments somewhere nothing
    includes.
    """
    return config.home_dir / ".ssh" / "config.d" / "runtime"


def _require_plain_ssh_target(target: Path) -> None:
    """Fail instead of writing ``target`` when a symlink is planted there.

    ``os.replace`` already replaces a planted link rather than following it, but
    the guarantee is enforced where it is stated: the target is opened with
    ``O_NOFOLLOW``, which answers ``ELOOP`` for a symlink. The open creates the
    plain file (mode ``0644``) that ``os.replace`` is about to overwrite, so the
    probe leaves nothing behind. Under ``sudo`` this runs as root inside the
    user's ``~/.ssh``, so a link must fail loudly instead of quietly changing
    which file the CLI wrote.

    Raises:
        TartarusError: if the target is a symlink or cannot be opened.
    """
    try:
        os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o644))
    except OSError as exc:
        raise TartarusError(
            f"refusing to write the SSH config block {target}: {exc}"
        ) from exc


def write_instance_ssh_block(config: Config, name: str, address: str) -> Path:
    """Write (or refresh) the runtime SSH fragment of instance ``name``.

    One file per instance, ``<ssh_dir>/config.d/runtime/<name>``, so removing an
    instance is an unlink and two instances never share a file. The write is
    atomic -- a temporary file in the same directory, mode ``0644``, then
    :func:`os.replace` -- so ``ssh`` never reads a half-written fragment, and it
    never follows a symlink at the target (:func:`_require_plain_ssh_target`).
    The directory and the file are handed to the invoking user
    (:func:`tartarus.privilege.chown_invoking`, a no-op for an unprivileged
    run), because ``sudo tartarus spawn`` runs as root inside the user's home
    and the user's own ``ssh`` must be able to read the fragment afterwards.

    Idempotent: an existing fragment whose content already matches is left
    untouched (same bytes, same mtime), so re-running does not churn the file; a
    changed address rewrites it.

    Args:
        config: The resolved runtime configuration (locates the SSH directory).
        name: The instance name; validated before it becomes a file name.
        address: The instance's host-reachable IPv4 address, validated like any
            other ssh destination.

    Returns:
        The path of the fragment.

    Raises:
        TartarusError: for an invalid name or address, a symlinked target or
            directory, or a write that fails. Callers that must not fail their
            own command on this (:func:`tartarus.ctn._create_adhoc`) catch it
            and warn instead.
    """
    validate_guest_name(name)
    validate_ssh_destination(address)
    directory = instance_ssh_block_dir(config)
    target = directory / name
    text = instance_ssh_block(name, address)
    if target.exists() and not target.is_symlink():
        try:
            if target.read_text(encoding="utf-8") == text:
                return target
        except OSError:
            # Unreadable but present: rewrite it below rather than trust it.
            pass
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise TartarusError(
            f"cannot create the SSH config directory {directory}: {exc}"
        ) from exc
    if directory.is_symlink():
        raise TartarusError(
            f"refusing to write into the SSH config directory {directory}: "
            "it is a symlink"
        )
    temporary: str | None = None
    try:
        handle, temporary = tempfile.mkstemp(
            prefix=f".{name}.", suffix=".tmp", dir=str(directory)
        )
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.chmod(temporary, 0o644)
        _require_plain_ssh_target(target)
        os.replace(temporary, target)
        temporary = None
    except OSError as exc:
        raise TartarusError(
            f"cannot write the SSH config block {target}: {exc}"
        ) from exc
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
    privilege.chown_invoking(target)
    privilege.chown_invoking(directory)
    return target


def remove_instance_ssh_block(config: Config, name: str) -> bool:
    """Delete the runtime SSH fragment of ``name``, if any.

    ``unlink`` removes a planted link itself instead of following it, so this is
    safe to run as root. A missing fragment is the normal case (a declarative
    guest never had one) and reports ``False``; a removal that fails is a
    warning, never an exception: the instance is already gone, and a leftover
    file must not turn its destruction into a failed command.

    Args:
        config: The resolved runtime configuration.
        name: The instance name, validated before it becomes a file name.

    Returns:
        Whether a fragment was removed.
    """
    validate_guest_name(name)
    target = instance_ssh_block_dir(config) / name
    try:
        if not target.exists() and not target.is_symlink():
            return False
        target.unlink()
    except OSError as exc:
        warn(f"cannot remove the SSH config block {target}: {exc}")
        return False
    return True


def _publish_instance_ssh_block(config: Config, name: str, address: str) -> None:
    """Write the instance's SSH fragment, warning instead of failing the caller.

    The container is already created and running by the time this runs, so a
    fragment that cannot be written (an unwritable ``~/.ssh``, a symlinked
    directory) must not fail the spawn: the user is told once, and the instance
    stays usable through ``tartarus ssh``, which does not depend on the file.
    """
    try:
        write_instance_ssh_block(config, name, address)
    except (TartarusError, OSError) as exc:
        warn(f"cannot write the SSH config block for '{name}': {exc}")


def used_ids() -> set[int]:
    used: set[int] = set()
    for name in list_conf_names():
        addr = read_local_address(name)
        if addr and addr.startswith("10.201.0."):
            used.add(int(addr.rsplit(".", 1)[1]))
    return used


def alloc_id() -> int:
    used = used_ids()
    for identifier in range(system.CTN_EPHEMERAL_ID_MIN, system.CTN_EPHEMERAL_ID_MAX + 1):
        if identifier not in used:
            return identifier
    die(
        "no free ephemeral container ID left "
        f"({system.CTN_EPHEMERAL_ID_MIN}-{system.CTN_EPHEMERAL_ID_MAX} all in use)"
    )


def next_instance_name(base: str) -> str:
    """First ``<base>-<N>`` (N from 2) not already registered."""
    existing = list_conf_names()
    for n in range(2, 1000):
        candidate = f"{base}-{n}"
        if candidate not in existing:
            return candidate
    die(f"no free instance number for '{base}'")


def instance_info(
    config: Config,
    name: str,
    kind: str,
    host: str | None = None,
    states: dict[str, str] | None = None,
) -> dict:
    if host is not None:
        # A nested container has no `nixos-container` registration (and thus no
        # `/etc/nixos-containers/<name>.conf`) on the host; its unit lives inside
        # its container-host VM, so its state is queried there (`states` is a
        # batched pre-fetch; a lone call falls back to a direct query).
        if states is not None and name in states:
            status = states[name]
        else:
            status = nested_state(config, host, name)
        return {
            "name": name,
            "type": kind,
            "status": status,
            "address": None,
            "host": host,
        }
    if name not in list_conf_names():
        return {"name": name, "type": kind, "status": "not provisioned", "address": None, "host": host}
    return {
        "name": name,
        "type": kind,
        "status": "running" if is_running(name) else "stopped",
        "address": read_local_address(name),
        "host": host,
    }


def local_host_name() -> str:
    """The machine name of the host this CLI runs on, for the `list` HOST column.

    A spawned instance is never nested (``spawn`` refuses a nested template) and
    it only ever exists on the machine that spawned it, so that machine is its
    host. A local *template's* row keeps ``-``: nothing declares a host for it,
    and the declaration is the only evidence the column claims to show.
    """
    try:
        return socket.gethostname() or "localhost"
    except OSError:
        return "localhost"


def collect_instances(config: Config) -> list[dict]:
    # `list` derives the enabled set from config.toml (the authoritative
    # source; the flake's outputs are generated from it) so it needs no
    # `nix eval`. The flake enumeration returned the same names only to have
    # them filtered against config, and its evaluation dominated `list`'s
    # runtime.
    ctn_guests = sorted(
        (guest for guest in config.enabled_guests if guest.kind == "container"),
        key=lambda guest: guest.name,
    )
    templates = [guest.name for guest in ctn_guests]
    host_of = {guest.name: guest.host for guest in ctn_guests}

    # Batch the nested-container unit states: one SSH round-trip per host VM
    # rather than one per container.
    names_by_host: dict[str, list[str]] = {}
    for name, host in host_of.items():
        if host is not None:
            names_by_host.setdefault(host, []).append(name)
    states: dict[str, str] = {}
    for host, names in names_by_host.items():
        # A nested container cannot be running while its host VM is down, so
        # skip the (potentially slow) SSH probe entirely when it is not running
        # -- and pre-seed "stopped" so `instance_info` does not re-probe either.
        if ssh.is_running(config, host):
            states.update(nested_states(config, host, names))
        else:
            states.update({name: "stopped" for name in names})

    entries = [instance_info(config, name, "template", host_of[name], states) for name in templates]

    # Registered numbered instances (`box-2`) whose base template is enabled.
    # Match locally instead of via `base_name`, which would re-run the flake
    # eval once per registered container.
    extra = [
        (name, match.group(1))
        for name in sorted(list_conf_names())
        if (match := flake.INSTANCE_RE.match(name)) and match.group(1) in templates
    ]
    entries += [
        instance_info(config, name, "instance", host_of.get(base), states) for name, base in extra
    ]

    # Spawned guests recorded in the registry. The scan above only finds guests
    # whose base template is still enabled, so an instance whose template was
    # disabled (or removed from the flake) after the spawn would silently
    # vanish from `list` while its state directory and data stay on disk. Such
    # an entry is kept and marked "orphan" instead of being dropped, so it stays
    # visible and keeps its recorded template. One with no runtime state left is
    # marked "stale", which is what makes a failed spawn recoverable instead of
    # invisible.
    records = registry.load(config)
    listed = {entry["name"] for entry in entries}
    for name, record in sorted(records.items()):
        if record.kind != "container" or name in listed:
            continue
        kind = "instance" if record.template in templates else "orphan"
        row = instance_info(config, name, kind, host_of.get(record.template), states)
        # A spawned instance that is not nested runs on this host: say so instead
        # of leaving the column empty, which would claim the entry has no host.
        if row["host"] is None:
            row["host"] = local_host_name()
        if registry.instance_is_stale(config, name):
            row["status"] = "stale"
        entries.append(row)

    # Ad-hoc registrations the scan above cannot see. A spawn that died before
    # `nixos-container create` completed leaves `/etc/nixos-containers/<name>.conf`
    # behind without ever reaching the registry -- and a name like `judo` matches
    # no `<template>-N` pattern either, so nothing else would list it. It is
    # exactly the stale instance `destroy` exists for, so it is shown (marked
    # "orphan", since its template was never recorded) rather than hidden. A
    # declarative conf is skipped: it belongs to a configured guest, not to a
    # leftover instance.
    listed = {entry["name"] for entry in entries}
    for name in sorted(list_conf_names()):
        if name in listed or name in records or not adhoc_conf_exists(name):
            continue
        row = instance_info(config, name, "orphan", None, states)
        if row["host"] is None:
            row["host"] = local_host_name()
        if registry.instance_is_stale(config, name):
            row["status"] = "stale"
        entries.append(row)

    return entries


def action_list(config: Config, json_output: bool) -> None:
    entries = collect_instances(config)

    if json_output:
        print(json.dumps(entries, indent=2))
        return

    if not entries:
        print("No containers defined.")
        return

    rows = [
        [e["name"], status_word(e["status"]), e["type"], e["address"] or "-", e["host"] or "-"] for e in entries
    ]
    print_table(["NAME", "STATUS", "TYPE", "ADDRESS", "HOST"], rows)


def action_status(config: Config, name: str | None) -> None:
    if not name:
        action_list(config, False)
        return
    name = validate_guest_name(name)
    base = base_name(config, name)
    require_template(config, base)
    guest = config.guest(base, "container")
    if guest is not None and guest.host is not None:
        # A nested container is not registered with `nixos-container` on the
        # host; its unit lives inside its container-host VM. Report the unit's
        # own state there.
        state = nested_state(config, guest.host, name)
        print(f"{name}: nested in container-host VM '{guest.host}' ({status_word(state)})")
        return
    if name not in list_conf_names():
        print(f"{name}: {status_word('not provisioned')}")
        return
    state = "running" if is_running(name) else "stopped"
    addr = read_local_address(name)
    print(f"{name}: {status_word(state)}" + (f" ({addr})" if addr else ""))


def create_adhoc(config: Config, name: str, base: str) -> None:
    # Provisioning only; the start it performs is a `start` transition the
    # callers bracket (see `action_start` and `action_spawn`), so no hooks here.
    _create_adhoc(config, name, base)
    adhoc_note(base)


def adhoc_note(base: str) -> None:
    """The post-create note shared by both callers.

    A spawned instance now inherits the template's registration -- private
    users, bind mounts (its own CA material, its own shared folder, its own
    persistent data directory) -- and gets its own CA-signed host key, so the
    old caveat that instances had neither no longer applies.
    """
    print(f"    Note: instances of '{base}' inherit its shares and CA material, each with its own data.")


def parse_instance_mount(config: Config, spec: str) -> str:
    """Translate one ``HOST_PATH:GUEST_PATH[:ro]`` mount into an nspawn bind flag.

    The flag goes into ``EXTRA_NSPAWN_FLAGS`` of the instance's registration,
    which the unit's start script expands on the nspawn command line, so the
    source must be a path nspawn can resolve with no shell involved: ``~`` is
    expanded here (nspawn does not), and a relative path is refused because the
    unit starts from `/`.

    The guest path must be absolute and must not contain ``..``: it names a
    directory *inside* the guest, and a path that escapes it would let a
    ``--mount`` clobber arbitrary parts of the guest root.

    Args:
        config: The resolved runtime configuration (for the user's home).
        spec: The raw command-line mount specification.

    Returns:
        ``--bind=<host>:<guest>``, or ``--bind-ro=`` when the spec ends in
        ``:ro``. The ``:idmap`` suffix is deliberately *not* appended here:
        whether a bind must be id-mapped depends on the guest's
        ``PRIVATE_USERS``, which only the derivation reads
        (:func:`derive_adhoc_conf`).

    Raises:
        TartarusError: for a spec that cannot name an existing host directory,
            before anything is provisioned.
    """
    host, separator, remainder = spec.partition(":")
    if not separator or not host or not remainder:
        raise TartarusError(
            f"invalid mount {spec!r}: expected HOST_PATH:GUEST_PATH[:ro]"
        )
    guest = remainder
    read_only = False
    if guest.endswith(":ro"):
        guest = guest[: -len(":ro")]
        read_only = True
    if not guest:
        raise TartarusError(f"invalid mount {spec!r}: the guest path is empty")
    if ".." in Path(guest).parts:
        raise TartarusError(
            f"invalid mount {spec!r}: the guest path must not contain '..'"
        )
    if guest == "~" or guest.startswith("~/"):
        guest = f"/home/{config.user}" + guest[1:]
    if not guest.startswith("/"):
        raise TartarusError(
            f"invalid mount {spec!r}: the guest path must be absolute, or start "
            "with '~' for the guest's home"
        )
    source = Path(host).expanduser()
    if not source.is_absolute():
        raise TartarusError(f"invalid mount {spec!r}: {host} is not an absolute path")
    if not source.is_dir():
        raise TartarusError(
            f"invalid mount {spec!r}: {source} is not an existing directory"
        )
    option = "--bind-ro" if read_only else "--bind"
    return f"{option}={source}:{guest}"


def unit_state(name: str) -> tuple[str, str]:
    """The ``(ActiveState, InvocationID)`` of the container's host unit.

    ``systemctl show`` exits 0 for a unit that does not exist at all, so the
    fields are read instead of the exit status. ``InvocationID`` is what
    distinguishes "the unit ran" from "the unit merely exists": it is empty
    until systemd has actually started it once, which is exactly the state a
    `nixos-container create` that never started anything leaves behind.
    """
    validate_guest_name(name)
    result = subprocess.run(
        [
            process.host_bin("systemctl"),
            "show",
            "-p",
            "ActiveState",
            "-p",
            "InvocationID",
            f"container@{name}.service",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    fields: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, _, value = line.partition("=")
        fields[key.strip()] = value.strip()
    return fields.get("ActiveState", ""), fields.get("InvocationID", "")


def wait_for_unit(
    name: str,
    timeout: float | None = None,
    interval: float | None = None,
) -> tuple[str, str]:
    """Poll the instance's unit until it is up, or give up after ``timeout``.

    ``nixos-container start`` returns systemctl's exit code without inspecting
    the resulting state, and it no-ops successfully when the unit is already
    active, so the only trustworthy answer is the one read back here: the unit
    is up when it is ``active``, has a non-empty ``InvocationID`` and nspawn's
    state directory exists (nspawn creates it before the guest can be up, so a
    missing directory with an active unit is an anomaly, not a race).

    Args:
        name: The instance name.
        timeout: How long to keep polling, in seconds (default:
            :data:`START_TIMEOUT`).
        interval: How long to sleep between two reads, in seconds (default:
            :data:`START_POLL_INTERVAL`).

    Returns:
        The last ``(ActiveState, InvocationID)`` observed, so the caller can
        report them in its failure message.
    """
    timeout = START_TIMEOUT if timeout is None else timeout
    interval = START_POLL_INTERVAL if interval is None else interval
    state_dir = Path(CTN_STATE_ROOT) / name
    deadline = time.monotonic() + timeout
    while True:
        state, invocation = unit_state(name)
        if state == "active" and invocation and state_dir.is_dir():
            return state, invocation
        # A failed unit never becomes active on its own, so waiting out the
        # timeout would only delay the rollback.
        if state == "failed" or time.monotonic() >= deadline:
            return state, invocation
        time.sleep(interval)


def _journal_tail(name: str, lines: int = 20) -> str:
    """The last ``lines`` journal records of the instance's unit, as text."""
    result = subprocess.run(
        [
            process.host_bin("journalctl"),
            "-u",
            f"container@{name}.service",
            "-n",
            str(lines),
            "--no-pager",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return (result.stdout or result.stderr).strip()


def _start_adhoc_instance(name: str) -> None:
    """Start an instance's unit through `nixos-container start` and prove it came up.

    Provisioning no longer relies on ``create --auto-start``: `create` writes
    ``AUTO_START=`` to the registration and exits 0 without starting anything
    (nothing reads that variable), so a spawn could report success while the
    unit had never been invoked.

    Raises:
        TartarusError: when the unit is not ``active`` with a live invocation
            and an nspawn state directory after :data:`START_TIMEOUT`.
    """
    run_root([process.host_bin("nixos-container"), "start", name])
    state, invocation = wait_for_unit(name)
    state_dir = Path(CTN_STATE_ROOT) / name
    if state == "active" and invocation and state_dir.is_dir():
        return
    raise TartarusError(
        f"'{name}' was provisioned but never came up: ActiveState="
        f"{state or 'unknown'}, InvocationID={invocation or 'empty'}, "
        f"{state_dir} {'exists' if state_dir.exists() else 'is missing'}"
    )


def _teardown_failed_start(config: Config, name: str) -> None:
    """Undo the start attempt of an instance that never came up.

    The unit is stopped and its failed state cleared (a `failed` unit otherwise
    arms systemd's start-limit rate limiting, turning every later attempt into
    `start-limit-hit`), and the registration this run wrote is removed so
    `nixos-container create` can be retried under the same name. The guest's
    data directory is deliberately kept: only `destroy` wipes data.

    The instance's runtime SSH fragment is removed too: it names an address the
    name no longer answers on, and a leftover must never make `ssh <name>` reach
    whatever container is given that id next. A fragment written by an earlier,
    successful run of the same name is removed as well, which is correct -- this
    run has just torn that name's runtime state down.
    """
    for verb in ("stop", "reset-failed"):
        run_root_capture(
            [process.host_bin("systemctl"), verb, f"container@{name}.service"]
        )
    _remove_adhoc_conf(name)
    remove_instance_ssh_block(config, name)


def _replace_stale_profile_link(profile: Path) -> None:
    """Remove a ``system`` entry a previous attempt left in ``profile``.

    ``nix build --out-link`` replaces an existing *symlink*, but refuses a
    directory and is unreliable on a plain file, and a spawn that died between
    the build and its rollback can leave any of the three. A stale entry is
    therefore dropped before the build, so re-spawning a name never fails on
    leftovers from an earlier attempt. Only the ``system`` entry is touched: the
    profile directory itself *is* the profile.

    Args:
        profile: The instance's per-container profile directory.

    Raises:
        TartarusError: when the stale entry cannot be removed.
    """
    link = profile / "system"
    if not link.is_symlink() and not link.exists():
        return
    if link.is_symlink() or link.is_file():
        try:
            link.unlink()
        except OSError as exc:
            raise TartarusError(
                f"cannot replace the stale profile link {link}: {exc}"
            ) from exc
        return
    if not safe_rmtree(link, warn=warn):
        raise TartarusError(f"cannot replace the stale profile entry {link}")


def _build_guest_closure(
    config: Config, base: str, profile: Path, *, env: dict[str, str] | None = None
) -> Path:
    """Build template ``base``'s guest closure into a per-container profile.

    ``nixos-container create --flake`` can no longer produce this closure. It
    evaluates the flake **purely**, so ``builtins.pathExists`` answers ``false``
    for the shared SSH key sitting in the host user's home and the guest comes
    out with an empty ``authorized_keys`` -- a guest nobody can log into. The
    guest now *asserts* that the list is non-empty, so that pure build fails
    outright, and ``nixos-container create`` has no way to pass ``--impure``
    through to it. The closure is therefore built here, into exactly the path
    ``create`` used to link: ``<profile>/system``, the symlink the
    ``container@.service`` start script executes (``${SYSTEM_PATH:-/nix/var/nix/
    profiles/system}/init``, with the profile directory bound at
    ``/nix/var/nix/profiles`` inside the guest). The registration and the build
    are the only two things ``create`` contributed, and both are now this CLI's
    own.

    **The build is impure on purpose** (``nix_eval.build`` always passes
    ``--impure``). The guest bakes the shared client key from
    ``${hostHome}/.ssh/tartarus.pub`` (`nix/guest/base.nix`), a path outside the
    flake source, and its instance suffix/id arrive through ``builtins.getEnv``.
    Neither is readable under pure evaluation, and the result is not a faster
    guest but an unreachable one: no key to accept a login with, and a
    configured address that is not the one the registration assigns.

    Args:
        config: The resolved runtime configuration (locates the user's flake).
        base: The template whose ``nixosConfigurations.ctn-<base>`` is built.
        profile: The instance's per-container profile directory.
        env: The environment of the build (``HOME`` and the container's id/name
            variables); ``None`` inherits this process's.

    Returns:
        The ``system`` entry of the profile, i.e. the built guest closure.

    Raises:
        TartarusError: when the profile directory cannot be created or a stale
            entry cannot be replaced.
    """
    profile = Path(profile)
    # The layout and modes `nixos-container create` sets up: the shared root is
    # 0700 (a host user must not reach another guest's profile) and the
    # per-container directory 0755.
    try:
        Path(CTN_PROFILE_ROOT).mkdir(parents=True, mode=0o700, exist_ok=True)
        created = not profile.exists()
        profile.mkdir(parents=True, mode=0o755, exist_ok=True)
        if created:
            os.chmod(profile, 0o755)
    except OSError as exc:
        raise TartarusError(
            f"cannot create the per-container profile {profile}: {exc}"
        ) from exc
    _replace_stale_profile_link(profile)
    out_link = profile / "system"
    nix_eval.build(
        flake.flake_ref(config), flake.ctn_build_attr(base), out_link, env=env
    )
    return out_link


def _guest_login_key_present(closure: Path) -> bool:
    """Whether the built ``closure`` ships a non-empty ``authorized_keys.d/user``.

    Reads the file through the profile symlink, exactly like the guest's own
    sshd will read it from its root filesystem. Any read failure (a dangling
    link, a permission error, a missing file) answers ``False``: the caller turns
    that into a refusal, so an unreadable answer can never look like a usable
    one.

    Args:
        closure: The built guest closure (the profile's ``system`` entry).

    Returns:
        ``True`` only for a readable, non-empty key file.
    """
    key = Path(closure) / GUEST_AUTHORIZED_KEYS
    try:
        if not key.is_file():
            return False
        return bool(key.read_text(encoding="utf-8", errors="replace").strip())
    except OSError:
        return False


def _teardown_unbootable_guest(config: Config, name: str) -> None:
    """Undo everything a refused spawn provisioned, keeping the guest's data.

    The records are the ones a failed start removes and then some: the unit's
    ``failed`` state (so a later attempt is not rate-limited by systemd), the
    registration, the per-container profile this run just built, the runtime SSH
    fragment and the registry entry -- i.e. :func:`_record_removal_steps`'
    fixed order. The data directory is deliberately kept: only ``destroy`` wipes
    a guest's data.

    Every step is isolated (:func:`_run_teardown`), so one leftover that cannot
    be removed never hides the refusal that is about to be raised.

    Args:
        config: The resolved runtime configuration.
        name: The instance name, already validated by the caller.
    """
    systemctl = process.host_bin("systemctl")
    failures: list[str] = []
    _run_teardown(
        [
            (
                f"{systemctl} stop container@{name}.service",
                lambda: run_root_capture(
                    [systemctl, "stop", f"container@{name}.service"]
                ),
            ),
            (
                f"{systemctl} reset-failed container@{name}.service",
                lambda: run_root_capture(
                    [systemctl, "reset-failed", f"container@{name}.service"]
                ),
            ),
            *_record_removal_steps(config, name),
        ],
        failures,
    )


def _require_guest_login_key(config: Config, name: str, closure: Path) -> None:
    """Refuse an instance whose built guest would reject every login.

    A guest closure produced by a *pure* flake evaluation has no
    ``etc/ssh/authorized_keys.d/user``: its sshd has no key to accept, so the
    container starts, answers on its address and refuses every connection with
    "Permission denied (publickey)". The check runs on the closure this run just
    built, immediately after the build and before anything is started or
    recorded, so there is no path that skips it.

    On failure the provisioned records are rolled back
    (:func:`_teardown_unbootable_guest`) before the refusal is raised, and the
    message names the closure path and the reason: the fix is a rebuild with
    ``--impure``, never a retry.

    Args:
        config: The resolved runtime configuration (for the rollback).
        name: The instance name.
        closure: The built guest closure to inspect.

    Raises:
        TartarusError: when the compiled-in key file is missing or empty.
    """
    if _guest_login_key_present(closure):
        return
    _teardown_unbootable_guest(config, name)
    raise TartarusError(
        f"the guest closure {closure} has no {GUEST_AUTHORIZED_KEYS} (or it is "
        f"empty), so every SSH login to '{name}' would be refused. That is what "
        "a *pure* flake evaluation produces: the guest compiles in the shared "
        f"client key from {config.home_dir}/.ssh/tartarus.pub, a path outside "
        "the flake, so its build must run with --impure. The instance was "
        "rolled back (registration, profile, SSH fragment and registry entry "
        "removed; data directory kept)."
    )


def _instance_conf_overrides(base: str, address: str) -> dict[str, str]:
    """The variables an instance's registration sets for itself.

    Two kinds, both decided here rather than in :func:`derive_adhoc_conf`:

    * ``LOCAL_ADDRESS`` is **always** the instance's own address. Two instances
      of one template must never answer on the template's address, and the
      caller allocated this one.
    * the rest of :data:`_INSTANCE_NETWORK_DEFAULTS` (``PRIVATE_NETWORK``,
      ``HOST_ADDRESS``, ``HOST_BRIDGE``, ``HOST_PORT``) only when the template's
      own registration declares none of them. The real
      ``/etc/nixos-containers/dev.conf`` declares ``PRIVATE_NETWORK`` and
      ``HOST_BRIDGE`` but neither address, so the host's bridge address is what
      makes its instance's veth come up.

    Args:
        base: The template the instance is spawned from.
        address: The IPv4 address allocated to the instance.

    Returns:
        Variable name to raw value, to be written into the instance's
        registration.
    """
    declared = {key for key, _value in read_conf_lines(_conf_path(base))}
    overrides = {
        key: value for key, value in _INSTANCE_NETWORK_DEFAULTS if key not in declared
    }
    # `container-init` runs `ip addr add $LOCAL_ADDRESS dev eth0`, so a bare
    # address becomes a `/32` and lands next to the `/24` the guest's own Nix
    # config assigns (nix/guest/network.nix). Carrying the container subnet's
    # prefix makes both assignments the same one.
    subnet_prefix = system.CTN_SUBNET.rsplit("/", 1)[-1]
    overrides["LOCAL_ADDRESS"] = f"{address}/{subnet_prefix}"
    return overrides


@privilege.require_root
def _create_adhoc(
    config: Config, name: str, base: str, instance_mounts: list[str] | None = None
) -> None:
    """Provision and start one container from its template's flake attribute.

    Root-gated because the build writes the per-container profile under
    ``/nix/var/nix/profiles/per-container`` while the registration goes into
    ``/etc/nixos-containers`` and the unit writes ``/var/lib/nixos-containers``;
    both callers (:func:`action_start`, :func:`action_spawn`) are gated too, so
    the gate here is the safety net for the actual mutating leaf.

    The name is revalidated here because it reaches both the profile path and
    ``/etc/nixos-containers/<name>.conf``, and every host binary is resolved
    through :func:`tartarus.process.host_bin` so the caller's ``PATH`` cannot
    redirect what root executes.

    Five steps follow, in this order, because each needs the one before it:

    1. the template's guest closure is built into the instance's per-container
       profile (:func:`_build_guest_closure`), which is the closure the unit's
       start script executes;
    2. the built closure is proven to accept a login
       (:func:`_require_guest_login_key`): a guest without
       ``etc/ssh/authorized_keys.d/user`` boots, answers sshd and refuses every
       connection, so it is rolled back instead of started;
    3. the instance's registration is derived from the template's own
       (:func:`derive_adhoc_conf`), carrying its variables over;
    4. the instance's CA material is issued, so the cert bind the registration
       names has a target to mount, and the instance is recorded in the
       registry, with the mounts it was given;
    5. the unit is started and *verified* (:func:`_start_adhoc_instance`); a
       failure rolls the provisioned state back and reports the journal.
    """
    validate_guest_name(name)
    # Parsed before anything is written: a bad spec must not leave a built
    # profile (or a data directory) behind.
    mount_flags = [parse_instance_mount(config, spec) for spec in instance_mounts or ()]
    container_id = alloc_id()
    address = system.ctn_ip(container_id)
    # The nspawn bind sources must exist before the unit starts, and a drop-in
    # left by an older version would shadow the registration's own
    # `EXTRA_NSPAWN_FLAGS` (systemd applies `EnvironmentFile=` after
    # `Environment=`), so both happen first.
    ensure_data_dir(config, name)
    ensure_shared_dir(config, name)
    _remove_persist_unit(name)
    run_root([process.host_bin("systemctl"), "daemon-reload"])
    info(f"Building '{name}' (id {container_id}) from template '{base}'...")
    # The environment the impure build reads: `HOME` locates the shared client
    # key (`${HOME}/.ssh/tartarus.pub` through the flake's declared host home),
    # and the two container variables make the guest configure *this* instance's
    # id and name instead of the template's -- the same contract the VM build
    # uses (`MICROVM_ID_OVERRIDE`). Both are dropped for a canonical guest, so
    # its closure is the one the host configuration declares.
    build_env = dict(os.environ)
    build_env["HOME"] = str(config.home_dir)
    build_env["PATH"] = os.environ.get("PATH") or "/run/current-system/sw/bin"
    if name != base:
        build_env["CONTAINER_INSTANCE_SUFFIX"] = name[len(base) + 1 :]
        build_env["CONTAINER_ID_OVERRIDE"] = str(container_id)
    else:
        build_env.pop("CONTAINER_INSTANCE_SUFFIX", None)
        build_env.pop("CONTAINER_ID_OVERRIDE", None)
    closure = _build_guest_closure(
        config, base, container_profile(name), env=build_env
    )
    _require_guest_login_key(config, name, closure)

    derived = derive_adhoc_conf(
        base,
        name,
        mount_flags=mount_flags,
        persist_source=data_dir(config, name),
        overrides=_instance_conf_overrides(base, address),
    )
    _write_adhoc_conf(name, derived)
    # The derivation rewrites the template's writable binds to the instance's own
    # paths, and nspawn refuses a `--bind` whose source does not exist. The
    # instance's `<home>/shared/<name>` is known to no tmpfiles rule (only a
    # declarative guest gets one), so it is created here, before the unit starts.
    ensure_bind_sources(config, name, derived)
    # Before the unit starts: the registration binds the instance's own CA
    # directories, and nspawn refuses a bind whose source does not exist.
    ca.ensure_ctn_certs(config, name)
    # Record the instance before the start: the registration above is what
    # `nixos-container start` reads, but nothing else remembers that this guest
    # was spawned from the user's flake. The registry entry is what `list` reads
    # (including after the template stops being enabled) and what `destroy`
    # removes.
    registry.save(
        config,
        registry.RegistryEntry(
            name=name,
            template=base,
            kind="container",
            # A spawned guest is expected back after a reboot, which is the
            # whole point of recording it.
            autostart=True,
            mounts=list(instance_mounts or ()),
        ),
    )
    try:
        _start_adhoc_instance(name)
    except TartarusError as exc:
        journal = _journal_tail(name)
        _teardown_failed_start(config, name)
        # Only what this run recorded is dropped; the data directory is kept.
        registry.remove(config, name)
        raise TartarusError(
            f"{exc}. The instance was rolled back: its registration and its "
            "registry entry were removed, its data directory was kept. Unit "
            f"journal:\n{journal or '(the unit wrote no journal record)'}"
        ) from exc
    # Only now that the unit is proven active: a fragment naming an address
    # nothing answers on would turn `ssh <name>` into a timeout instead of the
    # "no such host" it used to be. The address is the one this run allocated,
    # so it needs no read back. The container is already running, so a fragment
    # that cannot be written warns and never fails the spawn.
    _publish_instance_ssh_block(config, name, system.ctn_ip(container_id))
    ok(f"'{name}' created and started (id {container_id}).")


def ensure_shared_dir(config: Config, name: str) -> Path:
    """Create the guest's host-side ``~/shared/<name>`` directory.

    A container with ``sharedFolder = true`` is started with a bind whose host
    source is ``<home>/shared/<name>`` (``nix/host/containers.nix``), and
    ``systemd-nspawn`` refuses the bind when that source does not exist
    (``Failed to clone <dir>: No such file or directory``), so the unit fails
    before it runs. The canonical instance's directory is created at rebuild
    time by the host's tmpfiles rule, but a numbered instance is not known
    then, so it is created here, before the unit starts, mirroring the VM start
    path (:func:`tartarus.vm._build_runner`).

    Created unconditionally, as the VM path does: an empty directory is
    harmless, it matches ``shared_dir``'s contract, and a ``sharedFolder``
    enabled after the CLI read its configuration still finds its source.

    No per-share subdirectory is created: a ``shares`` entry is bind-mounted at
    its own ``mountPoint`` (``nix/lib/shares.nix``), never inside
    ``~/shared/<name>``. The VM path only also creates the *nested guests'*
    directories, and those belong to the container-host VM's own start.

    Under ``sudo`` this runs as root inside the invoking user's home, so the
    created directory is handed to the invoking user
    (:func:`tartarus.privilege.chown_invoking`, a no-op for an unprivileged
    run): nspawn gives the guest root access to that bind, and a root-owned
    directory there would leave the guest unable to write.

    Raises :class:`~tartarus.errors.TartarusError` naming the path when it
    cannot be created: carrying on would only replace this message with
    nspawn's own, after the start has already been attempted.
    """
    path = config.shared_dir(name)
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise TartarusError(f"cannot create the shared directory {path}: {exc}") from exc
    privilege.chown_invoking(path)
    return path


def data_root(config: Config) -> Path:
    """The directory every guest's persistent data directory lives under.

    It is `<state_root>/instances`, which is exactly what the host's
    `tartarus.dataRoot` option defaults to (`nix/host/options.nix`). The option
    exists so a declarative container can be given the bind mount at eval time,
    where the CLI's computed value is not available; the value here stays
    authoritative, so a host that overrides the option must keep it equal to
    this path.
    """
    return config.state_root / DATA_SUBDIR


def data_dir(config: Config, name: str) -> Path:
    """The guest's persistent data directory, `<dataRoot>/<name>`.

    Created on the guest's first start (:func:`ensure_data_dir`), it survives
    ``stop``/``start``/reboot and is removed only by ``destroy`` (and only when
    the path passes :func:`wipe_data_dir`'s containment check).
    """
    return data_root(config) / validate_guest_name(name)


def ensure_data_dir(config: Config, name: str) -> Path:
    """Create the guest's host-side persistent data directory and return it.

    The guest sees it at :data:`PERSIST_MOUNT`; a declarative container is bound
    to it by ``nix/host/containers.nix`` and an ad-hoc one by the inherited
    ``EXTRA_NSPAWN_FLAGS`` of its registration (:func:`derive_adhoc_conf`). A VM
    mounts it through ``MICROVM_EXTRA_SHARES``. Created before the guest starts,
    because nspawn (and microvm's staging) refuse a bind whose source does not
    exist.

    Mode ``0755``: the guest's own processes write into it and the host user
    must still be able to read what they wrote. Only a directory this call
    created gets that mode, so a user's own permission change on an existing
    directory is preserved across restarts.

    Under ``sudo`` this runs as root inside the invoking user's state root, so
    the directory (and the ``instances`` parent, which a root run may have just
    created) is handed to the invoking user
    (:func:`tartarus.privilege.chown_invoking`, a no-op for an unprivileged
    run): a root-owned directory there would leave the guest unable to write
    and the unprivileged VM path unable to create a sibling.
    """
    path = data_dir(config, name)
    existed = path.exists()
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise TartarusError(f"cannot create the data directory {path}: {exc}") from exc
    if not existed:
        try:
            os.chmod(path, 0o755)
        except OSError as exc:
            raise TartarusError(f"cannot set the mode of {path}: {exc}") from exc
    privilege.chown_invoking(path)
    privilege.chown_invoking(path.parent)
    return path


# The nspawn flag that makes a host directory *writable* inside the guest. The
# read-only sibling (`--bind-ro=`) is deliberately not recognised: a read-only
# source is something the configuration binds (the flake checkout, the CA
# material, the secrets) and the CLI must never create one, so a missing one is
# left for the start to report.
_WRITABLE_BIND_PREFIX = "--bind="


def extra_nspawn_flags(conf_text: str) -> str:
    """The unquoted ``EXTRA_NSPAWN_FLAGS`` value of a registration text.

    The value is a single double-quoted string in a `nixos-container`
    registration (``EXTRA_NSPAWN_FLAGS=" --bind=... --bind-ro=..."``), and the
    unit's start script expands it unquoted on the nspawn command line. Returning
    it with the quotes stripped is what lets :func:`bind_sources` split it into
    flags without a shell in the loop.

    Args:
        conf_text: The complete registration text (a derived one, or a file's).

    Returns:
        The flags, or ``""`` when the registration declares none.
    """
    for line in conf_text.splitlines():
        match = _CONF_LINE_RE.match(line)
        if match is None or match.group(1) != "EXTRA_NSPAWN_FLAGS":
            continue
        raw = match.group(2).strip()
        if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
            raw = raw[1:-1]
        return raw
    return ""


def bind_sources(flags: str) -> list[Path]:
    """The host directories an ``EXTRA_NSPAWN_FLAGS`` value binds writably.

    One ``--bind=HOST:GUEST[:idmap]`` option per entry, as
    :func:`derive_adhoc_conf` renders it. Only the host side is kept: the guest
    path is a directory inside the guest and is irrelevant to whether the source
    exists. ``--bind-ro=`` options are skipped (:data:`_WRITABLE_BIND_PREFIX`),
    and so is a malformed flag with no ``:`` separator or no host side, because
    the caller revalidates everything it keeps.

    Args:
        flags: The flag string, quotes already stripped.

    Returns:
        The host paths, in flag order, duplicates included.
    """
    sources: list[Path] = []
    for flag in flags.split():
        if not flag.startswith(_WRITABLE_BIND_PREFIX):
            continue
        host, separator, _guest = flag[len(_WRITABLE_BIND_PREFIX) :].partition(":")
        if not separator or not host:
            continue
        sources.append(Path(host))
    return sources


def _first_symlinked_component(home: Path, path: Path) -> Path | None:
    """The first symlink between ``home`` and ``path``, or ``None``.

    A created directory must not be reached *through* a link, or ``mkdir``
    would write outside the tree the caller confined itself to. Only existing
    components are inspected; the first missing one answers ``None`` because
    nothing deeper can exist, and the directories created from there on are
    plain ones.

    Args:
        home: The user's home directory, the confinement root.
        path: A path already known to be at or under ``home``.

    Returns:
        The offending symlink, or ``None`` when the chain is plain.
    """
    current = home
    for component in path.relative_to(home).parts:
        current = current / component
        try:
            status = os.lstat(current)
        except OSError:
            return None
        if stat.S_ISLNK(status.st_mode):
            return current
    return None


def ensure_bind_sources(config: Config, name: str, derived_conf: str) -> list[Path]:
    """Create the home-relative writable bind sources of a spawned instance.

    :func:`derive_adhoc_conf` retargets every template-named host path to the
    instance -- the CA material, the persistent data directory and, when the
    template has ``sharedFolder``, ``<home>/shared/<template>`` ->
    ``<home>/shared/<name>``. The last one has no owner: a declarative container
    gets its directory from the host's tmpfiles rule at rebuild time, and
    :func:`ensure_data_dir` creates the data directory, but the *instance's*
    shared folder is known to nobody until this runs. ``systemd-nspawn`` aborts
    the whole start when a ``--bind`` source is missing (``Failed to clone <dir>:
    No such file or directory``), so the unit would fail before it ever ran.

    Selected generically, not by name: every source of a writable ``--bind=``
    flag (:func:`bind_sources`) that lies *inside* the invoking user's home is
    ensured. Anything else -- a read-only bind, a source outside the home, a path
    containing ``..``, a source reached through a symlink, a path that exists but
    is not a directory -- is left exactly as it is, so the start fails on it and
    the rollback reports what nspawn said. The CLI never creates a path outside
    the user's home.

    A *declarative* guest is refused outright: its binds come from the
    configuration, and creating a directory on its behalf would paper over a
    missing tmpfiles rule.

    Mode ``0755`` and ownership are handled exactly as :func:`ensure_data_dir`
    does them: nspawn gives the guest root access to the bind, so a root-owned
    directory under ``sudo`` would leave the guest unable to write, and the
    directory (with its parent, which a root run may have just created) is handed
    to the invoking user (:func:`tartarus.privilege.chown_invoking`, a no-op for
    an unprivileged run).

    Args:
        config: The resolved runtime configuration (for the user's home).
        name: The instance name, validated before it is consulted.
        derived_conf: The registration text `derive_adhoc_conf` returned for it.

    Returns:
        The directories this call created, in flag order.

    Raises:
        TartarusError: when a source under the home exists as a plain file, or
            cannot be created. Carrying on would only replace the message with
            nspawn's own, after the start had been attempted.
    """
    validate_guest_name(name)
    if _conf_is_declarative(name):
        return []
    home = config.home_dir
    created: list[Path] = []
    for source in bind_sources(extra_nspawn_flags(derived_conf)):
        if not source.is_absolute():
            warn(f"not creating the bind source {source}: it is not absolute")
            continue
        if ".." in source.parts:
            warn(f"not creating the bind source {source}: it contains '..'")
            continue
        if source == home or home not in source.parents:
            # Outside the user's home: never created here (a missing one is the
            # start's problem, and its rollback reports it).
            continue
        if source.is_symlink():
            warn(f"not creating the bind source {source}: it is a symlink")
            continue
        linked = _first_symlinked_component(home, source)
        if linked is not None:
            warn(f"not creating the bind source {source}: {linked} is a symlink")
            continue
        if source.is_dir():
            continue
        if source.exists():
            raise TartarusError(
                f"cannot use {source} as the bind source of '{name}': it exists "
                "and is not a directory"
            )
        try:
            source.mkdir(parents=True, exist_ok=True)
            os.chmod(source, 0o755)
        except OSError as exc:
            raise TartarusError(
                f"cannot create the bind source {source} of '{name}': {exc}"
            ) from exc
        privilege.chown_invoking(source)
        privilege.chown_invoking(source.parent)
        created.append(source)
    return created


def persist_unit_path(name: str) -> Path:
    """The legacy runtime drop-in that gave an ad-hoc container its persist bind.

    It lives under :data:`RUNTIME_UNIT_DIR` (a writable tmpfs), never under
    ``/etc/systemd/system`` (read-only on NixOS). Tartarus no longer writes it --
    an ad-hoc instance inherits the whole ``EXTRA_NSPAWN_FLAGS`` of its template
    (:func:`derive_adhoc_conf`), so its persistent bind comes from the instance's
    own registration. The path is still resolved so a drop-in left by an older
    version can be removed where one would otherwise linger.
    """
    return RUNTIME_UNIT_DIR / f"container@{name}.service.d" / "10-persist.conf"


def _remove_persist_unit(name: str) -> None:
    """Remove a legacy persist drop-in for ``name``.

    A no-op when it is already gone (``unlink`` with ``missing_ok``): the
    drop-in lived on tmpfs, so a reboot removes it before this runs. The
    ``/etc`` unit tree is never touched.
    """
    path = persist_unit_path(name)
    path.unlink(missing_ok=True)
    try:
        path.parent.rmdir()
    except OSError:
        # Another drop-in still lives there, or the directory never existed
        # (a reboot already cleared the tmpfs).
        pass


def _remove_adhoc_conf(name: str) -> bool:
    """Unlink a leftover ad-hoc registration; a declarative one is never touched.

    ``nixos-container create`` writes ``/etc/nixos-containers/<name>.conf``
    before the container it describes can be booted, so a spawn that died early
    leaves one behind. It is removed only when it is *not* declarative (see
    :func:`_conf_is_declarative`) and not a symlink: generated configuration
    belongs to the NixOS configuration, and a symlink must never be followed as
    root.

    Returns:
        Whether a file was removed.
    """
    if _conf_is_declarative(name):
        return False
    conf = _conf_path(name)
    if not conf.exists() or conf.is_symlink():
        return False
    try:
        conf.unlink()
    except OSError as exc:
        raise TartarusError(
            f"cannot remove the stale registration {conf}: {exc}"
        ) from exc
    return True


@privilege.require_root
def action_start(config: Config, name: str, upgrade: bool = False) -> None:
    validate_guest_name(name)
    # An instance recorded by `spawn` (or a leftover registration) has no
    # configuration entry, so it is resolved through the registry instead of the
    # enabled-guest list; a stale one cannot be started at all.
    record = instance_record(config, name)
    if record is not None and registry.instance_is_stale(config, name):
        raise TartarusError(_stale_message(name))
    base = record.template if record is not None else base_name(config, name)
    require_template(config, base)

    guest = config.guest(base, "container")
    if guest is not None and guest.host is not None:
        # Nested container: no `nixos-container` registration and no own unit on
        # the host. Its unit lives inside the container-host VM, so bring the VM
        # up (starting it also provisions the inner certs) and then start the
        # container's `container@<name>` unit over SSH.
        #
        # When the host VM is not up, starting it provisions every inner
        # container's certs (see `vm._ensure_build_certs`). When it is already
        # up, still ensure this container's material: a container added after
        # the VM booted has no client cert otherwise, so its ssh-agent /
        # sudo-auth-proxy bridge would fail closed.
        if not ssh.is_running(config, guest.host):
            from . import vm  # lazy to avoid a circular import

            info(f"'{name}' runs inside container-host VM '{guest.host}'; ensuring the VM is up...")
            vm.action_start(config, guest.host, mounts=[], upgrade=upgrade)
        else:
            ca.ensure_ctn_certs(config, name)
        if nested_state(config, guest.host, name) == "running":
            warn(f"'{name}' is already running.")
            return
        # Lifecycle hooks: fired once the no-op case is excluded, around the
        # unit's real stopped->running transition inside the host VM.
        run_hooks(config, "start", "before", name, template=base, kind="container")
        # The unit is down, so any recorded runtime mounts are stale.
        mounts.cleanup_container_mounts(config, name)
        result = nested_systemctl(config, guest.host, "start", name)
        if result.returncode != 0:
            die(f"failed to start '{name}' in container-host VM '{guest.host}': {result.stderr.strip()}")
        run_hooks(config, "start", "after", name, template=base, kind="container")
        ok(f"'{name}' started.")
        return

    if name not in list_conf_names():
        if name != base:
            # Lifecycle hooks: provisioning an instance also starts it (the
            # start is explicit and verified, see `_create_adhoc`), so both
            # pairs must fire, ordered `before create` -> `before start` ->
            # create/start -> `after start` -> `after create`. The create pair is
            # opened here (not in `create_adhoc`) so its `before` runs first --
            # an aborting `create.before` must prevent the launch, which only a
            # hook before the command can do -- while the start pair stays here
            # too, so `action_spawn` fires no duplicated start pair.
            run_hooks(config, "create", "before", name, template=base, kind="container")
            run_hooks(config, "start", "before", name, template=base, kind="container")
            _create_adhoc(config, name, base)
            run_hooks(config, "start", "after", name, template=base, kind="container")
            run_hooks(config, "create", "after", name, template=base, kind="container")
            adhoc_note(base)
            return
        die(
            f"'{name}' is not provisioned on this host. Enable it in your tartarus "
            "configuration (tartarus.guests.<name> with kind = \"container\") and "
            "rebuild first -- that's what reserves its ID, CA-signed SSH cert, and "
            "bind mounts."
        )

    if is_running(name):
        warn(f"'{name}' is already running.")
        return

    # Lifecycle hooks: a real stopped->running transition of the host unit.
    run_hooks(config, "start", "before", name, template=base, kind="container")

    # A stale state file from an unclean previous exit must not shadow the
    # mounts this start will establish.
    mounts.cleanup_container_mounts(config, name)

    # The `sharedFolder` bind's host source must exist before the unit starts,
    # or nspawn fails the clone. Numbered instances are not known at rebuild
    # time, so no tmpfiles rule has made it yet.
    ensure_shared_dir(config, name)

    # Same for the persistent data directory: a declarative container's bind
    # comes from `nix/host/containers.nix`, but the source directory is created
    # by the first start (a numbered instance has no declaration at all).
    ensure_data_dir(config, name)

    # An instance whose registration predates the conf derivation has a *bare*
    # conf: `nixos-container create`'s variables only, so its unit starts with no
    # `EXTRA_NSPAWN_FLAGS` (no CA material, no shared folder, no persistent data
    # bind), no `PRIVATE_USERS` and no cert bind. It boots, sshd answers and every
    # login is refused. The registration is re-derived from the template's own
    # before the certs are issued and the unit starts; a template that is gone is
    # refused rather than guessed around.
    healed = _heal_instance_conf(config, name) is not None

    _STARTING.add(name)
    try:
        _ensure_dependencies(config, name)
    finally:
        _STARTING.discard(name)

    # The instance's own name, never the template's: the CA directories are keyed
    # by the machine's name (`machines/containers/<name>`), which is exactly what
    # an ad-hoc instance's derived cert bind mounts. Passing the template here
    # issued and reported the template's material (`Certificate up-to-date for
    # dev.`) while the instance stayed without its own.
    ca.ensure_ctn_certs(config, name)

    # A failed start leaves the unit in `failed`, and systemd's start rate
    # limiting then makes every later start die with `start-limit-hit` before
    # the unit even runs -- including once the underlying cause is fixed. Clear
    # that state first: a fresh container has no failed state, so `reset-failed`
    # on an unknown unit exits non-zero and that must not abort the start below.
    # The result is therefore inspected by nobody; a failing `start` stays fatal
    # through `run_root`.
    #
    # Nothing is printed here, on success or on that expected non-zero exit: the
    # reset is bookkeeping, not something the user asked for.
    run_root_capture(
        [process.host_bin("systemctl"), "reset-failed", f"container@{name}.service"]
    )

    if healed:
        # A reconciled registration is a fresh start of an instance this CLI just
        # rewrote: prove the unit came up (`wait_for_unit`) instead of taking
        # `nixos-container start`'s exit code for it.
        _start_adhoc_instance(name)
    else:
        run_root([process.host_bin("systemctl"), "start", f"container@{name}"])
    run_hooks(config, "start", "after", name, template=base, kind="container")
    ok(f"'{name}' started.")


def action_build(config: Config, name: str, upgrade: bool = False) -> None:
    """Build the container's standalone ``ctn-<name>`` attribute.

    Deliberately *not* root-gated: it only evaluates and builds the user's flake
    and writes ``state/result`` inside the user's own state directory, so a
    sudoed run would leave that result owned by root. Hence the refusal below
    rather than a gate.
    """
    privilege.refuse_sudoed("building a container")
    validate_guest_name(name)
    base = base_name(config, name)
    require_template(config, base)

    guest = config.guest(base, "container")
    if guest is not None and guest.host is not None:
        # A nested container is built as part of its container-host VM's one
        # NixOS build (P2); there is no standalone `ctn-<name>` build to run.
        from . import vm  # lazy to avoid a circular import

        info(f"'{name}' is built as part of container-host VM '{guest.host}'.")
        # The host VM build fires the VM's own `build` hooks; the container's
        # pair brackets the delegation so an explicit `tartarus --container
        # build <nested>` still reports a build for that container.
        run_hooks(config, "build", "before", name, template=base, kind="container")
        vm.action_build(config, guest.host, mounts=[], upgrade=upgrade)
        run_hooks(config, "build", "after", name, template=base, kind="container")
        return

    # Lifecycle hooks: the standalone `ctn-<name>` build, bracketed like the VM
    # build so an `on_failure = "abort"` hook runs before anything is built.
    run_hooks(config, "build", "before", name, template=base, kind="container")
    state = config.state_dir(name)
    state.mkdir(parents=True, exist_ok=True)
    nix_eval.build(flake.flake_ref(config), flake.ctn_build_attr(base), state / "result")
    run_hooks(config, "build", "after", name, template=base, kind="container")
    ok(f"'{name}' built. Result: {state / 'result'}")


@privilege.require_root
def action_spawn(
    config: Config,
    template: str,
    name_override: str | None,
    mounts: list[str] | None = None,
) -> None:
    validate_guest_name(template)
    if name_override is not None:
        # The explicit `spawn --name` value never reaches a unit string, a state
        # path or the `nixos-container` argv unvalidated.
        validate_guest_name(name_override)
    instance_mounts = list(mounts or ())
    # Validated before any hook or provisioning step: a bad `--mount` must not
    # leave a container (or a fired `create` hook) behind.
    for spec in instance_mounts:
        parse_instance_mount(config, spec)
    base = base_name(config, template)
    require_template(config, base)
    guest = config.guest(base, "container")
    if guest is not None and guest.host is not None:
        raise TartarusError(
            f"'{template}' is a nested container inside container-host VM "
            f"'{guest.host}'; ad-hoc instances are not supported. Add another "
            "declarative container to that VM's container set and rebuild."
        )
    name = name_override or next_instance_name(template)
    recorded = registry.load(config).get(name)
    reclaimed = False
    if name in list_conf_names() or recorded is not None:
        if registry.instance_is_stale(config, name):
            # A spawn killed before `nixos-container create` finished leaves a
            # registration (and possibly a registry entry) but no state, no unit
            # and no data. Reclaim the name instead of refusing it forever. The
            # data directory is kept: only `destroy` wipes a guest's data.
            warn(
                f"'{name}' is stale (left over by an earlier, failed spawn: no "
                "container state, no unit); reclaiming the name"
            )
            _reclaim_stale(config, name)
            reclaimed = True
        else:
            die(
                f"instance '{name}' already exists -- start it with "
                f"`tartarus start {name}` (or `tartarus --container start "
                f"{name}`), or remove it with `tartarus destroy {name}`"
            )
    info(f"Spawning new '{template}' instance: {name}")
    # Lifecycle hooks: the spawn provisions *and* starts the instance, so both
    # pairs fire in the create+start order (`before create` -> `before start` ->
    # create/start -> `after start` -> `after create`). The start pair is opened
    # here and in `action_start`, never in `create_adhoc`, so no path fires it
    # twice.
    run_hooks(config, "create", "before", name, template=base, kind="container")
    run_hooks(config, "start", "before", name, template=base, kind="container")
    try:
        _create_adhoc(config, name, base, instance_mounts)
    except BaseException:
        # A spawn must never leave a stale entry behind: if the create failed
        # after the registry write, drop *that* entry. An entry that predates
        # this invocation is never removed -- and a reclaimed name has just been
        # forgotten, so anything recorded now can only be this run's. The data
        # directory stays.
        if (recorded is None or reclaimed) and registry.remove(config, name):
            warn(
                f"removed the registry entry for '{name}' after the failed spawn"
            )
        raise
    run_hooks(config, "start", "after", name, template=base, kind="container")
    run_hooks(config, "create", "after", name, template=base, kind="container")
    adhoc_note(base)


@privilege.require_root
def action_stop(config: Config, name: str, destroy: bool = False, debug: bool = False) -> None:
    """Gracefully shut ``name`` down.

    ``destroy=True`` is the ``stop --destroy`` spelling of
    :func:`action_destroy`; the CLI routes both to that handler, so this
    parameter only serves direct callers (``action_restart`` passes ``False``).
    """
    validate_guest_name(name)
    record = instance_record(config, name)
    stale = record is not None and registry.instance_is_stale(config, name)
    base = record.template if record is not None else base_name(config, name)
    if not stale:
        # A stale instance's template may no longer be enabled at all, so its
        # refusal must not be the "enable it in your configuration" one.
        require_template(config, base)
    guest = config.guest(base, "container")
    if guest is not None and guest.host is not None:
        # Nested container: stop its own `container@<name>` unit inside the
        # container-host VM. A destruction has no meaning here -- the container
        # is declarative, owned by the VM's configuration.
        if destroy:
            die(f"'{name}' is a nested container inside container-host VM '{guest.host}'; it cannot be destroyed from here. Remove it from the VM's container set and rebuild instead.")
        if not ssh.is_running(config, guest.host):
            warn(f"'{name}' is not running (container-host VM '{guest.host}' is down).")
            return
        # Lifecycle hooks: `stop` only for a real running->stopped transition;
        # a VM that is up but whose unit is already down is a no-op.
        running = nested_state(config, guest.host, name) == "running"
        if running:
            run_hooks(config, "stop", "before", name, template=base, kind="container")
        result = nested_systemctl(config, guest.host, "stop", name)
        if result.returncode != 0:
            die(f"failed to stop '{name}' in container-host VM '{guest.host}': {result.stderr.strip()}")
        # The stopped namespace took every runtime mount with it.
        mounts.cleanup_container_mounts(config, name)
        if running:
            run_hooks(config, "stop", "after", name, template=base, kind="container")
        ok(f"'{name}' stopped.")
        return

    if destroy:
        action_destroy(config, name, force=False, debug=debug)
        return

    if stale:
        # Nothing to stop: the unit is gone. Say what to do instead of the
        # "does not exist" warning, which would hide the leftover record.
        warn(
            f"'{name}' is a stale instance with no runtime state; remove it with "
            f"`tartarus destroy {name}`."
        )
        return

    if name not in list_conf_names():
        warn(f"'{name}' does not exist.")
        return

    running = is_running(name)
    if running:
        # Lifecycle hooks: bracket only the real stop; an already-stopped
        # container reaches the cleanup below with no stop hooks at all.
        run_hooks(config, "stop", "before", name, template=base, kind="container")
        run_root(
            [process.host_bin("systemctl"), "stop", f"container@{name}"], debug=debug
        )
        run_hooks(config, "stop", "after", name, template=base, kind="container")
        ok(f"'{name}' stopped.")
    else:
        warn(f"'{name}' is not running.")

    # Runtime mounts are namespace-local; the stop (or an earlier unclean exit)
    # leaves only a stale state file behind.
    mounts.cleanup_container_mounts(config, name)


def container_state_dir(name: str) -> Path:
    """The host-side nspawn state directory for ``name``, or a refusal.

    ``destroy`` recursively deletes this path with root privileges, so it is
    checked before it is handed to the remover: the name is validated (no ``/``
    and no ``..``), the resolved path must be a strict child of
    :data:`CTN_STATE_ROOT`, and the path itself must not be a symlink that a
    tampered state tree could have planted.

    Raises:
        TartarusError: if the path does not resolve to a plain directory entry
            directly under :data:`CTN_STATE_ROOT`.
    """
    validate_guest_name(name)
    root = Path(CTN_STATE_ROOT)
    target = root / name
    resolved_root = root.resolve()
    if target.is_symlink() or target.resolve().parent != resolved_root:
        raise TartarusError(
            f"refusing to delete {target}: it is not a plain directory under {root}"
        )
    return target


def state_dir_has_mounts(path: Path) -> bool:
    """Whether ``path`` itself or one of its direct children is a mount point.

    nspawn keeps a container's binds inside its own mount namespace, so a live
    entry here means something else (a stale runtime mount, or a host share
    bound in by hand) still holds the tree. Recursively deleting it would walk
    through the mount and empty the host source.
    """
    try:
        if os.path.ismount(path):
            return True
        return any(os.path.ismount(child) for child in path.iterdir())
    except OSError:
        return False


def _require_deletable_state(state: Path, force: bool) -> None:
    """Refuse -- or, under ``--force``, warn -- when ``state`` is still mounted."""
    if not state_dir_has_mounts(state):
        return
    if not force:
        raise TartarusError(
            f"refusing to delete {state}: it still has live mounts; "
            "unmount them first, or re-run with --force"
        )
    warn(f"{state} still has live mounts; deleting it anyway (--force)")


def _require_plain_data_root(config: Config) -> None:
    """Refuse to delete under a data root that is not a plain, user-owned directory.

    ``wipe_data_dir`` resolves the guest's data directory and then removes it by
    path, inside a tree the invoking user controls. A symlink planted at the
    ``instances`` directory would let that resolution be redirected after the
    fact, and a directory owned by another account means someone else's tree is
    about to be walked as root. Both are refused before any deletion, and the
    parent must be owned by the invoking user (root under ``sudo``).

    Residual (documented, not fixed this round): ``safe_rmtree`` still walks and
    deletes by path rather than through directory file descriptors, so a rename
    race *inside* the checked tree remains possible. The strict-child check,
    the symlink-leaf refusal and this parent check bound the damage to that
    one race window; an fd-based walk is the follow-up.

    Raises:
        TartarusError: if the data root is absent, is not a directory, or is
            owned by a uid other than the invoking user's.
    """
    root = data_root(config)
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        raise TartarusError(
            f"refusing to delete under {root}: it does not exist"
        ) from None
    except OSError as exc:
        raise TartarusError(f"cannot inspect {root}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise TartarusError(
            f"refusing to delete under {root}: it is not a plain directory"
        )
    expected_uid = privilege.invoking_user().uid
    if info.st_uid != expected_uid:
        raise TartarusError(
            f"refusing to delete under {root}: it is owned by uid {info.st_uid}, "
            f"not by the invoking user's uid {expected_uid}"
        )


def wipe_data_dir(config: Config, name: str) -> bool:
    """Delete the guest's persistent data directory if it exists.

    Returns whether the directory is gone: ``True`` when it was removed or never
    existed, ``False`` when it could not be fully removed (a live bind, or a
    file the remover could not delete). The path must resolve to a plain
    directory that is a *strict child* of the data root with more than two path
    components: a tampered state tree must never redirect a deletion outside it,
    so a symlink is refused instead of followed, and a path that resolves to the
    filesystem root or to its parent is refused.

    Raises:
        TartarusError: if the path is a symlink, resolves outside the data root,
            or its parent is not a plain directory owned by the invoking user.
    """
    validate_guest_name(name)
    target = data_dir(config, name)
    root = data_root(config)
    if not target.is_symlink() and not target.exists():
        # Nothing to remove: the guest never wrote data, so the wipe succeeded.
        return True
    resolved = target.resolve()
    if (
        target.is_symlink()
        or resolved.parent != root.resolve()
        or len(resolved.parts) <= 2
    ):
        raise TartarusError(
            f"refusing to delete {target}: it is not a plain directory under {root}"
        )
    _require_plain_data_root(config)
    return safe_rmtree(target, warn=warn)


def wipe_data_or_refuse(config: Config, name: str, force: bool) -> None:
    """Wipe the guest's data directory, refusing (or warning) if it survives.

    ``wipe_data_dir`` reports ``False`` when the tree could not be fully removed
    (a live bind, an undeletable file). Discarding that result used to print a
    successful ``destroy`` while the guest's data stayed on disk, so the
    leftovers are surfaced: without ``--force`` the destroy fails, and with it
    the destroy continues after a warning that the data may remain.

    Raises:
        TartarusError: if the wipe failed and ``force`` is not set.
    """
    if wipe_data_dir(config, name):
        return
    message = (
        f"could not delete all of the data directory {data_dir(config, name)} "
        f"of '{name}'"
    )
    if not force:
        raise TartarusError(f"{message}; remove it by hand, or re-run with --force")
    warn(f"{message}; data may remain (--force)")


def _conf_path(name: str) -> Path:
    """The `nixos-containers` registration file for ``name`` on this host."""
    return CTN_CONF_DIR / f"{name}.conf"


def container_profile(name: str) -> Path:
    """The per-container profile the instance's guest closure is linked into.

    The spawn builds the closure with :func:`_build_guest_closure`, which writes
    the same ``<profile>/system`` link `nixos-container create` used to set with
    `nix-env -p <profile>/system --set <closure>`; the unit's start script
    executes `<profile>/system/init` when the registration carries no
    `SYSTEM_PATH`. The profile therefore outlives a reboot and is the second of
    the three things that make an instance startable (see
    :func:`tartarus.registry.instance_is_stale`).
    """
    return CTN_PROFILE_ROOT / validate_guest_name(name)


def remove_container_profile(config: Config, name: str) -> bool:
    """Delete the per-container profile of a destroyed instance, if it is one.

    ``nixos-container create`` registers the closure it built under
    ``/nix/var/nix/profiles/per-container/<name>``, a directory holding
    ``system`` -> ``system-N-link`` -> ``/nix/store/<closure>``. That link is an
    indirect GC root, and ``nixos-container destroy`` never removes it, so a
    destroyed instance kept pinning the template's whole system closure in the
    store. Removing the directory removes the root with it; the
    ``/nix/var/nix/gcroots/auto/<hash>`` link that named it is left dangling,
    which Nix ignores and prunes at the next collection.

    The deletion goes through :func:`tartarus.fs.safe_rmtree`, the helper every
    recursive delete in tartarus uses: it unlinks a symlink instead of following
    it (so the store path itself is never walked) and refuses a mount point. The
    path is a fixed absolute root plus a validated name, and a directory that
    does not resolve to a strict child of that root is refused.

    A name the NixOS configuration declares is never touched: a declarative
    container's profile is generated exactly like its registration
    (:func:`_conf_is_declarative`), and only an instance the CLI created may
    lose one.

    A missing profile is the normal case (a spawn that died before ``create``
    finished), and every failure is a warning, never an exception: the instance
    is already gone and a leftover link must not turn its destruction into a
    failed command.

    Args:
        config: The resolved runtime configuration (its enabled guests say which
            names the configuration owns).
        name: The instance name; validated before it becomes a path.

    Returns:
        Whether the profile is gone (removed, or never there).
    """
    validate_guest_name(name)
    if config.guest(name, "container") is not None or _conf_is_declarative(name):
        return False
    root = Path(CTN_PROFILE_ROOT)
    profile = container_profile(name)
    try:
        info = os.lstat(profile)
    except FileNotFoundError:
        return False
    except OSError as exc:
        warn(f"cannot inspect the per-container profile {profile}: {exc}")
        return False
    if stat.S_ISDIR(info.st_mode):
        try:
            resolved = profile.resolve()
            resolved_root = root.resolve()
        except OSError as exc:
            warn(f"cannot resolve the per-container profile {profile}: {exc}")
            return False
        if resolved.parent != resolved_root:
            warn(
                f"refusing to remove {profile}: it does not resolve to a plain "
                f"directory under {root}"
            )
            return False
    if not safe_rmtree(profile, warn=warn):
        warn(f"could not remove all of the per-container profile {profile}")
        return False
    return True


def read_conf_lines(path: Path) -> list[tuple[str, str]]:
    """The ``KEY=value`` pairs of a `nixos-container` registration, in file order.

    The file is read through whatever it is: a declarative guest's registration
    in ``/etc/nixos-containers`` is a symlink into the current generation, and
    that is exactly the file whose variables a spawned instance must inherit.
    Unparsable lines (blank lines, the section separators `create` leaves) are
    skipped; a missing or unreadable file yields ``[]`` so the caller can decide
    whether that is fatal.

    Args:
        path: The registration file to read.

    Returns:
        ``(variable, raw value)`` in file order; the value keeps its quoting.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    pairs: list[tuple[str, str]] = []
    for line in text.splitlines():
        match = _CONF_LINE_RE.match(line)
        if match is not None:
            pairs.append((match.group(1), match.group(2)))
    return pairs


def _retarget_flags(flags: str, template: str, name: str) -> str:
    """Rewrite the template-named host paths of an ``EXTRA_NSPAWN_FLAGS`` value.

    A template's bind flags name the template itself:
    ``.../machines/containers/<template>`` (the CA material, SSH and X509),
    ``<home>/shared/<template>`` (the optional shared folder) and
    ``.../instances/<template>`` (the persistent data directory). Left as they
    are, every instance would share the template's CA keys, its shared folder
    and its data. Only the name *component* is rewritten, so a trailing
    ``:idmap`` (which nspawn needs when private users are enabled) survives
    untouched, and a right boundary keeps a sibling called ``<template>x`` from
    matching.
    """
    for prefix in _INSTANCE_PATH_PREFIXES:
        pattern = re.compile(
            rf"(/{re.escape(prefix)}/){re.escape(template)}(?=[:\s\",]|$)"
        )
        flags = pattern.sub(lambda match: f"{match.group(1)}{name}", flags)
    return flags


# The nspawn bind option that maps a host directory into the container's user
# namespace. Without it a bind is *not* id-mapped, so every host uid shows up
# inside the guest as the unmapped id 65534 (`nobody`): the guest's user cannot
# `rm`, `chmod` or `mkdir` there, and git refuses the worktree with "repository
# path ... is not owned by current user".
_IDMAP_SUFFIX = ":idmap"


def _idmap_suffix(pairs: list[tuple[str, str]]) -> str:
    """``:idmap`` when the registration enables private users, else ``""``.

    The unit's start script sets ``NIX_BIND_OPT`` on exactly this condition
    (``PRIVATE_USERS`` is ``pick`` or a positive integer), so a bind added by
    the CLI is id-mapped whenever the template's own binds are.
    """
    for key, value in pairs:
        if key != "PRIVATE_USERS":
            continue
        users = value.strip().strip('"')
        if users == "pick" or (users.isdigit() and int(users) > 0):
            return _IDMAP_SUFFIX
    return ""


def _idmapped(flag: str, suffix: str) -> str:
    """Return ``flag`` with ``suffix`` appended, unless it already ends with it.

    ``suffix`` is either ``:idmap`` (the guest is user-namespaced) or ``""`` (it
    is not, and nspawn rejects ``:idmap`` without a user namespace), so the same
    call serves both cases. A flag whose guest path already names the suffix is
    returned untouched: nspawn takes one option value, and a doubled ``:idmap``
    is a malformed bind.

    Args:
        flag: One rendered ``--bind=`` or ``--bind-ro=`` option.
        suffix: ``:idmap`` or ``""``.

    Returns:
        The option to put into ``EXTRA_NSPAWN_FLAGS``.
    """
    if not suffix or flag.endswith(suffix):
        return flag
    return f"{flag}{suffix}"


def derive_adhoc_conf(
    template: str,
    name: str,
    created: list[tuple[str, str]] | tuple[()] = (),
    mount_flags: list[str] | tuple[str, ...] = (),
    persist_source: Path | str | None = None,
    overrides: dict[str, str] | None = None,
) -> str:
    """Return the registration text of instance ``name`` spawned from ``template``.

    Everything the unit's start script reads comes from the template's own
    registration: it is read (through its store symlink) and every variable is
    carried over, except ``SYSTEM_PATH`` (which names the *template's* closure --
    the instance boots its own profile) and, when ``created`` is given, the
    variables an older ``nixos-container create`` had already written. The
    template's name is rewritten to the instance's inside ``EXTRA_NSPAWN_FLAGS``
    (see :func:`_retarget_flags`). The values are emitted exactly as the template
    quotes them, so a double-quoted ``EXTRA_NSPAWN_FLAGS=" --bind-ro=..."`` stays
    a double-quoted value with the same leading space.

    ``created`` is the legacy case: a registration written by an older version,
    which held only the variables ``nixos-container create`` wrote and is being
    healed in place (:func:`_heal_instance_conf`). A spawn passes none -- it
    derives the whole registration from the template -- and supplies its own
    values through ``overrides`` instead (see :func:`_instance_conf_overrides`).

    `mount_flags` (already rendered ``--bind=``/``--bind-ro=`` options) are
    appended to ``EXTRA_NSPAWN_FLAGS``, which is how an ad-hoc share reaches
    nspawn: `nixos-container create` has no bind flag of its own. Each one is
    given the ``:idmap`` suffix exactly when the guest is user-namespaced
    (:func:`_idmap_suffix`), like every flag inherited from the template, and a
    flag that already ends with it is never given it twice.

    Args:
        template: The base guest the instance is spawned from.
        name: The instance name, already validated as a guest identifier.
        mount_flags: ``--bind=HOST:GUEST`` options to append.
        persist_source: The instance's host data directory, used only when the
            template declares no bind at :data:`PERSIST_MOUNT`, so an instance
            can never end up without its persistent data directory.
        created: The pairs an older ``nixos-container create`` wrote, kept
            verbatim and in order; empty for a spawn, which derives the whole
            registration from the template.
        overrides: Values this instance sets for itself, replacing a template
            value of the same name (or appended when the template has none).

    Returns:
        The full file content to write as ``<name>.conf``.

    Raises:
        TartarusError: if the instance's own registration cannot be inspected
            for a symlink (the caller writes the returned text).
    """
    template_conf = _conf_path(template)
    carried = read_conf_lines(template_conf)
    if not carried:
        warn(
            f"cannot inherit the settings of template '{template}': "
            f"{template_conf} is missing or empty, so '{name}' keeps only the "
            "variables this run supplies"
        )

    written = {key for key, _value in created}
    merged = list(created)
    # Without a `created` registration the template's copy of a variable
    # `nixos-container create` used to write is the instance's starting point, so
    # only `SYSTEM_PATH` is dropped; with one, its values win and the template's
    # duplicates are skipped.
    skip = set(_NOT_CARRIED_CONF_VARS)
    if created:
        skip |= set(_CREATED_CONF_VARS)
    for key, value in carried:
        if key in written or key in skip:
            continue
        merged.append((key, value))
        written.add(key)
    for key, value in (overrides or {}).items():
        for index, (existing, _old) in enumerate(merged):
            if existing == key:
                merged[index] = (key, value)
                break
        else:
            merged.append((key, value))

    current = None
    for index, (key, value) in enumerate(merged):
        if key == "EXTRA_NSPAWN_FLAGS":
            current = index
            break
    inner = ""
    if current is not None:
        raw = merged[current][1].strip()
        if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
            raw = raw[1:-1]
        inner = _retarget_flags(raw, template, name)

    # Every bind this call appends must be id-mapped exactly when the guest's
    # own binds are. A bind without the suffix maps no host uid, so the source
    # reads as `nobody` (65534) inside the guest and every write through it is
    # refused -- which is what a `--mount` used to produce on a guest with
    # `PRIVATE_USERS` set.
    idmap = _idmap_suffix(merged)
    extra = [_idmapped(flag, idmap) for flag in mount_flags]
    if persist_source is not None and f":{PERSIST_MOUNT}" not in inner:
        extra.append(f"--bind={persist_source}:{PERSIST_MOUNT}{idmap}")
    if inner or extra:
        value = '"' + inner + "".join(f" {flag}" for flag in extra) + '"'
        if current is None:
            merged.append(("EXTRA_NSPAWN_FLAGS", value))
        else:
            merged[current] = ("EXTRA_NSPAWN_FLAGS", value)

    return "".join(f"{key}={value}\n" for key, value in merged)


def _write_adhoc_conf(name: str, text: str) -> Path:
    """Replace the ad-hoc registration of ``name`` with ``text`` and return its path.

    The file was just written by `nixos-container create`, so it is a plain file
    in a root-owned directory. It is opened with ``O_NOFOLLOW`` anyway: this is a
    root write, and a symlink planted at the path must fail (``ELOOP``) instead
    of redirecting the write onto another root-owned file.

    Raises:
        TartarusError: if the registration is a symlink or cannot be written.
    """
    conf = _conf_path(name)
    try:
        descriptor = os.open(
            conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644
        )
    except OSError as exc:
        raise TartarusError(f"cannot write the instance registration {conf}: {exc}") from exc
    try:
        os.write(descriptor, text.encode("utf-8"))
        # 0644 like `nixos-container create` writes it: the file is read by the
        # unit as root, and keeping it user-readable lets `status` inspect it.
        os.fchmod(descriptor, 0o644)
    except OSError as exc:
        raise TartarusError(f"cannot write the instance registration {conf}: {exc}") from exc
    finally:
        os.close(descriptor)
    return conf


def _conf_is_bare(name: str) -> bool:
    """Whether ``name``'s registration holds only the variables `create` writes.

    An instance spawned before the CLI derived its registration from the
    template's has a bare conf: exactly the variables in
    :data:`_CREATED_CONF_VARS` and nothing else. Its unit therefore starts with
    no ``EXTRA_NSPAWN_FLAGS`` (so no CA material bind, no shared folder and no
    persistent data bind), no ``PRIVATE_USERS`` (so no id-mapped nspawn flags)
    and no cert bind: the guest boots, its sshd answers and every login is
    refused, because its guest has no ``authorized_keys.d/user`` and no machine
    material exists.

    A missing or empty registration answers ``False``: there is nothing to
    reconcile (an empty conf is what a test or a hand truncation leaves, and
    :func:`derive_adhoc_conf` is driven by what the file holds).

    Args:
        name: The instance name, whose character set is closed by the callers.

    Returns:
        True when every line of the registration is a variable `create` writes.
    """
    pairs = read_conf_lines(_conf_path(name))
    if not pairs:
        return False
    return all(
        key in _CREATED_CONF_VARS or key in _NOT_CARRIED_CONF_VARS for key, _value in pairs
    )


def _mount_bind_needs_idmap(
    config: Config, name: str, mount_specs: list[str]
) -> bool:
    """Whether a recorded instance mount reached nspawn without ``:idmap``.

    A bind that is not id-mapped into the container's user namespace maps no
    host uid, so every host file behind it reads as ``nobody`` (65534) inside
    the guest: ``rm``, ``chmod``, ``mkdir`` and git's ownership check all fail
    there. An instance spawned before :func:`derive_adhoc_conf` id-mapped the
    mounts it appends has exactly that defect, and its registration is
    otherwise fully derived, so :func:`_heal_instance_conf` cannot recognise it
    as *bare*: this predicate is the second heal condition.

    Only the mounts recorded at spawn time are inspected, never the template's
    own binds: a template may legitimately bind a directory without the suffix
    (the real ``dev`` registration binds ``/run/agenix/tartarus-dev`` that way),
    and re-deriving over it would rewrite the registration on every start of a
    guest that is already correct.

    Args:
        config: The resolved runtime configuration (for the guest home).
        name: The instance name, whose registration is read.
        mount_specs: The ``HOST_PATH:GUEST_PATH[:ro]`` specs the registry
            recorded for the instance.

    Returns:
        True when the guest is user-namespaced (so its binds must be id-mapped)
        and one recorded mount is present in its registration without the
        suffix.
    """
    pairs = read_conf_lines(_conf_path(name))
    if not _idmap_suffix(pairs):
        return False
    present: set[str] = set()
    for key, raw_value in pairs:
        if key == "EXTRA_NSPAWN_FLAGS":
            present = set(raw_value.strip().strip('"').split())
    for spec in mount_specs:
        try:
            flag = parse_instance_mount(config, spec)
        except TartarusError:
            # A source the user has since removed cannot be judged here; the
            # re-derivation itself warns and skips it.
            continue
        if flag in present and f"{flag}{_IDMAP_SUFFIX}" not in present:
            return True
    return False


def _heal_instance_conf(config: Config, name: str) -> str | None:
    """Re-derive a stale instance registration from its template's, in place.

    An instance created by an older version is startable but unusable: its conf
    holds only what ``nixos-container create`` wrote, so no bind, no private
    users and no CA material reach the unit. The registration is therefore
    rewritten exactly as :func:`_create_adhoc` writes it -- same
    :func:`derive_adhoc_conf`, same retargeting of the template-named host paths,
    the mounts recorded at spawn time, the same :func:`ensure_bind_sources` for
    the directories the derived flags name -- before the certs are issued and the
    unit starts.

    The template and the mount list are read from the **registry only**, never
    derived from the name: a leftover ad-hoc registration says nothing about
    which template produced it (``judo`` matches no ``<template>-N`` shape, so the
    heuristic would answer ``judo``), and a wrong template would rewrite the binds
    to paths no guest ever used. So an instance with no registry entry, or one
    whose template registration is missing or empty, is refused rather than
    guessed around, with the only recovery that works: destroy, then spawn again.

    A *declarative* container and a canonical guest are left untouched, and so
    is a conf that is already derived and whose recorded mounts are id-mapped.
    A derived conf is re-derived when one of its instance mounts is not
    id-mapped although the guest is user-namespaced
    (:func:`_mount_bind_needs_idmap`): such a guest reaches its host
    directories as ``nobody`` and cannot write to them, and `tartarus start` is
    the only command that would repair it.

    Args:
        config: The resolved runtime configuration.
        name: The instance name, validated before it becomes a path.

    Returns:
        The derived registration text when the conf was rewritten, ``None``
        when nothing needed reconciling.

    Raises:
        TartarusError: when a *bare* instance is not in the registry, or its
            template's registration is missing or empty.
    """
    validate_guest_name(name)
    if _conf_is_declarative(name):
        return None
    bare = _conf_is_bare(name)
    registered = registry.load(config).get(name)
    # An already derived conf is the normal case and is left alone, unless one
    # of the mounts the instance was spawned with reached nspawn without the
    # `:idmap` suffix: its host sources then read as `nobody` inside the guest.
    if not bare and (
        registered is None
        or not _mount_bind_needs_idmap(config, name, registered.mounts)
    ):
        return None
    if registered is None:
        raise TartarusError(
            f"'{name}' has a registration written by an older version and no "
            "registry entry, so the template it was spawned from and its mounts "
            "cannot be recovered. Remove it with `sudo tartarus destroy "
            f"{name}`, then spawn it again."
        )
    base = registered.template
    if name == base:
        # A guest whose name is its own template keeps the configuration's
        # registration: there is no other file to derive from.
        return None
    template_conf = _conf_path(base)
    if not read_conf_lines(template_conf):
        raise TartarusError(
            f"cannot reconcile the registration {_conf_path(name)} of '{name}': "
            f"the registration {template_conf} of its template '{base}' is "
            "missing or empty, so there is nothing to derive it from. Remove it "
            f"with `sudo tartarus destroy {name}`, then spawn it again."
        )
    info(
        f"Reconciling '{name}' with template '{base}' "
        + (
            "(conf was created by an older version)."
            if bare
            else "(its mount binds were not id-mapped)."
        )
    )
    # The mounts were recorded at spawn time as command-line specs; a source the
    # user has since removed is reported and skipped rather than refusing to
    # start an instance that started before this reconciliation existed.
    mount_flags: list[str] = []
    for spec in registered.mounts:
        try:
            mount_flags.append(parse_instance_mount(config, spec))
        except TartarusError as exc:
            warn(f"not re-adding the mount {spec!r} of '{name}': {exc}")
    # `EXTRA_NSPAWN_FLAGS` is the one field the derivation rebuilds (the
    # template's flags, retargeted, plus the recorded mounts), so the conf's own
    # copy is not carried over: keeping it would append every recorded mount a
    # second time, next to the copy that lacks `:idmap`, and nspawn refuses two
    # mappings of one guest path.
    carried = [
        pair
        for pair in read_conf_lines(_conf_path(name))
        if pair[0] != "EXTRA_NSPAWN_FLAGS"
    ]
    derived = derive_adhoc_conf(
        base,
        name,
        carried,
        mount_flags,
        persist_source=data_dir(config, name),
    )
    # Written through the same `O_NOFOLLOW` writer the spawn uses: this runs as
    # root inside `/etc/nixos-containers`, so a planted symlink must fail rather
    # than redirect the write.
    _write_adhoc_conf(name, derived)
    ensure_bind_sources(config, name, derived)
    return derived


# The trees a *declarative* registration resolves into: the generation mounted
# under `/etc/static`, and the store entry it points at.
CTN_DECLARATIVE_ROOTS = (Path("/nix/store"), Path("/etc/static"))


def _conf_resolves_into_configuration(name: str) -> bool:
    """Whether ``name``'s registration resolves into the store / ``/etc/static``.

    This is the privilege-independent half of :func:`_conf_is_declarative`: a
    declarative conf is a symlink chain into the current generation, so its
    *resolution* settles the question for a plain user too, while
    ``access(W_OK)`` only answers correctly for root (an unprivileged run cannot
    write a root-owned ad-hoc conf either).

    Args:
        name: The container name, already validated by the caller.
    """
    conf = _conf_path(name)
    if not conf.exists() and not conf.is_symlink():
        return False
    resolved = Path(os.path.realpath(conf))
    return any(
        resolved == root or root in resolved.parents
        for root in CTN_DECLARATIVE_ROOTS
    )


def _conf_is_declarative(name: str) -> bool:
    """Whether ``name``'s registration is generated by the NixOS configuration.

    The mere existence of `/etc/nixos-containers/<name>.conf` proves nothing:
    `nixos-container create` writes that file for an ad-hoc container too. The
    file is declarative when it is **not writable** (the test `nixos-container`
    itself applies) or when it **resolves into the store / `/etc/static`**. Both
    signals are kept because `access(W_OK)` alone is not enough for the root
    caller: it only reports a read-only file as writable when the filesystem is
    not read-only, so the resolution settles the case on any tmpfs-backed
    `/etc`.

    Args:
        name: The container name, already validated by the caller.

    Returns:
        True for a declarative registration, False for an ad-hoc instance that
        has a conf, and False when no conf exists at all.
    """
    conf = _conf_path(name)
    if not conf.exists() and not conf.is_symlink():
        return False
    if _conf_resolves_into_configuration(name):
        return True
    return not os.access(conf, os.W_OK)


def _require_adhoc_instance(name: str) -> None:
    """Refuse unless ``name`` is a live runtime instance that is not declarative.

    Both facts are read from the host's own filesystem, never from the
    user-writable registry: a *declarative* registration (see
    :func:`_conf_is_declarative`) means the NixOS configuration owns the name,
    and only an entry under :data:`CTN_STATE_ROOT` proves an instance exists at
    all. Without both, root would be one argv away from handing an arbitrary
    name-valid string to ``nixos-container destroy``. An ad-hoc instance's own
    conf is writable and stays allowed.

    Raises:
        TartarusError: if the name is declarative, or no runtime instance exists.
    """
    conf = _conf_path(name)
    if _conf_is_declarative(name):
        raise TartarusError(
            f"no such ad-hoc instance '{name}': {conf} is a declarative registration, "
            f"so '{name}' is a container generated from the NixOS configuration"
        )
    if not (Path(CTN_STATE_ROOT) / name).exists():
        raise TartarusError(f"no such instance '{name}'")


# ---- the teardown: every step isolated, the records always removed -------
#
# `destroy` must be fault-isolating. It used to abort the moment one step
# raised: a `nixos-container destroy` that refused, a `systemctl` that could not
# reach the unit, or an unlinkable registration ended the command *before* the
# registry row and the registration were removed. The instance then stayed
# registered -- `list` still showed it and `start` still booted it -- although
# its destroy had just been reported. Every step therefore runs to its own end
# and a failure is recorded, never raised, so the records are always attempted;
# the command fails only when a record of the instance survived.

# What one teardown step may raise: `run_root` reports a refused or failed child
# as `SystemExit` (carrying the exit status) or as `TartarusError`, and the
# filesystem steps raise `OSError`.
_TEARDOWN_FAILURES = (TartarusError, SystemExit, OSError)


def _teardown_failure(label: str, exc: BaseException) -> str:
    """One line naming a failed teardown step, its command and its exit status.

    Args:
        label: The step's description, naming the command it ran.
        exc: What the step raised.

    Returns:
        ``"<label> failed (exit status N)"`` for a failed child,
        ``"<label> failed (<error>)"`` otherwise, newlines folded so the line
        stays one line in the report.
    """
    if isinstance(exc, SystemExit):
        detail = f"exit status {exc.code if isinstance(exc.code, int) else 1}"
    else:
        detail = str(exc) or exc.__class__.__name__
    return f"{label} failed ({' '.join(detail.split())})"


def _run_teardown(
    steps: list[tuple[str, Callable[[], object]]], failures: list[str]
) -> None:
    """Run every teardown step, recording a failure instead of raising it.

    Args:
        steps: ``(label, callable)`` pairs in the order they must run; each label
            names the command the step runs, so a failure is actionable.
        failures: Appended one line per failed step, and reported on stderr as it
            happens so a long teardown is never silent about a failure.
    """
    for label, step in steps:
        try:
            step()
        except _TEARDOWN_FAILURES as exc:
            failure = _teardown_failure(label, exc)
            failures.append(failure)
            warn(failure)


def _record_removal_steps(
    config: Config, name: str
) -> list[tuple[str, Callable[[], object]]]:
    """The steps that remove the host-side records of an instance, in one order.

    The order is the same for a destroyed instance and a reclaimed name, so
    there is one place to read it: the legacy persist drop-in, the registration
    (``/etc/nixos-containers``), the per-container profile (the gc root `create`
    linked), the runtime SSH fragment (``~/.ssh/config.d/runtime``), then the
    registry entry (``instances.toml``).

    The registration goes before the profile because the profile removal reads
    that guard: a name is only non-declarative once its own registration is not
    the configuration's (:func:`_conf_is_declarative`). The registry goes last so
    an interrupted teardown leaves it as the one record that still names the
    instance, which is what makes the leftovers reclaimable.

    Args:
        config: The resolved runtime configuration.
        name: The instance name, already validated by the caller.

    Returns:
        ``(label, callable)`` pairs, ready for :func:`_run_teardown`.
    """
    return [
        (f"the legacy persist drop-in of '{name}'", lambda: _remove_persist_unit(name)),
        (f"the registration {_conf_path(name)}", lambda: _remove_adhoc_conf(name)),
        (
            f"the per-container profile of '{name}'",
            lambda: remove_container_profile(config, name),
        ),
        (
            f"the runtime SSH fragment of '{name}'",
            lambda: remove_instance_ssh_block(config, name),
        ),
        (f"the registry entry of '{name}'", lambda: registry.remove(config, name)),
    ]


def _destroy_survivors(
    config: Config, name: str, leftover: Path | None, declared: bool = False
) -> list[str]:
    """The records of ``name`` that a teardown did not remove.

    A *declarative* container keeps its registration by design (it is generated
    configuration, not a runtime record) and a registry row naming it is never
    the CLI's own record, so only the runtime directory that branch deleted can
    count as a survivor there.

    Args:
        config: The resolved runtime configuration (locates the registry).
        name: The instance name.
        leftover: A path this branch was responsible for deleting, or ``None``
            when another owner (``nixos-container destroy``) deleted it.
        declared: Whether the name is a container the configuration declares.

    Returns:
        One human-readable line per surviving record; empty when the instance is
        gone for `list` and `start`.
    """
    survivors: list[str] = []
    if not declared:
        if registry.load(config).get(name) is not None:
            survivors.append(f"the registry entry in {registry.registry_path(config)}")
        if adhoc_conf_exists(name):
            survivors.append(f"the registration {_conf_path(name)}")
    if leftover is not None and (leftover.exists() or leftover.is_symlink()):
        survivors.append(f"the runtime directory {leftover}")
    return survivors


def _finish_destroy(
    config: Config,
    name: str,
    failures: list[str],
    force: bool,
    leftover: Path | None = None,
    declared: bool = False,
) -> None:
    """Wipe the data directory, then decide whether the teardown failed.

    The data directory is wiped last, after every record has been removed, so a
    wipe that cannot complete never keeps an instance registered. Its own rule is
    unchanged: only `destroy` wipes a guest's data, a declarative guest's data is
    never touched, and ``force`` turns a failed wipe into a warning
    (:func:`wipe_data_or_refuse`).

    The command fails only when a record survived: an instance with no registry
    row, no registration and no runtime directory is gone for `list` and `start`
    even if one step complained, so that failure is reported and the command
    still succeeds.

    Args:
        config: The resolved runtime configuration.
        name: The instance name.
        failures: The failed steps recorded by :func:`_run_teardown`, each naming
            its command and exit status.
        force: Whether a failed data wipe is only a warning.
        leftover: A path this branch owned, or ``None``.
        declared: Whether the name is a container the configuration declares, so
            its registration staying in place is not a survivor.

    Raises:
        TartarusError: when a record survived, or when the data directory could
            not be wiped and ``force`` is not set.
    """
    wipe_error: TartarusError | None = None
    try:
        wipe_data_or_refuse(config, name, force)
    except TartarusError as exc:
        wipe_error = exc
    survivors = _destroy_survivors(config, name, leftover, declared)
    if survivors or wipe_error is not None:
        lines = [f"'{name}' was only partially destroyed:"]
        lines += [f"  - {failure}" for failure in failures]
        if wipe_error is not None:
            lines.append(f"  - the data directory: {wipe_error}")
        lines += [f"  - still present: {survivor}" for survivor in survivors]
        if survivors:
            lines.append(
                f"Fix the cause and re-run `sudo tartarus destroy {name}`."
            )
        raise TartarusError("\n".join(lines))
    if failures:
        warn(
            f"'{name}' is gone (no registry entry, no registration, no runtime "
            "directory left), but the steps reported above did not complete; "
            "check their output if it was expected to leave nothing behind."
        )


def _delete_state_dir(state: Path) -> None:
    """Delete one container's nspawn state directory, raising when it survives.

    Args:
        state: The state directory, already confined to
            :data:`CTN_STATE_ROOT` by :func:`container_state_dir`.

    Raises:
        TartarusError: when the tree could not be fully removed.
    """
    if not safe_rmtree(state, warn=warn):
        raise TartarusError(f"could not delete all of {state}")


def _stop_for_destroy(config: Config, name: str, base: str, debug: bool) -> None:
    """Stop the container's unit before its state is deleted (shared by both branches)."""
    if not is_running(name):
        warn(f"'{name}' is not running.")
        return
    run_hooks(config, "stop", "before", name, template=base, kind="container")
    run_root(
        [process.host_bin("systemctl"), "stop", f"container@{name}.service"], debug=debug
    )
    run_hooks(config, "stop", "after", name, template=base, kind="container")
    ok(f"'{name}' stopped.")


def _destroy_declarative(
    config: Config, name: str, base: str, force: bool, debug: bool
) -> None:
    """Delete a declarative container's runtime state, keeping its declaration.

    The unit and its `/etc/nixos-containers/<name>.conf` are generated from the
    NixOS configuration, so `nixos-container destroy` refuses them and hand
    deleting the registration would be undone by the next rebuild while leaving
    the state behind. Only the nspawn state directory and the guest's own data
    directory are removed, and systemd's `failed` state is cleared so the next
    start is not rate-limited.

    Each step runs even when an earlier one fails (:func:`_run_teardown`): the
    state directory is what this branch exists to delete, so a `systemctl` that
    cannot reach the unit must not stop it, and the guest's data is wiped last,
    once the state is gone.
    """
    state = container_state_dir(name)
    _require_deletable_state(state, force)
    systemctl = process.host_bin("systemctl")
    failures: list[str] = []
    # Lifecycle hooks: `remove` is the destruction of the runtime state, ordered
    # after the stop and fired for both branches.
    _run_teardown(
        [
            (
                f"{systemctl} stop container@{name}.service",
                lambda: _stop_for_destroy(config, name, base, debug),
            ),
            # Runtime mounts are namespace-local; the stop leaves only a record.
            (
                f"the runtime mounts of '{name}'",
                lambda: mounts.cleanup_container_mounts(config, name),
            ),
            (
                "the remove hook (before)",
                lambda: run_hooks(
                    config, "remove", "before", name, template=base, kind="container"
                ),
            ),
            (f"the deletion of {state}", lambda: _delete_state_dir(state)),
            # A failed unit keeps systemd's start rate limiting armed, which would
            # make the next start die with `start-limit-hit` before the unit even
            # runs. A fresh container has no failed state, so a non-zero result is
            # expected and ignored (`run_root_capture` never exits).
            (
                f"{systemctl} reset-failed container@{name}.service",
                lambda: run_root_capture(
                    [systemctl, "reset-failed", f"container@{name}.service"]
                ),
            ),
            (
                "the remove hook (after)",
                lambda: run_hooks(
                    config, "remove", "after", name, template=base, kind="container"
                ),
            ),
        ],
        failures,
    )
    # The persistent data directory is the guest's own data, not runtime state:
    # `destroy` is the only command that removes it (a `stop` keeps it).
    _finish_destroy(config, name, failures, force, leftover=state, declared=True)
    ok(
        f"Deleted the runtime state of '{name}'. It remains declared in the NixOS "
        "configuration and will be recreated on the next start."
    )


def _drop_instance_records(config: Config, name: str) -> list[str]:
    """Remove every host-side record of an instance, in one fixed order.

    The order is :func:`_record_removal_steps`': the legacy persist drop-in, the
    registration (``/etc/nixos-containers``), the per-container profile (the gc
    root ``create`` linked), the runtime SSH fragment
    (``~/.ssh/config.d/runtime``), then the registry entry (``instances.toml``).
    Each step is isolated, so one leftover that cannot be removed never keeps the
    registry row in place.

    Args:
        config: The resolved runtime configuration.
        name: The instance name, already validated by the caller.

    Returns:
        The failed steps, one line each, empty when every record is gone.
    """
    failures: list[str] = []
    _run_teardown(_record_removal_steps(config, name), failures)
    return failures


def _destroy_stale(config: Config, name: str, force: bool) -> None:
    """Remove every trace of an instance that has no runtime state left.

    Nothing exists to stop and ``nixos-container destroy`` has nothing to tear
    down (and would refuse a name with no state directory anyway), so the pieces
    handled here are the bookkeeping and the guest's own data:

    * the runtime persist drop-in, should a reboot have left one behind;
    * the leftover registration, the profile and the runtime SSH fragment, then
      the registry entry -- the only record that keeps the name alive
      (:func:`_drop_instance_records`, same order as a live destroy);
    * the data directory, per ``destroy``'s rules (``--force`` turns a failed
      wipe into a warning). A plain ``spawn`` reclaim keeps it, a ``destroy``
      wipes it, exactly as for a live instance.

    Lifecycle hooks are not fired: there is no unit transition and no state
    directory being deleted, and a `remove` hook would report a destruction that
    this host never had.

    The record removal is fault-isolating (:func:`_run_teardown`): a single
    leftover that cannot be unlinked must not leave the instance registered.
    """
    failures: list[str] = []
    _run_teardown(_record_removal_steps(config, name), failures)
    _finish_destroy(config, name, failures, force)
    ok(f"Destroyed the stale instance '{name}'.")


def _reclaim_stale(config: Config, name: str) -> None:
    """Forget a stale instance's records so ``spawn`` may reuse the name.

    Only the bookkeeping is dropped (:func:`_drop_instance_records`: the
    registration, the per-container profile, the runtime SSH fragment and the
    registry entry -- the persist drop-in, which a failed spawn leaves pointing
    at the kept data directory, goes first); the data directory is deliberately
    *kept*, mirroring ``destroy``'s rule that only an explicit destroy wipes a
    guest's data. The new spawn then reuses the same directory and links its own
    profile at the same path.

    The removal is fault-isolating (:func:`_drop_instance_records`), so one
    unlinkable leftover cannot keep the registry row of a name about to be
    respawned.
    """
    _drop_instance_records(config, name)


def _destroy_adhoc(config: Config, name: str, base: str, force: bool, debug: bool) -> None:
    """Tear an ad-hoc container down through `nixos-container destroy`.

    Its registration is not generated from the NixOS configuration, so the
    binary's own teardown (unit, `/etc/nixos-containers/<name>.conf`, nspawn
    state) is the correct path here. What the binary does not know about -- the
    persist drop-in, the per-container profile it linked, the runtime SSH
    fragment and the registry entry -- is removed afterwards, in the fixed order
    of :func:`_record_removal_steps`.

    Every step is fault-isolating (:func:`_run_teardown`). That is the whole
    point of this shape: a `nixos-container destroy` that refuses, or a
    `systemctl` that cannot reach the unit, used to abort the command before the
    registration and the registry row were removed, so `list` still showed the
    instance and `start` still booted it. The runtime records are now always
    attempted, and the command fails only when one of them survived
    (:func:`_finish_destroy`).

    Raises:
        TartarusError: if `/etc/nixos-containers/<name>.conf` is a *declarative*
            registration (see :func:`_conf_is_declarative`). Such a file is
            generated configuration, and `nixos-container destroy` would delete
            configuration the next rebuild is expected to own; the binary's own
            guard is not relied on, because the path is chosen by this process
            as root. An ad-hoc instance's writable conf is expected and fine.
    """
    conf = _conf_path(name)
    if _conf_is_declarative(name):
        raise TartarusError(
            f"refusing to destroy '{name}' with nixos-container: {conf} is a "
            f"declarative registration, so '{name}' is a declarative container. "
            "Remove it from the NixOS configuration and rebuild instead."
        )
    state = container_state_dir(name)
    _require_deletable_state(state, force)
    systemctl = process.host_bin("systemctl")
    nixos_container = process.host_bin("nixos-container")
    failures: list[str] = []
    _run_teardown(
        [
            (
                f"{systemctl} stop container@{name}.service",
                lambda: _stop_for_destroy(config, name, base, debug),
            ),
            # A failed unit keeps systemd's start rate limiting armed, which would
            # make a later instance of the same name die with `start-limit-hit`
            # before its unit even runs. Cleared before the registration goes
            # away, while the unit name still refers to this instance; a non-zero
            # result is expected and ignored.
            (
                f"{systemctl} reset-failed container@{name}.service",
                lambda: run_root_capture(
                    [systemctl, "reset-failed", f"container@{name}.service"]
                ),
            ),
            (
                f"the runtime mounts of '{name}'",
                lambda: mounts.cleanup_container_mounts(config, name),
            ),
            (
                "the remove hook (before)",
                lambda: run_hooks(
                    config, "remove", "before", name, template=base, kind="container"
                ),
            ),
            # The binary owns the unit, its conf and the nspawn state. When it
            # fails, the record removal below still runs: an instance whose
            # registration and registry row are gone is not listed and cannot be
            # started any more, and the failure is reported with its exit status.
            (
                f"{nixos_container} destroy {name}",
                lambda: run_root([nixos_container, "destroy", name], debug=debug),
            ),
            (
                "the remove hook (after)",
                lambda: run_hooks(
                    config, "remove", "after", name, template=base, kind="container"
                ),
            ),
            *_record_removal_steps(config, name),
        ],
        failures,
    )
    _finish_destroy(config, name, failures, force)
    ok(f"Destroyed '{name}'.")


@privilege.require_root
def action_destroy(config: Config, name: str, force: bool = False, debug: bool = False) -> None:
    """Stop a container and delete its runtime state.

    The branch is chosen before any binary is touched, and *only* from the
    host's own configuration:

    * a **nested** container (``guest.host is not None``) is refused: it lives
      inside a container-host VM whose own configuration owns it, so deleting
      its state from here would leave that VM out of sync;
    * a **declarative** container (its registration is generated, see
      :func:`_conf_is_declarative`) keeps its declaration and loses only its
      nspawn state directory, whatever the registry says;
    * an **ad-hoc** container is torn down with ``nixos-container destroy``, and
      only when the runtime instance really exists: its nspawn state directory is
      present and its `/etc/nixos-containers/<name>.conf` -- if any -- is a
      writable, ad-hoc registration.

    The registry (``instances.toml``) is user-writable, so it never decides
    which branch runs or which path is deleted. It is read (through
    :func:`instance_record`, which also recognises a leftover ad-hoc
    registration) to label lifecycle hooks for a spawned instance whose template
    is no longer enabled, and to detect a *stale* one -- a record with no state
    directory and no unit left -- so that an orphan `list` shows can still be
    destroyed even though there is nothing runtime left to stop. The data
    directory is always ``data_root()/name``.

    Root-gated because every branch drives ``systemctl``/``nixos-container``
    and recursively deletes a root-owned state directory. ``--force`` overrides
    the refusal that protects a state directory still holding live mounts, and
    turns a failed data wipe into a warning.

    Args:
        config: The resolved runtime configuration.
        name: The guest or instance name, validated before any path is built.
        force: Delete even when the state directory is still mounted.
        debug: Inherit the shutdown command's stdio instead of capturing it.

    Raises:
        TartarusError: for a nested guest, an undeclared name with no runtime
            instance, a name escaping the state root, or a state directory still
            holding mounts without ``force``.
    """
    validate_guest_name(name)
    # The registration file's *writability* / resolution decides, not its mere
    # existence: `nixos-container create` writes one for an ad-hoc instance too,
    # so `list_conf_names()` (which globs every conf) cannot tell them apart.
    declared = _conf_is_declarative(name)
    record = None if declared else instance_record(config, name)
    if record is not None and registry.instance_is_stale(config, name):
        # A stale entry has no runtime state to stop and no state directory to
        # delete, and its template may not be enabled any more, so it never
        # reaches the branches below -- which all require a live registration
        # or a state dir.
        _destroy_stale(config, name, force)
        return
    if declared:
        # Generated configuration owns the name: the declarative branch runs
        # even if a forged registry entry claims another template.
        base = base_name(config, name)
    else:
        # The registry is read for hook labelling only: an orphan's template
        # may no longer be enabled, while the deletion never depends on it.
        base = record.template if record is not None else base_name(config, name)
    guest = config.guest(base, "container")
    if guest is not None and guest.host is not None:
        raise TartarusError(
            f"'{name}' runs inside container-host VM '{guest.host}'; destroying it "
            "here would leave that VM's configuration out of sync. Remove it from "
            f"the VM's container set and rebuild, or destroy the VM with "
            f"`tartarus destroy {guest.host}`."
        )
    if declared:
        _destroy_declarative(config, name, base, force, debug)
        return
    # The instance must genuinely exist on the host before the ad-hoc branch
    # may hand a name to `nixos-container destroy`.
    _require_adhoc_instance(name)
    if record is None:
        require_template(config, base)
    _destroy_adhoc(config, name, base, force, debug)


@privilege.require_root
def action_restart(config: Config, name: str) -> None:
    validate_guest_name(name)
    record = instance_record(config, name)
    if record is not None and registry.instance_is_stale(config, name):
        raise TartarusError(_stale_message(name))
    base = record.template if record is not None else base_name(config, name)
    require_template(config, base)
    guest = config.guest(base, "container")
    if guest is not None and guest.host is not None:
        # Nested container: compose stop+start (there is no `restart` event, and
        # a unit `restart` verb would fire no hooks). When the host VM is down,
        # `action_stop` warns and returns without any stop hook, while
        # `action_start` brings the VM up (which also provisions the inner
        # certs) and then starts the unit -- the same end state as before.
        action_stop(config, name, destroy=False)
        # `action_start` in this branch only calls `ca.ensure_ctn_certs` when
        # the host VM is already up; when it has to boot the VM that work is
        # done on the way up, so no extra call is needed here.
        action_start(config, name)
        # Stop and start each clean up their own stale runtime mounts, and the
        # stopped namespace already took them with it: nothing left to do.
        ok(f"'{name}' restarted.")
        return
    if name not in list_conf_names():
        die(f"'{name}' has never been created -- use `tartarus --container start` or `spawn` first")
    # A registration written by an older version is reconciled before anything
    # touches the unit, so the restart boots the derived shares, private users
    # and cert bind rather than the bare ones (see `action_start`).
    _heal_instance_conf(config, name)
    # The unit's client cert must be in place before it comes back up, under the
    # instance's own name: a container's CA material is keyed by the machine's
    # name (`machines/containers/<name>`), never by the template's.
    ca.ensure_ctn_certs(config, name)
    # `action_stop` handles the "not running" case with a warning rather than
    # dying, so restart still works from a stopped container.
    action_stop(config, name, destroy=False)
    action_start(config, name)
    # A restart destroys the namespace, so recorded mounts are stale; stop and
    # start each released theirs already, hence no redundant third cleanup.
    ok(f"'{name}' restarted.")


@privilege.require_root
def action_logs(config: Config, name: str) -> NoReturn:
    """Follow the container unit's journal.

    Root-gated: ``journalctl -u container@<name>`` only shows the unit's records
    to root, and the absolute path is ``exec``'d so the call cannot depend on
    the ``PATH`` that survived the sudo.
    """
    validate_guest_name(name)
    base = base_name(config, name)
    require_template(config, base)
    guest = config.guest(base, "container")
    if guest is not None and guest.host is not None:
        raise TartarusError(
            f"'{name}' is a nested container inside container-host VM "
            f"'{guest.host}'; it has no host-side journal. Read the VM's log "
            f"instead: tartarus logs {guest.host}"
        )
    journalctl = process.host_bin("journalctl")
    os.execvp(journalctl, [journalctl, "-u", f"container@{name}", "-f"])


def _ssh_nested(
    config: Config,
    name: str,
    base: str,
    host: str,
    start: bool,
    retries: int | None = None,
    retry_delay: float | None = None,
) -> NoReturn:
    """Run ``ssh`` into a nested container through its container-host VM.

    The container has no host-reachable address of its own, so the connection
    is jumped through the VM's sshd:

    * the target stays the **bare** ``<base>`` (never ``<base>.trs``) so it
      does not match the consumer's ``Host *.trs`` wildcard / ``ProxyCommand``;
    * ``-o HostName=<base>`` pins the connection hostname to the container's
      name so it resolves on the jump host (the VM's ``networking.hosts``
      entry), overriding any native-container Host block that would otherwise
      point it at a host-bridge IP;
    * ``-o ProxyJump=<host>.trs`` reaches the VM through that wildcard. Modern
      OpenSSH implements the jump as a child ``ssh -W <base>:22 <host>.trs``
      (verified on 10.3), so these ``-o`` options apply only to the target and
      never leak onto the jump's own host-key check;
    * ``-o HostKeyAlias=<base>.trs`` makes the ``@cert-authority *.trs`` line in
      ``known_hosts_trs`` apply, matching the CA-signed ``<base>.trs``
      principal;
    * the client key and ControlMaster plumbing mirror a native container.

    ``name`` is the container being connected to and ``base`` the template it
    resolves to; the two are the same for a nested container (ad-hoc instances
    are refused for a nested template), but the CA material is always looked up
    under the machine's own name.
    """
    if start:
        # Start the nested container itself -- `action_start` brings up the
        # container-host VM first when it is down, then starts the container's
        # own unit inside it. Starting only the VM (as this used to) left the
        # container stopped, so the ProxyJump connected to a dead address.
        if not ssh.is_running(config, host) or nested_state(config, host, base) != "running":
            action_start(config, name)
    elif not ssh.is_running(config, host):
        raise TartarusError(
            f"container-host VM '{host}' is not running; start it first: "
            f"tartarus start {host} (or pass --start)"
        )
    # The instance's own name, never the template's: a container's CA material
    # lives at `machines/containers/<name>`.
    ca.ensure_ctn_certs(config, name)
    retries = config.ssh_retries if retries is None else retries
    retry_delay = config.ssh_retry_delay if retry_delay is None else retry_delay
    ssh.run_ssh(
        [
            process.host_bin("ssh"),
            "-o",
            f"HostName={base}",
            "-o",
            f"ProxyJump={validate_ssh_destination(host)}.trs",
            "-o",
            f"HostKeyAlias={base}.trs",
            "-o",
            f"UserKnownHostsFile={ssh.known_hosts_trs(config)}",
            "-i",
            str(ssh.user_ssh_key(config)),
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
            "--",
            base,
        ],
        retries=retries,
        retry_delay=retry_delay,
    )


def action_ssh(
    config: Config,
    name: str,
    start: bool = False,
    retries: int | None = None,
    retry_delay: float | None = None,
) -> NoReturn:
    """Open an interactive SSH session into the container.

    Not root-gated on purpose: it uses the invoking user's ssh agent and
    control socket, so a sudoed run would leave the socket and ``known_hosts``
    entries owned by root.
    """
    privilege.refuse_sudoed("container ssh")
    validate_guest_name(name)
    # An instance has no configuration entry: resolve it through the registry,
    # and refuse a stale one instead of "enable it in your configuration".
    record = instance_record(config, name)
    if record is not None and registry.instance_is_stale(config, name):
        raise TartarusError(_stale_message(name))
    base = record.template if record is not None else base_name(config, name)
    require_template(config, base)
    guest = config.guest(base, "container")
    if guest is not None and guest.host is not None:
        _ssh_nested(config, name, base, guest.host, start, retries, retry_delay)
    if start and not is_running(name):
        action_start(config, name)
    if not is_running(name):
        die(f"'{name}' is not running. Start it first: tartarus --container start {name}")

    retries = config.ssh_retries if retries is None else retries
    retry_delay = config.ssh_retry_delay if retry_delay is None else retry_delay

    if name == base:
        # Canonical instance: the host's ssh config already routes `ssh <name>`
        # using the CA-trusted host key baked in at rebuild time. The CA is keyed
        # by the machine's own name, which is the instance name.
        ca.ensure_ctn_certs(config, name)
        ssh.run_ssh(
            [process.host_bin("ssh"), "--", name],
            retries=retries,
            retry_delay=retry_delay,
        )

    # Numbered/custom instance: the runtime fragment
    # (`~/.ssh/config.d/runtime/<name>`, written by `_create_adhoc`) gives
    # `ssh <name>` its CA-pinned alias, but this command connects to the recorded
    # address directly, trusting its host key on first connect and recording it
    # separately from the CA-trusted `known_hosts`.
    addr = read_local_address(name)
    if addr is None:
        die(f"no recorded address for '{name}' in {CTN_CONF_DIR}/{name}.conf")
    known_hosts = str(config.ssh_dir / "known_hosts_containers_adhoc")
    ssh.run_ssh(
        [
            process.host_bin("ssh"),
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={known_hosts}",
            "-o",
            f"IdentityFile={ssh.user_ssh_key(config)}",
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
            "--",
            addr,
        ],
        retries=retries,
        retry_delay=retry_delay,
    )


def action_ip(config: Config, name: str) -> None:
    """Print a running guest's host-reachable IP.

    A native container lives on the host's ``trs1`` bridge. Its address comes
    from :func:`container_address`: the ``nixos-container`` registration when it
    records one (an ad-hoc instance created with ``--local-address``), otherwise
    the address configured in the running container's network namespace (read as
    root), otherwise the static address the host derives from the guest id
    recorded in ``config.toml`` -- which is why the command works unprivileged
    for a canonical container. The source is reported on stderr, keeping stdout
    a bare address for ``$(tartarus ip <name>)``.

    A nested container lives on its container-host VM's inner bridge and has no
    host-reachable address of its own, so it is refused (use
    ``tartarus --container ssh`` instead). A VM's deterministic
    ``192.168.64.<id+42>`` address is handled by the VM module.

    A spawned instance has no entry in the flake, so its template is taken from
    the registry: its address is then the ``LOCAL_ADDRESS`` that
    `nixos-container create` recorded in its registration, which step 1 of
    :func:`container_address` returns without root and without a live read.
    """
    validate_guest_name(name)
    # An instance spawned from a template has no configuration entry, so it is
    # resolved through the registry: `base_name` would run a flake eval and fail
    # with "no container named <name> in flake.nix" for a name the flake has
    # never heard of, even though the host has it.
    record = instance_record(config, name)
    if record is not None and registry.instance_is_stale(config, name):
        raise TartarusError(_stale_message(name))
    base = record.template if record is not None else base_name(config, name)
    if record is None:
        # The registry, not the flake, resolves an instance: requiring the
        # template would refuse an instance whose template is no longer enabled,
        # although its recorded address is still in its registration.
        require_template(config, base)
    guest = config.guest(base, "container")
    if guest is not None and guest.host is not None:
        raise TartarusError(
            f"'{name}' is a nested container inside container-host VM "
            f"'{guest.host}'; it has no host-reachable IP. Use "
            f"`tartarus --container ssh {name}` instead."
        )
    if name not in list_conf_names():
        die(
            f"'{name}' is not provisioned on this host. Start it first: "
            f"tartarus --container start {name}"
        )
    if not is_running(name):
        die(f"'{name}' is not running. Start it first: tartarus --container start {name}")
    addr, source = container_address(
        name, guest.id if name == base and guest is not None else None
    )
    print(addr)
    note(f"'{name}' address read from {source}")


def dispatch(config: Config, args) -> None:
    if args.command == "list":
        action_list(config, args.json)
    elif args.command == "status":
        action_status(config, args.name)
    elif args.command == "start":
        action_start(config, args.name, upgrade=getattr(args, "upgrade", False))
    elif args.command == "build":
        action_build(config, args.name, upgrade=getattr(args, "upgrade", False))
    elif args.command == "spawn":
        action_spawn(config, args.template, args.name, args.mounts)
    elif args.command == "destroy" or getattr(args, "destroy", False):
        # `tartarus destroy <guest>` and the `stop --destroy` alias share one
        # handler, so the two spellings cannot drift apart.
        action_destroy(
            config,
            args.name,
            getattr(args, "force", False),
            getattr(args, "debug", False),
        )
    elif args.command == "stop":
        action_stop(config, args.name, destroy=False, debug=args.debug)
    elif args.command == "restart":
        action_restart(config, args.name)
    elif args.command == "logs":
        action_logs(config, args.name)
    elif args.command == "ssh":
        action_ssh(config, args.name, args.start, args.retry, args.retry_delay)
    elif args.command == "ip":
        action_ip(config, args.name)
    elif args.command == "mount":
        mounts.action_mount(
            config,
            args.name,
            args.spec,
            kind="container",
            read_only=args.read_only,
            overlay=args.overlay,
            no_idmap=args.no_idmap,
        )
    elif args.command in ("unmount", "umount"):
        mounts.action_unmount(config, args.name, args.target, kind="container")
    elif args.command == "mounts":
        mounts.action_mounts(config, args.name, json_output=args.json)
