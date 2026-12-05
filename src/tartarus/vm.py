"""MicroVM actions: list/status/start/spawn/stop/destroy/restart/logs/ssh/cid/ip/proxy/build.

Ported from the original single-file script. The flake being built is always
the **user's** flake (``flake_ref``), never tartarus's own repo, and guest
state lives under ``config.state_root``.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import pty
import signal
import subprocess
import time
from pathlib import Path

from . import ca, mounts, registry, ssh, system
from .config import Config
from .errors import TartarusError
from .fs import safe_rmtree
from .hooks import run_hooks
from .nix import eval as nix_eval
from .nix import flake
from .output import c, die, info, ok, print_table, warn
from .process import run_quiet

# Guards infinite recursion when a dependency cycle exists at runtime.
_STARTING: set[str] = set()

# How long to wait for microvm-shutdown's graceful ACPI path before falling
# back to SIGKILL. The helper itself waits for QEMU to exit, so this is the
# upper bound on the graceful attempt; a guest that ignores the powerdown must
# not pin `tartarus stop` open indefinitely.
GRACEFUL_SHUTDOWN_SECONDS = 10.0

# ---------------------------------------------------------------------------
# Darwin relay lifecycle (launchctl glue)
# ---------------------------------------------------------------------------

def _darwin() -> bool:
    return platform.system() == "Darwin"

def _launchctl_cmd(subcmd: str, label: str, *, prefer_user: bool = True) -> None:
    """Run launchctl subcmd on a label, trying both user and system domains.

    * ``subcmd`` is one of ``"start"``, ``"stop"``, ``"kickstart"``.
    * ``prefer_user`` selects which domain to try first (``gui/<uid>`` vs
      ``system/``). The other domain is tried as a fallback.

    No-ops silently on non-Darwin.
    """
    if not _darwin():
        return
    domains = [f"gui/{os.getuid()}", "system"]
    if not prefer_user:
        domains.reverse()
    for domain in domains:
        cmd = ["/bin/launchctl", subcmd, f"{domain}/{label}"]
        try:
            subprocess.run(cmd, capture_output=True, check=True)
            return  # success on this domain
        except subprocess.CalledProcessError as exc:
            stderr = exc.stderr.decode().strip()
            if "Could not find service" in stderr:
                continue  # try next domain
            if "already loaded" in stderr:
                return
            warn(f"launchctl {subcmd} {domain}/{label}: {stderr}")
            return

def _relay_label(name: str, relay) -> str:
    """Build the launchd label from a GuestRelay object."""
    return f"tartarus-relay-{name}-{relay.protocol}-{relay.port}"

def _reap_stale_vfkits(config: Config, name: str) -> int:
    """Kill any vfkit processes for ``name`` that are *not* in ``microvm.pid``.

    Returns the number of stale processes reaped.  Prints a warning per
    process so the user knows a cleanup happened.
    """
    killed = 0
    for pid in _stale_vfkit_pids(config, name):
        warn(f"cleaning up stale vfkit process for '{name}' (pid {pid})")
        try:
            os.kill(pid, signal.SIGTERM)
            # Give it a moment to exit
            for _ in range(20):
                os.kill(pid, 0)
                time.sleep(0.1)
            # Still alive – SIGKILL
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        killed += 1
    return killed


def _stale_vfkit_pids(config: Config, name: str) -> list[int]:
    """Find vfkit processes that reference ``name``'s state dir but aren't the
    currently-tracked one.  These can be left behind when a previous start
    crashes after writing the pidfile, or when the hypervisor is killed
    uncleanly and the pidfile is later removed or overwritten by a subsequent
    (failed) start attempt.
    """
    state = config.state_dir(name)
    state_str = str(state)
    tracked: int | None = None
    pid_file = state / "microvm.pid"
    if pid_file.exists():
        try:
            tracked = int(pid_file.read_text().strip())
        except ValueError:
            pass

    stale: list[int] = []
    try:
        proc = subprocess.run(
            ["pgrep", "-a", "vfkit"],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return stale

    for line in proc.stdout.strip().splitlines():
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        if tracked is not None and pid == tracked:
            continue
        if state_str in parts[1]:
            stale.append(pid)
    return stale


def _start_relays(config: Config, name: str) -> None:
    """Start any launchd relay agents/daemons for this guest."""
    if not _darwin():
        return
    guest = config.guest(name, "vm")
    if guest is None:
        return
    for relay in guest.relays:
        label = _relay_label(name, relay)
        _launchctl_cmd("kickstart", label, prefer_user=relay.port >= 1024)

def _stop_relays(config: Config, name: str) -> None:
    """Stop the launchd relay agents/daemons for this guest.

    Uses ``launchctl stop`` which is deprecated but still functional on modern
    macOS for jobs loaded via ``launchd.plist(5)``.  A warning is printed only
    when the command itself fails with an unexpected error.
    """
    if not _darwin():
        return
    guest = config.guest(name, "vm")
    if guest is None:
        return
    for relay in guest.relays:
        label = _relay_label(name, relay)
        _launchctl_cmd("stop", label, prefer_user=relay.port >= 1024)


def _ensure_dependencies(config: Config, name: str) -> None:
    """Start any `requires` dependencies before ``name``."""
    guest = config.guest(name, "vm")
    if guest is None:
        return
    for dep in guest.requires:
        if ssh.is_running(config, dep):
            continue
        if dep in _STARTING:
            continue
        dep_guest = config.require_guest(dep)
        if dep_guest.kind == "container":
            from . import ctn  # lazy to avoid a circular import

            ctn.action_start(config, dep)
        else:
            action_start(config, dep, mounts=[])


def mount_type(value: str) -> str:
    if ":" not in value or value.split(":", 1)[1] == "":
        raise argparse.ArgumentTypeError(f"--mount expects HOST_PATH:GUEST_PATH, got '{value}'")
    return value


def build_mounts_json(mounts: list[str]) -> str:
    shares = []
    for mount in mounts:
        src, _, dst = mount.partition(":")
        if not dst:
            die(f"--mount expects HOST_PATH:GUEST_PATH, got '{mount}'")
        src_path = Path(src)
        if src_path.is_dir():
            src = str(src_path.resolve())
        shares.append({"source": src, "mountPoint": dst})
    return json.dumps(shares)


def status_word(running: bool) -> str:
    return c("32", "running") if running else c("90", "stopped")


def instance_info(config: Config, name: str, kind: str, *, container_host: bool = False) -> dict:
    state = config.state_dir(name)
    running = ssh.is_running(config, name)
    pid = cid = None
    if running:
        pid = (state / "microvm.pid").read_text().strip()
        cid_file = state / "cid"
        cid = cid_file.read_text().strip() if cid_file.exists() else None
    return {
        "name": name,
        "type": kind,
        "status": "running" if running else "stopped",
        "pid": pid,
        "cid": cid,
        "container_host": container_host,
    }


def collect_instances(config: Config) -> list[dict]:
    # `list` must enumerate only guests enabled on this host: config.toml is the
    # authoritative enabled set (the flake's outputs are generated from it).
    # Derive it from config instead of running `nix eval` on the flake -- the
    # flake call returns the same names only to have them filtered against
    # config, and its evaluation dominated the cost of `list`.
    vm_guests = sorted(
        (guest for guest in config.enabled_guests if guest.kind == "vm"),
        key=lambda guest: guest.name,
    )
    templates = [guest.name for guest in vm_guests]
    # A numbered instance shares its base template's role, so the
    # container-host flag is resolved once per template.
    container_hosts = {guest.name for guest in vm_guests if guest.container_host}

    entries = [
        instance_info(config, name, "template", container_host=name in container_hosts) for name in templates
    ]

    if config.state_root.is_dir():
        for entry in sorted(config.state_root.iterdir()):
            if not entry.is_dir():
                continue
            name = entry.name
            match = flake.INSTANCE_RE.match(name)
            if match and match.group(1) in templates:
                entries.append(
                    instance_info(
                        config,
                        name,
                        "instance",
                        container_host=match.group(1) in container_hosts,
                    )
                )

    # Spawned guests recorded in the registry. The state-directory scan above
    # only recognises a name whose template is still enabled, so a MicroVM whose
    # template was disabled after the spawn would vanish from `list` while its
    # state and data stay on disk. It is kept and marked "orphan" instead, so it
    # stays visible and keeps its recorded template.
    listed = {entry["name"] for entry in entries}
    for name, record in sorted(registry.load(config).items()):
        if record.kind != "vm" or name in listed:
            continue
        orphan = record.template not in templates
        entries.append(
            instance_info(
                config,
                name,
                "orphan" if orphan else "instance",
                container_host=record.template in container_hosts,
            )
        )

    return entries


def action_list(config: Config, json_output: bool) -> None:
    entries = collect_instances(config)

    if json_output:
        print(json.dumps(entries, indent=2))
        return

    if not entries:
        print("No MicroVMs defined.")
        return

    rows = [
        [
            e["name"],
            status_word(e["status"] == "running"),
            f"{e['type']} (container host)" if e["container_host"] else e["type"],
            e["pid"] or "-",
            e["cid"] or "-",
        ]
        for e in entries
    ]
    print_table(["NAME", "STATUS", "TYPE", "PID", "CID"], rows)


def action_status(config: Config, name: str | None) -> None:
    if not name:
        action_list(config, False)
        return
    flake.require_template(config, "vm", flake.base_name(config, "vm", name))
    state = config.state_dir(name)
    if ssh.is_running(config, name):
        pid = (state / "microvm.pid").read_text().strip()
        cid_file = state / "cid"
        cid = cid_file.read_text().strip() if cid_file.exists() else "?"
        print(f"{name}: {status_word(True)} (pid {pid}, cid {cid})")
        print(f"  console log: {state / 'console.log'}")
    else:
        print(f"{name}: {status_word(False)}")


def next_instance_name(config: Config, base: str) -> str:
    """First ``<base>-<N>`` (N from 2) that isn't currently running.

    Reuses a previously-stopped instance's own name/state dir rather than
    always growing N, so repeated spawn/stop cycles don't leak numbers.
    """
    for n in range(2, 1000):
        candidate = f"{base}-{n}"
        if not ssh.is_running(config, candidate):
            return candidate
    die(f"no free instance number for '{base}'")


def _result_valid(result: Path) -> bool:
    """Whether ``result`` is a live out-link to a built runner.

    ``resolve(strict=True)`` follows the out-link and raises if the store path
    was garbage-collected; ``RuntimeError`` covers symlink loops.
    """
    try:
        target = result.resolve(strict=True)
    except (FileNotFoundError, RuntimeError):
        return False
    return (target / "bin" / "microvm-run").exists()


def _read_build_info(state: Path) -> dict:
    """Parse ``state/build-info.json``; ``{}`` when missing or malformed."""
    try:
        data = json.loads((state / "build-info.json").read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _maybe_notify_update(config: Config, name: str, state: Path) -> None:
    """Print one line if the flake changed since this build, else nothing."""
    stored = _read_build_info(state).get("fingerprint")
    current = flake.build_fingerprint(config.flake_path)
    if stored is not None and current is not None and stored != current:
        info(f"'{name}' has an update available (the flake changed since it was built); rebuild with --upgrade.")


def _should_reuse(config: Config, name: str, mounts: list[str], upgrade: bool) -> bool:
    """Whether an existing build matches this request and can be reused.

    Reuse requires a live result and the exact same ad-hoc mounts as the build
    that produced it (a missing/empty record means no mounts), so a prior
    ``--mount`` never leaks into a later plain ``start`` and vice versa.
    """
    if upgrade:
        return False
    state = config.state_dir(name)
    if not _result_valid(state / "result"):
        return False
    return mounts == _read_build_info(state).get("mounts", [])


def _build_runner(config: Config, name: str, mounts: list[str], *, upgrade: bool = False) -> tuple[Path, int | None]:
    base = flake.base_name(config, "vm", name)
    state = config.state_dir(name)
    state.mkdir(parents=True, exist_ok=True)

    # Host staging root for runtime mounts, shared into the guest. Created
    # before the reuse check so a reused build still has it.
    mount_root = state / "mounts"
    mount_root.mkdir(parents=True, exist_ok=True)

    # The guest flake mounts $HOME/shared/<name>; for the canonical instance a
    # rebuild's tmpfiles rule already made it, but numbered instances aren't
    # known at rebuild time, so the hypervisor would otherwise fail with no
    # such source directory for its share.
    config.shared_dir(name).mkdir(parents=True, exist_ok=True)

    # A nested container with `sharedFolder` shares its own host directory
    # (`~/shared/<inner>`) into the VM via shares.nix; create it before the
    # build so the virtiofs source exists.
    for inner in config.inner_guests(base):
        if inner.shared_folder:
            config.shared_dir(inner.name).mkdir(parents=True, exist_ok=True)

    result = state / "result"
    cid: int | None = None
    if name != base:
        # Numbered instance: pin its hostname suffix and CID explicitly so
        # this eval of `base` produces an independent, uniquely-addressed VM.
        # The cid is persisted so later reuses and rebuilds keep the same
        # baked-in MICROVM_ID_OVERRIDE identity.
        cid_file = state / "cid"
        if cid_file.exists():
            cid = int(cid_file.read_text().strip())
        else:
            cid = ssh.alloc_cid(config)

    if _should_reuse(config, name, mounts, upgrade):
        # Reuse the existing build: no nix eval, no build, no download.
        if cid is not None:
            (state / "cid").write_text(f"{cid}\n")
        _maybe_notify_update(config, name, state)
        return result, cid

    env = dict(os.environ)
    env["MICROVM_EXTRA_SHARES"] = build_mounts_json(mounts)
    # Pin the guest's `user` uid/gid to the invoking user's so virtiofs
    # ownership matches transparently on both sides. The GID must match too:
    # unprivileged virtiofsd calls setegid() with the guest's primary GID on
    # create, and setegid() fails with EPERM unless the target is a GID it can
    # already assume.
    env["TARTARUS_HOST_UID"] = str(os.getuid())
    env["TARTARUS_HOST_GID"] = str(os.getgid())
    env["TARTARUS_MOUNT_ROOT"] = str(mount_root)

    if name != base:
        env["MICROVM_INSTANCE_SUFFIX"] = name[len(base) + 1 :]
        env["MICROVM_ID_OVERRIDE"] = str(cid)
    else:
        env.pop("MICROVM_INSTANCE_SUFFIX", None)
        env.pop("MICROVM_ID_OVERRIDE", None)

    attr = flake.packages_attr(config, base)

    info(f"Building '{name}'...")
    nix_eval.build(flake.flake_ref(config), attr, state / "result", env=env)

    if cid is not None:
        (state / "cid").write_text(f"{cid}\n")

    (state / "build-info.json").write_text(
        json.dumps(
            {
                "fingerprint": flake.build_fingerprint(config.flake_path),
                "result": str(result.resolve()),
                "built_at": int(time.time()),
                "mounts": mounts,
            }
        )
    )
    return result, cid


def _ensure_build_certs(config: Config, base: str) -> None:
    """Create the SSH/X509 material a guest build bakes in.

    The VM's own host key/client cert plus, for a container-host VM, every
    nested container's (``container-host.nix`` bind-mounts those). All must
    exist before ``_build_runner`` so ``base.nix`` can read the shared client
    public key -- ``~/.ssh/tartarus.pub`` for every guest kind -- and so the
    shares have a source. ``base`` (not the numbered
    instance name) is the template either way.
    """
    ca.ensure_vm_certs(config, base)
    host_guest = config.guest(base, "vm")
    if host_guest is not None and host_guest.container_host:
        for inner in config.inner_guests(base):
            ca.ensure_ctn_certs(config, inner.name)


def action_build(config: Config, name: str, mounts: list[str], upgrade: bool = False) -> None:
    base = flake.base_name(config, "vm", name)
    flake.require_template(config, "vm", base)
    # Lifecycle hooks: `build` is the explicit build event, so a failing
    # `build.before` aborts before any cert or store work happens. No guest id:
    # only a numbered instance (which records one) has a cheap id, and the
    # canonical build would need `guest_id`'s die-on-missing path for no gain.
    run_hooks(config, "build", "before", name, template=base, kind="vm")
    _ensure_build_certs(config, base)
    reused = _should_reuse(config, name, mounts, upgrade)
    result, _cid = _build_runner(config, name, mounts, upgrade=upgrade)
    run_hooks(config, "build", "after", name, template=base, kind="vm", guest_id=_cid)
    if reused:
        ok(f"'{name}' already built. Result: {result}")
    else:
        ok(f"'{name}' built. Result: {result}")


def action_start(config: Config, name: str, mounts: list[str], upgrade: bool = False) -> None:
    base = flake.base_name(config, "vm", name)
    flake.require_template(config, "vm", base)

    _reap_stale_vfkits(config, name)

    if ssh.is_running(config, name):
        pid = (config.state_dir(name) / "microvm.pid").read_text().strip()
        warn(f"'{name}' is already running (pid {pid}).")
        return

    # Lifecycle hooks: `start` covers a real stopped->running transition only,
    # hence it opens after the "already running" return above. `create` is the
    # spawn-only event and is fired by `action_spawn`, not here.
    run_hooks(config, "start", "before", name, template=base, kind="vm")

    # A stale runtime-mount state file or host staging bind can survive an
    # unclean exit (or a host reboot); release both before (re)launching.
    # The module is shadowed by the `mounts` argv parameter here, so import
    # it under another name.
    from . import mounts as runtime_mounts

    runtime_mounts.cleanup_vm_mounts(config, name)

    # The per-guest persistent data directory is the VM's first mount: it
    # survives stop/start and is wiped only by `destroy`, and being first lets
    # it flow through `build_mounts_json` exactly like a `--mount` (a later user
    # mount on the same guest path still wins, since later shares override).
    # Imported here because `ctn` imports `vm` lazily (circular otherwise).
    from .ctn import PERSIST_MOUNT, ensure_data_dir

    persist = ensure_data_dir(config, name)
    mounts = [f"{persist}:{PERSIST_MOUNT}", *mounts]

    # Only a build needs the key material baked in -- skip the (for a
    # container-host VM, per-inner) cert work entirely when already running.
    _ensure_build_certs(config, base)

    _STARTING.add(name)
    try:
        _ensure_dependencies(config, name)
    finally:
        _STARTING.discard(name)

    result, cid = _build_runner(config, name, mounts, upgrade=upgrade)
    state = result.parent

    # Clear stale bookkeeping from a previous run before launching (only safe
    # here, after the running check above).
    (state / "microvm.pid").unlink(missing_ok=True)
    (state / "cid").unlink(missing_ok=True)

    if cid is None:
        cid = flake.guest_id(config, "vm", base)
    (state / "cid").write_text(f"{cid}\n")

    # macOS uses vfkit (Virtualization.framework), which brings its own
    # user-mode NAT/DHCP; Linux keeps QEMU with the trs0 bridge. Either way
    # `microvm-run` runs as the invoking user, never root.
    console_log = open(state / "console.log", "wb")
    run_cmd = [str(state / "result/bin/microvm-run")]

    # vfkit's non-graphical console puts stdin into termios raw mode, which
    # needs a real tty. A PTY slave satisfies it without an interactive
    # console; guest output still goes to console_log. QEMU has no such
    # requirement, so Linux keeps the plain DEVNULL.
    #
    # The master must outlive this CLI process: vfkit makes the slave its
    # controlling terminal, so when the master closes the kernel hangs up the
    # slave and vfkit stops the VM. Python fds are close-on-exec (PEP 446), so
    # inheriting them via close_fds=False is not enough -- clear CLOEXEC and
    # pass both ends explicitly, letting vfkit hold the master for the VM's
    # whole lifetime.
    pty_fds = pty.openpty() if platform.system() == "Darwin" else None
    stdin = pty_fds[1] if pty_fds else subprocess.DEVNULL
    if pty_fds:
        for fd in pty_fds:
            os.set_inheritable(fd, True)
    proc = subprocess.Popen(
        run_cmd,
        cwd=state,
        stdout=console_log,
        stderr=subprocess.STDOUT,
        stdin=stdin,
        start_new_session=True,
        pass_fds=tuple(pty_fds) if pty_fds else (),
    )
    console_log.close()
    (state / "microvm.pid").write_text(f"{proc.pid}\n")

    _start_relays(config, name)

    # Lifecycle hooks: `after start` runs once relays are up, mirroring the
    # `ok(...)` line so they fire identically (`start` is the real transition;
    # spawn's create pair wraps this call from `action_spawn`).
    run_hooks(config, "start", "after", name, template=base, kind="vm", guest_id=cid)

    ok(f"'{name}' started (pid {proc.pid}, cid {cid}). Console: {state / 'console.log'}")


def action_spawn(
    config: Config, template: str, name_override: str | None, mounts: list[str], upgrade: bool = False
) -> None:
    flake.require_template(config, "vm", template)
    name = name_override or next_instance_name(config, template)
    info(f"Spawning new '{template}' instance: {name}")
    # Lifecycle hooks: `create` wraps the start, giving
    # `before create` -> `before start` -> start -> `after start` ->
    # `after create`. Only spawn fires it -- plain starts reuse an instance.
    run_hooks(config, "create", "before", name, template=template, kind="vm")
    action_start(config, name, mounts, upgrade=upgrade)
    run_hooks(config, "create", "after", name, template=template, kind="vm")
    # Only the registry remembers that this MicroVM was spawned: its state
    # directory alone cannot say which template it came from. Recorded after the
    # start succeeded, with the mounts it was launched with and `autostart` set
    # so a reboot (and `list`) can find it again.
    registry.save(
        config,
        registry.RegistryEntry(
            name=name,
            template=template,
            kind="vm",
            autostart=True,
            mounts=list(mounts),
        ),
    )


def state_dir_for_destroy(config: Config, name: str) -> Path:
    """The VM state directory to delete, or a refusal.

    ``destroy`` recursively deletes this path as the invoking user, so it is
    validated and resolved first: the name must be a safe guest identifier (no
    ``/``, no ``..``, so no absolute or parent-relative alias ever reaches the
    deletion path), and the result must be a plain directory directly under
    ``state_root`` and must not be a symlink a tampered state tree could have
    planted.

    Raises:
        TartarusError: if the name is not a safe guest name, if the path is a
            symlink, or if it resolves outside ``state_root``.
    """
    # Imported lazily: ctn imports this module's actions lazily in turn, and the
    # name validator is the single one every entry point uses.
    from .ctn import validate_guest_name

    validate_guest_name(name)
    root = config.state_root
    target = config.state_dir(name)
    if target.is_symlink() or target.resolve().parent != root.resolve():
        raise TartarusError(
            f"refusing to delete {target}: it is not a plain directory under {root}"
        )
    return target


def action_stop(
    config: Config,
    name: str,
    destroy: bool = False,
    debug: bool = False,
    *,
    base: str | None = None,
) -> int:
    """Stop ``name`` and release its runtime mounts.

    Returns the number of runtime-mount stages that could not be released (still
    mounted), which :func:`action_destroy` uses to refuse a deletion that would
    walk through a live bind.

    ``destroy=True`` is the ``stop --destroy`` spelling of
    :func:`action_destroy`; the CLI routes both to that handler, so this
    parameter only serves direct callers (``action_restart`` passes ``False``).

    ``base`` is the already-resolved template, passed by :func:`action_destroy`
    for a spawned instance whose template is no longer enabled: such a guest is
    not a flake template any more, so re-deriving it here would refuse it.
    """
    if destroy:
        action_destroy(config, name, force=False, debug=debug)
        return 0
    if base is None:
        base = flake.base_name(config, "vm", name)
        flake.require_template(config, "vm", base)
    state = config.state_dir(name)

    _reap_stale_vfkits(config, name)

    running = ssh.is_running(config, name)
    if running:
        # Lifecycle hooks: stop hooks bracket only a real running->stopped
        # transition; an already-stopped guest is a no-op, not a stop.
        run_hooks(config, "stop", "before", name, template=base, kind="vm")

    if not running:
        warn(f"'{name}' is not running.")
    else:
        shutdown_bin = state / "result/bin/microvm-shutdown"
        if shutdown_bin.exists():
            # microvm-shutdown loops until QEMU's QMP socket stops accepting
            # connections, i.e. until the guest actually exits. A guest that
            # ignores the ACPI powerdown (common on Linux) never exits, so
            # without a bound this call blocks forever and the SIGKILL
            # fallback below is never reached.
            try:
                run_quiet(
                    [str(shutdown_bin)],
                    cwd=state,
                    debug=debug,
                    timeout=GRACEFUL_SHUTDOWN_SECONDS,
                )
            except subprocess.TimeoutExpired:
                warn(f"'{name}' did not shut down within {GRACEFUL_SHUTDOWN_SECONDS:.0f}s; forcing.")

        pid = int((state / "microvm.pid").read_text().strip())
        for _ in range(100):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            # Still alive after a graceful ACPI shutdown attempt -- force it.
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        # On Linux, the rootless-virtiofsd preStart backgrounds a virtiofsd
        # per share before exec'ing qemu -- they share qemu's process group
        # (start_new_session=True makes pid double as pgid), but a graceful
        # shutdown only asks qemu to exit, leaving them orphaned. No-op on
        # macOS/vfkit.
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        ok(f"'{name}' stopped.")

    # Lifecycle hooks: `after stop` closes the transition opened above, so it
    # fires only when the guest was really running.
    if running:
        run_hooks(config, "stop", "after", name, template=base, kind="vm")

    _stop_relays(config, name)

    # Runtime mounts do not survive a stop/restart: release host staging binds
    # and drop the state file whether or not the guest was running.
    unreleased = mounts.cleanup_vm_mounts(config, name)

    # The guest process is gone, so its bookkeeping is stale. A `destroy`
    # removes the whole directory afterwards; for a plain stop this keeps the
    # built result and only drops the run-time files.
    (state / "microvm.pid").unlink(missing_ok=True)
    for sock in state.glob("*.sock"):
        sock.unlink(missing_ok=True)

    return unreleased


def action_destroy(config: Config, name: str, force: bool = False, debug: bool = False) -> None:
    """Stop a MicroVM and delete its state and disk directory.

    The stop body is reused unchanged, then the state directory (the writable
    nix-store overlay, the console log, the built result) and the guest's
    persistent data directory are deleted. The declaration in ``config.toml``
    is untouched: the guest stays listed and a later ``start`` rebuilds it.

    Root is not required (the state is the invoking user's), but a guest still
    running after the stop attempt, and a state directory still holding live
    mount stages, are both refused unless ``--force`` is given: recursively
    deleting either would leave a hypervisor writing into a deleted tree or
    empty a host source directory through a live bind.

    Args:
        config: The resolved runtime configuration.
        name: The guest or instance name.
        force: Delete even when the guest is still running or a stage is mounted.
        debug: Inherit the shutdown command's stdio instead of capturing it.

    Raises:
        TartarusError: if the name is not a safe guest name, if the guest
            survives the stop, a mount stage is still mounted, the state
            directory resolves outside ``state_root``, or the data directory
            could not be fully wiped without ``--force``.
    """
    # The name reaches a state path that is recursively deleted, so it is
    # validated before anything else (the same validator every entry point uses).
    from .ctn import validate_guest_name

    validate_guest_name(name)
    # A spawned instance keeps the template it was spawned from in the registry,
    # even after that template stops being enabled. Using the record makes such
    # an orphan (which `list` shows) destroyable, while an unknown name keeps the
    # flake's own "no such MicroVM" refusal.
    record = registry.load(config).get(name)
    if record is not None:
        base = record.template
    else:
        base = flake.base_name(config, "vm", name)
        flake.require_template(config, "vm", base)

    unreleased = action_stop(config, name, destroy=False, debug=debug, base=base) or 0

    if ssh.is_running(config, name):
        if not force:
            raise TartarusError(
                f"refusing to delete the state of '{name}': it is still running; "
                "re-run with --force to delete it anyway"
            )
        warn(f"'{name}' is still running; deleting its state anyway (--force)")

    if unreleased:
        if not force:
            raise TartarusError(
                f"refusing to delete the state of '{name}': {unreleased} runtime-mount "
                "stage(s) are still mounted; unmount them first, or re-run with --force"
            )
        warn(
            f"{unreleased} runtime-mount stage(s) are still mounted; deleting the "
            f"state of '{name}' anyway (--force)"
        )

    state = state_dir_for_destroy(config, name)

    # Lifecycle hooks: `remove` is the destruction of the instance's state,
    # ordered after the stop and fired for a destroy only.
    run_hooks(config, "remove", "before", name, template=base, kind="vm")
    if not safe_rmtree(state, warn=warn):
        raise TartarusError(f"could not delete all of {state}")
    # A spawned instance leaves its registry entry behind otherwise, and a
    # destroyed guest would keep appearing in `list`. A no-op for a declarative
    # guest, which was never registered.
    registry.remove(config, name)
    # Imported lazily: ctn imports this module's actions lazily in turn, and
    # the data-dir layout is shared by both guest kinds.
    from .ctn import wipe_data_or_refuse

    # A wipe that could not finish must not be reported as a clean destroy: it
    # fails the command, or warns that data may remain under `--force`.
    wipe_data_or_refuse(config, name, force)
    run_hooks(config, "remove", "after", name, template=base, kind="vm")
    if record is not None:
        # A spawned instance was never declared, so nothing of it remains.
        ok(f"Destroyed '{name}'.")
        return
    ok(
        f"Deleted the state of '{name}'. It remains declared in the NixOS "
        "configuration and will be recreated on the next start."
    )


def action_restart(config: Config, name: str, debug: bool = False, upgrade: bool = False) -> None:
    # No `restart` event: it is exactly stop+start, so both hook sets fire.
    action_stop(config, name, destroy=False, debug=debug)
    action_start(config, name, mounts=[], upgrade=upgrade)


def action_logs(config: Config, name: str) -> None:
    ssh.exec_logs(config, name)


def action_ssh(
    config: Config,
    name: str,
    start: bool = False,
    retries: int | None = None,
    retry_delay: float | None = None,
) -> None:
    base = flake.base_name(config, "vm", name)
    flake.require_template(config, "vm", base)
    if start and not ssh.is_running(config, name):
        action_start(config, name, mounts=[])
    ca.ensure_vm_certs(config, base)
    ssh.exec_ssh(config, name, retries=retries, retry_delay=retry_delay)


def dispatch(config: Config, args) -> None:
    system.maybe_reexec_for_kvm_group()
    if args.command == "list":
        action_list(config, args.json)
    elif args.command == "status":
        action_status(config, args.name)
    elif args.command == "start":
        action_start(config, args.name, args.mounts, upgrade=args.upgrade)
    elif args.command == "build":
        action_build(config, args.name, args.mounts, upgrade=args.upgrade)
    elif args.command == "spawn":
        action_spawn(config, args.template, args.name, args.mounts, upgrade=args.upgrade)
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
        action_restart(config, args.name, args.debug, upgrade=args.upgrade)
    elif args.command == "logs":
        action_logs(config, args.name)
    elif args.command == "ssh":
        action_ssh(config, args.name, args.start, args.retry, args.retry_delay)
    elif args.command == "cid":
        ssh.action_cid(config, args.name)
    elif args.command == "proxy":
        ssh.action_proxy(config, args.name)
    elif args.command == "ip":
        ssh.action_ip(config, args.name)
    elif args.command == "proxy-ip":
        ssh.action_proxy_ip(config, args.name)
    elif args.command == "mount":
        mounts.action_mount(
            config,
            args.name,
            args.spec,
            kind="vm",
            read_only=args.read_only,
            overlay=args.overlay,
            no_idmap=args.no_idmap,
        )
    elif args.command in ("unmount", "umount"):
        mounts.action_unmount(config, args.name, args.target, kind="vm")
    elif args.command == "mounts":
        mounts.action_mounts(config, args.name, json_output=args.json)
