"""Root gating of the container lifecycle commands, and the sudo-free runners.

The container handlers that write ``/etc/nixos-containers``, drive ``systemd``
or read the journal are gated on root: unprivileged, they raise a
:class:`~tartarus.errors.TartarusError` naming the ``sudo tartarus ...`` form to
re-run, and no child process is spawned. As root they invoke the absolute host
binary directly, so ``sudo`` never appears in an argv: the CLI no longer
escalates by itself.

``status``-class commands stay unprivileged and must keep working for a plain
user.

Run from the repository root::

    .venv/bin/python -m pytest tests/test_ctn.py -v
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tartarus import cli, ctn, privilege, process  # noqa: E402
from tartarus.config import Config, Guest  # noqa: E402
from tartarus.errors import TartarusError  # noqa: E402


def make_config(*guests: Guest) -> Config:
    return Config(
        user="user",
        home_dir=Path("/home/user"),
        flake_path=Path("/home/user/.config/nixcfg"),
        system="x86_64-linux",
        state_root=Path("/home/user/.local/state/tartarus"),
        ssh_dir=Path("/home/user/.ssh"),
        ssh_ca_dir=Path("/home/user/.local/share/tartarus/ssh"),
        x509_ca_dir=Path("/home/user/.local/share/tartarus/x509"),
        enabled_guests=list(guests),
    )


CH = Guest(name="ch", kind="vm", id=5, container_host=True)
INNER = Guest(name="inner", kind="container", id=6, host="ch")
BOX = Guest(name="box", kind="container", id=7)

# One callable per root-gated handler, so the refusal test covers all of them
# (including `_create_adhoc`, the `nixos-container create` leaf).
GATED_HANDLERS = {
    "start": lambda config: ctn.action_start(config, "box"),
    "stop": lambda config: ctn.action_stop(config, "box", False),
    "destroy": lambda config: ctn.action_destroy(config, "box", False),
    "restart": lambda config: ctn.action_restart(config, "box"),
    "spawn": lambda config: ctn.action_spawn(config, "box", None),
    "logs": lambda config: ctn.action_logs(config, "box"),
    "create_adhoc": lambda config: ctn._create_adhoc(config, "box", "box"),
}


def _forbid_children(monkeypatch) -> None:
    """Fail the test as soon as anything tries to spawn a process."""

    def _fail(*args, **_kwargs):
        pytest.fail(f"a child process was launched: {args!r}")

    monkeypatch.setattr(subprocess, "run", _fail)
    monkeypatch.setattr(subprocess, "Popen", _fail)
    monkeypatch.setattr(os, "execvp", _fail)


def _record_root(monkeypatch) -> list[tuple[list[str], dict]]:
    """Replace ``ctn.run_root`` with a recorder and return its call list."""
    calls: list[tuple[list[str], dict]] = []

    def _run_root(cmd: list[str], **kwargs) -> None:
        calls.append((list(cmd), kwargs))

    monkeypatch.setattr(ctn, "run_root", _run_root)
    return calls


#: ``nixos-container`` only exists on NixOS, so a test host may not ship it.
NIXOS_CONTAINER = "/run/current-system/sw/bin/nixos-container"


def _stub_host_bin(monkeypatch, **overrides: str) -> None:
    """Resolve host tools through the real resolver, pinning absent ones.

    Every call site resolves its binary through ``process.host_bin`` (no
    ``PATH`` lookup). This wrapper only supplies a deterministic absolute path
    for the tools the test host does not have, and lets every other name use
    the real resolution so the test still proves it is absolute.
    """
    real = process.host_bin

    def _host_bin(name: str) -> str:
        if name in overrides:
            return overrides[name]
        return real(name)

    monkeypatch.setattr(process, "host_bin", _host_bin)


def _stub_systemd_units(monkeypatch, tmp_path: Path) -> Path:
    """Point the runtime unit drop-in directory at ``tmp_path`` and return it.

    A real run writes under ``/run/systemd/system`` (``/etc/systemd/system`` is
    read-only on NixOS); the tests must never touch the host's unit tree, so the
    constant is redirected (it is read at call time, never captured in a default
    argument).
    """
    root = tmp_path / "systemd"
    root.mkdir()
    monkeypatch.setattr(ctn, "RUNTIME_UNIT_DIR", root)
    return root


def _state_config_in(tmp_path: Path) -> Config:
    """A config for `box` whose state root (hence data root) is inside `tmp_path`."""
    config = make_config(BOX)
    config.home_dir = tmp_path / "home"
    config.state_root = tmp_path / "state"
    return config


#: The real closure builder, captured before the autouse fixture below replaces
#: it: the tests that assert on the build itself restore this one.
_REAL_BUILD_GUEST_CLOSURE = ctn._build_guest_closure


@pytest.fixture(autouse=True)
def _stub_guest_closure_build(monkeypatch, tmp_path):
    """Link a usable guest closure instead of running a real ``nix build``.

    ``_create_adhoc`` builds the template's guest closure itself, impurely, into
    the instance's per-container profile. A unit test must never launch that: it
    would evaluate the host's own flake (minutes of work) and write under
    ``/nix/var/nix/profiles``. The profile root is therefore redirected into
    ``tmp_path`` and the build is replaced by one that produces a closure the
    pre-start key check accepts. The tests that assert on the build, and the one
    that asserts the check refuses, install their own builder and still run
    against the redirected profile root.
    """
    monkeypatch.setattr(ctn, "CTN_PROFILE_ROOT", tmp_path / "per-container")

    def _build(_config, _base, profile, *, env=None):
        # The caller passes `container_profile(name)`, so this honours whatever
        # `CTN_PROFILE_ROOT` the test pinned.
        closure = Path(profile) / "system"
        key = closure / ctn.GUEST_AUTHORIZED_KEYS
        key.parent.mkdir(parents=True, exist_ok=True)
        key.write_text(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIstubkey user@host\n",
            encoding="utf-8",
        )
        return closure

    monkeypatch.setattr(ctn, "_build_guest_closure", _build)


def _patch_native(
    monkeypatch, *, running: bool, stub_shared: bool = True, stub_data: bool = True
) -> None:
    """Stub the probes and side effects around a native container named 'box'."""
    monkeypatch.setattr(ctn, "base_name", lambda _config, _name: "box")
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "list_conf_names", lambda: {"box"})
    monkeypatch.setattr(ctn, "is_running", lambda _name: running)
    monkeypatch.setattr(ctn, "read_local_address", lambda _name: "10.201.0.7")
    monkeypatch.setattr(ctn.ca, "ensure_ctn_certs", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn.mounts, "cleanup_container_mounts", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "run_hooks", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "_ensure_dependencies", lambda *_args, **_kwargs: None)
    if stub_shared:
        # These tests inherit `make_config`'s `/home/user` home, so the real
        # creation would write outside the repository; the tests below that
        # assert on it run with a `tmp_path` home and `stub_shared=False`.
        monkeypatch.setattr(ctn, "ensure_shared_dir", lambda *_args, **_kwargs: None)
    if stub_data:
        # Same reasoning for the persistent data directory, which lives under
        # the state root for real: the tests that assert on it pass
        # `stub_data=False` and their own `tmp_path`.
        monkeypatch.setattr(ctn, "ensure_data_dir", lambda *_args, **_kwargs: None)
    # `action_start` clears a stale `failed` state before starting. Stub it here
    # so no test reaches a real `systemctl`; the tests that assert on it replace
    # this with a recorder.
    monkeypatch.setattr(
        ctn, "run_root_capture", lambda cmd, **_kwargs: subprocess.CompletedProcess(cmd, 0)
    )


# --- the gate: a plain user is refused, and nothing is launched -----------


@pytest.mark.parametrize("handler", GATED_HANDLERS.values(), ids=GATED_HANDLERS.keys())
def test_gated_handler_refuses_a_plain_user(monkeypatch, handler):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setattr(sys, "argv", ["tartarus", "start", "box"])
    _forbid_children(monkeypatch)

    with pytest.raises(TartarusError) as exc:
        handler(make_config(BOX))

    message = str(exc.value)
    assert "needs root" in message
    # The hint repeats the command the user typed, in its sudoable form.
    assert "sudo tartarus start box" in message


def test_adhoc_gate_names_the_operation(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setattr(sys, "argv", ["tartarus", "spawn", "box"])
    _forbid_children(monkeypatch)

    with pytest.raises(TartarusError) as exc:
        ctn._create_adhoc(make_config(BOX), "box", "box")

    assert str(exc.value).startswith("creating an ad-hoc container needs root")


# --- as root: the absolute binary is invoked, never through sudo ----------


def test_start_runs_the_host_systemctl_directly(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    calls = _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False)

    ctn.action_start(make_config(BOX), "box")

    systemctl = process.host_bin("systemctl")
    assert calls == [([systemctl, "start", "container@box"], {})]
    assert systemctl.startswith("/")
    assert "sudo" not in calls[0][0]


def test_start_clears_the_failed_state_before_starting(monkeypatch):
    """A stale `failed` state must be cleared before `start`, or systemd's start
    rate limiting turns every later start into `start-limit-hit`."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _patch_native(monkeypatch, running=False)

    events: list[list[str]] = []

    def _capture(cmd: list[str], **_kwargs) -> subprocess.CompletedProcess:
        events.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0)

    def _run_root(cmd: list[str], **_kwargs) -> None:
        events.append(list(cmd))

    monkeypatch.setattr(ctn, "run_root_capture", _capture)
    monkeypatch.setattr(ctn, "run_root", _run_root)

    ctn.action_start(make_config(BOX), "box")

    systemctl = process.host_bin("systemctl")
    assert events == [
        [systemctl, "reset-failed", "container@box.service"],
        [systemctl, "start", "container@box"],
    ]
    assert events[0][0].startswith("/")
    assert "sudo" not in events[0]


def test_start_survives_a_failing_reset_failed(monkeypatch, capsys):
    """A fresh container has no failed state, so `reset-failed` exits non-zero
    there; that must not abort the start."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    calls = _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False)
    monkeypatch.setattr(
        ctn, "run_root_capture", lambda cmd, **_kwargs: subprocess.CompletedProcess(cmd, 1)
    )

    ctn.action_start(make_config(BOX), "box")

    assert calls == [([process.host_bin("systemctl"), "start", "container@box"], {})]
    captured = capsys.readouterr()
    assert "reset-failed" not in captured.out + captured.err


# --- the `sharedFolder` bind source must exist before the unit starts ------


def _box_config_in(home: Path) -> Config:
    """A config for `box` whose home (hence its `~/shared`) is `home`."""
    config = make_config(BOX)
    config.home_dir = home
    return config


def test_start_creates_the_shared_dir_before_the_unit(monkeypatch, tmp_path):
    """nspawn fails the bind with "No such file or directory" without it."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _patch_native(monkeypatch, running=False, stub_shared=False)
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)

    events: list[tuple] = []
    real_mkdir = Path.mkdir

    def _mkdir(self, *args, **kwargs):
        events.append(("mkdir", str(self), kwargs))
        return real_mkdir(self, *args, **kwargs)

    def _run_root(cmd, **_kwargs) -> None:
        events.append(("start", list(cmd)))

    monkeypatch.setattr(Path, "mkdir", _mkdir)
    monkeypatch.setattr(ctn, "run_root", _run_root)

    ctn.action_start(_box_config_in(tmp_path), "box")

    shared = tmp_path / "shared" / "box"
    assert shared.is_dir()
    # Created first, with the idempotent flags, and only then is the unit
    # started: the bind source exists by the time nspawn reads it. (`parents=True`
    # recurses into `shared/` through this same patched method, so the recorded
    # events are located rather than read by index.)
    created_at = next(
        index for index, event in enumerate(events)
        if event[0] == "mkdir" and event[1] == str(shared)
    )
    started_at = next(index for index, event in enumerate(events) if event[0] == "start")
    assert events[created_at][2] == {"parents": True, "exist_ok": True}
    assert created_at < started_at
    assert events[started_at][1] == [
        process.host_bin("systemctl"),
        "start",
        "container@box",
    ]


def test_start_hands_the_shared_dir_to_the_invoking_user_under_sudo(monkeypatch, tmp_path):
    """nspawn runs as root; the guest writes into that bind, so root must not
    keep the directory."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(privilege, "is_sudoed", lambda: True)
    _patch_native(monkeypatch, running=False, stub_shared=False)
    _record_root(monkeypatch)

    chowned: list[Path] = []
    monkeypatch.setattr(ctn.privilege, "chown_invoking", chowned.append)

    ctn.action_start(_box_config_in(tmp_path), "box")

    assert chowned == [tmp_path / "shared" / "box"]


def test_start_does_not_chown_the_shared_dir_when_unprivileged(monkeypatch, tmp_path):
    """An unprivileged run only ever creates its own directory."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(privilege, "is_sudoed", lambda: False)
    _patch_native(monkeypatch, running=False, stub_shared=False)
    _record_root(monkeypatch)

    chowns: list[tuple] = []
    monkeypatch.setattr(os, "chown", lambda *args, **kwargs: chowns.append((args, kwargs)))

    ctn.action_start(_box_config_in(tmp_path), "box")

    assert (tmp_path / "shared" / "box").is_dir()
    assert chowns == []


def test_start_fails_when_the_shared_dir_cannot_be_created(monkeypatch, tmp_path):
    """A start that is guaranteed to fail is refused, naming the path."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    calls = _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False, stub_shared=False)
    (tmp_path / "shared").write_text("not a directory\n", encoding="utf-8")

    with pytest.raises(TartarusError) as exc:
        ctn.action_start(_box_config_in(tmp_path), "box")

    assert str(tmp_path / "shared" / "box") in str(exc.value)
    assert calls == []


def test_stop_runs_the_host_systemctl_with_debug_forwarded(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    calls = _record_root(monkeypatch)
    _patch_native(monkeypatch, running=True)

    ctn.action_stop(make_config(BOX), "box", False, debug=True)

    assert calls == [
        ([process.host_bin("systemctl"), "stop", "container@box"], {"debug": True})
    ]
    assert calls[0][0][0].startswith("/")
    assert "sudo" not in calls[0][0]


# --- the persistent data directory ----------------------------------------
#
# `<dataRoot>/<name>` is mounted in the guest at `/var/lib/tartarus/persist`,
# survives stop/start, and is wiped only by `destroy`. A declarative container
# gets the bind from `nix/host/containers.nix`; an ad-hoc one has no Nix
# declaration, so the CLI writes a unit drop-in that feeds nspawn through
# `EXTRA_NSPAWN_FLAGS`.


def test_persist_dropin_lives_under_run_not_etc():
    """`/etc/systemd/system` is read-only on NixOS; `/run` is the writable tree.

    Only a legacy drop-in is looked for there any more (a spawned instance's
    binds now come from its own registration), but a leftover must still be
    found where an older tartarus wrote it.
    """
    assert ctn.RUNTIME_UNIT_DIR == Path("/run/systemd/system")
    assert ctn.persist_unit_path("box-2") == Path(
        "/run/systemd/system/container@box-2.service.d/10-persist.conf"
    )


def test_the_spawn_registration_declares_the_persist_bind(monkeypatch, tmp_path):
    """The registration carries the persist bind: `nixos-container` has no flag.

    The instance inherits its template's ``EXTRA_NSPAWN_FLAGS`` and the CLI
    appends the persistent-data bind to it; the unit's start script expands the
    variable on the nspawn command line, which is the only way an ad-hoc
    container gets a bind at all.
    """
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _stub_systemd_units(monkeypatch, tmp_path)
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(ctn, "alloc_id", lambda: 150)
    monkeypatch.setattr(ctn.flake, "flake_ref", lambda _config: "/home/user/.config/nixcfg")
    monkeypatch.setattr(ctn.registry, "save", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn.ca, "ensure_ctn_certs", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "_start_adhoc_instance", lambda _name: None)
    config = _state_config_in(tmp_path)
    # One ordered event log: the reload (it clears a legacy drop-in), and then
    # nothing that creates a container -- the registration is this CLI's own.
    events: list[tuple[str, list[str]]] = []

    def _run_root(cmd: list[str], **_kwargs) -> None:
        kind = "reload" if cmd[1:2] == ["daemon-reload"] else "other"
        events.append((kind, list(cmd)))

    monkeypatch.setattr(ctn, "run_root", _run_root)

    ctn._create_adhoc(config, "box-2", "box")

    registration = (conf_dir / "box-2.conf").read_text(encoding="utf-8")
    assert "EXTRA_NSPAWN_FLAGS" in registration
    assert (
        f"--bind={config.state_root / 'instances' / 'box-2'}:{ctn.PERSIST_MOUNT}"
        in registration
    )
    assert [kind for kind, _payload in events] == ["reload"]
    reload_argv = events[0][1]
    assert reload_argv[0] == process.host_bin("systemctl")
    assert reload_argv[0].startswith("/")
    assert reload_argv[1] == "daemon-reload"
    assert "sudo" not in reload_argv
    # `nixos-container create` is gone: it evaluates the flake purely, which
    # yields a guest whose `authorized_keys.d` is empty.
    assert not any("nixos-container" in arg for _kind, argv in events for arg in argv)
    assert "--auto-start" not in registration


def test_first_start_creates_the_data_dir_with_0755_and_gives_it_to_the_user(
    monkeypatch, tmp_path
):
    """The guest writes into it; a root-owned 0700 directory (umask) breaks it."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _patch_native(monkeypatch, running=False, stub_data=False)
    _record_root(monkeypatch)
    chowned: list[Path] = []
    monkeypatch.setattr(ctn.privilege, "chown_invoking", chowned.append)
    config = _state_config_in(tmp_path)
    data = ctn.data_dir(config, "box")

    previous_umask = os.umask(0o077)
    try:
        ctn.action_start(config, "box")
    finally:
        os.umask(previous_umask)

    assert data.is_dir()
    assert stat.S_IMODE(data.stat().st_mode) == 0o755
    # Handed to the invoking user (a no-op unprivileged; asserted via the stub).
    assert data in chowned


def test_an_existing_data_dir_keeps_its_own_mode(monkeypatch, tmp_path):
    """Only a directory the CLI created is forced to 0755."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _patch_native(monkeypatch, running=False, stub_data=False)
    _record_root(monkeypatch)
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    config = _state_config_in(tmp_path)
    data = ctn.data_dir(config, "box")
    data.mkdir(parents=True)
    data.chmod(0o700)

    ctn.action_start(config, "box")

    assert stat.S_IMODE(data.stat().st_mode) == 0o700


def test_destroy_removes_the_adhoc_dropin(monkeypatch, tmp_path):
    """A stale drop-in would point a later instance of the same name at a
    deleted bind source."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    units = _stub_systemd_units(monkeypatch, tmp_path)
    _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    ctn_root = _stub_ctn_state_root(monkeypatch, tmp_path)
    # The runtime instance must exist on the host: `destroy` refuses an
    # undeclared name with no nspawn state directory.
    (ctn_root / "box-2").mkdir()
    config = _destroy_config(tmp_path, BOX)
    dropin = units / "container@box-2.service.d" / "10-persist.conf"
    dropin.parent.mkdir(parents=True)
    dropin.write_text("[Service]\n", encoding="utf-8")

    ctn.action_destroy(config, "box-2")

    assert not dropin.exists()


def test_destroy_tolerates_an_absent_runtime_dropin(monkeypatch, tmp_path):
    """A reboot clears `/run`, so a missing drop-in must not fail `destroy`."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    units = _stub_systemd_units(monkeypatch, tmp_path)
    _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    ctn_root = _stub_ctn_state_root(monkeypatch, tmp_path)
    (ctn_root / "box-2").mkdir()
    config = _destroy_config(tmp_path, BOX)
    # No drop-in was ever written (or the tmpfs was cleared by a reboot).
    assert not (units / "container@box-2.service.d").exists()

    ctn.action_destroy(config, "box-2")

    assert not (units / "container@box-2.service.d").exists()


@pytest.mark.parametrize("escape", ["/", "data-root"])
def test_destroy_refuses_a_data_dir_that_is_not_a_strict_child(
    monkeypatch, tmp_path, escape
):
    """A tampered data_dir must never turn `destroy` into a root delete."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    calls = _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False)
    # Declarative: the branch that reaches the data wipe without a
    # `nixos-container destroy` in between.
    _declare_conf(monkeypatch, tmp_path, "box")
    _stub_ctn_state_root(monkeypatch, tmp_path)
    config = _destroy_config(tmp_path, BOX)
    target = Path("/") if escape == "/" else ctn.data_root(config)
    if escape != "/":
        # A no-op for an absent path would hide the containment check.
        target.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(ctn, "data_dir", lambda _config, _name: target)
    deleted: list[Path] = []
    monkeypatch.setattr(
        ctn, "safe_rmtree", lambda path, **_kwargs: deleted.append(path) or True
    )

    with pytest.raises(TartarusError) as exc:
        ctn.action_destroy(config, "box", True)

    assert "refusing to delete" in str(exc.value)
    # Only the nspawn state directory was removed; the escape target never was.
    assert target not in deleted
    assert calls == []


# --- destroy: declarative vs ad-hoc ---------------------------------------


def _destroy_config(tmp_path: Path, *guests: Guest) -> Config:
    """A config for a destroy test: its state (and data) root is ``tmp_path``."""
    config = make_config(*guests)
    config.state_root = tmp_path / "state"
    config.state_root.mkdir(exist_ok=True)
    return config


def _stub_ctn_state_root(monkeypatch, tmp_path: Path) -> Path:
    """Point the nspawn state root at ``tmp_path`` and return it."""
    root = tmp_path / "nixos-containers"
    root.mkdir()
    monkeypatch.setattr(ctn, "CTN_STATE_ROOT", root)
    return root


def _stub_ctn_conf_dir(monkeypatch, tmp_path: Path) -> Path:
    """Point the registration dir at ``tmp_path`` and return it.

    `destroy` decides, as root, whether a name is declarative by reading
    ``<conf dir>/<name>.conf`` (its writability and what it resolves to). The
    tests must never read the host's own `/etc/nixos-containers`, or a container
    declared on the test host would silently change the branch under test.
    """
    conf_dir = tmp_path / "nixos-containers-conf"
    conf_dir.mkdir()
    monkeypatch.setattr(ctn, "CTN_CONF_DIR", conf_dir)
    return conf_dir


def _declare_conf(monkeypatch, tmp_path: Path, name: str) -> Path:
    """Make ``name`` declarative: a conf that only resolves into the store.

    A declarative container's `/etc/nixos-containers/<name>.conf` is generated
    into the current generation (`/etc/static` -> `/nix/store`), so it is a
    symlink into the store, never a writable file. The target need not exist:
    the *resolution* is what the CLI distinguishes, and `os.access(W_OK)` on the
    resulting dangling link is False as well.
    """
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    conf = conf_dir / f"{name}.conf"
    conf.symlink_to(
        f"/nix/store/{'0' * 32}-nixos/etc/nixos-containers/{name}.conf"
    )
    return conf


def _write_adhoc_conf(monkeypatch, tmp_path: Path, name: str) -> Path:
    """Make ``name`` ad-hoc: `nixos-container create` writes a *writable* conf."""
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    conf = conf_dir / f"{name}.conf"
    conf.write_text("", encoding="utf-8")
    return conf


def test_destroy_of_a_declarative_container_keeps_the_declaration(monkeypatch, tmp_path, capsys):
    """Only the nspawn state goes: never `nixos-container destroy`, never the conf."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch)
    _patch_native(monkeypatch, running=True)
    conf = _declare_conf(monkeypatch, tmp_path, "box")
    assert not os.access(conf, os.W_OK)
    root = _stub_ctn_state_root(monkeypatch, tmp_path)
    state = root / "box"
    (state / "rootfs").mkdir(parents=True)
    data = tmp_path / "state" / "instances" / "box"
    data.mkdir(parents=True)

    events: list[list[str]] = []

    def _record(cmd: list[str], **_kwargs) -> subprocess.CompletedProcess:
        events.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(ctn, "run_root", lambda cmd, **_kwargs: events.append(list(cmd)))
    monkeypatch.setattr(ctn, "run_root_capture", _record)

    ctn.action_destroy(_destroy_config(tmp_path, BOX), "box")

    systemctl = process.host_bin("systemctl")
    assert events == [
        [systemctl, "stop", "container@box.service"],
        [systemctl, "reset-failed", "container@box.service"],
    ]
    assert all(argv[0].startswith("/") for argv in events)
    assert not any("nixos-container" in arg for argv in events for arg in argv)
    assert not state.exists()
    assert not data.exists()
    assert "remains declared" in capsys.readouterr().out


def test_destroy_of_an_adhoc_container_uses_nixos_container(monkeypatch, tmp_path):
    """A spawned instance has no generated registration: the binary owns the teardown."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _stub_systemd_units(monkeypatch, tmp_path)
    calls = _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    ctn_root = _stub_ctn_state_root(monkeypatch, tmp_path)
    (ctn_root / "box-2").mkdir()
    data = tmp_path / "state" / "instances" / "box-2"
    data.mkdir(parents=True)

    ctn.action_destroy(_destroy_config(tmp_path, BOX), "box-2")

    assert calls == [([NIXOS_CONTAINER, "destroy", "box-2"], {"debug": False})]
    assert NIXOS_CONTAINER.startswith("/")
    assert not data.exists()


def test_destroy_of_an_adhoc_guest_with_a_writable_conf(monkeypatch, tmp_path, capsys):
    """`nixos-container create` writes a conf for an ad-hoc container too.

    Its mere existence must not route `destroy` to the declarative branch: the
    whole teardown (`nixos-container destroy`, the persist drop-in, the registry
    entry) must still run, and the "remains declared" message must not print.
    """
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    calls = _record_root(monkeypatch)
    units = _stub_systemd_units(monkeypatch, tmp_path)
    _patch_native(monkeypatch, running=False)
    conf = _write_adhoc_conf(monkeypatch, tmp_path, "box-2")
    assert os.access(conf, os.W_OK)
    # What `list_conf_names()` really returns on the host: it globs *every*
    # conf, so the ad-hoc one is in there too and cannot select the branch.
    monkeypatch.setattr(ctn, "list_conf_names", lambda: {"box", "box-2"})
    ctn_root = _stub_ctn_state_root(monkeypatch, tmp_path)
    (ctn_root / "box-2").mkdir()
    config = _destroy_config(tmp_path, BOX)
    ctn.registry.save(
        config,
        ctn.registry.RegistryEntry(name="box-2", template="box", kind="container"),
    )
    dropin = units / "container@box-2.service.d" / "10-persist.conf"
    dropin.parent.mkdir(parents=True)
    dropin.write_text("[Service]\n", encoding="utf-8")

    ctn.action_destroy(config, "box-2")

    assert calls == [([NIXOS_CONTAINER, "destroy", "box-2"], {"debug": False})]
    assert not dropin.exists()
    assert ctn.registry.load(config) == {}
    assert "remains declared" not in capsys.readouterr().out


def test_a_writable_conf_is_adhoc_even_as_root(monkeypatch, tmp_path):
    """As root `access(W_OK)` reports almost anything writable, so a plain file wins."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _stub_systemd_units(monkeypatch, tmp_path)
    calls = _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False)
    _write_adhoc_conf(monkeypatch, tmp_path, "box-2")
    # `list_conf_names()` lists the ad-hoc conf as well; only its writability
    # and its resolution may decide.
    monkeypatch.setattr(ctn, "list_conf_names", lambda: {"box", "box-2"})
    ctn_root = _stub_ctn_state_root(monkeypatch, tmp_path)
    (ctn_root / "box-2").mkdir()
    # The root caller's view, forced: a store conf must still not look ad-hoc.
    monkeypatch.setattr(ctn.os, "access", lambda *_args: True)

    ctn.action_destroy(_destroy_config(tmp_path, BOX), "box-2")

    assert calls == [([NIXOS_CONTAINER, "destroy", "box-2"], {"debug": False})]


def test_a_store_resolving_conf_is_declarative_when_access_says_writable(
    monkeypatch, tmp_path, capsys
):
    """The resolution, not `access(W_OK)`, settles the branch for root."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _patch_native(monkeypatch, running=True)
    _declare_conf(monkeypatch, tmp_path, "box")
    root = _stub_ctn_state_root(monkeypatch, tmp_path)
    (root / "box").mkdir()
    data = tmp_path / "state" / "instances" / "box"
    data.mkdir(parents=True)
    events: list[list[str]] = []
    monkeypatch.setattr(ctn, "run_root", lambda cmd, **_kwargs: events.append(list(cmd)))
    monkeypatch.setattr(
        ctn,
        "run_root_capture",
        lambda cmd, **_kwargs: events.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0),
    )
    # A root caller's `access(W_OK)` sees the store entry as writable.
    monkeypatch.setattr(ctn.os, "access", lambda *_args: True)

    ctn.action_destroy(_destroy_config(tmp_path, BOX), "box")

    assert not any("nixos-container" in arg for argv in events for arg in argv)
    assert "remains declared" in capsys.readouterr().out


def test_destroy_of_an_orphaned_instance_uses_its_recorded_template(monkeypatch, tmp_path):
    """A spawned guest whose template was disabled is still destroyable."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _stub_systemd_units(monkeypatch, tmp_path)
    config = _destroy_config(tmp_path)  # its template is no longer enabled
    ctn.registry.save(
        config,
        ctn.registry.RegistryEntry(name="box-2", template="box", kind="container"),
    )
    calls = _record_root(monkeypatch)
    monkeypatch.setattr(ctn, "is_running", lambda _name: False)
    monkeypatch.setattr(ctn, "run_hooks", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn.mounts, "cleanup_container_mounts", lambda *_a, **_k: None)
    monkeypatch.setattr(
        ctn, "container_state_dir", lambda name: tmp_path / "nixos-containers" / name
    )
    # The runtime instance of the orphan must exist on the host, since the
    # ad-hoc branch only proceeds for a name with an nspawn state directory.
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    ctn_root = _stub_ctn_state_root(monkeypatch, tmp_path)
    (ctn_root / "box-2").mkdir()
    # The registry record, not the flake, resolves the template for an orphan.
    for name in ("base_name", "require_template"):
        monkeypatch.setattr(ctn, name, lambda *_a, **_k: pytest.fail("flake consulted"))

    ctn.action_destroy(config, "box-2")

    assert calls == [([NIXOS_CONTAINER, "destroy", "box-2"], {"debug": False})]
    assert ctn.registry.load(config) == {}


def test_destroy_of_a_nested_container_names_the_host_vm(monkeypatch):
    """Its unit lives inside the container-host VM, so deleting it here would desync it."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(ctn, "base_name", lambda _config, _name: "inner")
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    _forbid_children(monkeypatch)

    with pytest.raises(TartarusError) as exc:
        ctn.action_destroy(make_config(CH, INNER), "inner")

    message = str(exc.value)
    assert "container-host VM 'ch'" in message
    assert "tartarus destroy ch" in message


def test_destroy_refuses_a_state_path_that_escapes_the_container_root(monkeypatch, tmp_path):
    """A symlinked state dir must never redirect the deletion outside the root."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    calls = _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False)
    root = _stub_ctn_state_root(monkeypatch, tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("keep", encoding="utf-8")
    (root / "box").symlink_to(outside)

    with pytest.raises(TartarusError) as exc:
        ctn.action_destroy(_destroy_config(tmp_path, BOX), "box", True)

    assert str(root / "box") in str(exc.value)
    assert (outside / "keep").exists()
    assert calls == []


# --- CLI surface: `destroy`, and `--purge` replaced by `--destroy` ---------


def test_destroy_command_parses():
    parser = cli.build_parser(make_config(BOX))
    args = parser.parse_args(["destroy", "box", "--force"])
    assert args.command == "destroy"
    assert (args.name, args.force, args.debug) == ("box", True, False)


@pytest.mark.parametrize("argv", [["stop", "box", "--destroy"], ["destroy", "box", "--force"]])
def test_dispatch_routes_both_spellings_to_action_destroy(monkeypatch, argv):
    """`destroy <guest>` and `stop --destroy` reach one handler, never the stop body."""
    seen: list[tuple] = []
    monkeypatch.setattr(
        ctn, "action_destroy", lambda _config, name, force, debug: seen.append((name, force, debug))
    )
    monkeypatch.setattr(ctn, "action_stop", lambda *_a, **_k: pytest.fail("stop body reached"))

    config = make_config(BOX)
    ctn.dispatch(config, cli.build_parser(config).parse_args(argv))

    assert seen == [("box", argv[-1] == "--force", False)]


def test_stop_parses_destroy_and_hides_the_legacy_purge():
    parser = cli.build_parser(make_config(BOX))
    args = parser.parse_args(["stop", "box", "--destroy"])
    assert args.destroy is True
    assert args.purge is False


def test_restart_drives_stop_then_start(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _patch_native(monkeypatch, running=True)
    state = {"running": True}
    monkeypatch.setattr(ctn, "is_running", lambda _name: state["running"])
    calls: list[list[str]] = []

    def _run_root(cmd: list[str], **_kwargs) -> None:
        calls.append(list(cmd))
        # `stop` takes the unit down, so the composed `start` sees it stopped.
        state["running"] = cmd[1] == "start"

    monkeypatch.setattr(ctn, "run_root", _run_root)

    ctn.action_restart(make_config(BOX), "box")

    systemctl = process.host_bin("systemctl")
    assert calls == [
        [systemctl, "stop", "container@box"],
        [systemctl, "start", "container@box"],
    ]


def test_spawn_builds_the_guest_closure_impurely_from_the_instance_attribute(
    monkeypatch, tmp_path
):
    """The spawn builds, `--impure`, `ctn-<template>` into the instance profile.

    `nixos-container create --flake` cannot do this: it evaluates the flake
    *purely*, so the guest bakes no SSH key and the build now fails on the
    guest's own assertion. The CLI therefore builds the closure itself, with
    `--impure`, into the path the unit's start script executes
    (`<profile>/system`), addressing the toplevel explicitly the way `create` did.
    """
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_systemd_units(monkeypatch, tmp_path)
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    (conf_dir / "dev.conf").write_text(TEMPLATE_CONF, encoding="utf-8")
    calls = _record_root(monkeypatch)
    monkeypatch.setattr(ctn, "base_name", lambda _config, _name: "dev")
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "list_conf_names", lambda: set())
    monkeypatch.setattr(ctn, "next_instance_name", lambda _template: "box-2")
    monkeypatch.setattr(ctn, "alloc_id", lambda: 150)
    monkeypatch.setattr(ctn, "run_hooks", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn.flake, "flake_ref", lambda _config: "/home/user/.config/nixcfg")
    monkeypatch.setattr(ctn.ca, "ensure_ctn_certs", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "_start_adhoc_instance", lambda _name: None)
    config = make_config(BOX)
    config.home_dir = tmp_path / "home"
    config.state_root = tmp_path / "state"
    # A stale `system` entry left by an older attempt: `nix build --out-link`
    # refuses a target it cannot replace, so the CLI must clear it first.
    profile = ctn.CTN_PROFILE_ROOT / "box-2"
    profile.mkdir(parents=True)
    (profile / "system").write_text("stale\n", encoding="utf-8")
    monkeypatch.setattr(ctn, "_build_guest_closure", _REAL_BUILD_GUEST_CLOSURE)
    builds: list[tuple[list[str], dict]] = []

    def _run(cmd: list, **kwargs) -> subprocess.CompletedProcess:
        builds.append((list(cmd), kwargs))
        out_link = Path(cmd[cmd.index("--out-link") + 1])
        assert not out_link.exists(), "the stale profile entry must be replaced"
        key = out_link / ctn.GUEST_AUTHORIZED_KEYS
        key.parent.mkdir(parents=True, exist_ok=True)
        key.write_text("ssh-ed25519 AAAAbuilt user@host\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(ctn.nix_eval.subprocess, "run", _run)

    ctn.action_spawn(config, "dev", None)

    argv, kwargs = builds[0]
    assert argv[:2] == ["nix", "--extra-experimental-features"]
    assert argv[2] == "nix-command flakes"
    assert argv[3] == "build"
    # The toplevel, addressed explicitly (`nix build .#nixosConfigurations.<n>`
    # trips over the module system's `type` attribute on recent Nix).
    assert argv[4] == (
        "/home/user/.config/nixcfg"
        "#nixosConfigurations.ctn-dev.config.system.build.toplevel"
    )
    assert "--impure" in argv
    assert argv[argv.index("--out-link") + 1] == str(profile / "system")
    # The guest's own id and name reach the evaluation, or it would configure
    # the template's address instead of the one its registration assigns.
    env = kwargs["env"]
    assert env["CONTAINER_ID_OVERRIDE"] == "150"
    assert env["CONTAINER_INSTANCE_SUFFIX"] == "2"
    assert env["HOME"] == str(config.home_dir)
    # `nixos-container create` is gone entirely: the only root command is the
    # unit-tree reload.
    assert calls == [([process.host_bin("systemctl"), "daemon-reload"], {})]
    assert (profile / "system" / ctn.GUEST_AUTHORIZED_KEYS).is_file()


def test_spawn_refuses_a_closure_without_an_authorized_key(monkeypatch, tmp_path, capsys):
    """A guest nobody can log into must never be started, and leaves no record.

    This is the regression that made every spawned container refuse logins: a
    pure evaluation bakes no `authorized_keys.d/user`, so the guest boots,
    answers sshd and rejects every key. The check runs on the built closure and
    rolls the run back.
    """
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_systemd_units(monkeypatch, tmp_path)
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    (conf_dir / "dev.conf").write_text(TEMPLATE_CONF, encoding="utf-8")
    calls: list[list[str]] = []

    def _run_root(cmd: list[str], **_kwargs) -> None:
        calls.append(list(cmd))

    def _capture(cmd: list[str], **_kwargs) -> subprocess.CompletedProcess:
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(ctn, "run_root", _run_root)
    monkeypatch.setattr(ctn, "run_root_capture", _capture)
    monkeypatch.setattr(ctn, "base_name", lambda _config, _name: "dev")
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "list_conf_names", lambda: set())
    monkeypatch.setattr(ctn, "next_instance_name", lambda _template: "box-2")
    monkeypatch.setattr(ctn, "alloc_id", lambda: 150)
    monkeypatch.setattr(ctn, "run_hooks", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn.ca, "ensure_ctn_certs", lambda *_args, **_kwargs: None)
    config = make_config(BOX)
    config.home_dir = tmp_path / "home"
    config.state_root = tmp_path / "state"
    started: list[str] = []
    monkeypatch.setattr(ctn, "_start_adhoc_instance", started.append)

    def _build(_config, _base, profile, *, env=None):
        # Exactly what a pure build produces: a closure and no key file.
        closure = Path(profile) / "system"
        (closure / "etc/ssh").mkdir(parents=True, exist_ok=True)
        return closure

    monkeypatch.setattr(ctn, "_build_guest_closure", _build)

    with pytest.raises(TartarusError) as exc:
        ctn.action_spawn(config, "dev", None)

    message = str(exc.value)
    closure = ctn.CTN_PROFILE_ROOT / "box-2" / "system"
    assert str(closure) in message
    assert "authorized_keys.d/user" in message
    assert "--impure" in message
    # Nothing was started, and every record this run wrote is gone; the data
    # directory is kept (only `destroy` wipes a guest's data).
    assert started == []
    assert ctn.registry.load(config) == {}
    assert not (conf_dir / "box-2.conf").exists()
    assert not (ctn.CTN_PROFILE_ROOT / "box-2").exists()
    assert not (config.home_dir / ".ssh" / "config.d" / "runtime" / "box-2").exists()
    assert ctn.data_dir(config, "box-2").is_dir()
    # The unit was stopped and its rate-limiting state cleared before the
    # records went, exactly like a failed start.
    verbs = [
        argv[1]
        for argv in calls
        if len(argv) > 1 and argv[-1] == "container@box-2.service"
    ]
    assert verbs == ["stop", "reset-failed"]


def test_the_derived_conf_keeps_the_template_network_and_adds_its_own_address(
    monkeypatch, tmp_path
):
    """The whole instance registration comes from the template, plus its address.

    No `create`-written conf exists any more, so every variable the unit reads is
    the template's -- `HOST_ADDRESS`, `PRIVATE_USERS` and the whole
    `EXTRA_NSPAWN_FLAGS` bind list included -- retargeted to the instance, and
    `LOCAL_ADDRESS` is the instance's own.
    """
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_systemd_units(monkeypatch, tmp_path)
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    (conf_dir / "dev.conf").write_text(
        TEMPLATE_CONF.replace("HOST_BRIDGE=trs1\n", "HOST_ADDRESS=10.201.0.9\nHOST_BRIDGE=trs1\n"),
        encoding="utf-8",
    )
    _record_root(monkeypatch)
    monkeypatch.setattr(ctn, "alloc_id", lambda: 150)
    monkeypatch.setattr(ctn.flake, "flake_ref", lambda _config: "/home/user/.config/nixcfg")
    monkeypatch.setattr(ctn.registry, "save", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn.ca, "ensure_ctn_certs", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "_start_adhoc_instance", lambda _name: None)
    config = _state_config_in(tmp_path)

    ctn._create_adhoc(config, "box-2", "dev")

    registration = (conf_dir / "box-2.conf").read_text(encoding="utf-8")
    # The template's own values survive, unrewritten.
    assert "HOST_ADDRESS=10.201.0.9" in registration
    assert "PRIVATE_USERS=pick" in registration
    assert 'EXTRA_NSPAWN_FLAGS=" ' in registration
    # The binds name the instance, never the template.
    assert "machines/containers/box-2:/etc/tartarus/ssh:idmap" in registration
    assert "/home/user/shared/box-2:/home/user/shared:idmap" in registration
    # The address is the instance's own, not the template's and not the host's,
    # and it carries the container subnet's prefix so `container-init`'s
    # `ip addr add` does not add a second `/32` next to the guest's `/24`.
    assert "LOCAL_ADDRESS=10.201.0.150/24" in registration
    # `SYSTEM_PATH` would boot the template's closure; it is never carried.
    assert "SYSTEM_PATH" not in registration


def test_the_recorded_address_is_read_back_without_its_prefix(monkeypatch, tmp_path):
    """`container-init` needs `address/24`; every reader wants the bare address.

    The CLI writes the container subnet's prefix into `LOCAL_ADDRESS` so
    `ip addr add` does not default to a `/32` and duplicate the guest's own
    `/24`. The value is a connection target everywhere it is read, and
    :func:`~tartarus.ctn.used_ids` parses its last octet, so the prefix must
    never leak out of the registration file.
    """
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    (conf_dir / "box-2.conf").write_text(
        "PRIVATE_NETWORK=1\nLOCAL_ADDRESS=10.201.0.150/24\n", encoding="utf-8"
    )

    assert ctn.read_local_address("box-2") == "10.201.0.150"
    assert 150 in ctn.used_ids()


def test_logs_execs_the_journal_at_its_absolute_path(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(ctn, "base_name", lambda _config, _name: "box")
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    seen: list[tuple[str, list[str]]] = []
    monkeypatch.setattr(os, "execvp", lambda program, argv: seen.append((program, list(argv))))

    ctn.action_logs(make_config(BOX), "box")

    program, argv = seen[0]
    journalctl = process.host_bin("journalctl")
    assert program == journalctl
    assert program.startswith("/")
    assert argv == [journalctl, "-u", "container@box", "-f"]
    assert "sudo" not in argv


# --- commands that must stay unprivileged ---------------------------------


def test_status_works_for_a_plain_user(monkeypatch, capsys):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    _patch_native(monkeypatch, running=True)

    ctn.action_status(make_config(BOX), "box")

    assert capsys.readouterr().out.strip() == "box: running (10.201.0.7)"


def test_ctn_no_longer_exposes_the_sudo_runners():
    assert not hasattr(ctn, "run_sudo")
    assert not hasattr(ctn, "run_sudo_quiet")


# --- process.run_root*: the defensive gate and the exit-status contract ---


def test_run_root_refuses_a_plain_user(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    _forbid_children(monkeypatch)

    with pytest.raises(TartarusError) as exc:
        process.run_root(["/usr/bin/systemctl", "start", "container@box"])

    assert "needs root" in str(exc.value)


def test_run_root_capture_refuses_a_plain_user(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    _forbid_children(monkeypatch)

    with pytest.raises(TartarusError):
        process.run_root_capture(["umount", "/tmp/stage"])


def test_run_root_invokes_the_argv_unchanged(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    seen: list[list[str]] = []

    def _run(cmd, **_kwargs):
        seen.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _run)

    process.run_root(["/usr/bin/systemctl", "start", "container@box"])

    assert seen == [["/usr/bin/systemctl", "start", "container@box"]]


def test_run_root_propagates_the_child_exit_status(monkeypatch, capsys):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kwargs: subprocess.CompletedProcess(cmd, 3, "", "unit not found\n"),
    )

    with pytest.raises(SystemExit) as exc:
        process.run_root(["/usr/bin/systemctl", "start", "container@box"])

    assert exc.value.code == 3
    assert "unit not found" in capsys.readouterr().err


# --- hostile input from the command line ----------------------------------

#: Values a caller could pass where a guest name is expected.
HOSTILE_NAMES = ["../../etc", "x;id", "-oProxyCommand=calc", ""]

#: Values a caller (or a tampered config.toml) could pass as `guest.host`.
HOSTILE_HOSTS = ["-oProxyCommand=x", "a b", "", "ch;id"]


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_hostile_guest_name_is_refused_before_any_child(monkeypatch, name):
    """Every name-taking handler validates before it builds an argv or a path."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(ctn, "base_name", lambda _config, candidate: candidate)
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    _forbid_children(monkeypatch)

    handlers = (
        lambda: ctn.action_start(make_config(BOX), name),
        lambda: ctn.action_stop(make_config(BOX), name, False),
        lambda: ctn.action_destroy(make_config(BOX), name, False),
        lambda: ctn.action_restart(make_config(BOX), name),
        lambda: ctn.action_logs(make_config(BOX), name),
        lambda: ctn.action_spawn(make_config(BOX), "box", name),
        lambda: ctn.action_ip(make_config(BOX), name),
    )
    for handler in handlers:
        with pytest.raises(TartarusError) as exc:
            handler()
        assert "guest name" in str(exc.value)


def test_a_valid_guest_name_still_reaches_the_unit(monkeypatch):
    """The validator only refuses hostile names: `box-2` keeps working."""
    assert ctn.validate_guest_name("box-2") == "box-2"
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    calls = _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False)

    ctn.action_start(make_config(BOX), "box")

    assert calls[0][0][-1] == "container@box"


@pytest.mark.parametrize("host", HOSTILE_HOSTS)
def test_hostile_ssh_destination_is_refused(monkeypatch, host):
    """`guest.host` comes from config.toml, so it can never name an ssh option."""
    _forbid_children(monkeypatch)

    with pytest.raises(TartarusError) as exc:
        ctn.nested_state(make_config(CH, INNER), host, "inner")

    assert "ssh destination" in str(exc.value)


def test_a_valid_ssh_destination_is_accepted():
    assert ctn.validate_ssh_destination("ch.trs") == "ch.trs"
    assert ctn.validate_ssh_destination("10.201.0.7") == "10.201.0.7"
    assert ctn.validate_ssh_destination("fd00::1") == "fd00::1"


def test_ssh_destination_is_passed_after_a_double_dash(monkeypatch):
    """Even a destination that survived validation cannot be read as an option."""
    seen: list[list[str]] = []

    def _run(argv, **_kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _run)

    ctn.nested_state(make_config(CH, INNER), "ch", "inner")

    argv = seen[0]
    assert argv[0] == process.host_bin("ssh")
    assert argv[argv.index("--") + 1] == "ch"


def test_is_running_uses_the_absolute_systemctl(monkeypatch):
    seen: list[list[str]] = []

    def _run(cmd, **_kwargs):
        seen.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _run)

    assert ctn.is_running("box") is True
    assert seen[0][0] == process.host_bin("systemctl")
    assert seen[0][0].startswith("/")


def test_poisoned_path_does_not_select_the_root_systemctl(monkeypatch, tmp_path):
    """A fake `systemctl` earlier in PATH must never be what root executes."""
    fake_dir = tmp_path / "bin"
    fake_dir.mkdir()
    fake = fake_dir / "systemctl"
    fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    process.host_bin.cache_clear()

    resolved = process.host_bin("systemctl")
    assert resolved != str(fake)
    assert resolved.startswith("/")

    monkeypatch.setattr(privilege, "is_root", lambda: True)
    calls = _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False)

    ctn.action_start(make_config(BOX), "box")

    argv = calls[0][0]
    assert argv[0].startswith("/")
    assert argv[0] != str(fake)


# --- destroy: the host configuration decides, never the registry ----------
#
# `instances.toml` lives in the user's state root, so a hand-written entry can
# claim any template and any data directory. It must therefore never select the
# branch `destroy` takes (`nixos-container destroy` as root) nor the path that
# branch deletes: only the host's own configuration and filesystem may.


def test_a_forged_registry_entry_cannot_force_the_adhoc_branch(monkeypatch, tmp_path):
    """A declared name stays declarative whatever template the registry claims."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _patch_native(monkeypatch, running=True)
    _declare_conf(monkeypatch, tmp_path, "box")
    root = _stub_ctn_state_root(monkeypatch, tmp_path)
    (root / "box" / "rootfs").mkdir(parents=True)
    data = tmp_path / "state" / "instances" / "box"
    data.mkdir(parents=True)
    config = _destroy_config(tmp_path, BOX)
    # Forged: `box` is declared in the host configuration, and the entry claims
    # a different template to steer root onto the ad-hoc branch.
    ctn.registry.save(
        config,
        ctn.registry.RegistryEntry(name="box", template="evil", kind="container"),
    )
    events: list[list[str]] = []
    monkeypatch.setattr(ctn, "run_root", lambda cmd, **_kwargs: events.append(list(cmd)))
    monkeypatch.setattr(
        ctn,
        "run_root_capture",
        lambda cmd, **_kwargs: events.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0),
    )

    ctn.action_destroy(config, "box")

    systemctl = process.host_bin("systemctl")
    assert events == [
        [systemctl, "stop", "container@box.service"],
        [systemctl, "reset-failed", "container@box.service"],
    ]
    # `nixos-container` is never invoked, so the forged template cannot steer a
    # root destroy at another container.
    assert not any("nixos-container" in arg for argv in events for arg in argv)
    assert not data.exists()


def test_an_undeclared_name_without_a_runtime_instance_is_refused(monkeypatch, tmp_path):
    """No `/var/lib/nixos-containers/<name>` means nothing root may destroy."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(ctn, "list_conf_names", lambda: set())
    # No flake eval: the refusal must come from the filesystem probe, before any
    # template resolution.
    monkeypatch.setattr(ctn, "base_name", lambda _config, name: name)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    _stub_ctn_state_root(monkeypatch, tmp_path)
    _forbid_children(monkeypatch)
    config = _destroy_config(tmp_path, BOX)

    with pytest.raises(TartarusError) as exc:
        ctn.action_destroy(config, "box-2")

    assert "no such instance 'box-2'" in str(exc.value)


def test_destroy_adhoc_refuses_a_declarative_conf_before_nixos_container(
    monkeypatch, tmp_path
):
    """A `.conf` is generated configuration: `nixos-container destroy` must not run."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    conf = _declare_conf(monkeypatch, tmp_path, "box-2")
    calls = _record_root(monkeypatch)
    monkeypatch.setattr(
        ctn, "is_running", lambda _name: pytest.fail("the stop must not run either")
    )

    with pytest.raises(TartarusError) as exc:
        ctn._destroy_adhoc(_destroy_config(tmp_path, BOX), "box-2", "box", False, False)

    message = str(exc.value)
    assert "declarative" in message
    assert str(conf) in message
    assert calls == []


# --- the registration rewrite is written with O_NOFOLLOW ------------------
#
# The registration is a root write into `/etc/nixos-containers`; a symlink
# planted at the path must refuse the write instead of redirecting it onto
# another root-owned file.


def test_instance_registration_refuses_a_symlinked_conf(monkeypatch, tmp_path):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    outside = tmp_path / "outside.conf"
    outside.write_text("keep\n", encoding="utf-8")
    (conf_dir / "box-2.conf").symlink_to(outside)

    with pytest.raises(TartarusError) as exc:
        ctn._write_adhoc_conf("box-2", 'EXTRA_NSPAWN_FLAGS=" --bind=/a:/b"\n')

    # `O_NOFOLLOW` answers ELOOP instead of writing through the symlink.
    assert "registration" in str(exc.value)
    assert outside.read_text(encoding="utf-8") == "keep\n"


def test_instance_registration_replaces_the_created_conf(monkeypatch, tmp_path):
    """A longer registration left by `create` must not survive the rewrite."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    conf = conf_dir / "box-2.conf"
    conf.write_text("PRIVATE_NETWORK=1\n" + "x" * 200 + "\n", encoding="utf-8")

    ctn._write_adhoc_conf("box-2", "PRIVATE_NETWORK=1\nPRIVATE_USERS=pick\n")

    assert conf.read_text(encoding="utf-8") == "PRIVATE_NETWORK=1\nPRIVATE_USERS=pick\n"
    assert stat.S_IMODE(conf.stat().st_mode) == 0o644


# --- a discarded wipe result hid a half-deleted data directory -----------


def test_destroy_fails_when_the_data_dir_cannot_be_fully_wiped(monkeypatch, tmp_path):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch)
    _patch_native(monkeypatch, running=False)
    _declare_conf(monkeypatch, tmp_path, "box")
    root = _stub_ctn_state_root(monkeypatch, tmp_path)
    (root / "box").mkdir()
    monkeypatch.setattr(ctn, "wipe_data_dir", lambda _config, _name: False)
    config = _destroy_config(tmp_path, BOX)

    with pytest.raises(TartarusError) as exc:
        ctn.action_destroy(config, "box")

    message = str(exc.value)
    assert "could not delete all of the data directory" in message
    assert str(tmp_path / "state" / "instances" / "box") in message


def test_destroy_force_warns_when_the_data_dir_may_remain(monkeypatch, tmp_path):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch)
    _patch_native(monkeypatch, running=False)
    _declare_conf(monkeypatch, tmp_path, "box")
    root = _stub_ctn_state_root(monkeypatch, tmp_path)
    (root / "box").mkdir()
    monkeypatch.setattr(ctn, "wipe_data_dir", lambda _config, _name: False)
    warnings: list[str] = []
    monkeypatch.setattr(ctn, "warn", warnings.append)
    config = _destroy_config(tmp_path, BOX)

    ctn.action_destroy(config, "box", True)

    assert any("data may remain" in message for message in warnings)


# --- `ip` on a bridge-addressed container ---------------------------------
#
# A declarative container is declared with `privateNetwork` + `hostBridge` and
# no `--local-address` (`nix/host/containers.nix`), so the address the bridge
# hands it at start time is in no file. `ip` must then read the address actually
# configured in the running container, and say which source it used.

#: The address the bridge assigned in the stubbed `ip` output below.
BRIDGE_ADDRESS = "10.201.0.3"

#: `ip -4 -o addr show dev eth0` rendering for `BRIDGE_ADDRESS`.
IP_ADDR_OUTPUT = (
    f"2: eth0    inet {BRIDGE_ADDRESS}/24 scope global eth0\\       "
    "valid_lft forever preferred_lft forever\n"
)

#: The container unit's main PID, as the stubbed `systemctl show` reports it.
CONTAINER_PID = 4242


def _patch_ip(
    monkeypatch, *, running: bool, recorded: str | None, namespace: str | None = None
) -> list[list[str]]:
    """Stub the probes around `action_ip` for the native container 'box'.

    Returns every argv handed to ``subprocess.run``, so a test can assert both
    that the resolver's order was followed and that no child was launched on a
    path that needs none. ``namespace`` is the stubbed `ip -4 ...` stdout
    (defaults to one address on ``eth0``).
    """
    monkeypatch.setattr(ctn, "base_name", lambda _config, _name: "box")
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "list_conf_names", lambda: {"box"})
    monkeypatch.setattr(ctn, "is_running", lambda _name: running)
    monkeypatch.setattr(ctn, "read_local_address", lambda _name: recorded)
    output = IP_ADDR_OUTPUT if namespace is None else namespace
    calls: list[list[str]] = []

    def _run(cmd, **_kwargs):
        calls.append(list(cmd))
        program = os.path.basename(cmd[0])
        if program == "systemctl":
            return subprocess.CompletedProcess(cmd, 0, f"{CONTAINER_PID}\n", "")
        if program == "nsenter":
            return subprocess.CompletedProcess(cmd, 0, output, "")
        pytest.fail(f"unexpected command: {cmd!r}")

    monkeypatch.setattr(subprocess, "run", _run)
    return calls


def test_ip_reads_the_address_configured_in_the_running_container(monkeypatch, capsys):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch)
    calls = _patch_ip(monkeypatch, running=True, recorded=None)

    ctn.action_ip(make_config(BOX), "box")

    captured = capsys.readouterr()
    # stdout stays the bare address: `tartarus ip <name>` is used in `$(...)`.
    assert captured.out.strip() == BRIDGE_ADDRESS
    assert "network namespace" in captured.err

    # Both probes ran, and every binary is absolute: the caller's PATH can
    # never pick either of them.
    assert len(calls) == 2
    for argv in calls:
        assert argv[0].startswith("/"), argv
    nsenter_argv = calls[1]
    assert nsenter_argv[0].endswith("/nsenter")
    assert nsenter_argv[1:3] == ["-t", str(CONTAINER_PID)]
    command = nsenter_argv[nsenter_argv.index("--") + 1 :]
    assert command[0].startswith("/") and command[0].endswith("/ip")
    assert command[1:] == ["-4", "-o", "addr", "show", "dev", "eth0"]


def test_ip_keeps_the_recorded_address_when_the_registration_has_one(monkeypatch, capsys):
    # Unprivileged on purpose: the recorded address needs no root and no child.
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    calls = _patch_ip(monkeypatch, running=True, recorded="10.201.0.7")

    ctn.action_ip(make_config(BOX), "box")

    captured = capsys.readouterr()
    assert captured.out.strip() == "10.201.0.7"
    assert "registration file" in captured.err
    assert calls == []


def test_ip_asks_for_sudo_when_root_is_needed(monkeypatch):
    # No address recorded, no guest id to derive one from and no root: the
    # running container is unreadable, and neither a guessed bridge address nor
    # a derivation without an id is returned in its place.
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    calls = _patch_ip(monkeypatch, running=True, recorded=None)

    with pytest.raises(TartarusError) as exc:
        ctn.action_ip(make_config(Guest(name="box", kind="container", id=None)), "box")

    message = str(exc.value)
    assert "sudo tartarus ip box" in message
    assert calls == []


def test_ip_reports_not_running_instead_of_a_conf_error(monkeypatch, capsys):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch)
    calls = _patch_ip(monkeypatch, running=False, recorded=None)

    with pytest.raises(SystemExit) as exc:
        ctn.action_ip(make_config(BOX), "box")

    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "is not running" in captured.err
    assert "recorded address" not in captured.err
    assert calls == []


def test_ip_fails_when_the_running_container_reports_no_address(monkeypatch):
    # A guest the host recorded without an id: root's live read is the last
    # source, and when it reports nothing there is no static value to fall back
    # to, so the command fails instead of printing one.
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch)
    _patch_ip(monkeypatch, running=True, recorded=None, namespace="")

    with pytest.raises(TartarusError) as exc:
        ctn.action_ip(make_config(Guest(name="box", kind="container", id=None)), "box")

    message = str(exc.value)
    assert "eth0" in message
    assert BRIDGE_ADDRESS not in message


# --- stale instances: visible, resolvable, reclaimable ---------------------
#
# A `spawn` that died before `nixos-container create` completed leaves a
# registration (and possibly a registry entry) but no state dir, no unit and no
# data. Before staleness was computed, such a name was invisible to `list`,
# refused by `spawn` as "already existing", and rejected by `start` with the
# "enable it in your configuration" message -- which is wrong for an instance
# that was never declared anywhere.


def _spawn_config(tmp_path: Path) -> Config:
    """A config for `box` whose state root (hence registry and data) is `tmp_path`."""
    config = make_config(BOX)
    config.home_dir = tmp_path / "home"
    config.state_root = tmp_path / "state"
    return config


def _stub_staleness(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    """Pin every staleness probe inside ``tmp_path``; nothing exists by default."""
    from tartarus import registry  # the module the helper reads at call time

    state = tmp_path / "nixos-containers"
    units = tmp_path / "systemd"
    units.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(ctn, "RUNTIME_UNIT_DIR", units)
    monkeypatch.setattr(ctn, "CTN_STATE_ROOT", state)
    # A container is startable through its registration *and* its per-container
    # profile, so both probes must stay inside the test as well: the real
    # `/etc/nixos-containers/<name>.conf` and its real profile exist on the host
    # under test and would silently decide the answer.
    monkeypatch.setattr(ctn, "CTN_CONF_DIR", tmp_path / "conf")
    monkeypatch.setattr(ctn, "CTN_PROFILE_ROOT", tmp_path / "profiles")
    monkeypatch.setattr(registry, "SYSTEM_UNIT_DIRS", (units, tmp_path / "etc-units"))
    return state, units


def test_list_shows_a_registry_instance_whose_template_is_not_enabled(
    monkeypatch, tmp_path, capsys
):
    """The registry, not config.toml, decides whether the instance is listed."""
    from tartarus import registry

    config = _destroy_config(tmp_path)  # `dev` is not enabled on this host
    state, _units = _stub_staleness(monkeypatch, tmp_path)
    monkeypatch.setattr(ctn, "list_conf_names", lambda: set())
    monkeypatch.setattr(ctn, "is_running", lambda _name: False)
    registry.save(
        config, registry.RegistryEntry(name="judo", template="dev", kind="container")
    )

    json_entries = {entry["name"]: entry for entry in _collect_json(config)}
    assert json_entries["judo"]["type"] == "orphan"
    assert json_entries["judo"]["status"] == "stale"

    ctn.action_list(config, json_output=False)
    table = capsys.readouterr().out
    assert "judo" in table and "stale" in table

    # A state directory makes the same entry live, not stale, without touching
    # the registry: the answer is derived from the host.
    (state / "judo").mkdir(parents=True)
    live = {entry["name"]: entry for entry in _collect_json(config)}
    assert live["judo"]["status"] != "stale"


def _collect_json(config: Config) -> list[dict]:
    """`collect_instances` output, independent of the table renderer."""
    return ctn.collect_instances(config)


def test_start_of_a_stale_instance_points_at_destroy(monkeypatch, tmp_path):
    """Never the "enable it in your configuration" message: it is an instance."""
    from tartarus import registry

    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _forbid_children(monkeypatch)
    config = _destroy_config(tmp_path)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    _stub_staleness(monkeypatch, tmp_path)
    registry.save(
        config, registry.RegistryEntry(name="judo", template="dev", kind="container")
    )
    # The registry supplies the template, so the flake must not be consulted at
    # all (neither for the name nor for a template check).
    for name in ("base_name", "require_template"):
        monkeypatch.setattr(ctn, name, lambda *_a, **_k: pytest.fail("flake consulted"))

    with pytest.raises(TartarusError) as exc:
        ctn.action_start(config, "judo")

    message = str(exc.value)
    assert "tartarus destroy judo" in message
    assert "stale" in message
    assert "tartarus.guests" not in message
    assert "enable" not in message


def test_spawn_reclaims_a_stale_entry_and_proceeds(monkeypatch, tmp_path, capsys):
    """A leftover name must be reusable, and its data directory must survive."""
    from tartarus import registry

    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    calls = _record_root(monkeypatch)
    _stub_staleness(monkeypatch, tmp_path)
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(ctn, "base_name", lambda _config, _name: "dev")
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "list_conf_names", lambda: {"judo"})
    monkeypatch.setattr(ctn, "alloc_id", lambda: 150)
    monkeypatch.setattr(ctn, "run_hooks", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn.flake, "flake_ref", lambda _config: "/home/user/.config/nixcfg")
    monkeypatch.setattr(ctn.ca, "ensure_ctn_certs", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "_start_adhoc_instance", lambda _name: None)
    config = _spawn_config(tmp_path)
    registry.save(
        config, registry.RegistryEntry(name="judo", template="dev", kind="container")
    )
    data = ctn.data_dir(config, "judo")
    data.mkdir(parents=True)
    (data / "keep").write_text("guests own this\n", encoding="utf-8")

    ctn.action_spawn(config, "dev", "judo")

    assert "reclaiming the name" in capsys.readouterr().err
    # The records were reclaimed, then rewritten by the new spawn.
    record = registry.load(config)["judo"]
    assert (record.template, record.kind, record.autostart) == ("dev", "container", True)
    # The leftover registration was reclaimed and the create wrote a fresh one,
    # which the spawn rewrote into the instance's own (with its persist bind).
    registration = (conf_dir / "judo.conf").read_text(encoding="utf-8")
    assert "EXTRA_NSPAWN_FLAGS" in registration
    assert str(config.state_root / "instances" / "judo") in registration
    # The data directory is never wiped by a spawn.
    assert (data / "keep").read_text(encoding="utf-8") == "guests own this\n"
    # No `nixos-container create` any more: the registration is the CLI's own
    # derivation, and a pure flake build would have baked no SSH key.
    assert not [argv for argv, _kwargs in calls if "create" in argv]


def test_spawn_over_a_live_entry_still_refuses(monkeypatch, tmp_path):
    """A name with runtime state is not stale: keep refusing, and name `destroy`."""
    from tartarus import registry

    monkeypatch.setattr(privilege, "is_root", lambda: True)
    calls = _record_root(monkeypatch)
    state, _units = _stub_staleness(monkeypatch, tmp_path)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(ctn, "base_name", lambda _config, _name: "dev")
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "list_conf_names", lambda: {"judo"})
    monkeypatch.setattr(ctn, "run_hooks", lambda *_args, **_kwargs: None)
    (state / "judo").mkdir(parents=True)
    config = _spawn_config(tmp_path)
    registry.save(
        config, registry.RegistryEntry(name="judo", template="dev", kind="container")
    )

    with pytest.raises(SystemExit) as exc:
        ctn.action_spawn(config, "dev", "judo")

    assert exc.value.code == 1
    assert calls == []
    # The record is untouched, and the refused name never reached `die`'s
    # enabling advice, which cannot work for an instance.
    assert registry.load(config)["judo"].template == "dev"


def test_destroy_removes_a_stale_registry_entry(monkeypatch, tmp_path, capsys):
    """No conf, no profile and no state: `destroy` must still clear the record."""
    from tartarus import registry

    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _forbid_children(monkeypatch)
    config = _destroy_config(tmp_path)
    _stub_staleness(monkeypatch, tmp_path)
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    registry.save(
        config, registry.RegistryEntry(name="judo", template="dev", kind="container")
    )
    data = tmp_path / "state" / "instances" / "judo"
    data.mkdir(parents=True)
    (data / "keep").write_text("x", encoding="utf-8")

    ctn.action_destroy(config, "judo")

    assert registry.load(config) == {}
    assert not (conf_dir / "judo.conf").exists()
    assert not data.exists()
    assert "Destroyed the stale instance 'judo'" in capsys.readouterr().out


def test_a_spawn_that_fails_after_registering_leaves_no_entry(monkeypatch, tmp_path):
    """A failed spawn must not produce the very stale entry this change cleans."""
    from tartarus import registry

    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_staleness(monkeypatch, tmp_path)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(ctn, "base_name", lambda _config, _name: "dev")
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "list_conf_names", lambda: set())
    monkeypatch.setattr(ctn, "next_instance_name", lambda _template: "dev-2")
    monkeypatch.setattr(ctn, "run_hooks", lambda *_args, **_kwargs: None)
    config = _spawn_config(tmp_path)

    def _create(config_: Config, name: str, base: str, mounts: list[str] | None = None) -> None:
        # What the real leaf does before `nixos-container create` can fail.
        registry.save(
            config_,
            registry.RegistryEntry(name=name, template=base, kind="container"),
        )
        raise TartarusError("error: pure evaluation is disabled")

    monkeypatch.setattr(ctn, "_create_adhoc", _create)

    with pytest.raises(TartarusError):
        ctn.action_spawn(config, "dev", None)

    assert registry.load(config) == {}


def test_a_failed_spawn_keeps_an_entry_it_did_not_write(monkeypatch, tmp_path):
    """Rollback only forgets what this invocation recorded."""
    from tartarus import registry

    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_staleness(monkeypatch, tmp_path)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(ctn, "base_name", lambda _config, _name: "dev")
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "list_conf_names", lambda: set())
    monkeypatch.setattr(ctn, "next_instance_name", lambda _template: "dev-2")
    monkeypatch.setattr(ctn, "run_hooks", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        ctn,
        "_create_adhoc",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(TartarusError("boom")),
    )
    config = _spawn_config(tmp_path)
    # An unrelated entry, written before this invocation, must survive.
    registry.save(
        config, registry.RegistryEntry(name="dev-9", template="dev", kind="container")
    )

    with pytest.raises(TartarusError):
        ctn.action_spawn(config, "dev", None)

    assert set(registry.load(config)) == {"dev-9"}


def test_a_failed_spawn_over_a_reclaimed_name_leaves_no_entry(monkeypatch, tmp_path):
    """A reclaimed name is no longer a pre-existing entry, so rollback applies."""
    from tartarus import registry

    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_staleness(monkeypatch, tmp_path)
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(ctn, "base_name", lambda _config, _name: "dev")
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "alloc_id", lambda: 150)
    monkeypatch.setattr(ctn, "run_hooks", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn.flake, "flake_ref", lambda _config: "/home/user/.config/nixcfg")
    config = _spawn_config(tmp_path)
    registry.save(
        config, registry.RegistryEntry(name="judo", template="dev", kind="container")
    )

    def _create(config_: Config, name: str, base: str, mounts: list[str] | None = None) -> None:
        registry.save(
            config_,
            registry.RegistryEntry(name=name, template=base, kind="container"),
        )
        raise TartarusError("error: pure evaluation is disabled")

    monkeypatch.setattr(ctn, "_create_adhoc", _create)

    with pytest.raises(TartarusError):
        ctn.action_spawn(config, "dev", "judo")

    assert registry.load(config) == {}


# --- the instance registration is derived from the template's own ----------
#
# `nixos-container create` writes only the identity/network variables. A
# declaration's `/etc/nixos-containers/<name>.conf` (a store symlink) is the only
# place the rest of what the unit's start script reads lives: `PRIVATE_USERS`
# (which decides the id-mapped nspawn flags) and `EXTRA_NSPAWN_FLAGS` (every bind
# the template declares, including its CA material, its shared folder and its
# persistent data directory). A spawned instance inherits them, with its own name
# in the bind source paths.

#: A template registration shaped like the one `nix/host/containers.nix`
#: generates: a store `SYSTEM_PATH`, private users and the full flag list.
TEMPLATE_CONF = (
    "SYSTEM_PATH=/nix/store/aaa-nixos-system-dev-26.05pre-git\n"
    "\n"
    "PRIVATE_NETWORK=1\n"
    "HOST_BRIDGE=trs1\n"
    "\n"
    "PRIVATE_USERS=pick\n"
    'INTERFACES=""\n'
    'MACVLANS=""\n'
    "\n"
    'EXTRA_NSPAWN_FLAGS=" '
    "--bind-ro=/home/user/.local/share/tartarus/ssh/machines/containers/dev"
    ":/etc/tartarus/ssh:idmap"
    " --bind-ro=/home/user/.local/share/tartarus/x509/machines/containers/dev"
    ":/etc/tartarus/x509:idmap"
    " --bind=/home/user/shared/dev:/home/user/shared:idmap"
    " --bind=/home/user/.local/state/tartarus/instances/dev"
    ':/var/lib/tartarus/persist:idmap"\n'
)


def _template_and_instance(monkeypatch, tmp_path: Path, name: str = "probe150") -> Path:
    """Write a template registration and the conf `create` leaves, returning the dir."""
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    (conf_dir / "dev.conf").write_text(TEMPLATE_CONF, encoding="utf-8")
    (conf_dir / f"{name}.conf").write_text(
        "PRIVATE_NETWORK=1\n"
        "HOST_ADDRESS=10.201.0.1\n"
        "LOCAL_ADDRESS=10.201.0.150\n"
        "HOST_BRIDGE=trs1\n"
        "HOST_PORT=\n",
        encoding="utf-8",
    )
    return conf_dir


def test_derive_adhoc_conf_carries_the_template_variables_over(monkeypatch, tmp_path):
    conf_dir = _template_and_instance(monkeypatch, tmp_path)

    derived = ctn.derive_adhoc_conf(
        "dev",
        "probe150",
        ctn.read_conf_lines(conf_dir / "probe150.conf"),
        ["--bind=/tmp/share:/srv/data"],
        persist_source=Path("/home/user/.local/state/tartarus/instances/probe150"),
    )

    # What `create` wrote is kept verbatim.
    assert "LOCAL_ADDRESS=10.201.0.150" in derived
    assert "HOST_BRIDGE=trs1" in derived
    # What it does not write is inherited.
    assert "PRIVATE_USERS=pick" in derived
    assert "EXTRA_NSPAWN_FLAGS=" in derived
    # The bind sources name the instance, not the template.
    assert "machines/containers/probe150:/etc/tartarus/ssh:idmap" in derived
    assert "machines/containers/probe150:/etc/tartarus/x509:idmap" in derived
    assert "/home/user/shared/probe150:/home/user/shared:idmap" in derived
    # ... and the persist bind keeps its `:idmap` suffix.
    assert (
        "/home/user/.local/state/tartarus/instances/probe150"
        ":/var/lib/tartarus/persist:idmap" in derived
    )
    # The requested mount is appended, inside the quoted value.
    assert "--bind=/tmp/share:/srv/data" in derived
    assert 'EXTRA_NSPAWN_FLAGS=" ' in derived
    # `SYSTEM_PATH` is deliberately not inherited: the per-container profile
    # `create` linked names this instance's own closure.
    assert "SYSTEM_PATH" not in derived
    # A sibling whose name merely starts with the template's is never rewritten.
    assert "/containers/dev:" not in derived


def test_derive_adhoc_conf_warns_once_when_the_template_conf_is_missing(
    monkeypatch, tmp_path, capsys
):
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    (conf_dir / "probe150.conf").write_text("PRIVATE_NETWORK=1\n", encoding="utf-8")

    derived = ctn.derive_adhoc_conf(
        "dev",
        "probe150",
        ctn.read_conf_lines(conf_dir / "probe150.conf"),
        persist_source=Path("/home/user/.local/state/tartarus/instances/probe150"),
    )

    captured = capsys.readouterr()
    assert str(conf_dir / "dev.conf") in captured.err
    # The created values survive, and the persist bind is still declared so the
    # guest cannot end up without its data directory.
    assert "PRIVATE_NETWORK=1" in derived
    assert f":{ctn.PERSIST_MOUNT}" in derived


def test_spawn_applies_its_mounts_to_the_registration_and_the_registry(monkeypatch, tmp_path):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _stub_systemd_units(monkeypatch, tmp_path)
    _record_root(monkeypatch)
    conf_dir = _template_and_instance(monkeypatch, tmp_path, "box-2")
    monkeypatch.setattr(ctn, "alloc_id", lambda: 150)
    monkeypatch.setattr(ctn.flake, "flake_ref", lambda _config: "/home/user/.config/nixcfg")
    monkeypatch.setattr(ctn.ca, "ensure_ctn_certs", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "_start_adhoc_instance", lambda _name: None)
    config = _state_config_in(tmp_path)
    share = tmp_path / "share"
    share.mkdir()

    ctn._create_adhoc(config, "box-2", "dev", [f"{share}:/srv/data:ro"])

    registration = (conf_dir / "box-2.conf").read_text(encoding="utf-8")
    assert f"--bind-ro={share}:/srv/data" in registration
    # The mount is persisted in the registry, so a later `list`/`destroy` knows
    # what the instance was created with.
    assert ctn.registry.load(config)["box-2"].mounts == [f"{share}:/srv/data:ro"]


def test_mount_flags_expand_the_guest_home_and_the_users_home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    share = tmp_path / "docs"
    share.mkdir()
    config = make_config(BOX)

    assert ctn.parse_instance_mount(config, f"{share}:~/data") == f"--bind={share}:/home/user/data"
    assert ctn.parse_instance_mount(config, "~/docs:/srv") == f"--bind={share}:/srv"


@pytest.mark.parametrize(
    "spec",
    [
        "only-one-field",
        "relative/path:/srv",
        f"{Path('/tmp')}:/../etc",
        f"{Path('/tmp')}:relative",
        "/nonexistent-tartarus-mount:/srv",
    ],
)
def test_spawn_refuses_an_invalid_mount_before_provisioning(monkeypatch, tmp_path, spec):
    """A bad `--mount` must fail before a container or a data directory exists."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _forbid_children(monkeypatch)
    config = _spawn_config(tmp_path)

    with pytest.raises(TartarusError) as exc:
        ctn.action_spawn(config, "box", None, [spec])

    assert "invalid mount" in str(exc.value)
    assert not ctn.data_dir(config, "box-2").exists()


# --- the start is verified, never assumed --------------------------------


def test_spawn_rolls_back_when_the_unit_never_becomes_active(monkeypatch, tmp_path):
    """A unit that stays inactive must fail the spawn and leave no record.

    `nixos-container create` used to report "created and started" without
    starting anything (`--auto-start` is written to the conf and read by
    nobody), so the spawn must prove the unit came up and undo its own
    bookkeeping when it did not.
    """
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _stub_systemd_units(monkeypatch, tmp_path)
    conf_dir = _template_and_instance(monkeypatch, tmp_path, "box-2")
    started = _record_root(monkeypatch)
    monkeypatch.setattr(ctn, "alloc_id", lambda: 150)
    monkeypatch.setattr(ctn.flake, "flake_ref", lambda _config: "/home/user/.config/nixcfg")
    monkeypatch.setattr(ctn.ca, "ensure_ctn_certs", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "_journal_tail", lambda _name: "nspawn: bind failed")
    monkeypatch.setattr(ctn, "START_TIMEOUT", 0.0)
    monkeypatch.setattr(ctn, "START_POLL_INTERVAL", 0.0)
    monkeypatch.setattr(ctn, "CTN_STATE_ROOT", tmp_path / "nixos-containers")
    teardown: list[list[str]] = []

    def _capture(cmd: list[str], **_kwargs) -> subprocess.CompletedProcess:
        teardown.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(ctn, "run_root_capture", _capture)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kwargs: subprocess.CompletedProcess(
            cmd, 0, "ActiveState=inactive\nInvocationID=\n", ""
        ),
    )
    config = _state_config_in(tmp_path)
    data = ctn.data_dir(config, "box-2")

    with pytest.raises(TartarusError) as exc:
        ctn._create_adhoc(config, "box-2", "dev")

    message = str(exc.value)
    assert "ActiveState=inactive" in message
    assert "nspawn: bind failed" in message
    # Rolled back: the record is gone, the registration this run wrote is gone,
    # the guest's data directory is kept.
    assert ctn.registry.load(config) == {}
    assert not (conf_dir / "box-2.conf").exists()
    assert data.is_dir()
    # The failed unit was stopped and its rate-limiting state cleared.
    verbs = [argv[1] for argv in teardown]
    assert verbs == ["stop", "reset-failed"]
    assert all(argv[-1] == "container@box-2.service" for argv in teardown)
    # The start was asked for explicitly, through the binary that owns the unit.
    assert any(argv[1:] == ["start", "box-2"] for argv, _kwargs in started)


def test_spawn_succeeds_only_after_the_unit_is_active(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _stub_systemd_units(monkeypatch, tmp_path)
    _record_root(monkeypatch)
    conf_dir = _template_and_instance(monkeypatch, tmp_path, "box-2")
    state = tmp_path / "nixos-containers"
    monkeypatch.setattr(ctn, "alloc_id", lambda: 150)
    monkeypatch.setattr(ctn.flake, "flake_ref", lambda _config: "/home/user/.config/nixcfg")
    monkeypatch.setattr(ctn.ca, "ensure_ctn_certs", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "START_TIMEOUT", 0.0)
    monkeypatch.setattr(ctn, "CTN_STATE_ROOT", state)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kwargs: subprocess.CompletedProcess(
            cmd, 0, "ActiveState=active\nInvocationID=deadbeef\n", ""
        ),
    )
    config = _state_config_in(tmp_path)
    # nspawn creates this before the unit can be up.
    (state / "box-2").mkdir(parents=True)

    ctn._create_adhoc(config, "box-2", "dev")

    assert "created and started" in capsys.readouterr().out
    assert set(ctn.registry.load(config)) == {"box-2"}
    assert (conf_dir / "box-2.conf").exists()


# --- `ip` and `list` for a spawned instance -------------------------------


def test_ip_resolves_a_spawned_instance_through_the_registry(monkeypatch, tmp_path, capsys):
    """The flake never heard of `judo`; its registration records the address."""
    from tartarus import registry

    monkeypatch.setattr(privilege, "is_root", lambda: False)
    config = _spawn_config(tmp_path)
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    _stub_staleness(monkeypatch, tmp_path)
    monkeypatch.setattr(ctn, "CTN_CONF_DIR", conf_dir)
    (conf_dir / "judo.conf").write_text("LOCAL_ADDRESS=10.201.0.150\n", encoding="utf-8")
    registry.save(
        config, registry.RegistryEntry(name="judo", template="dev", kind="container")
    )
    monkeypatch.setattr(ctn, "read_local_address", lambda _name: "10.201.0.150")
    monkeypatch.setattr(ctn, "is_running", lambda _name: True)
    monkeypatch.setattr(ctn, "base_name", lambda *_a, **_k: pytest.fail("flake consulted"))
    monkeypatch.setattr(ctn, "require_template", lambda *_a, **_k: pytest.fail("flake consulted"))

    ctn.action_ip(config, "judo")

    captured = capsys.readouterr()
    assert captured.out.strip() == "10.201.0.150"
    assert "registration file" in captured.err


def test_list_names_this_host_as_the_host_of_a_spawned_instance(
    monkeypatch, tmp_path, capsys
):
    """A spawned instance is not nested: the machine that runs it is this one."""
    from tartarus import registry

    config = _destroy_config(tmp_path)
    _stub_staleness(monkeypatch, tmp_path)
    monkeypatch.setattr(ctn, "list_conf_names", lambda: set())
    monkeypatch.setattr(ctn, "is_running", lambda _name: False)
    registry.save(
        config, registry.RegistryEntry(name="judo", template="dev", kind="container")
    )

    entries = {entry["name"]: entry for entry in ctn.collect_instances(config)}

    assert entries["judo"]["host"] == ctn.local_host_name()
    assert entries["judo"]["host"] != "-"


# --- the runtime SSH block of a spawned instance --------------------------
#
# A declared guest's Host block is generated into `~/.ssh/config.d/tartarus` by
# the home-manager module. A spawned instance has no Nix declaration, so that
# file cannot know it and `ssh <instance>` used to resolve the bare name through
# DNS. The CLI therefore writes one fragment per instance into
# `~/.ssh/config.d/runtime/<name>`, a directory the module includes *after* the
# generated file, so a declared guest keeps the block the configuration gives it.

#: The block the module currently generates for the declared container `dev`
#: (id 7). Copied verbatim out of a real `~/.ssh/config.d/tartarus`, so the
#: runtime writer below is compared against what actually ships rather than
#: against a restatement of it.
GENERATED_DEV_BLOCK = """\
Host dev
  ControlMaster auto
  ControlPath ~/.ssh/controlmaster/%r@%h:%p
  ExitOnForwardFailure yes
  HostKeyAlias dev.trs
  IdentitiesOnly yes
  IdentityAgent none
  IdentityFile ~/.ssh/tartarus
  StreamLocalBindUnlink yes
  StrictHostKeyChecking yes
  hostname 10.201.0.7
  port 22
  user user
"""


def _runtime_dir(config: Config) -> Path:
    """The directory the writer puts fragments in for ``config``."""
    return ctn.instance_ssh_block_dir(config)


def test_the_runtime_block_mirrors_the_generated_container_block():
    """Field for field and in the same order, so the two can be diffed."""
    expected = (
        GENERATED_DEV_BLOCK.replace("Host dev", "Host probe150")
        .replace("dev.trs", "probe150.trs")
        .replace("10.201.0.7", "10.201.0.150")
    )

    assert ctn.instance_ssh_block("probe150", "10.201.0.150") == expected


def test_the_runtime_block_of_a_native_container_names_its_own_address():
    block = ctn.instance_ssh_block("box-2", "10.201.0.150")

    assert block.splitlines()[0] == "Host box-2"
    # The CA-signed principal is the instance's own name, never the template's:
    # `_create_adhoc` issues the instance its own host cert.
    assert "HostKeyAlias box-2.trs" in block
    assert "hostname 10.201.0.150" in block
    # Never the generated fragment, and never the CA certificate: the shared key
    # plus the pinned principal is the whole authentication story.
    assert "CertificateFile" not in block


def test_write_instance_ssh_block_writes_a_user_readable_fragment(monkeypatch, tmp_path):
    """0644, under the home, and no temporary file left behind."""
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    config = _spawn_config(tmp_path)

    fragment = ctn.write_instance_ssh_block(config, "box-2", "10.201.0.150")

    assert fragment == config.home_dir / ".ssh" / "config.d" / "runtime" / "box-2"
    assert fragment.read_text(encoding="utf-8") == ctn.instance_ssh_block(
        "box-2", "10.201.0.150"
    )
    assert stat.S_IMODE(fragment.stat().st_mode) == 0o644
    # The atomic write replaces its temporary file, never leaves it behind: a
    # `.*.tmp` in an included directory would be parsed by ssh as a config file.
    assert sorted(entry.name for entry in fragment.parent.iterdir()) == ["box-2"]


def test_write_instance_ssh_block_hands_the_fragment_to_the_invoking_user(
    monkeypatch, tmp_path
):
    """`sudo tartarus spawn` runs as root inside the user's home."""
    monkeypatch.setattr(ctn.privilege, "is_sudoed", lambda: True)
    chowned: list[Path] = []
    monkeypatch.setattr(ctn.privilege, "chown_invoking", chowned.append)
    config = _spawn_config(tmp_path)

    fragment = ctn.write_instance_ssh_block(config, "box-2", "10.201.0.150")

    assert fragment in chowned
    assert fragment.parent in chowned


def test_write_instance_ssh_block_is_idempotent_and_rewrites_a_changed_address(
    monkeypatch, tmp_path
):
    """Re-running must not churn the file; a new address must be written."""
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    config = _spawn_config(tmp_path)
    fragment = ctn.write_instance_ssh_block(config, "box-2", "10.201.0.150")
    first = fragment.stat().st_mtime_ns

    assert ctn.write_instance_ssh_block(config, "box-2", "10.201.0.150") == fragment
    assert fragment.stat().st_mtime_ns == first
    assert "hostname 10.201.0.150" in fragment.read_text(encoding="utf-8")

    ctn.write_instance_ssh_block(config, "box-2", "10.201.0.151")

    assert "hostname 10.201.0.151" in fragment.read_text(encoding="utf-8")


def test_write_instance_ssh_block_refuses_a_symlinked_fragment(monkeypatch, tmp_path):
    """A planted link must never redirect a root write onto another file."""
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    config = _spawn_config(tmp_path)
    directory = _runtime_dir(config)
    directory.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.write_text("keep\n", encoding="utf-8")
    (directory / "box-2").symlink_to(outside)

    with pytest.raises(TartarusError) as exc:
        ctn.write_instance_ssh_block(config, "box-2", "10.201.0.150")

    # `O_NOFOLLOW` answers ELOOP instead of writing through the symlink.
    assert "SSH config block" in str(exc.value)
    assert outside.read_text(encoding="utf-8") == "keep\n"


def test_write_instance_ssh_block_refuses_a_hostile_name_or_address(tmp_path):
    config = _spawn_config(tmp_path)

    with pytest.raises(TartarusError):
        ctn.write_instance_ssh_block(config, "../escape", "10.201.0.150")
    with pytest.raises(TartarusError):
        ctn.write_instance_ssh_block(config, "box-2", "-oProxyCommand=x")


def test_publishing_a_fragment_warns_instead_of_failing_the_command(
    monkeypatch, tmp_path, capsys
):
    """The container is already running: a write failure must not undo that."""
    warnings: list[str] = []
    monkeypatch.setattr(ctn, "warn", warnings.append)
    config = _spawn_config(tmp_path)
    # `~/.ssh` exists but is a file, so the directory can never be created.
    (config.home_dir).mkdir(parents=True)
    (config.home_dir / ".ssh").write_text("not a directory\n", encoding="utf-8")

    ctn._publish_instance_ssh_block(config, "box-2", "10.201.0.150")

    assert len(warnings) == 1
    assert "cannot write the SSH config block for 'box-2'" in warnings[0]


def test_remove_instance_ssh_block_removes_the_fragment_and_tolerates_absence(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    config = _spawn_config(tmp_path)
    fragment = ctn.write_instance_ssh_block(config, "box-2", "10.201.0.150")

    assert ctn.remove_instance_ssh_block(config, "box-2") is True
    assert not fragment.exists()
    # A declarative guest never had one, so a missing fragment is not an error.
    assert ctn.remove_instance_ssh_block(config, "box-2") is False


def test_a_failed_spawn_leaves_no_fragment(monkeypatch, tmp_path):
    """A fragment names an address nothing answers on: never keep it."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _stub_staleness(monkeypatch, tmp_path)
    monkeypatch.setattr(ctn, "alloc_id", lambda: 150)
    monkeypatch.setattr(ctn.flake, "flake_ref", lambda _config: "/home/user/.config/nixcfg")
    monkeypatch.setattr(ctn.registry, "save", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn.ca, "ensure_ctn_certs", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "run_root", lambda _cmd, **_kwargs: None)
    monkeypatch.setattr(
        ctn, "run_root_capture", lambda cmd, **_kwargs: subprocess.CompletedProcess(cmd, 0)
    )
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(
        ctn, "read_conf_lines", lambda _path: [("PRIVATE_USERS", "pick")]
    )
    monkeypatch.setattr(ctn, "_journal_tail", lambda _name: "unit failed\n")
    monkeypatch.setattr(
        ctn,
        "_start_adhoc_instance",
        lambda _name: (_ for _ in ()).throw(TartarusError("never came up")),
    )
    config = _spawn_config(tmp_path)
    # A fragment left by an earlier run under the same name must go as well.
    ctn.write_instance_ssh_block(config, "box-2", "10.201.0.123")

    with pytest.raises(TartarusError) as exc:
        ctn._create_adhoc(config, "box-2", "box")

    assert "rolled back" in str(exc.value)
    assert not (_runtime_dir(config) / "box-2").exists()


def test_a_spawn_publishes_the_fragment_once_the_unit_is_up(monkeypatch, tmp_path):
    """The address is the one this run allocated, and the file names the instance."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _stub_staleness(monkeypatch, tmp_path)
    monkeypatch.setattr(ctn, "alloc_id", lambda: 150)
    monkeypatch.setattr(ctn.flake, "flake_ref", lambda _config: "/home/user/.config/nixcfg")
    monkeypatch.setattr(ctn.registry, "save", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn.ca, "ensure_ctn_certs", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "run_root", lambda _cmd, **_kwargs: None)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(
        ctn, "read_conf_lines", lambda _path: [("PRIVATE_USERS", "pick")]
    )
    config = _spawn_config(tmp_path)
    events: list[str] = []
    monkeypatch.setattr(ctn, "_start_adhoc_instance", lambda _name: events.append("start"))
    # The fragment is written after the unit is proven active, never before.
    real_publish = ctn._publish_instance_ssh_block
    monkeypatch.setattr(
        ctn,
        "_publish_instance_ssh_block",
        lambda cfg, name, address: (
            events.append("publish"),
            real_publish(cfg, name, address),
        ),
    )

    ctn._create_adhoc(config, "box-2", "box")

    assert events == ["start", "publish"]
    fragment = _runtime_dir(config) / "box-2"
    assert fragment.read_text(encoding="utf-8") == ctn.instance_ssh_block(
        "box-2", "10.201.0.150"
    )


def test_destroy_removes_the_runtime_block_of_a_live_instance(monkeypatch, tmp_path):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _stub_systemd_units(monkeypatch, tmp_path)
    _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    ctn_root = _stub_ctn_state_root(monkeypatch, tmp_path)
    (ctn_root / "box-2").mkdir()
    config = _destroy_config(tmp_path, BOX)
    config.home_dir = tmp_path / "home"
    fragment = ctn.write_instance_ssh_block(config, "box-2", "10.201.0.150")

    ctn.action_destroy(config, "box-2")

    assert not fragment.exists()


def test_destroy_removes_the_runtime_block_of_a_stale_instance(monkeypatch, tmp_path):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    from tartarus import registry

    _stub_staleness(monkeypatch, tmp_path)
    config = _destroy_config(tmp_path, BOX)
    config.home_dir = tmp_path / "home"
    registry.save(
        config, registry.RegistryEntry(name="judo", template="dev", kind="container")
    )
    fragment = ctn.write_instance_ssh_block(config, "judo", "10.201.0.150")

    ctn.action_destroy(config, "judo")

    assert not fragment.exists()
    assert registry.load(config) == {}


# ---- the writable bind sources of a spawned instance ----------------------
#
# `derive_adhoc_conf` retargets the template's binds to the instance, and
# `systemd-nspawn` refuses a `--bind` whose source does not exist. The instance's
# `<home>/shared/<name>` is created by nothing else (only a declarative guest's
# directory comes from a tmpfiles rule), so `ensure_bind_sources` creates every
# writable source under the user's home and nothing else.


def test_ensure_bind_sources_creates_only_home_relative_writable_binds(tmp_path):
    config = _state_config_in(tmp_path)
    under_home = config.home_dir / "shared" / "box-2"
    read_only = config.home_dir / "flake"
    outside_home = tmp_path / "outside"
    escaping = config.home_dir / ".." / "escape"
    conf = (
        "EXTRA_NSPAWN_FLAGS=\""
        f" --bind-ro={read_only}:/etc/flake:idmap"
        f" --bind={under_home}:/home/user/shared:idmap"
        f" --bind={outside_home}:/opt/outside"
        f" --bind={escaping}:/opt/escape"
        '"\n'
    )

    created = ctn.ensure_bind_sources(config, "box-2", conf)

    assert created == [under_home]
    assert under_home.is_dir()
    assert stat.S_IMODE(under_home.stat().st_mode) == 0o755
    # A read-only bind is the configuration's business, never the CLI's.
    assert not read_only.exists()
    # Outside the home (or reached through `..`) nothing is created: the start
    # fails there and its rollback reports what nspawn said.
    assert not outside_home.exists()
    assert not (tmp_path / "escape").exists()


def test_ensure_bind_sources_leaves_an_existing_source_alone(tmp_path):
    config = _state_config_in(tmp_path)
    source = config.home_dir / "shared" / "box-2"
    source.mkdir(parents=True)
    os.chmod(source, 0o700)
    conf = f'EXTRA_NSPAWN_FLAGS=" --bind={source}:/home/user/shared:idmap"\n'

    assert ctn.ensure_bind_sources(config, "box-2", conf) == []
    # The user's own mode survives, as `ensure_data_dir` guarantees for data.
    assert stat.S_IMODE(source.stat().st_mode) == 0o700


def test_ensure_bind_sources_refuses_a_symlinked_intermediate(tmp_path):
    config = _state_config_in(tmp_path)
    real = tmp_path / "elsewhere"
    real.mkdir()
    (config.home_dir).mkdir()
    (config.home_dir / "shared").symlink_to(real)
    conf = (
        f'EXTRA_NSPAWN_FLAGS=" --bind={config.home_dir / "shared" / "box-2"}'
        ':/home/user/shared"\n'
    )

    assert ctn.ensure_bind_sources(config, "box-2", conf) == []
    assert not (real / "box-2").exists()


# ---- destroy is fault-isolating -------------------------------------------
#
# The records of an instance -- its registration, its per-container profile, its
# runtime SSH fragment and its registry row -- are what `list` reads and what
# `start` needs. A teardown that aborted on the first failing step therefore left
# an instance the user had just been told was destroyed: still listed, still
# startable. Every step now runs to its own end, a failure is reported with its
# command and exit status, and the command fails only when a record survived.


def _destroyable_instance(monkeypatch, tmp_path: Path, name: str = "box-2") -> tuple[Config, Path]:
    """An ad-hoc instance ``name`` that exists on paper: conf, state dir, record."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _stub_systemd_units(monkeypatch, tmp_path)
    _patch_native(monkeypatch, running=False)
    conf = _write_adhoc_conf(monkeypatch, tmp_path, name)
    ctn_root = _stub_ctn_state_root(monkeypatch, tmp_path)
    (ctn_root / name).mkdir()
    config = _destroy_config(tmp_path, BOX)
    ctn.registry.save(
        config, ctn.registry.RegistryEntry(name=name, template="box", kind="container")
    )
    return config, conf


def test_destroy_continues_to_the_records_when_nixos_container_destroy_fails(
    monkeypatch, tmp_path, capsys
):
    """A refusing `nixos-container destroy` must not keep the instance listed."""
    config, conf = _destroyable_instance(monkeypatch, tmp_path)

    def _refuse(_cmd, **_kwargs):
        raise SystemExit(1)

    monkeypatch.setattr(ctn, "run_root", _refuse)

    # No raise: the failure leaves no record, so the instance is gone.
    ctn.action_destroy(config, "box-2")

    assert not conf.exists()
    assert ctn.registry.load(config) == {}
    assert not ctn.adhoc_conf_exists("box-2")
    # The failed step is reported with the command it ran and its exit status.
    assert (
        f"{NIXOS_CONTAINER} destroy box-2 failed (exit status 1)"
        in capsys.readouterr().err
    )


def test_destroy_succeeds_when_a_failed_step_leaves_no_record(monkeypatch, tmp_path, capsys):
    """Exit status is decided by the surviving records, not by any failure."""
    config, conf = _destroyable_instance(monkeypatch, tmp_path)

    def _cannot_remove(_name):
        raise OSError("read-only file system")

    monkeypatch.setattr(ctn, "_remove_persist_unit", _cannot_remove)
    monkeypatch.setattr(ctn, "run_root", lambda _cmd, **_kwargs: None)

    ctn.action_destroy(config, "box-2")

    assert not conf.exists()
    assert ctn.registry.load(config) == {}
    assert "the legacy persist drop-in of 'box-2' failed" in capsys.readouterr().err


def test_destroy_fails_when_the_registration_survives_the_teardown(monkeypatch, tmp_path):
    """A record that could not be removed keeps the command non-zero."""
    config, conf = _destroyable_instance(monkeypatch, tmp_path)
    monkeypatch.setattr(
        ctn,
        "_remove_adhoc_conf",
        lambda _name: (_ for _ in ()).throw(TartarusError("cannot remove the registration")),
    )

    def _refuse(_cmd, **_kwargs):
        raise SystemExit(9)

    monkeypatch.setattr(ctn, "run_root", _refuse)

    with pytest.raises(TartarusError) as exc:
        ctn.action_destroy(config, "box-2")

    message = str(exc.value)
    assert "only partially destroyed" in message
    assert f"the registration {conf} failed" in message
    assert f"{NIXOS_CONTAINER} destroy box-2 failed (exit status 9)" in message
    assert f"still present: the registration {conf}" in message
    # The registry removal was still attempted, after the failing steps.
    assert ctn.registry.load(config) == {}


# ---- start: the instance's name, and a bare registration healed -----------
#
# Two defects in one path. The CA was called with the *template* name, so `start`
# reported `Certificate up-to-date for dev.` while issuing nothing for the
# instance; and an instance whose registration predates the conf derivation kept
# a bare conf (no `EXTRA_NSPAWN_FLAGS`, no `PRIVATE_USERS`, no cert bind), so its
# guest was unreachable: sshd answered and every login was refused.


def _bare_instance(monkeypatch, tmp_path: Path) -> Config:
    """The instance `judo` of `dev`, with the bare conf `create` writes."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    (conf_dir / "dev.conf").write_text(TEMPLATE_CONF, encoding="utf-8")
    (conf_dir / "judo.conf").write_text(
        "PRIVATE_NETWORK=1\n"
        "HOST_ADDRESS=10.201.0.1\n"
        "LOCAL_ADDRESS=10.201.0.150\n"
        "HOST_BRIDGE=trs1\n"
        "HOST_PORT=\n",
        encoding="utf-8",
    )
    _stub_ctn_state_root(monkeypatch, tmp_path)
    monkeypatch.setattr(ctn, "require_template", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn, "is_running", lambda _name: False)
    monkeypatch.setattr(ctn, "run_hooks", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(ctn.mounts, "cleanup_container_mounts", lambda *_a, **_k: None)
    monkeypatch.setattr(ctn, "_ensure_dependencies", lambda *_a, **_k: None)
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    monkeypatch.setattr(
        ctn, "run_root_capture", lambda cmd, **_kwargs: subprocess.CompletedProcess(cmd, 0)
    )
    config = _spawn_config(tmp_path)
    ctn.registry.save(
        config,
        ctn.registry.RegistryEntry(name="judo", template="dev", kind="container"),
    )
    return config


def test_start_passes_the_instance_name_to_the_ca(monkeypatch, tmp_path, capsys):
    """Never the template's: the material lives at `machines/containers/judo`."""
    config = _bare_instance(monkeypatch, tmp_path)
    conf = ctn._conf_path("judo")
    # Already derived, so this test isolates the cert argument from the healing.
    conf.write_text(conf.read_text(encoding="utf-8") + "PRIVATE_USERS=pick\n", encoding="utf-8")
    provisioned: list[str] = []
    monkeypatch.setattr(
        ctn.ca, "ensure_ctn_certs", lambda _config, name: provisioned.append(name)
    )
    started: list[list[str]] = []
    monkeypatch.setattr(ctn, "run_root", lambda cmd, **_kwargs: started.append(list(cmd)))

    ctn.action_start(config, "judo")

    assert provisioned == ["judo"]
    assert started == [[process.host_bin("systemctl"), "start", "container@judo"]]
    assert "dev" not in provisioned
    assert "Certificate up-to-date for dev" not in capsys.readouterr().out


def test_start_re_derives_a_bare_registration_before_the_unit(monkeypatch, tmp_path, capsys):
    """The conf must carry the derived binds before the certs and the start."""
    config = _bare_instance(monkeypatch, tmp_path)
    assert ctn._conf_is_bare("judo")
    events: list[tuple[str, str]] = []
    registration_at_cert: list[str] = []

    def _certs(_config: Config, name: str) -> None:
        events.append(("certs", name))
        # The registration is re-derived first: the cert bind it names must
        # already be written when the CA is asked for the material.
        registration_at_cert.append(ctn._conf_path("judo").read_text(encoding="utf-8"))

    monkeypatch.setattr(ctn.ca, "ensure_ctn_certs", _certs)
    monkeypatch.setattr(
        ctn, "_start_adhoc_instance", lambda name: events.append(("start", name))
    )
    monkeypatch.setattr(
        ctn, "run_root", lambda _cmd, **_kwargs: pytest.fail("unverified unit start")
    )

    ctn.action_start(config, "judo")

    registration = ctn._conf_path("judo").read_text(encoding="utf-8")
    assert "EXTRA_NSPAWN_FLAGS" in registration
    assert "PRIVATE_USERS=pick" in registration
    assert "machines/containers/judo:/etc/tartarus/ssh:idmap" in registration
    assert "instances/judo:/var/lib/tartarus/persist:idmap" in registration
    assert not ctn._conf_is_bare("judo")
    # Re-derive, then certs, then a verified start.
    assert events == [("certs", "judo"), ("start", "judo")]
    assert "EXTRA_NSPAWN_FLAGS" in registration_at_cert[0]
    assert "Reconciling 'judo' with template 'dev'" in capsys.readouterr().out
    # The template's own registration is never rewritten.
    assert ctn._conf_path("dev").read_text(encoding="utf-8") == TEMPLATE_CONF


def test_start_refuses_to_guess_when_a_bare_instance_is_not_registered(
    monkeypatch, tmp_path
):
    """No registry row means no template and no mounts: destroy then spawn."""
    config = _bare_instance(monkeypatch, tmp_path)
    assert ctn.registry.remove(config, "judo") is True

    with pytest.raises(TartarusError) as exc:
        ctn.action_start(config, "judo")

    message = str(exc.value)
    assert "no registry entry" in message
    assert "sudo tartarus destroy judo" in message


def test_start_refuses_to_heal_from_a_missing_template_registration(
    monkeypatch, tmp_path
):
    """A template with no registration offers nothing to inherit: never guess."""
    config = _bare_instance(monkeypatch, tmp_path)
    ctn._conf_path("dev").unlink()

    with pytest.raises(TartarusError) as exc:
        ctn.action_start(config, "judo")

    message = str(exc.value)
    assert "missing or empty" in message
    assert "sudo tartarus destroy judo" in message


# ---- an instance mount must be id-mapped when the guest is ----------------
#
# A bind without `:idmap` maps no host uid into the container's user namespace,
# so every host file behind it reads as `nobody` (65534) inside the guest and
# nothing can be written through it: `rm`, `chmod`, `mkdir` and git's ownership
# check all fail. The template's own binds always carried the suffix; the ones
# produced from the user's `--mount` were appended verbatim, so a `--mount` on a
# `PRIVATE_USERS` guest was the one broken bind of an instance.


def _template_without_private_users(tmp_path: Path, monkeypatch) -> Path:
    """Write the template registration without `PRIVATE_USERS` and return the dir."""
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    (conf_dir / "dev.conf").write_text(
        TEMPLATE_CONF.replace("PRIVATE_USERS=pick\n", ""), encoding="utf-8"
    )
    return conf_dir


def test_a_mount_on_a_user_namespaced_guest_is_id_mapped(monkeypatch, tmp_path):
    """`PRIVATE_USERS=pick` means the mount's host uid must be mapped, too."""
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    (conf_dir / "dev.conf").write_text(TEMPLATE_CONF, encoding="utf-8")

    derived = ctn.derive_adhoc_conf(
        "dev", "judo", mount_flags=["--bind=/srv/host/dev:/home/user/dev"]
    )

    flags = ctn.extra_nspawn_flags(derived).split()
    assert "--bind=/srv/host/dev:/home/user/dev:idmap" in flags
    # Once, never beside an unmapped copy of the same guest path.
    assert "--bind=/srv/host/dev:/home/user/dev" not in flags


def test_a_read_only_mount_on_a_user_namespaced_guest_is_id_mapped(monkeypatch, tmp_path):
    """The read-only spelling keeps its `ro`, and gains the same suffix."""
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    (conf_dir / "dev.conf").write_text(TEMPLATE_CONF, encoding="utf-8")

    derived = ctn.derive_adhoc_conf(
        "dev", "judo", mount_flags=["--bind-ro=/srv/host/dev:/home/user/dev"]
    )

    flags = ctn.extra_nspawn_flags(derived).split()
    assert "--bind-ro=/srv/host/dev:/home/user/dev:idmap" in flags
    assert "--bind-ro=/srv/host/dev:/home/user/dev" not in flags


def test_a_mount_on_a_guest_without_private_users_is_not_id_mapped(
    monkeypatch, tmp_path
):
    """nspawn rejects `:idmap` without a user namespace, so it is never added."""
    conf_dir = _template_without_private_users(tmp_path, monkeypatch)

    derived = ctn.derive_adhoc_conf(
        "dev", "judo", mount_flags=["--bind=/srv/host/dev:/home/user/dev"]
    )

    flags = ctn.extra_nspawn_flags(derived).split()
    assert "--bind=/srv/host/dev:/home/user/dev" in flags
    assert "--bind=/srv/host/dev:/home/user/dev:idmap" not in flags
    assert "PRIVATE_USERS" not in derived


def test_heal_re_derives_a_conf_whose_mount_bind_lacks_idmap(monkeypatch, tmp_path):
    """`start` must repair an instance spawned before the suffix was added.

    Its registration is fully derived (so it is not *bare*) and its guest is
    user-namespaced, but the bind produced from its `--mount` has no `:idmap`:
    that is the only defect left, and `start` is the only command that can fix it.
    """
    config = _spawn_config(tmp_path)
    conf_dir = _stub_ctn_conf_dir(monkeypatch, tmp_path)
    (conf_dir / "dev.conf").write_text(TEMPLATE_CONF, encoding="utf-8")
    share = tmp_path / "share"
    share.mkdir()
    spec = f"{share}:/srv/data"
    mount_flag = ctn.parse_instance_mount(config, spec)
    (conf_dir / "judo.conf").write_text(
        "PRIVATE_NETWORK=1\n"
        "HOST_ADDRESS=10.201.0.1\n"
        "LOCAL_ADDRESS=10.201.0.150\n"
        "HOST_BRIDGE=trs1\n"
        "HOST_PORT=\n"
        "PRIVATE_USERS=pick\n"
        'EXTRA_NSPAWN_FLAGS=" '
        "--bind-ro=/home/user/.local/share/tartarus/ssh/machines/containers/judo"
        ":/etc/tartarus/ssh:idmap"
        f" {mount_flag}"
        '"\n',
        encoding="utf-8",
    )
    # Fully derived, so no other heal condition can be the one that fires.
    assert not ctn._conf_is_bare("judo")
    ctn.registry.save(
        config,
        ctn.registry.RegistryEntry(
            name="judo", template="dev", kind="container", mounts=[spec]
        ),
    )
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)

    derived = ctn._heal_instance_conf(config, "judo")

    assert derived is not None
    flags = ctn.extra_nspawn_flags(derived).split()
    assert f"{mount_flag}:idmap" in flags
    assert mount_flag not in flags
    # The cert and persist binds are untouched: only the mount changed.
    assert (
        "--bind-ro=/home/user/.local/share/tartarus/ssh/machines/containers/judo"
        ":/etc/tartarus/ssh:idmap" in flags
    )
    assert (
        "--bind=/home/user/.local/state/tartarus/instances/judo"
        f":{ctn.PERSIST_MOUNT}:idmap" in flags
    )
    # Written in place, and the healed conf is not healed again: the condition
    # must go quiet or every `start` would rewrite the registration.
    assert f"{mount_flag}:idmap" in (conf_dir / "judo.conf").read_text(encoding="utf-8")
    assert ctn._heal_instance_conf(config, "judo") is None
