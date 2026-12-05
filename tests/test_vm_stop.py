"""Regression tests for ``vm.action_stop``'s bounded graceful shutdown.

``microvm-shutdown`` loops until QEMU exits; a guest that ignores the ACPI
powerdown never exits, so on Linux the graceful step used to block forever and
the SIGKILL fallback was unreachable.
"""

from __future__ import annotations

import signal
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tartarus import cli, ctn, vm  # noqa: E402
from tartarus.config import Config, Guest  # noqa: E402
from tartarus.errors import TartarusError  # noqa: E402


def make_config(state_root: Path) -> Config:
    return Config(
        user="user",
        home_dir=Path("/home/user"),
        flake_path=Path("/home/user/.config/nixcfg"),
        system="aarch64-linux",
        state_root=state_root,
        ssh_dir=Path("/home/user/.ssh"),
        ssh_ca_dir=Path("/home/user/.local/share/tartarus/ssh"),
        x509_ca_dir=Path("/home/user/.local/share/tartarus/x509"),
    )


def _prepare_state(state_root: Path, name: str, pid: int) -> Path:
    state = state_root / name
    (state / "result" / "bin").mkdir(parents=True)
    (state / "result" / "bin" / "microvm-shutdown").write_text("#!/bin/sh\n")
    (state / "microvm.pid").write_text(f"{pid}\n")
    return state


def _stub_action_stop(monkeypatch, *, timeout: bool):
    monkeypatch.setattr(vm.flake, "base_name", lambda _c, _k, name: name)
    monkeypatch.setattr(vm.flake, "require_template", lambda *_a, **_k: None)
    monkeypatch.setattr(vm, "_reap_stale_vfkits", lambda *_a, **_k: 0)
    monkeypatch.setattr(vm, "_stop_relays", lambda *_a, **_k: None)
    monkeypatch.setattr(vm.ssh, "is_running", lambda *_a, **_k: True)

    shutdown_calls: list[dict] = []

    def _run_quiet(cmd, **kwargs):
        shutdown_calls.append({"cmd": cmd, **kwargs})
        if timeout:
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"))

    monkeypatch.setattr(vm, "run_quiet", _run_quiet)
    return shutdown_calls


def test_stop_bounds_graceful_shutdown(monkeypatch, tmp_path):
    config = make_config(tmp_path)
    _prepare_state(tmp_path, "vault", 999999)
    shutdown_calls = _stub_action_stop(monkeypatch, timeout=True)

    killed: list[int] = []
    monkeypatch.setattr(vm.os, "kill", lambda _pid, sig: killed.append(sig) if sig else None)
    monkeypatch.setattr(vm.os, "killpg", lambda *_a, **_k: None)
    monkeypatch.setattr(vm.time, "sleep", lambda *_a, **_k: None)

    vm.action_stop(config, "vault", destroy=False)

    assert shutdown_calls, "graceful shutdown was never attempted"
    assert shutdown_calls[0]["timeout"] == vm.GRACEFUL_SHUTDOWN_SECONDS
    assert signal.SIGKILL in killed


def test_stop_breaks_when_guest_already_exited(monkeypatch, tmp_path):
    config = make_config(tmp_path)
    _prepare_state(tmp_path, "vault", 999999)
    _stub_action_stop(monkeypatch, timeout=False)

    killed: list[int] = []

    def _kill(_pid, sig):
        if sig == 0:
            raise ProcessLookupError
        killed.append(sig)

    monkeypatch.setattr(vm.os, "kill", _kill)
    monkeypatch.setattr(vm.os, "killpg", lambda *_a, **_k: None)

    vm.action_stop(config, "vault", destroy=False)

    assert signal.SIGKILL not in killed


def test_stop_not_running_is_a_noop(monkeypatch, tmp_path):
    config = make_config(tmp_path)
    (tmp_path / "vault").mkdir()
    monkeypatch.setattr(vm.flake, "base_name", lambda _c, _k, name: name)
    monkeypatch.setattr(vm.flake, "require_template", lambda *_a, **_k: None)
    monkeypatch.setattr(vm, "_reap_stale_vfkits", lambda *_a, **_k: 0)
    monkeypatch.setattr(vm, "_stop_relays", lambda *_a, **_k: None)
    monkeypatch.setattr(vm.ssh, "is_running", lambda *_a, **_k: False)

    def _boom(*_a, **_k):
        raise AssertionError("must not attempt shutdown for a stopped guest")

    monkeypatch.setattr(vm, "run_quiet", _boom)
    monkeypatch.setattr(vm.os, "kill", _boom)

    vm.action_stop(config, "vault", destroy=False)


# --- runtime-mount cleanup on stop ---------------------------------------


def _kill_already_exited(_pid, sig):
    if sig == 0:
        raise ProcessLookupError


def test_stop_cleans_vm_runtime_mounts(monkeypatch, tmp_path):
    config = make_config(tmp_path)
    _prepare_state(tmp_path, "vault", 999999)
    _stub_action_stop(monkeypatch, timeout=False)
    events: list[tuple[str, str]] = []
    monkeypatch.setattr(
        vm.mounts,
        "cleanup_vm_mounts",
        lambda _c, name: events.append(("cleanup", name)),
    )
    monkeypatch.setattr(vm.os, "kill", _kill_already_exited)
    monkeypatch.setattr(vm.os, "killpg", lambda *_a, **_k: None)

    vm.action_stop(config, "vault", destroy=False)

    assert events == [("cleanup", "vault")]


# --- persistent data directory -------------------------------------------


def test_start_mounts_the_persistent_data_dir_first(monkeypatch, tmp_path):
    """The guest sees its data at /var/lib/tartarus/persist on every start."""
    config = make_config(tmp_path)
    monkeypatch.setattr(vm.flake, "base_name", lambda _c, _k, name: name)
    monkeypatch.setattr(vm.flake, "require_template", lambda *_a, **_k: None)
    monkeypatch.setattr(vm.flake, "guest_id", lambda *_a, **_k: 42)
    monkeypatch.setattr(vm, "_reap_stale_vfkits", lambda *_a, **_k: 0)
    monkeypatch.setattr(vm.ssh, "is_running", lambda *_a, **_k: False)
    monkeypatch.setattr(vm, "run_hooks", lambda *_a, **_k: None)
    monkeypatch.setattr(vm.mounts, "cleanup_vm_mounts", lambda _c, _n: 0)
    monkeypatch.setattr(vm, "_ensure_build_certs", lambda *_a, **_k: None)
    monkeypatch.setattr(vm, "_ensure_dependencies", lambda *_a, **_k: None)
    monkeypatch.setattr(vm, "_start_relays", lambda *_a, **_k: None)
    state = tmp_path / "vault"
    (state / "result" / "bin").mkdir(parents=True)
    (state / "result" / "bin" / "microvm-run").write_text("#!/bin/sh\n", encoding="utf-8")
    seen: list[list[str]] = []

    def _build_runner(_config, _name, mounts, **_kwargs):
        seen.append(list(mounts))
        return state / "result", 42

    monkeypatch.setattr(vm, "_build_runner", _build_runner)
    monkeypatch.setattr(
        subprocess, "Popen", lambda *_a, **_k: types.SimpleNamespace(pid=1234)
    )

    vm.action_start(config, "vault", mounts=["/host/data:/srv/data"])

    data = tmp_path / "instances" / "vault"
    # First, so it goes through `build_mounts_json` with the user's own mounts,
    # and so a template that mounts the same guest path still wins.
    assert seen == [[f"{data}:/var/lib/tartarus/persist", "/host/data:/srv/data"]]
    assert data.is_dir()


# --- destroy -------------------------------------------------------------

#: The guest `_stub_destroy` declares, so a destroy can be shown to keep it.
VAULT = Guest(name="vault", kind="vm", id=3)


def _stub_destroy(
    monkeypatch, tmp_path: Path, *, running: bool = False, unreleased: int = 0
) -> tuple[Config, list[str]]:
    """Stub everything around ``vm.action_destroy`` for a guest named 'vault'.

    Returns the config (with ``vault`` declared) and the list `warn` writes to,
    so a test can assert on the ``--force`` warnings.
    """
    config = make_config(tmp_path)
    config.enabled_guests = [VAULT]
    monkeypatch.setattr(vm.flake, "base_name", lambda _c, _k, name: name)
    monkeypatch.setattr(vm.flake, "require_template", lambda *_a, **_k: None)
    monkeypatch.setattr(vm, "_reap_stale_vfkits", lambda *_a, **_k: 0)
    monkeypatch.setattr(vm, "_stop_relays", lambda *_a, **_k: None)
    monkeypatch.setattr(vm, "run_hooks", lambda *_a, **_k: None)
    monkeypatch.setattr(vm.ssh, "is_running", lambda *_a, **_k: running)
    monkeypatch.setattr(vm.mounts, "cleanup_vm_mounts", lambda _c, _n: unreleased)
    monkeypatch.setattr(vm, "run_quiet", lambda *_a, **_k: None)
    monkeypatch.setattr(vm.os, "kill", _kill_already_exited)
    monkeypatch.setattr(vm.os, "killpg", lambda *_a, **_k: None)
    warnings: list[str] = []
    monkeypatch.setattr(vm, "warn", warnings.append)
    return config, warnings


def test_destroy_keeps_the_declaration_and_wipes_the_state(monkeypatch, tmp_path, capsys):
    """Destroy deletes state and data, and never the guest's declaration."""
    config, _warnings = _stub_destroy(monkeypatch, tmp_path, running=False)
    state = _prepare_state(tmp_path, "vault", 999999)
    data = tmp_path / "instances" / "vault"
    (data / "keep").mkdir(parents=True)

    vm.action_destroy(config, "vault")

    assert not state.exists()
    assert not data.exists()
    # The declaration survives: the enabled entry is untouched, so `list` and a
    # later `start` still see the guest.
    assert config.require_guest("vault", "vm") is VAULT
    assert "remains declared" in capsys.readouterr().out


def test_destroy_cleans_runtime_mounts_before_removing_the_state(monkeypatch, tmp_path):
    config, _warnings = _stub_destroy(monkeypatch, tmp_path, running=False)
    state = _prepare_state(tmp_path, "vault", 999999)
    events: list[tuple[str, str]] = []
    monkeypatch.setattr(
        vm.mounts,
        "cleanup_vm_mounts",
        lambda _c, name: events.append(("cleanup", name)) or 0,
    )
    monkeypatch.setattr(
        vm, "safe_rmtree", lambda path, **_k: events.append(("rmtree", str(path))) or True
    )

    vm.action_destroy(config, "vault")

    assert events == [("cleanup", "vault"), ("rmtree", str(state))]


def test_destroy_refuses_while_a_stage_is_still_mounted(monkeypatch, tmp_path):
    """Recursively deleting through a live bind would empty the host source."""
    config, _warnings = _stub_destroy(monkeypatch, tmp_path, unreleased=1)
    state = _prepare_state(tmp_path, "vault", 999999)
    monkeypatch.setattr(
        vm, "safe_rmtree", lambda *_a, **_k: pytest.fail("must not delete with live mounts")
    )

    with pytest.raises(TartarusError) as exc:
        vm.action_destroy(config, "vault")

    assert "still mounted" in str(exc.value)
    assert state.exists()


def test_destroy_force_deletes_through_a_live_stage(monkeypatch, tmp_path):
    config, warnings = _stub_destroy(monkeypatch, tmp_path, unreleased=1)
    _prepare_state(tmp_path, "vault", 999999)

    vm.action_destroy(config, "vault", force=True)

    assert any("--force" in message for message in warnings)


def test_destroy_fails_when_the_state_cannot_be_fully_removed(monkeypatch, tmp_path):
    config, _warnings = _stub_destroy(monkeypatch, tmp_path, running=False)
    state = _prepare_state(tmp_path, "vault", 999999)
    monkeypatch.setattr(vm, "safe_rmtree", lambda _path, **_k: False)

    with pytest.raises(TartarusError) as exc:
        vm.action_destroy(config, "vault")

    assert str(state) in str(exc.value)


def test_destroy_refuses_a_vm_that_is_still_running(monkeypatch, tmp_path):
    config, _warnings = _stub_destroy(monkeypatch, tmp_path, running=True)
    state = _prepare_state(tmp_path, "vault", 999999)
    monkeypatch.setattr(
        vm, "safe_rmtree", lambda *_a, **_k: pytest.fail("must not delete a running guest")
    )

    with pytest.raises(TartarusError) as exc:
        vm.action_destroy(config, "vault")

    assert "still running" in str(exc.value)
    assert state.exists()


def test_destroy_refuses_a_state_path_that_escapes_the_state_root(monkeypatch, tmp_path):
    """A symlinked state dir must never redirect the deletion outside the root."""
    config, _warnings = _stub_destroy(monkeypatch, tmp_path, running=False)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("keep", encoding="utf-8")
    (tmp_path / "vault").symlink_to(outside)

    with pytest.raises(TartarusError) as exc:
        vm.action_destroy(config, "vault")

    assert "refusing to delete" in str(exc.value)
    assert (outside / "keep").exists()


@pytest.mark.parametrize("argv", [["stop", "vault", "--destroy"], ["destroy", "vault", "--force"]])
def test_dispatch_routes_both_spellings_to_action_destroy(monkeypatch, argv):
    """`destroy <guest>` and `stop --destroy` reach one handler, never the stop body."""
    monkeypatch.setattr(vm.system, "maybe_reexec_for_kvm_group", lambda: None)
    seen: list[tuple] = []
    monkeypatch.setattr(
        vm, "action_destroy", lambda _config, name, force, debug: seen.append((name, force, debug))
    )
    monkeypatch.setattr(vm, "action_stop", lambda *_a, **_k: pytest.fail("stop body reached"))

    config = make_config(Path("/tmp"))
    vm.dispatch(config, cli.build_parser(config).parse_args(argv))

    assert seen == [("vault", argv[-1] == "--force", False)]


def test_purge_flag_is_refused_with_the_destroy_hint(monkeypatch, capsys):
    """`--purge` is a breaking removal: it must error, not silently no-op."""
    monkeypatch.setattr(cli, "load_config", lambda *_a, **_k: make_config(Path("/tmp")))

    with pytest.raises(SystemExit) as exc:
        cli.main(["stop", "vault", "--purge"])

    assert exc.value.code == 1
    assert "--purge was removed: use `tartarus destroy <guest>`" in capsys.readouterr().err


# --- destroy: name validation and a wipe that must not be discarded -------


def test_destroy_rejects_a_name_that_escapes_the_state_root(monkeypatch, tmp_path):
    """`../../x` must never reach the state path `destroy` deletes."""
    config, _warnings = _stub_destroy(monkeypatch, tmp_path)
    monkeypatch.setattr(
        vm, "safe_rmtree", lambda *_a, **_k: pytest.fail("must not delete anything")
    )

    with pytest.raises(TartarusError) as exc:
        vm.action_destroy(config, "../../x")

    assert "guest name" in str(exc.value)


def test_state_dir_for_destroy_validates_the_name(tmp_path):
    """The path builder is safe on its own, not only behind `action_destroy`."""
    config = make_config(tmp_path)

    with pytest.raises(TartarusError) as exc:
        vm.state_dir_for_destroy(config, "../../x")

    assert "guest name" in str(exc.value)


def test_destroy_fails_when_the_data_dir_cannot_be_wiped(monkeypatch, tmp_path):
    """A half-deleted data directory must not be reported as a clean destroy."""
    config, _warnings = _stub_destroy(monkeypatch, tmp_path)
    _prepare_state(tmp_path, "vault", 999999)
    monkeypatch.setattr(ctn, "wipe_data_dir", lambda *_a, **_k: False)

    with pytest.raises(TartarusError) as exc:
        vm.action_destroy(config, "vault")

    message = str(exc.value)
    assert "could not delete all of the data directory" in message
    assert str(tmp_path / "instances" / "vault") in message


def test_destroy_force_warns_when_the_data_dir_may_remain(monkeypatch, tmp_path):
    config, _warnings = _stub_destroy(monkeypatch, tmp_path)
    _prepare_state(tmp_path, "vault", 999999)
    monkeypatch.setattr(ctn, "wipe_data_dir", lambda *_a, **_k: False)
    warnings: list[str] = []
    monkeypatch.setattr(ctn, "warn", warnings.append)

    vm.action_destroy(config, "vault", force=True)

    assert any("data may remain" in message for message in warnings)
