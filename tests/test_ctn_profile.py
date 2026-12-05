"""The per-container profile `nixos-container create` leaves behind.

``create`` registers the closure it built under
``/nix/var/nix/profiles/per-container/<name>`` (a directory holding ``system`` ->
``system-N-link`` -> ``/nix/store/...``). That link is an indirect GC root, so a
destroyed instance that keeps it pins the template's whole system closure in the
store forever. These tests pin every probe inside ``tmp_path`` and prove what
`destroy` and a reclaiming `spawn` leave on disk.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tartarus import ctn, privilege, registry
from tartarus.errors import TartarusError

from test_ctn import (  # noqa: E402  (the shared fixtures of the suite)
    BOX,
    NIXOS_CONTAINER,
    _destroy_config,
    _patch_native,
    _record_root,
    _stub_ctn_conf_dir,
    _stub_ctn_state_root,
    _stub_host_bin,
    _stub_staleness,
    _stub_systemd_units,
)


def _stub_profile_root(monkeypatch, tmp_path: Path) -> Path:
    """Point the per-container profile root at ``tmp_path`` and return it."""
    root = tmp_path / "profiles"
    root.mkdir()
    monkeypatch.setattr(ctn, "CTN_PROFILE_ROOT", root)
    return root


def _make_profile(
    root: Path, name: str, closure: str = "/nix/store/aaa-nixos-system-dev"
) -> Path:
    """Lay out a profile exactly as `nixos-container create` does: a directory."""
    profile = root / name
    profile.mkdir()
    (profile / "system-1-link").symlink_to(closure)
    (profile / "system").symlink_to("system-1-link")
    return profile


def test_destroy_removes_the_per_container_profile_of_a_live_instance(
    monkeypatch, tmp_path
):
    """The gc root `nixos-container destroy` forgets must not outlive the guest."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    _stub_host_bin(monkeypatch, **{"nixos-container": NIXOS_CONTAINER})
    _stub_systemd_units(monkeypatch, tmp_path)
    _record_root(monkeypatch)
    _patch_native(monkeypatch, running=False)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    ctn_root = _stub_ctn_state_root(monkeypatch, tmp_path)
    (ctn_root / "box-2").mkdir()
    root = _stub_profile_root(monkeypatch, tmp_path)
    profile = _make_profile(root, "box-2")
    config = _destroy_config(tmp_path, BOX)
    config.home_dir = tmp_path / "home"

    ctn.action_destroy(config, "box-2")

    assert not profile.exists()
    # The profile root survives: only the instance's own entry goes.
    assert root.is_dir()


def test_destroy_of_a_stale_instance_removes_its_profile(monkeypatch, tmp_path):
    """A stale destroy still succeeds with no conf, no unit and no state dir."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    _stub_staleness(monkeypatch, tmp_path)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    root = _stub_profile_root(monkeypatch, tmp_path)
    profile = _make_profile(root, "judo")
    config = _destroy_config(tmp_path, BOX)
    config.home_dir = tmp_path / "home"
    registry.save(
        config, registry.RegistryEntry(name="judo", template="dev", kind="container")
    )

    ctn._destroy_stale(config, "judo", force=False)

    assert not profile.exists()
    assert registry.load(config) == {}


def test_reclaiming_a_stale_name_drops_the_profile_and_keeps_the_data(
    monkeypatch, tmp_path
):
    """A plain `spawn` reclaim forgets the profile but never wipes the data."""
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    _stub_systemd_units(monkeypatch, tmp_path)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    root = _stub_profile_root(monkeypatch, tmp_path)
    profile = _make_profile(root, "judo")
    config = _destroy_config(tmp_path, BOX)
    config.home_dir = tmp_path / "home"
    data = ctn.data_dir(config, "judo")
    data.mkdir(parents=True)

    ctn._reclaim_stale(config, "judo")

    assert not profile.exists()
    assert data.is_dir()


def test_a_declared_template_keeps_its_profile(monkeypatch, tmp_path):
    """A generated container's profile belongs to the NixOS configuration."""
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    root = _stub_profile_root(monkeypatch, tmp_path)
    profile = _make_profile(root, "box")
    config = _destroy_config(tmp_path, BOX)

    assert ctn.remove_container_profile(config, "box") is False
    assert profile.is_dir()


def test_a_profile_that_cannot_be_removed_only_warns(monkeypatch, tmp_path, capsys):
    """A leftover root must never turn a destruction into a failed command."""
    warnings: list[str] = []
    monkeypatch.setattr(ctn.privilege, "chown_invoking", lambda _path: None)
    monkeypatch.setattr(ctn, "warn", warnings.append)
    _stub_systemd_units(monkeypatch, tmp_path)
    _stub_ctn_conf_dir(monkeypatch, tmp_path)
    root = _stub_profile_root(monkeypatch, tmp_path)
    _make_profile(root, "judo")
    monkeypatch.setattr(ctn, "safe_rmtree", lambda *_args, **_kwargs: False)
    config = _destroy_config(tmp_path, BOX)
    config.home_dir = tmp_path / "home"

    ctn._destroy_stale(config, "judo", force=False)

    assert any("per-container profile" in message for message in warnings)
    assert "Destroyed the stale instance 'judo'" in capsys.readouterr().out


def test_remove_container_profile_refuses_a_name_that_escapes_the_root(
    monkeypatch, tmp_path
):
    """The path is a fixed root plus a validated name; nothing else is removable."""
    _stub_profile_root(monkeypatch, tmp_path)
    config = _destroy_config(tmp_path, BOX)

    with pytest.raises(TartarusError):
        ctn.remove_container_profile(config, "../../etc")
