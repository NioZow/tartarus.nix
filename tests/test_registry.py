"""Tests for the durable instance registry (``instances.toml``).

The registry is the only record of a spawned guest once the CLI exits, so its
failure modes are what keep ``list`` and ``destroy`` usable: a missing, empty or
unparsable file must degrade to an empty registry, a hand-written entry with
missing fields must load with defaults, unknown keys written by a newer CLI must
survive a rewrite, and the file must stay readable by the unprivileged user who
runs ``list`` even when the write happened under ``sudo``.

Run from the repository root::

    .venv/bin/python -m pytest tests/test_registry.py -v
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tartarus import privilege, registry  # noqa: E402
from tartarus.config import Config, Guest  # noqa: E402
from tartarus.errors import TartarusError  # noqa: E402


def make_config(tmp_path: Path, *guests: Guest) -> Config:
    """A config whose state root (and so the registry) lives in ``tmp_path``."""
    return Config(
        user="user",
        home_dir=tmp_path / "home",
        flake_path=Path("/home/user/.config/nixcfg"),
        system="x86_64-linux",
        state_root=tmp_path / "state",
        ssh_dir=tmp_path / "home" / ".ssh",
        ssh_ca_dir=tmp_path / "home" / ".local" / "share" / "tartarus" / "ssh",
        x509_ca_dir=tmp_path / "home" / ".local" / "share" / "tartarus" / "x509",
        enabled_guests=list(guests),
    )


BOX = Guest(name="box", kind="container", id=7)


def test_absent_file_is_an_empty_registry(tmp_path):
    """A host that never spawned anything has no file and no error."""
    config = make_config(tmp_path, BOX)

    assert registry.load(config) == {}
    assert not registry.registry_path(config).exists()


def test_empty_file_is_an_empty_registry(tmp_path):
    """A truncated-to-zero file must not raise either."""
    config = make_config(tmp_path, BOX)
    config.state_root.mkdir(parents=True)
    registry.registry_path(config).write_text("", encoding="utf-8")

    assert registry.load(config) == {}


def test_save_then_load_round_trips(tmp_path):
    """Every recorded field comes back, with `created` and `data_dir` filled in."""
    config = make_config(tmp_path, BOX)

    registry.save(
        config,
        registry.RegistryEntry(
            name="box-2",
            template="box",
            kind="container",
            autostart=True,
            mounts=["/home/user/shared:/shared"],
        ),
    )

    entry = registry.load(config)["box-2"]
    assert (entry.name, entry.template, entry.kind) == ("box-2", "box", "container")
    assert entry.autostart is True
    assert entry.mounts == ["/home/user/shared:/shared"]
    # Filled by `save`: an ISO-8601 UTC stamp and the guest's own data directory.
    assert entry.created.endswith("Z") and "T" in entry.created
    assert entry.data_dir == str(tmp_path / "state" / "instances" / "box-2")


def test_write_is_atomic_and_leaves_no_temporary_file(tmp_path):
    """The temp file is replaced, never left next to the registry."""
    config = make_config(tmp_path, BOX)
    registry.save(config, registry.RegistryEntry(name="box-2", template="box", kind="container"))
    registry.save(config, registry.RegistryEntry(name="box-3", template="box", kind="container"))

    leftovers = sorted(path.name for path in config.state_root.iterdir())
    assert leftovers == ["instances.toml"]
    assert set(registry.load(config)) == {"box-2", "box-3"}


def test_a_hand_written_entry_gets_the_missing_field_defaults(tmp_path):
    """A file without `autostart`/`kind`/`data_dir`/`template` still loads."""
    config = make_config(tmp_path, BOX)
    config.state_root.mkdir(parents=True)
    registry.registry_path(config).write_text(
        'version = 1\n\n[[instance]]\nname = "box-2"\n', encoding="utf-8"
    )

    entry = registry.load(config)["box-2"]

    assert entry.autostart is False
    assert entry.kind == "vm"
    assert entry.template == "box"
    assert entry.data_dir == str(tmp_path / "state" / "instances" / "box-2")
    assert entry.mounts == []


def test_an_unparsable_file_warns_once_and_loads_as_empty(tmp_path, capsys):
    """A corrupt registry must never brick `list` or `destroy`."""
    config = make_config(tmp_path, BOX)
    config.state_root.mkdir(parents=True)
    registry.registry_path(config).write_text("this is not TOML = = =\n", encoding="utf-8")

    assert registry.load(config) == {}

    err = capsys.readouterr().err
    assert err.count("instance registry") == 1
    assert "instances.toml" in err


def test_unknown_keys_survive_a_rewrite(tmp_path):
    """A field a newer CLI wrote is preserved by an older one's rewrite."""
    config = make_config(tmp_path, BOX)
    config.state_root.mkdir(parents=True)
    registry.registry_path(config).write_text(
        'version = 1\n\n[[instance]]\nname = "box-2"\nnote = "keep me"\n'
        "priority = 3\n",
        encoding="utf-8",
    )

    registry.save(config, registry.RegistryEntry(name="box-3", template="box", kind="container"))

    assert registry.load(config)["box-2"].extra == {"note": "keep me", "priority": 3}
    text = registry.registry_path(config).read_text(encoding="utf-8")
    assert 'note = "keep me"' in text and "priority = 3" in text


def test_the_file_is_readable_by_everyone(tmp_path):
    """Mode 0644 is what lets an unprivileged `list` read a root-run write."""
    config = make_config(tmp_path, BOX)

    registry.save(config, registry.RegistryEntry(name="box-2", template="box", kind="container"))

    mode = stat.S_IMODE(registry.registry_path(config).stat().st_mode)
    assert mode == 0o644


def test_ownership_is_handed_to_the_invoking_user_when_sudoed(tmp_path, monkeypatch):
    """A root-run save must not leave the file owned by root."""
    config = make_config(tmp_path, BOX)
    user = privilege.InvokingUser(
        uid=1234, gid=1234, name="user", home=tmp_path / "home", groups=[1234]
    )
    chowns: list[tuple[Path, int, int]] = []

    monkeypatch.setattr(privilege, "is_sudoed", lambda: True)
    monkeypatch.setattr(privilege, "invoking_user", lambda: user)
    monkeypatch.setattr(
        os, "chown", lambda path, uid, gid, **_kwargs: chowns.append((Path(path), uid, gid))
    )

    registry.save(config, registry.RegistryEntry(name="box-2", template="box", kind="container"))

    path = registry.registry_path(config)
    file_chowns = [call for call in chowns if call[0] == path]
    assert len(file_chowns) == 1
    _path, uid, gid = file_chowns[0]
    assert uid == 1234
    # The group is kept when it is already a non-root one, and set otherwise.
    assert gid in (1234, -1)


def test_remove_drops_the_entry_and_ignores_an_unknown_name(tmp_path):
    """Destroying an ad-hoc guest forgets it; a declarative one is a no-op."""
    config = make_config(tmp_path, BOX)
    registry.save(config, registry.RegistryEntry(name="box-2", template="box", kind="container"))
    registry.save(config, registry.RegistryEntry(name="box-3", template="box", kind="container"))

    assert registry.remove(config, "box-2") is True
    assert registry.remove(config, "box-2") is False
    assert registry.remove(config, "box") is False

    assert set(registry.load(config)) == {"box-3"}


def test_a_hostile_name_is_refused_before_anything_is_written(tmp_path):
    """The registry stores names that later reach state paths and argv."""
    config = make_config(tmp_path, BOX)

    with pytest.raises(TartarusError) as exc:
        registry.save(
            config,
            registry.RegistryEntry(name="../../etc", template="box", kind="container"),
        )

    assert "guest name" in str(exc.value)
    assert not config.state_root.exists()


# --- staleness is computed from the host, never stored ---------------------
#
# An entry whose container state directory and systemd unit are both gone
# describes a guest that does not exist. Storing a "stale" flag would go out of
# date the moment a state tree is removed (or recreated) by hand, so the answer
# is derived from the host's own trees at read time.


def _stub_probes(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    """Point the staleness probes at ``tmp_path`` and return (state, units)."""
    from tartarus import ctn

    state = tmp_path / "nixos-containers"
    units = tmp_path / "units"
    units.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(registry, "SYSTEM_UNIT_DIRS", (units,))
    monkeypatch.setattr(ctn, "CTN_STATE_ROOT", state)
    monkeypatch.setattr(ctn, "CTN_CONF_DIR", tmp_path / "conf")
    monkeypatch.setattr(ctn, "CTN_PROFILE_ROOT", tmp_path / "profiles")
    return state, units


def test_an_entry_with_no_state_registration_or_profile_is_stale(tmp_path, monkeypatch):
    """The shape a spawn that died before `nixos-container create` leaves."""
    from tartarus import ctn

    config = make_config(tmp_path, BOX)
    registry.save(
        config, registry.RegistryEntry(name="box-2", template="box", kind="container")
    )
    state, _units = _stub_probes(monkeypatch, tmp_path)

    assert registry.instance_is_stale(config, "box-2") is True

    (state / "box-2").mkdir(parents=True)
    assert registry.instance_is_stale(config, "box-2") is False
    (state / "box-2").rmdir()
    assert registry.instance_is_stale(config, "box-2") is True

    # `nixos-container create` leaves a registration *and* a per-container
    # profile; either one is enough for `nixos-container start` to work, so
    # neither makes the instance stale. NixOS only installs the templated
    # `container@.service`, so there is no per-instance unit file to look for.
    conf = ctn.CTN_CONF_DIR / "box-2.conf"
    conf.parent.mkdir(parents=True, exist_ok=True)
    conf.write_text("PRIVATE_NETWORK=1\n", encoding="utf-8")
    assert registry.instance_is_stale(config, "box-2") is False
    conf.unlink()

    ctn.container_profile("box-2").mkdir(parents=True)
    assert registry.instance_is_stale(config, "box-2") is False


def test_a_vm_instance_is_stale_when_its_state_dir_is_gone(tmp_path, monkeypatch):
    """A MicroVM has a state directory, not a `container@` unit."""
    config = make_config(tmp_path, BOX)
    registry.save(
        config, registry.RegistryEntry(name="plain-2", template="plain", kind="vm")
    )
    _stub_probes(monkeypatch, tmp_path)

    assert registry.instance_is_stale(config, "plain-2") is True

    config.state_dir("plain-2").mkdir(parents=True)
    assert registry.instance_is_stale(config, "plain-2") is False


def test_a_name_that_is_not_an_instance_is_never_stale(tmp_path, monkeypatch):
    """A declared-but-never-started guest stays "stopped", not "stale"."""
    config = make_config(tmp_path, BOX)
    _stub_probes(monkeypatch, tmp_path)

    assert registry.instance_is_stale(config, "box") is False
    assert registry.unit_file_exists("box") is False
