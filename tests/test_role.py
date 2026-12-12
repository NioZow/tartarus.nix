"""Tests for per-guest ``role`` (``template`` / ``service`` / ``null``).

A guest's ``role`` states what it is for, and the CLI refuses the commands the
role forbids: a ``template`` exists only to be spawned from (so it cannot be
started or SSH'd into), while a ``service`` is a long-lived singleton (so it
cannot itself be spawned from). ``null`` -- the default, and every guest that
does not declare a role -- is unaffected. There is deliberately no override
flag, so these refusals are hard.

Run from the repository root::

    .venv/bin/python -m pytest tests/test_role.py -v
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Make the package importable when run with a bare interpreter (no venv).
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tartarus import cli, listing  # noqa: E402
from tartarus.config import Config, Guest, _parse_guests, refuse_role  # noqa: E402
from tartarus.errors import TartarusError  # noqa: E402


def make_config(*guests: Guest) -> Config:
    """A minimal resolved Config carrying *guests* as the enabled set."""
    return Config(
        user="user",
        home_dir=Path("/home/user"),
        flake_path=Path("/home/user/.config/nixcfg"),
        system="aarch64-linux",
        state_root=Path("/home/user/.local/state/tartarus"),
        ssh_dir=Path("/home/user/.ssh"),
        ssh_ca_dir=Path("/home/user/.local/share/tartarus/ssh"),
        x509_ca_dir=Path("/home/user/.local/share/tartarus/x509"),
        enabled_guests=list(guests),
    )


BASE = Guest(name="base", kind="vm", id=3, role="template")
PLAIN = Guest(name="plain", kind="vm", id=4)
LITELLM = Guest(name="litellm", kind="container", id=12, role="service")
CTF = Guest(name="ctf", kind="container", id=20)


@pytest.fixture
def stub_dispatch(monkeypatch):
    """Patch the CLI onto *config* and record every dispatch it reaches.

    ``require_flake`` is stubbed out because no nix call may run in a unit
    test, and the dispatchers append their command name rather than acting.
    """
    reached: list[str] = []

    def _apply(config: Config) -> list[str]:
        monkeypatch.setattr(cli, "load_config", lambda *a, **k: config)
        monkeypatch.setattr(cli.flake, "require_flake", lambda _config: None)
        monkeypatch.setattr(cli.vm, "dispatch", lambda _c, a: reached.append(a.command))
        monkeypatch.setattr(cli.ctn, "dispatch", lambda _c, a: reached.append(a.command))
        return reached

    return _apply


# --- `role = "template"`: not startable, not SSH-able ---------------------


def test_template_cannot_start(stub_dispatch, capsys):
    reached = stub_dispatch(make_config(BASE, PLAIN))

    with pytest.raises(SystemExit) as exc:
        cli.main(["start", "base"])

    assert exc.value.code == 1
    err = capsys.readouterr().err
    # The message names the template, the refused command and a way forward.
    assert "'base' is a template" in err
    assert "`start` is not allowed" in err
    assert "plain" in err
    # The refusal happens before any work: dispatch was never reached.
    assert reached == []


def test_template_cannot_ssh(stub_dispatch, capsys):
    reached = stub_dispatch(make_config(BASE, PLAIN))

    with pytest.raises(SystemExit) as exc:
        cli.main(["ssh", "base"])

    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "'base' is a template" in err
    assert "`ssh` is not allowed" in err
    assert reached == []


def test_template_is_still_a_valid_spawn_source(stub_dispatch):
    # `spawn` reads a template, so it must reach the dispatcher untouched.
    reached = stub_dispatch(make_config(BASE, PLAIN))

    cli.main(["spawn", "base"])

    assert reached == ["spawn"]


# --- `role = "service"`: not spawnable ------------------------------------


def test_service_cannot_spawn(stub_dispatch, capsys):
    reached = stub_dispatch(make_config(LITELLM, CTF))

    with pytest.raises(SystemExit) as exc:
        cli.main(["--container", "spawn", "litellm"])

    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "'litellm' is a long-lived service" in err
    # The hint names the guests that *can* be spawned from.
    assert "ctf" in err
    assert reached == []


def test_service_start_and_ssh_are_unaffected(stub_dispatch):
    # A service is started and SSH'd into normally; only spawning is refused.
    reached = stub_dispatch(make_config(LITELLM, CTF))

    cli.main(["--container", "start", "litellm"])
    cli.main(["--container", "ssh", "litellm"])

    assert reached == ["start", "ssh"]


# --- `role = null`: unchanged behaviour ----------------------------------


def test_null_role_is_unaffected(stub_dispatch):
    reached = stub_dispatch(make_config(PLAIN, CTF))

    cli.main(["start", "plain"])
    cli.main(["ssh", "plain"])
    cli.main(["spawn", "plain"])
    cli.main(["--container", "spawn", "ctf"])

    assert reached == ["start", "ssh", "spawn", "spawn"]


def test_null_role_entry_renders_as_before(capsys, monkeypatch):
    # With no role, the TYPE cell carries no suffix at all.
    entries = [{"kind": "vm", "name": "plain", "type": "template", "status": "stopped", "pid": None, "cid": None}]
    monkeypatch.setattr(listing.vm, "collect_instances", lambda _c: [dict(e) for e in entries])
    monkeypatch.setattr(listing.ctn, "collect_instances", lambda _c: [])

    listing.action_list(make_config(PLAIN), json_output=False)

    lines = capsys.readouterr().out.splitlines()
    # Scope both checks to this guest's own row: a whole-table scan would break
    # on any "(" elsewhere in the table (a future DETAIL column, a port range).
    plain = next(line for line in lines if line.startswith("| plain "))
    assert "template" in plain
    assert "(" not in plain


# --- `refuse_role` in isolation ------------------------------------------


def test_refuse_role_ignores_other_commands():
    # A command outside both sets is left alone, whatever the role is.
    config = make_config(BASE, LITELLM)
    refuse_role(config, BASE, "status")
    refuse_role(config, LITELLM, "status")


def test_refuse_role_without_alternatives_says_so():
    # A lone service still produces an actionable message, not an empty list.
    config = make_config(LITELLM)
    with pytest.raises(TartarusError) as exc:
        refuse_role(config, LITELLM, "spawn")
    assert "enable an ordinary guest to spawn from" in str(exc.value)


# --- parsing -------------------------------------------------------------


def test_role_defaults_to_none_when_absent():
    guests = _parse_guests([{"name": "plain", "kind": "vm", "id": 3}])
    assert guests[0].role is None


@pytest.mark.parametrize("role", ["template", "service"])
def test_role_accepts_the_known_values(role):
    guests = _parse_guests([{"name": "g", "kind": "vm", "id": 3, "role": role}])
    assert guests[0].role == role


def test_role_rejects_unknown_value():
    with pytest.raises(TartarusError) as exc:
        _parse_guests([{"name": "g", "kind": "vm", "id": 3, "role": "bogus"}])
    message = str(exc.value)
    assert "`role` must be" in message
    assert "bogus" in message


def test_role_rejects_the_legacy_normal_spelling():
    # There is no "normal": `null` means normal.
    with pytest.raises(TartarusError):
        _parse_guests([{"name": "g", "kind": "vm", "id": 3, "role": "normal"}])


# --- `list` rendering + JSON key -----------------------------------------


def test_list_marks_roles_in_the_type_column(monkeypatch, capsys):
    vm_entries = [
        {"name": "base", "type": "template", "status": "stopped", "pid": None, "cid": None},
    ]
    ctn_entries = [
        {"name": "litellm", "type": "template", "status": "stopped", "address": "10.201.0.12", "host": None},
    ]
    monkeypatch.setattr(listing.vm, "collect_instances", lambda _c: [dict(e) for e in vm_entries])
    monkeypatch.setattr(listing.ctn, "collect_instances", lambda _c: [dict(e) for e in ctn_entries])

    listing.action_list(make_config(BASE, LITELLM), json_output=False)

    lines = capsys.readouterr().out.splitlines()
    base = next(line for line in lines if line.startswith("| base "))
    litellm = next(line for line in lines if line.startswith("| litellm "))
    assert "template (template)" in base
    assert "template (service)" in litellm


def test_list_json_carries_the_role_key(monkeypatch, capsys):
    import json

    vm_entries = [{"name": "base", "type": "template", "status": "stopped", "pid": None, "cid": None}]
    ctn_entries = [
        {"name": "litellm", "type": "template", "status": "stopped", "address": None, "host": None},
    ]
    monkeypatch.setattr(listing.vm, "collect_instances", lambda _c: [dict(e) for e in vm_entries])
    monkeypatch.setattr(listing.ctn, "collect_instances", lambda _c: [dict(e) for e in ctn_entries])

    listing.action_list(make_config(BASE, LITELLM), json_output=True)

    entries = {entry["name"]: entry for entry in json.loads(capsys.readouterr().out)}
    assert entries["base"]["role"] == "template"
    assert entries["litellm"]["role"] == "service"


def test_instance_inherits_its_template_role(monkeypatch, capsys):
    import json

    vm_entries = [
        {"name": "base-2", "type": "instance", "status": "stopped", "pid": None, "cid": None},
    ]
    monkeypatch.setattr(listing.vm, "collect_instances", lambda _c: [dict(e) for e in vm_entries])
    monkeypatch.setattr(listing.ctn, "collect_instances", lambda _c: [])

    listing.action_list(make_config(BASE), json_output=True)

    entries = json.loads(capsys.readouterr().out)
    assert entries[0]["role"] == "template"
