"""Tests for ``tartarus ip <container>``.

A native container (``host = null``) lives on the host's ``trs1`` bridge. Its
registration records no ``LOCAL_ADDRESS`` (it is declared with a bridge only),
but the host records the guest id it assigned, so ``ip`` derives the static
address from it and works unprivileged. A nested container (``host = "<vm>"``)
lives on its container-host VM's inner bridge and has no host-reachable
address, so ``ip`` refuses it.

Run from the repository root::

    .venv/bin/python -m pytest tests/test_ctn_ip.py -v
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tartarus import ctn  # noqa: E402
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
DNS = Guest(name="dns", kind="container", id=3)
# A guest the host recorded without an id (an old config.toml, or an entry the
# id assignment never covered): no static address can be derived for it.
NO_ID = Guest(name="box", kind="container", id=None)

# What the host bridge actually reported for the running `dns` guest while this
# resolution path was written (`ip neigh show dev trs1`):
#     10.201.0.3 lladdr aa:20:65:fe:fb:9e REACHABLE
# It is the observation the id derivation is checked against: the address the
# formula produces for `dns` is the one the guest really answers on, and the MAC
# is what the host learned from the guest's own veth peer.
OBSERVED_BRIDGE_NEIGHBOURS = {"10.201.0.3": "aa:20:65:fe:fb:9e"}


def _patch_common(monkeypatch) -> None:
    monkeypatch.setattr(ctn, "require_template", lambda *_a, **_k: None)


def test_native_container_prints_its_local_address(monkeypatch, capsys):
    config = make_config(BOX)
    _patch_common(monkeypatch)
    monkeypatch.setattr(ctn, "base_name", lambda _c, _n: "box")
    monkeypatch.setattr(ctn, "list_conf_names", lambda: {"box"})
    monkeypatch.setattr(ctn, "is_running", lambda _n: True)
    monkeypatch.setattr(ctn, "read_local_address", lambda _n: "10.201.0.7")

    ctn.action_ip(config, "box")

    assert capsys.readouterr().out.strip() == "10.201.0.7"


def test_nested_container_is_refused(monkeypatch, capsys):
    config = make_config(CH, INNER)
    _patch_common(monkeypatch)
    monkeypatch.setattr(ctn, "base_name", lambda _c, _n: "inner")

    with pytest.raises(TartarusError) as exc:
        ctn.action_ip(config, "inner")

    message = str(exc.value)
    assert "nested container" in message
    assert "ch" in message
    assert "tartarus --container ssh inner" in message
    # The refusal must reach the user as an error, not a bogus address.
    assert capsys.readouterr().out == ""


def test_NOT_provisioned_container_is_refused(monkeypatch, capsys):
    config = make_config(BOX)
    _patch_common(monkeypatch)
    monkeypatch.setattr(ctn, "base_name", lambda _c, _n: "box")
    monkeypatch.setattr(ctn, "list_conf_names", lambda: set())

    with pytest.raises(SystemExit) as exc:
        ctn.action_ip(config, "box")
    assert exc.value.code == 1
    assert "not provisioned" in capsys.readouterr().err


def test_stopped_container_is_refused(monkeypatch, capsys):
    config = make_config(BOX)
    _patch_common(monkeypatch)
    monkeypatch.setattr(ctn, "base_name", lambda _c, _n: "box")
    monkeypatch.setattr(ctn, "list_conf_names", lambda: {"box"})
    monkeypatch.setattr(ctn, "is_running", lambda _n: False)

    with pytest.raises(SystemExit) as exc:
        ctn.action_ip(config, "box")
    assert exc.value.code == 1
    assert "is not running" in capsys.readouterr().err


def test_unrecorded_address_without_an_id_asks_for_root(monkeypatch, capsys):
    # A declarative container records no `LOCAL_ADDRESS` (it is declared with a
    # bridge only). When the host also records no id for it, there is no static
    # address to derive either, so the only remaining source is the running
    # container's network namespace, which needs root: `ip` must say so instead
    # of printing a guess. `test_ctn.py` covers the root path that reads it.
    config = make_config(NO_ID)
    _patch_common(monkeypatch)
    monkeypatch.setattr(ctn, "base_name", lambda _c, _n: "box")
    monkeypatch.setattr(ctn, "list_conf_names", lambda: {"box"})
    monkeypatch.setattr(ctn, "is_running", lambda _n: True)
    monkeypatch.setattr(ctn, "read_local_address", lambda _n: None)
    monkeypatch.setattr(ctn.privilege, "is_root", lambda: False)

    with pytest.raises(TartarusError) as exc:
        ctn.action_ip(config, "box")

    assert "sudo tartarus ip box" in str(exc.value)
    assert capsys.readouterr().out == ""


def _patch_unprivileged(monkeypatch, name: str, conf_names: set[str]) -> None:
    """Arrange the unprivileged case: registered, running, no conf address."""
    _patch_common(monkeypatch)
    monkeypatch.setattr(ctn, "base_name", lambda _c, _n: name.split("-")[0])
    monkeypatch.setattr(ctn, "list_conf_names", lambda: conf_names)
    monkeypatch.setattr(ctn, "is_running", lambda _n: True)
    monkeypatch.setattr(ctn, "read_local_address", lambda _n: None)
    monkeypatch.setattr(ctn.privilege, "is_root", lambda: False)


def test_unprivileged_ip_derives_the_address_from_the_recorded_id(monkeypatch, capsys):
    # `trs ip dns` must work without root: the host recorded `dns` with id 3 in
    # config.toml, and both the host and the guest configure the address from
    # that id, so it is known without reading the guest's netns.
    config = make_config(DNS)
    _patch_unprivileged(monkeypatch, "dns", {"dns"})

    ctn.action_ip(config, "dns")

    captured = capsys.readouterr()
    assert captured.out.strip() == "10.201.0.3"
    assert "guest id 3" in captured.err


def test_derived_address_matches_the_host_formula_and_the_live_guest():
    # `nix/lib/ids.nix:39` (`mkCtnIP = id: "10.201.0.${toString id}"`) is the one
    # formula the host (`nix/host/instances.nix:100`) and the guest
    # (`nix/guest/platform.nix:82`) both apply to the id that `assignIds`
    # (`nix/host/instances.nix:80`) produced and `config.toml` records
    # (`nix/host/config.nix:100`).
    assert ctn.derived_address(3) == "10.201.0.3"
    assert ctn.derived_address(7) == "10.201.0.7"
    # The value the formula gives `dns` is the address the running container was
    # observed at on the host bridge (`ip neigh show dev trs1`).
    assert ctn.derived_address(3) in OBSERVED_BRIDGE_NEIGHBOURS
    # Nothing is derived from an id that does not name a guest: no id at all,
    # the bridge's own address (.1) and the broadcast address (.255).
    assert ctn.derived_address(None) is None
    assert ctn.derived_address(1) is None
    assert ctn.derived_address(255) is None


def test_conf_local_address_still_wins_over_the_derivation(monkeypatch, capsys):
    # An ad-hoc instance records its own address, which must stay authoritative
    # even though its base template's id would derive a different one.
    config = make_config(DNS)
    _patch_common(monkeypatch)
    monkeypatch.setattr(ctn, "base_name", lambda _c, _n: "dns")
    monkeypatch.setattr(ctn, "list_conf_names", lambda: {"dns-2"})
    monkeypatch.setattr(ctn, "is_running", lambda _n: True)
    monkeypatch.setattr(ctn, "read_local_address", lambda _n: "10.201.0.150")

    ctn.action_ip(config, "dns-2")

    captured = capsys.readouterr()
    assert captured.out.strip() == "10.201.0.150"
    assert "registration file" in captured.err


def test_instance_never_borrows_its_base_guest_id(monkeypatch, capsys):
    # An instance name is not the guest whose id is recorded: deriving the base
    # template's address for `dns-2` would name the wrong container, so it must
    # still ask for root rather than print `10.201.0.3`.
    config = make_config(DNS)
    _patch_unprivileged(monkeypatch, "dns", {"dns-2"})

    with pytest.raises(TartarusError) as exc:
        ctn.action_ip(config, "dns-2")

    assert "sudo tartarus ip dns-2" in str(exc.value)
    assert capsys.readouterr().out == ""


def test_root_live_read_is_preferred_over_the_derivation(monkeypatch, capsys):
    # Root keeps the running container's own namespace as the refinement: it is
    # what the guest actually has, even if that ever diverges from the formula.
    monkeypatch.setattr(ctn, "read_local_address", lambda _n: None)
    monkeypatch.setattr(ctn.privilege, "is_root", lambda: True)
    monkeypatch.setattr(ctn, "read_running_address", lambda _n: "10.201.0.44")

    address, source = ctn.container_address("dns", 3)

    assert address == "10.201.0.44"
    assert "network namespace" in source


def test_stopped_container_still_errors_on_the_unit(monkeypatch, capsys):
    # Derivation never resurrects a guest the host says is down.
    config = make_config(DNS)
    _patch_common(monkeypatch)
    monkeypatch.setattr(ctn, "base_name", lambda _c, _n: "dns")
    monkeypatch.setattr(ctn, "list_conf_names", lambda: {"dns"})
    monkeypatch.setattr(ctn, "is_running", lambda _n: False)
    monkeypatch.setattr(ctn.privilege, "is_root", lambda: False)

    with pytest.raises(SystemExit) as exc:
        ctn.action_ip(config, "dns")

    assert exc.value.code == 1
    assert "is not running" in capsys.readouterr().err
