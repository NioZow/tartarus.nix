"""Ownership adoption for CA material created under ``sudo``.

``sudo tartarus start <guest>`` runs the CLI as root, so every SSH CA key, host
key and X509 file it mints is owned ``root:root`` inside the user's state tree.
The generated systemd ``ExecStartPre`` then runs the same ``ca ensure``
unprivileged through ``runuser -u <user> --``, where ``ca_key.chmod(0o600)``
dies with ``PermissionError: [Errno 1] Operation not permitted`` and the
container is never created (``start-limit-hit``, no
``/var/lib/nixos-containers`` entry).

:func:`tartarus.privilege.adopt_artifacts` is the repair: at the start of each
public ``ensure`` chokepoint it hands a pre-existing root-owned tree to the
invoking user *before* the first ``chmod``, and at the end it adopts the files
that call created. These tests pin the ordering, the recursive walk, the
symlink refusal, and the fact that an unprivileged run never ``chown``s.

Run from the repository root::

    .venv/bin/python -m pytest tests/test_ca.py -v
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

# Make the package importable when run with a bare interpreter (no venv).
SRC_PATH = Path(__file__).resolve().parents[1] / "src"
if str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))

from tartarus import ca, privilege, ssh  # noqa: E402
from tartarus.config import Config  # noqa: E402
from tartarus.errors import TartarusError  # noqa: E402

# The invoking account these tests pretend typed ``sudo``.
INVOKING_UID = 4242
INVOKING_GID = 4343


def _ca_test_config(tmp_path: Path) -> Config:
    """A ``Config`` whose CA trees live under ``tmp_path``."""
    return Config(
        user="user",
        home_dir=tmp_path,
        flake_path=tmp_path / "nixcfg",
        system="x86_64-linux",
        state_root=tmp_path / "state",
        ssh_dir=tmp_path / ".ssh",
        ssh_ca_dir=tmp_path / "ssh-ca",
        x509_ca_dir=tmp_path / "x509-ca",
    )


def _sudoed(monkeypatch, uid: int = INVOKING_UID, gid: int = INVOKING_GID) -> None:
    """Pretend the process is ``sudo``ed by ``uid``/``gid``.

    ``is_sudoed`` is the single gate ``adopt_artifacts`` consults, and
    ``invoking_user`` is the single source of the target ids, so patching those
    two covers the whole helper without inventing a passwd entry.
    """
    monkeypatch.setattr(privilege, "is_sudoed", lambda: True)
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setattr(
        privilege,
        "invoking_user",
        lambda: privilege.InvokingUser(
            uid=uid,
            gid=gid,
            name="user",
            home=Path("/home/user"),
            groups=[gid],
        ),
    )


def _chown_target(path, dir_fd) -> str:
    """The file a recorded ``chown`` acts on, resolved through ``dir_fd``.

    ``adopt_artifacts`` walks fd-relative, so an entry ``chown`` carries a bare
    name plus the open directory. Resolving it back to a full path keeps the
    assertions meaningful: a test can still name the exact file that was handed
    over, and "nothing outside the tree was touched" stays checkable.
    """
    if dir_fd is None:
        return str(path)
    try:
        directory = os.readlink(f"/proc/self/fd/{dir_fd}")
    except OSError:
        return str(path)
    return os.path.join(directory, str(path))


def _record_chown(monkeypatch, events: list) -> None:
    """Record every ``os.chown`` instead of performing it."""

    def fake_chown(path, uid, gid, **kwargs):
        events.append(("chown", _chown_target(path, kwargs.get("dir_fd")), uid, gid))

    monkeypatch.setattr(os, "chown", fake_chown)


def _record_chmod(monkeypatch, events: list) -> None:
    """Record every ``os.chmod`` instead of performing it."""

    def fake_chmod(path, mode, **kwargs):
        events.append(("chmod", str(path), mode))

    monkeypatch.setattr(os, "chmod", fake_chmod)


def _pretend_root_owned(monkeypatch) -> None:
    """Report every entry as ``root:root``, the bug's precondition.

    The suite runs unprivileged, so it cannot create root-owned files; wrapping
    ``lstat`` *and* the ``scandir`` entries the walk uses makes a temporary tree
    look exactly as ``sudo tartarus ...`` left it, which is what makes the
    run-against-root-owned-material assertions meaningful.
    """
    real_lstat = os.lstat
    real_scandir = os.scandir
    real_fstat = os.fstat

    def as_root(status: os.stat_result) -> os.stat_result:
        return os.stat_result(
            (
                status.st_mode,
                status.st_ino,
                status.st_dev,
                status.st_nlink,
                0,
                0,
                status.st_size,
                status.st_atime,
                status.st_mtime,
                status.st_ctime,
            )
        )

    class RootOwnedEntry:
        def __init__(self, entry):
            self._entry = entry
            self.path = entry.path
            self.name = entry.name

        def stat(self, *, follow_symlinks=True):
            return as_root(self._entry.stat(follow_symlinks=follow_symlinks))

    class RootOwnedScan:
        def __init__(self, entries):
            self._entries = entries

        def __enter__(self):
            return iter(self._entries)

        def __exit__(self, *exc_info):
            return False

    def fake_lstat(path, *args, **kwargs):
        return as_root(real_lstat(path, *args, **kwargs))

    def fake_fstat(fd):
        # the walk reads the root's own status from the opened descriptor
        return as_root(real_fstat(fd))

    def fake_scandir(directory):
        with real_scandir(directory) as scan:
            return RootOwnedScan([RootOwnedEntry(entry) for entry in scan])

    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "fstat", fake_fstat)
    monkeypatch.setattr(os, "scandir", fake_scandir)


# --- privilege.adopt_artifacts -------------------------------------------


def test_adopt_artifacts_is_a_noop_without_sudo(monkeypatch, tmp_path):
    """An unprivileged run never chowns: it can only create its own files."""
    monkeypatch.setattr(privilege, "is_sudoed", lambda: False)
    artifacts = tmp_path / "ssh-ca" / "ca"
    artifacts.mkdir(parents=True)
    (artifacts / "tartarus").write_text("key")

    events: list = []
    _record_chown(monkeypatch, events)
    privilege.adopt_artifacts(tmp_path / "ssh-ca")

    assert events == []


def test_adopt_artifacts_chowns_the_whole_tree_and_skips_symlinks(
    monkeypatch, tmp_path
):
    """Files, subdirectories and the root are adopted; a symlink is left alone."""
    _sudoed(monkeypatch)
    _pretend_root_owned(monkeypatch)
    root = tmp_path / "ssh-ca"
    machine_dir = root / "machines" / "microvm" / "dev"
    machine_dir.mkdir(parents=True)
    host_key = machine_dir / "ssh_host_ed25519_key"
    host_key.write_text("key")
    ca_key = root / "ca" / "tartarus"
    ca_key.parent.mkdir()
    ca_key.write_text("key")
    planted = root / "ca" / "planted"
    planted.symlink_to("/etc/shadow")

    events: list = []
    _record_chown(monkeypatch, events)
    privilege.adopt_artifacts(root)

    chowned = {path for _, path, _, _ in events}
    assert str(root) in chowned
    assert str(root / "ca") in chowned
    assert str(ca_key) in chowned
    assert str(machine_dir) in chowned
    assert str(host_key) in chowned
    assert str(planted) not in chowned
    assert {(uid, gid) for _, _, uid, gid in events} == {(INVOKING_UID, INVOKING_GID)}


def test_adopt_artifacts_ignores_a_path_that_does_not_exist_yet(monkeypatch, tmp_path):
    """A tree a later step will create is not an error."""
    _sudoed(monkeypatch)
    events: list = []
    _record_chown(monkeypatch, events)

    privilege.adopt_artifacts(tmp_path / "absent")

    assert events == []


def test_a_symlink_never_hands_over_its_target(monkeypatch, tmp_path):
    """The escalation this guards against: a planted link must not chown ``/etc/shadow``.

    The tree is user-writable, so the invoking user can point an entry at any
    file root can reach. If the ``chown`` dereferenced the link, root would hand
    that target to the invoking uid. The link is skipped by the ``lstat`` type
    check, and every ``chown`` is issued with ``follow_symlinks=False`` so even a
    swap between the check and the call cannot be redirected.
    """
    _sudoed(monkeypatch)
    _pretend_root_owned(monkeypatch)
    root = tmp_path / "ssh-ca"
    (root / "ca").mkdir(parents=True)
    outside = tmp_path / "outside-secret"
    outside.write_text("not yours")
    before = os.lstat(outside)
    link = root / "ca" / "planted"
    link.symlink_to(outside)

    calls: list = []
    monkeypatch.setattr(
        os,
        "chown",
        lambda path, uid, gid, **kwargs: calls.append(
            (_chown_target(path, kwargs.get("dir_fd")), uid, gid, kwargs)
        ),
    )
    privilege.adopt_artifacts(root)

    assert [call[0] for call in calls if call[0] in (str(outside), str(link))] == []
    after = os.lstat(outside)
    assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)
    assert link.is_symlink()
    # No chown in this run may dereference: that is what makes the race benign.
    assert all(call[3].get("follow_symlinks") is False for call in calls)
    assert str(root / "ca") in {call[0] for call in calls}


def test_a_fifo_or_socket_in_the_tree_is_skipped(monkeypatch, tmp_path):
    """Only regular files and directories are adopted, never a FIFO or socket."""
    import socket

    _sudoed(monkeypatch)
    _pretend_root_owned(monkeypatch)
    root = tmp_path / "ssh-ca"
    root.mkdir()
    regular = root / "tartarus"
    regular.write_text("key")
    fifo = root / "pipe"
    os.mkfifo(fifo)
    sock_path = root / "agent.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(sock_path))
    try:
        events: list = []
        _record_chown(monkeypatch, events)
        privilege.adopt_artifacts(root)
    finally:
        listener.close()

    chowned = [path for _, path, _, _ in events]
    assert str(regular) in chowned
    assert str(fifo) not in chowned
    assert str(sock_path) not in chowned


def test_chown_falls_back_to_lchown_when_the_keyword_is_unsupported(
    monkeypatch, tmp_path
):
    """A platform without ``follow_symlinks=`` still never dereferences a link."""
    _sudoed(monkeypatch)
    _pretend_root_owned(monkeypatch)
    key = tmp_path / "tartarus"
    key.write_text("key")

    def unsupported(path, uid, gid, **kwargs):
        raise NotImplementedError("os.chown() does not support follow_symlinks")

    landed: list = []
    monkeypatch.setattr(os, "chown", unsupported)
    monkeypatch.setattr(
        os, "lchown", lambda path, uid, gid: landed.append((str(path), uid, gid))
    )

    privilege.adopt_artifacts(key)

    assert landed == [(str(key), INVOKING_UID, INVOKING_GID)]


def test_adopt_entry_keeps_a_non_root_group(monkeypatch, tmp_path):
    """``chgrp kvm`` on a host key survives: only root's gid is replaced."""
    _sudoed(monkeypatch)
    host_key = tmp_path / "ssh_host_ed25519_key"
    host_key.write_text("key")
    events: list = []
    _record_chown(monkeypatch, events)
    user = privilege.invoking_user()

    # (st_mode, st_ino, st_dev, st_nlink, st_uid, st_gid, st_size, ...)
    kvm_owned = os.stat_result((stat.S_IFREG | 0o640, 1, 1, 1, 0, 104, 3, 0, 0, 0))
    privilege._adopt_entry(host_key, kvm_owned, user)
    root_owned = os.stat_result((stat.S_IFREG | 0o640, 1, 1, 1, 0, 0, 3, 0, 0, 0))
    privilege._adopt_entry(host_key, root_owned, user)

    assert events == [
        ("chown", str(host_key), INVOKING_UID, -1),
        ("chown", str(host_key), INVOKING_UID, INVOKING_GID),
    ]


def test_adopt_artifacts_reports_an_unexpected_error(monkeypatch, tmp_path):
    """A real failure surfaces as ``TartarusError`` instead of being swallowed."""
    _sudoed(monkeypatch)
    target = tmp_path / "ssh-ca"
    target.mkdir()

    def failing_chown(path, uid, gid, **kwargs):
        raise PermissionError(1, "Operation not permitted", str(path))

    monkeypatch.setattr(os, "chown", failing_chown)

    with pytest.raises(TartarusError, match="cannot hand"):
        privilege.adopt_artifacts(target)


def test_a_directory_swapped_for_a_symlink_never_adopts_its_target(
    monkeypatch, tmp_path
):
    """A link where a directory was must not make root walk out of the tree.

    The walk is fd-relative and opens every subdirectory with ``O_NOFOLLOW``,
    so the planted link is not a directory any more: it is skipped, and nothing
    outside the adopted tree is handed over.
    """
    _sudoed(monkeypatch)
    _pretend_root_owned(monkeypatch)
    root = tmp_path / "ssh-ca"
    root.mkdir()
    (root / "tartarus").write_text("key")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "shadow").write_text("not yours")
    link = root / "machines"
    link.symlink_to(outside, target_is_directory=True)

    events: list = []
    _record_chown(monkeypatch, events)
    privilege.adopt_artifacts(root)

    chowned = {path for _, path, _, _ in events}
    assert str(root / "tartarus") in chowned
    assert str(outside) not in chowned
    assert str(outside / "shadow") not in chowned
    assert str(link) not in chowned
    assert not [path for path in chowned if path.startswith(str(outside))]


def test_a_tree_deeper_than_the_cap_is_refused(monkeypatch, tmp_path):
    """A crafted deep tree fails reportably instead of raising RecursionError."""
    _sudoed(monkeypatch)
    root = tmp_path / "ssh-ca"
    deepest = root
    for index in range(privilege._ADOPT_MAX_DEPTH + 2):
        deepest = deepest / f"level-{index}"
    deepest.mkdir(parents=True)

    events: list = []
    _record_chown(monkeypatch, events)

    with pytest.raises(TartarusError, match="nested deeper"):
        privilege.adopt_artifacts(root)


def test_an_entry_on_another_device_is_not_descended(monkeypatch, tmp_path):
    """A user-mounted filesystem inside the tree is left alone, not walked."""
    _sudoed(monkeypatch)
    root = tmp_path / "ssh-ca"
    foreign = root / "mnt"
    foreign.mkdir(parents=True)
    (foreign / "shadow").write_text("not yours")
    (root / "tartarus").write_text("key")

    real_scandir = os.scandir

    class ForeignEntry:
        def __init__(self, entry):
            self._entry = entry
            self.name = entry.name
            self.path = entry.path

        def stat(self, *, follow_symlinks=True):
            status = self._entry.stat(follow_symlinks=follow_symlinks)
            # report the mounted subtree on a different device, as a real
            # mount would
            device = status.st_dev + (1 if self.name == foreign.name else 0)
            return os.stat_result(
                (
                    status.st_mode,
                    status.st_ino,
                    device,
                    status.st_nlink,
                    status.st_uid,
                    status.st_gid,
                    status.st_size,
                    status.st_atime,
                    status.st_mtime,
                    status.st_ctime,
                )
            )

    class ForeignScan:
        def __init__(self, entries):
            self._entries = entries

        def __enter__(self):
            return iter(self._entries)

        def __exit__(self, *exc_info):
            return False

    def fake_scandir(directory):
        with real_scandir(directory) as scan:
            return ForeignScan([ForeignEntry(entry) for entry in scan])

    monkeypatch.setattr(os, "scandir", fake_scandir)
    events: list = []
    _record_chown(monkeypatch, events)
    privilege.adopt_artifacts(root)

    chowned = {path for _, path, _, _ in events}
    assert str(root / "tartarus") in chowned
    assert str(foreign) not in chowned
    assert str(foreign / "shadow") not in chowned


def test_a_failing_ensure_body_still_adopts(monkeypatch, tmp_path):
    """The trailing pass runs in ``finally``: a raise must not skip the repair."""
    _sudoed(monkeypatch)
    _pretend_root_owned(monkeypatch)
    config = _ca_test_config(tmp_path)
    ca_key = config.ssh_ca_dir / "ca" / ca.SSH_CA_NAME
    ca_key.parent.mkdir(parents=True)
    ca_key.write_text("pre-existing root-owned key")

    events: list = []
    _record_chown(monkeypatch, events)

    def explode(config: Config, kind: str, name: str) -> None:
        raise TartarusError("signing failed")

    monkeypatch.setattr(ca, "_ensure_ssh_ca", lambda config: None)
    monkeypatch.setattr(ca, "_sign_ssh_host_key", explode)

    with pytest.raises(TartarusError, match="signing failed"):
        ca.ensure_ssh_host_key(config, "microvm", "dev")

    chowned = [path for _, path, _, _ in events]
    # once before the body, once in the trailing pass even though it raised
    assert chowned.count(str(ca_key)) >= 2


def _adopt_fails_after_the_leading_pass(monkeypatch, message: str) -> list[int]:
    """Make ``_adopt`` succeed once, then fail on every later call.

    The leading ``_adopt`` in each ``ensure`` must keep working (it is the pass
    that repairs a pre-existing root-owned tree), so only the trailing call is
    made to fail. The returned list counts the calls, which lets a test prove the
    trailing pass was attempted even when it failed.
    """
    calls: list[int] = []

    def adopt(config: Config) -> None:
        calls.append(1)
        if len(calls) > 1:
            raise TartarusError(message)

    monkeypatch.setattr(ca, "_adopt", adopt)
    return calls


def test_a_failing_trailing_adopt_does_not_mask_the_body_error(monkeypatch, tmp_path):
    """The body's exception is the real cause and must survive the trailing pass."""
    config = _ca_test_config(tmp_path)
    calls = _adopt_fails_after_the_leading_pass(monkeypatch, "cannot hand over")

    def explode(config: Config, kind: str, name: str) -> None:
        raise TartarusError("boom")

    monkeypatch.setattr(ca, "_ensure_ssh_ca", lambda config: None)
    monkeypatch.setattr(ca, "_sign_ssh_host_key", explode)

    with pytest.raises(TartarusError, match="^boom$"):
        ca.ensure_ssh_host_key(config, "microvm", "dev")

    # the trailing pass still ran, it just could not replace "boom"
    assert len(calls) == 2


def test_a_failing_trailing_adopt_after_a_successful_body_is_reported(
    monkeypatch, tmp_path
):
    """Nothing else would report a tree left root-owned, so this failure surfaces."""
    config = _ca_test_config(tmp_path)
    _adopt_fails_after_the_leading_pass(monkeypatch, "cannot hand over")

    monkeypatch.setattr(ca, "_ensure_ssh_ca", lambda config: None)
    monkeypatch.setattr(ca, "_sign_ssh_host_key", lambda config, kind, name: None)

    with pytest.raises(TartarusError) as excinfo:
        ca.ensure_ssh_host_key(config, "microvm", "dev")

    message = str(excinfo.value)
    assert "could not be adopted" in message
    assert str(config.ssh_ca_dir) in message


def test_known_hosts_trs_is_adopted_even_without_a_ca(monkeypatch, tmp_path):
    """The early return for a missing ``ca.pub`` must not skip the repair."""
    _sudoed(monkeypatch)
    _pretend_root_owned(monkeypatch)
    config = _ca_test_config(tmp_path)
    target = ssh.known_hosts_trs(config)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("stale content\n")
    missing_ca = tmp_path / "ca" / "tartarus.pub"

    events: list = []
    _record_chown(monkeypatch, events)
    ssh.ensure_known_hosts_trs(config, missing_ca)

    assert str(target) in {path for _, path, _, _ in events}
    assert target.read_text() == "stale content\n"


# --- ordering inside the ensure chokepoints -------------------------------


def test_ssh_ca_is_chowned_before_the_key_is_chmoded(monkeypatch, tmp_path):
    """The real bug: ``chmod`` on a root-owned CA key must not run first."""
    _sudoed(monkeypatch)
    _pretend_root_owned(monkeypatch)
    config = _ca_test_config(tmp_path)
    ca_dir = config.ssh_ca_dir / "ca"
    ca_dir.mkdir(parents=True)
    ca_key = ca_dir / ca.SSH_CA_NAME
    ca_key.write_text("pre-existing root-owned key")

    events: list = []
    _record_chown(monkeypatch, events)
    _record_chmod(monkeypatch, events)

    def fake_tool(command: list[str]) -> None:
        # Stand in for ssh-keygen: the pre-existing CA key is reused, the guest
        # host key is "generated" by writing the file the tool would write.
        events.append(("run", command[0]))
        for index, argument in enumerate(command):
            if argument in ("-f", "-out") and index + 1 < len(command):
                Path(command[index + 1]).write_text("stub")

    monkeypatch.setattr(ca, "_run", fake_tool)

    ca.ensure_ssh_host_key(config, "microvm", "dev")

    chown_indexes = [
        index
        for index, event in enumerate(events)
        if event[0] == "chown" and event[1] == str(ca_key)
    ]
    chmod_indexes = [
        index
        for index, event in enumerate(events)
        if event[0] == "chmod" and event[1] == str(ca_key)
    ]
    assert chown_indexes and chmod_indexes
    assert min(chown_indexes) < min(chmod_indexes)
    assert events[chown_indexes[0]][2:] == (INVOKING_UID, INVOKING_GID)
    # The guest host key, created during this call, is adopted as well.
    host_key = ca.ssh_machine_dir(config, "microvm", "dev") / ca.SSH_HOST_KEY_NAME
    assert ("chown", str(host_key), INVOKING_UID, INVOKING_GID) in [
        event for event in events if event[0] == "chown"
    ]


def test_x509_client_material_created_by_the_call_is_adopted(monkeypatch, tmp_path):
    """The second pass adopts files this call created, after it created them."""
    _sudoed(monkeypatch)
    _pretend_root_owned(monkeypatch)
    config = _ca_test_config(tmp_path)
    events: list = []

    def fake_openssl(command: list[str]) -> None:
        # openssl/ssh-keygen write their output paths; record the creation so
        # the test can prove adoption happens afterwards.
        for index, argument in enumerate(command):
            if argument in ("-out", "-f") and index + 1 < len(command):
                output = Path(command[index + 1])
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text("stub")
                events.append(("create", str(output)))

    monkeypatch.setattr(ca, "_run", fake_openssl)
    _record_chown(monkeypatch, events)

    ca.ensure_x509_client_cert(config, "microvm", "dev")

    client_key = ca.x509_machine_dir(config, "microvm", "dev") / "client.key"
    client_crt = ca.x509_machine_dir(config, "microvm", "dev") / "client.crt"
    for artifact in (client_key, client_crt):
        chowns = [
            index
            for index, event in enumerate(events)
            if event[0] == "chown" and event[1] == str(artifact)
        ]
        creates = [
            index
            for index, event in enumerate(events)
            if event[0] == "create" and event[1] == str(artifact)
        ]
        assert len(creates) == 1
        assert chowns and min(chowns) > creates[0]
        assert events[chowns[-1]][2:] == (INVOKING_UID, INVOKING_GID)


def test_machine_dirs_are_owned_by_the_invoking_user(monkeypatch, tmp_path):
    """Every directory an ``ensure`` creates is handed over as it is created.

    ``sudo tartarus ...`` creates these directories with ``mkdir`` while running
    as root, so without an explicit ownership change they stay ``root:root``
    inside the user's tree -- and the unprivileged ``ExecStartPre`` cannot write
    into a directory it does not own, which is the install-time failure this
    guards. ``effective_root`` is the kernel-level check (not the patchable
    ``is_root``), so it is mocked true together with a fake invoking uid; a
    ``chown`` to uid 0 for any of these directories would be the bug itself.
    """
    _sudoed(monkeypatch)
    monkeypatch.setattr(privilege, "effective_root", lambda: True)
    config = _ca_test_config(tmp_path)

    def fake_tool(command: list[str]) -> None:
        # stand in for ssh-keygen/openssl: write the path each run would create.
        # ssh-keygen also writes `<key>.pub` next to a `-f <key>` keypair, and
        # the CA path chmods it, so the public half must exist too.
        for index, argument in enumerate(command):
            if argument in ("-f", "-out") and index + 1 < len(command):
                target = Path(command[index + 1])
                target.write_text("stub")
                if argument == "-f":
                    target.with_name(f"{target.name}.pub").write_text("stub")
        # `ssh-keygen -s <ca> ... <key>.pub` writes `<key>-cert.pub`, with the
        # `.pub` suffix replaced rather than appended.
        if "-s" in command:
            signed = Path(command[-1])
            base = signed.name.removesuffix(".pub")
            signed.with_name(f"{base}-cert.pub").write_text("stub")

    monkeypatch.setattr(ca, "_run", fake_tool)
    events: list = []
    _record_chown(monkeypatch, events)

    ca._ensure_ssh_ca(config)
    ca._sign_ssh_host_key(config, "microvm", "dev")
    ca._ensure_x509_ca(config)
    ca._ensure_x509_host_cert(config)
    ca._ensure_x509_client_cert(config, "microvm", "dev")
    ca._ensure_x509_admin_cert(config)

    created = [
        config.ssh_ca_dir / "ca",
        ca.ssh_machine_dir(config, "microvm", "dev"),
        config.x509_ca_dir / "ca",
        config.x509_ca_dir / "host",
        ca.x509_machine_dir(config, "microvm", "dev"),
        ca.x509_machine_dir(config, "host", "admin"),
    ]
    # `parents=True` also creates `machines/` and `machines/<kind>/`; leaving
    # either of them root-owned is the same defect one level up.
    created += [
        config.ssh_ca_dir / "machines",
        config.ssh_ca_dir / "machines" / "microvm",
        config.x509_ca_dir / "machines",
        config.x509_ca_dir / "machines" / "microvm",
    ]

    chowned_uids = {path: uid for _, path, uid, _ in events}
    for directory in created:
        assert chowned_uids.get(str(directory)) == INVOKING_UID
    # and never to root, on either id: a gid of 0 would be as unrepairable
    assert [
        event
        for event in events
        if event[1] in {str(d) for d in created} and 0 in event[2:]
    ] == []


def test_ensure_vm_certs_adopts_both_trees(monkeypatch, tmp_path):
    """The composite chokepoint repairs the SSH and X509 trees, first and last."""
    _sudoed(monkeypatch)
    config = _ca_test_config(tmp_path)
    (config.ssh_ca_dir / "ca").mkdir(parents=True)
    (config.ssh_ca_dir / "ca" / ca.SSH_CA_NAME).write_text("key")
    (config.x509_ca_dir / "ca").mkdir(parents=True)
    (config.x509_ca_dir / "ca" / ca.X509_CA_KEY_NAME).write_text("key")

    events: list = []
    _record_chown(monkeypatch, events)
    monkeypatch.setattr(ca, "_ensure_ssh_ca", lambda config: None)
    monkeypatch.setattr(ca, "_sign_ssh_host_key", lambda config, kind, name: None)
    monkeypatch.setattr(ca, "_ensure_x509_ca", lambda config: None)
    monkeypatch.setattr(ca, "_ensure_x509_host_cert", lambda config: None)
    monkeypatch.setattr(ca, "_ensure_x509_client_cert", lambda config, kind, name: None)
    monkeypatch.setattr(ca.ssh, "ensure_user_ssh_key", lambda config: None)
    monkeypatch.setattr(ca.ssh, "ensure_known_hosts_trs", lambda config, ca_pub: None)

    ca.ensure_vm_certs(config, "dev")

    chowned = [path for _, path, _, _ in events]
    ssh_ca_key = str(config.ssh_ca_dir / "ca" / ca.SSH_CA_NAME)
    x509_ca_key = str(config.x509_ca_dir / "ca" / ca.X509_CA_KEY_NAME)
    # Repaired before the work (the SSH tree first) and again afterwards.
    assert chowned[0] == str(config.ssh_ca_dir)
    assert chowned.count(str(config.ssh_ca_dir)) >= 2
    assert chowned.count(str(config.x509_ca_dir)) >= 2
    assert chowned.count(ssh_ca_key) >= 2
    assert chowned.count(x509_ca_key) >= 2
