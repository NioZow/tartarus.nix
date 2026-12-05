"""Tests for the runtime-mount host CLI skeleton (``tartarus.mounts``)."""

from __future__ import annotations

import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tartarus import mounts, process, ssh  # noqa: E402
from tartarus.config import Config, Guest  # noqa: E402
from tartarus.errors import TartarusError  # noqa: E402


def make_config(state_root: Path, *guests: Guest) -> Config:
    return Config(
        user="user",
        home_dir=Path("/home/user"),
        flake_path=Path("/home/user/.config/nixcfg"),
        system="aarch64-linux",
        state_root=state_root,
        ssh_dir=Path("/home/user/.ssh"),
        ssh_ca_dir=Path("/home/user/.local/share/tartarus/ssh"),
        x509_ca_dir=Path("/home/user/.local/share/tartarus/x509"),
        enabled_guests=list(guests),
    )


VAULT = Guest(name="vault", kind="vm", id=3)
BOX = Guest(name="box", kind="container", id=4)


# --- parse_spec -----------------------------------------------------------


def test_parse_spec_absolute(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    host, target = mounts.parse_spec(f"{source}:/home/user/src")
    assert host == source.resolve()
    assert target == "/home/user/src"


def test_parse_spec_relative_uses_supplied_cwd(tmp_path):
    (tmp_path / "src").mkdir()
    host, target = mounts.parse_spec("src:/home/user/src", cwd=tmp_path)
    assert host == (tmp_path / "src").resolve()
    assert target == "/home/user/src"


def test_parse_spec_expands_tilde(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "src").mkdir()
    host, target = mounts.parse_spec("~/src:/home/user/src")
    assert host == (tmp_path / "src").resolve()
    assert target == "/home/user/src"


def test_parse_spec_rejects_missing_host_path(tmp_path):
    with pytest.raises(TartarusError, match="does not exist"):
        mounts.parse_spec(f"{tmp_path / 'nope'}:/mnt")


def test_parse_spec_rejects_file(tmp_path):
    file_path = tmp_path / "file"
    file_path.write_text("x")
    with pytest.raises(TartarusError, match="not a directory"):
        mounts.parse_spec(f"{file_path}:/mnt")


@pytest.mark.parametrize("value", [":/mnt", "/tmp:", "just-a-path"])
def test_parse_spec_rejects_empty_or_missing_sides(tmp_path, value):
    with pytest.raises(TartarusError, match="invalid mount spec"):
        mounts.parse_spec(value)


def test_parse_spec_rejects_relative_guest_path(tmp_path):
    (tmp_path / "src").mkdir()
    with pytest.raises(TartarusError, match="must be absolute"):
        mounts.parse_spec(f"{tmp_path / 'src'}:mnt")


def test_parse_spec_expands_guest_tilde(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    host, target = mounts.parse_spec(f"{source}:~/src")
    assert host == source.resolve()
    assert target == "/home/user/src"


# --- validate_target ------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("/home/user/src", "/home/user/src"),
        ("/a/../b", "/b"),
        ("/a/b/../c", "/a/c"),
    ],
)
def test_validate_target_accepts(value, expected):
    assert mounts.validate_target(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "/",
        "/proc",
        "/proc/x",
        "/sys",
        "/sys/kernel",
        "/dev",
        "/dev/shm",
        "/run/tartarus-mount",
        "/run/tartarus-mount/staging/x",
        "relative/path",
    ],
)
def test_validate_target_rejects(value):
    with pytest.raises(TartarusError):
        mounts.validate_target(value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("~", "/home/user"),
        ("~/src", "/home/user/src"),
        ("~/src/../other", "/home/user/other"),
    ],
)
def test_validate_target_expands_guest_home(value, expected):
    assert mounts.validate_target(value) == expected


def test_validate_target_rejects_named_user_home():
    with pytest.raises(TartarusError, match="only '~' and '~/' expand"):
        mounts.validate_target("~root/src")


# --- resolve_mode ---------------------------------------------------------


def test_resolve_mode_rw_by_default():
    assert mounts.resolve_mode(read_only=False, overlay=False) == "rw"


def test_resolve_mode_read_only():
    assert mounts.resolve_mode(read_only=True, overlay=False) == "ro"


def test_resolve_mode_overlay():
    assert mounts.resolve_mode(read_only=False, overlay=True) == "overlay"


def test_resolve_mode_rejects_both():
    with pytest.raises(TartarusError, match="mutually exclusive"):
        mounts.resolve_mode(read_only=True, overlay=True)


# --- state file -----------------------------------------------------------


def test_write_read_state_round_trip(tmp_path):
    config = make_config(tmp_path)
    entries = [{"id": "a1", "kind": "vm", "target": "/mnt", "mode": "rw"}]
    mounts.write_state(config, "vault", entries)

    assert mounts.read_state(config, "vault") == entries
    path = tmp_path / "vault" / mounts.STATE_NAME
    assert path.is_file()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert list(path.parent.glob("*.tmp")) == []


def test_write_state_atomically_replaces(tmp_path):
    config = make_config(tmp_path)
    mounts.write_state(config, "vault", [{"target": "/old"}])
    mounts.write_state(config, "vault", [{"target": "/new"}])

    assert mounts.read_state(config, "vault") == [{"target": "/new"}]
    assert list((tmp_path / "vault").glob("*.tmp")) == []


def test_read_state_missing_is_empty(tmp_path):
    config = make_config(tmp_path)
    assert mounts.read_state(config, "ghost") == []


@pytest.mark.parametrize("payload", ["not json", '{"target": "/mnt"}', "[1, 2]"])
def test_read_state_malformed_is_empty(tmp_path, payload):
    config = make_config(tmp_path)
    path = tmp_path / "vault" / mounts.STATE_NAME
    path.parent.mkdir(parents=True)
    path.write_text(payload)
    assert mounts.read_state(config, "vault") == []


def test_append_find_remove_record(tmp_path):
    config = make_config(tmp_path)
    record = {"id": "a1", "kind": "vm", "target": "/mnt", "mode": "rw"}
    mounts.append_record(config, "vault", record)

    assert mounts.find_record(config, "vault", "/mnt") == record
    assert mounts.find_record(config, "vault", "/other") is None

    mounts.remove_record(config, "vault", "/mnt")
    assert mounts.find_record(config, "vault", "/mnt") is None


def test_remove_missing_record_is_idempotent(tmp_path):
    config = make_config(tmp_path)
    mounts.remove_record(config, "vault", "/mnt")
    assert mounts.read_state(config, "vault") == []


# --- collect_mounts status -----------------------------------------------


def test_collect_mounts_vm_stale_when_not_running(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    mounts.write_state(config, "vault", [{"id": "a1", "kind": "vm", "target": "/mnt"}])
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: False)

    records = mounts.collect_mounts(config, "vault")

    assert len(records) == 1
    assert records[0]["guest"] == "vault"
    assert records[0]["status"] == "stale"


def test_collect_mounts_vm_running(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    mounts.write_state(config, "vault", [{"id": "a1", "kind": "vm", "target": "/mnt"}])
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: True)

    records = mounts.collect_mounts(config, "vault")

    assert records[0]["status"] == "running"


def test_collect_mounts_container_stale_when_not_running(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    mounts.write_state(config, "box", [{"id": "b1", "kind": "container", "target": "/mnt"}])
    monkeypatch.setattr(mounts.ctn, "is_running", lambda *_a, **_k: False)

    records = mounts.collect_mounts(config, "box")

    assert records[0]["status"] == "stale"


def test_collect_mounts_container_running(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    mounts.write_state(config, "box", [{"id": "b1", "kind": "container", "target": "/mnt"}])
    monkeypatch.setattr(mounts.ctn, "is_running", lambda *_a, **_k: True)

    records = mounts.collect_mounts(config, "box")

    assert records[0]["status"] == "running"


def test_collect_mounts_all_guests_scans_state_dirs(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    mounts.write_state(config, "vault", [{"id": "a1", "kind": "vm", "target": "/one"}])
    mounts.write_state(config, "vault-2", [{"id": "a2", "kind": "vm", "target": "/two"}])
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: True)

    records = mounts.collect_mounts(config)

    assert sorted(record["guest"] for record in records) == ["vault", "vault-2"]


# --- actions --------------------------------------------------------------


def test_action_unmount_absent_target_raises(tmp_path):
    config = make_config(tmp_path, VAULT)
    with pytest.raises(TartarusError, match="no runtime mount"):
        mounts.action_unmount(config, "vault", "/mnt")


def test_action_mount_container_records_record(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    source = tmp_path / "src"
    source.mkdir()
    record = {
        "id": "deadbeef",
        "kind": "container",
        "source": str(source),
        "target": "/mnt",
        "mode": "rw",
        "stage": "/run/tartarus-mount/staging/deadbeef",
    }
    monkeypatch.setattr(
        mounts, "_mount_container", lambda *_a, **_k: dict(record)
    )

    mounts.action_mount(config, "box", f"{source}:/mnt", kind="container")

    assert mounts.read_state(config, "box") == [record]


# --- root gating ----------------------------------------------------------


def test_action_mount_refuses_a_non_root_run(monkeypatch, tmp_path):
    """A non-root ``mount`` must refuse up front and launch nothing."""
    config = make_config(tmp_path, VAULT)
    source = tmp_path / "src"
    source.mkdir()
    monkeypatch.setattr(mounts.privilege, "is_root", lambda: False)
    monkeypatch.setattr(
        mounts.process,
        "run_root_capture",
        lambda *_a, **_k: pytest.fail("a non-root mount launched a host command"),
    )
    monkeypatch.setattr(
        mounts.ssh,
        "run_remote",
        lambda *_a, **_k: pytest.fail("a non-root mount reached the guest"),
    )

    with pytest.raises(TartarusError, match="sudo tartarus") as exc:
        mounts.action_mount(config, "vault", f"{source}:/home/user/src")

    assert "needs root" in str(exc.value)
    assert mounts.read_state(config, "vault") == []


def test_action_unmount_refuses_a_non_root_run(monkeypatch, tmp_path):
    """A non-root ``unmount`` must refuse and leave the record untouched."""
    config = make_config(tmp_path, VAULT)
    record = {"id": "a1", "kind": "vm", "target": "/mnt", "mode": "rw"}
    mounts.write_state(config, "vault", [record])
    monkeypatch.setattr(mounts.privilege, "is_root", lambda: False)
    monkeypatch.setattr(
        mounts.process,
        "run_root_capture",
        lambda *_a, **_k: pytest.fail("a non-root unmount launched a host command"),
    )
    monkeypatch.setattr(
        mounts.ssh,
        "run_remote",
        lambda *_a, **_k: pytest.fail("a non-root unmount reached the guest"),
    )

    with pytest.raises(TartarusError, match="sudo tartarus") as exc:
        mounts.action_unmount(config, "vault", "/mnt")

    assert "needs root" in str(exc.value)
    assert mounts.find_record(config, "vault", "/mnt") == record


def test_action_mounts_lists_records_as_a_plain_user(monkeypatch, tmp_path, capsys):
    """The read-only listing is deliberately not gated: it must keep working."""
    config = make_config(tmp_path, VAULT)
    mounts.write_state(
        config,
        "vault",
        [
            {
                "id": "a1",
                "kind": "vm",
                "target": "/mnt",
                "mode": "rw",
                "source": "/home/user/src",
            }
        ],
    )
    monkeypatch.setattr(mounts.privilege, "is_root", lambda: False)
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: True)

    mounts.action_mounts(config, "vault")

    out = capsys.readouterr().out
    assert "/mnt" in out
    assert "/home/user/src" in out


# --- ssh.run_remote -------------------------------------------------------


def _completed(argv: list[str], code: int, *, stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(argv, code, stdout="", stderr=stderr)


def _forbid_flake_eval(monkeypatch) -> None:
    def _fail(*_a, **_k):
        raise AssertionError("flake evaluated")

    monkeypatch.setattr(ssh.flake, "base_name", _fail)
    monkeypatch.setattr(ssh.flake, "require_template", _fail)
    monkeypatch.setattr(ssh.system, "is_darwin", lambda: False)


def test_run_remote_builds_the_expected_command(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    _forbid_flake_eval(monkeypatch)
    monkeypatch.setattr(ssh, "is_running", lambda *_a, **_k: True)
    monkeypatch.setattr(ssh, "resolve_cid", lambda *_a, **_k: "3")

    calls: list[dict] = []

    def _run(argv, **kwargs):
        calls.append({"argv": argv, "kwargs": kwargs})
        return _completed(argv, 0)

    monkeypatch.setattr(ssh.subprocess, "run", _run)

    remote_argv = ["sh", "-c", "echo hi"]
    result = ssh.run_remote(config, "vault", remote_argv)

    assert result.returncode == 0
    assert len(calls) == 1
    assert calls[0]["kwargs"] == {"capture_output": True, "text": True}

    argv = calls[0]["argv"]
    joined = " ".join(argv)
    assert "ProxyCommand=socat - VSOCK-CONNECT:3:22" in joined
    assert "BatchMode=yes" in joined
    assert "ConnectTimeout=8" in joined
    assert "HostKeyAlias=vault.trs" in joined
    assert "IdentityFile=/home/user/.ssh/tartarus" in joined
    assert argv[-4:-2] == ["-l", "user"]
    assert argv[-2] == "vault"
    assert argv[-1] == shlex.join(remote_argv)


def test_run_remote_does_not_evaluate_flake(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    _forbid_flake_eval(monkeypatch)
    monkeypatch.setattr(ssh, "is_running", lambda *_a, **_k: True)
    monkeypatch.setattr(ssh, "resolve_cid", lambda *_a, **_k: "3")
    monkeypatch.setattr(
        ssh.subprocess, "run", lambda argv, **_kwargs: _completed(argv, 0)
    )

    result = ssh.run_remote(config, "vault", ["true"])

    assert result.returncode == 0


def test_run_remote_retries_connection_failures(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    _forbid_flake_eval(monkeypatch)
    monkeypatch.setattr(ssh, "is_running", lambda *_a, **_k: True)
    monkeypatch.setattr(ssh, "resolve_cid", lambda *_a, **_k: "3")

    codes = iter([255, 255, 0])
    attempts: list[list[str]] = []

    def _run(argv, **_kwargs):
        attempts.append(argv)
        return _completed(argv, next(codes))

    monkeypatch.setattr(ssh.subprocess, "run", _run)
    sleeps: list[float] = []
    monkeypatch.setattr(ssh.time, "sleep", sleeps.append)

    result = ssh.run_remote(config, "vault", ["true"], retries=5, retry_delay=2.0)

    assert result.returncode == 0
    assert len(attempts) == 3
    assert sleeps == [2.0, 2.0]


def test_run_remote_does_not_retry_command_failures(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    _forbid_flake_eval(monkeypatch)
    monkeypatch.setattr(ssh, "is_running", lambda *_a, **_k: True)
    monkeypatch.setattr(ssh, "resolve_cid", lambda *_a, **_k: "3")

    attempts: list[list[str]] = []

    def _run(argv, **_kwargs):
        attempts.append(argv)
        return _completed(argv, 7)

    monkeypatch.setattr(ssh.subprocess, "run", _run)
    monkeypatch.setattr(
        ssh.time, "sleep", lambda _s: pytest.fail("must not sleep on a non-255 exit")
    )

    result = ssh.run_remote(config, "vault", ["false"], retries=5, retry_delay=2.0)

    assert result.returncode == 7
    assert len(attempts) == 1


def test_run_remote_refuses_on_darwin(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    monkeypatch.setattr(ssh.system, "is_darwin", lambda: True)

    with pytest.raises(TartarusError, match="macOS/vfkit"):
        ssh.run_remote(config, "vault", ["true"])


def test_run_remote_refuses_when_not_running(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    _forbid_flake_eval(monkeypatch)
    monkeypatch.setattr(ssh, "is_running", lambda *_a, **_k: False)

    with pytest.raises(TartarusError, match="not running"):
        ssh.run_remote(config, "vault", ["true"])


# --- VM runtime path ------------------------------------------------------


def _install_fake_remote(monkeypatch, *, helper_code: int = 0) -> list[list[str]]:
    calls: list[list[str]] = []

    def _run(_config, _name, argv, **_kwargs):
        calls.append(list(argv))
        code = helper_code if argv[0] == mounts.MOUNT_HELPER else 0
        return _completed(argv, code, stderr="helper boom" if code else "")

    monkeypatch.setattr(mounts.ssh, "run_remote", _run)
    return calls


def _assert_no_sudo(cmd: list[str], where: str) -> None:
    """The CLI never escalates: no privileged argv may contain ``sudo``."""
    assert "sudo" not in cmd, f"{where}: escalated argv {cmd}"


def _install_fake_root(monkeypatch) -> list[list[str]]:
    """Record the root-only runner's argv, rejecting any ``sudo`` element."""
    calls: list[list[str]] = []

    def _run(cmd, **_kwargs):
        _assert_no_sudo(cmd, "root runner")
        calls.append(list(cmd))
        return _completed(cmd, 0)

    monkeypatch.setattr(mounts.process, "run_root_capture", _run)
    return calls


def _report_root_owned(monkeypatch, *paths: Path) -> None:
    """Make ``lstat`` report ``paths`` as root-owned 0755 directories.

    The suite runs unprivileged, so a directory it creates belongs to its own
    uid. The staging check is about what root created, so the stat is faked for
    the named paths rather than the check being skipped.
    """
    real_lstat = os.lstat
    watched = {Path(path) for path in paths}

    def _lstat(path, *args, **kwargs):
        info = real_lstat(path, *args, **kwargs)
        if Path(path) not in watched:
            return info
        return os.stat_result(
            (
                stat.S_IFDIR | 0o755,
                info.st_ino,
                info.st_dev,
                info.st_nlink,
                0,
                0,
                info.st_size,
                info.st_atime,
                info.st_mtime,
                info.st_ctime,
            )
        )

    monkeypatch.setattr(mounts.os, "lstat", _lstat)


def _install_fake_root_mounts(
    monkeypatch, mounted: set[Path]
) -> list[list[str]]:
    """Fake root runner with real mount-point bookkeeping.

    ``umount`` succeeds and clears the path from ``mounted``; ``os.path.ismount``
    consults that set, mirroring what the kernel reports afterwards.
    """
    calls: list[list[str]] = []

    def _run(cmd, **_kwargs):
        _assert_no_sudo(cmd, "root runner")
        calls.append(list(cmd))
        if cmd and Path(cmd[0]).name == "umount":
            mounted.discard(Path(cmd[-1]))
        return _completed(cmd, 0)

    monkeypatch.setattr(mounts.process, "run_root_capture", _run)
    monkeypatch.setattr(mounts.os.path, "ismount", lambda path: Path(path) in mounted)
    return calls


def test_mount_vm_refuses_on_darwin(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    monkeypatch.setattr(mounts.system, "is_darwin", lambda: True)

    with pytest.raises(TartarusError, match="macOS/vfkit"):
        mounts._mount_vm(config, "vault", tmp_path / "src", "/mnt", "rw")


@pytest.mark.parametrize(
    ("kwargs", "mode"),
    [({}, "rw"), ({"read_only": True}, "ro"), ({"overlay": True}, "overlay")],
)
def test_action_mount_vm_happy_path(monkeypatch, tmp_path, kwargs, mode):
    config = make_config(tmp_path, VAULT)
    source = tmp_path / "src"
    source.mkdir()
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: True)
    monkeypatch.setattr(mounts.secrets, "token_hex", lambda _n: "deadbeef")
    remote = _install_fake_remote(monkeypatch)
    root_calls = _install_fake_root(monkeypatch)
    stage = tmp_path / "vault" / mounts.STAGING_NAME / "deadbeef"
    _report_root_owned(monkeypatch, stage)
    chowned: list[Path] = []
    monkeypatch.setattr(mounts.privilege, "chown_invoking", chowned.append)

    mounts.action_mount(config, "vault", f"{source}:/home/user/src", **kwargs)

    record = mounts.read_state(config, "vault")[0]
    assert record == {
        "id": "deadbeef",
        "kind": "vm",
        "source": str(source.resolve()),
        "target": "/home/user/src",
        "mode": mode,
        "stage": str(stage),
    }
    assert remote[0][0] == "sh"
    assert remote[1] == [
        mounts.MOUNT_HELPER,
        "mount",
        "deadbeef",
        "/home/user/src",
        mode,
    ]

    expected_root = [
        [process.host_bin("mount"), "--bind", str(source.resolve()), str(stage)]
    ]
    if mode in ("ro", "overlay"):
        expected_root.append(
            [
                process.host_bin("mount"),
                "-o",
                "remount,ro,bind",
                str(stage),
            ]
        )
    assert root_calls == expected_root
    assert stage.is_dir()
    # The staging tree stays root-owned (0755): an entry the invoking user owned
    # could be unlinked and replaced with a symlink before the bind.
    assert stat.S_IMODE(stage.stat().st_mode) == 0o755
    assert stage not in chowned
    assert mounts.staging_root(config, "vault") not in chowned


def test_action_mount_vm_helper_failure_releases_stage(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    source = tmp_path / "src"
    source.mkdir()
    stage = tmp_path / "vault" / mounts.STAGING_NAME / "deadbeef"
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: True)
    monkeypatch.setattr(mounts.secrets, "token_hex", lambda _n: "deadbeef")
    _install_fake_remote(monkeypatch, helper_code=1)
    root_calls = _install_fake_root_mounts(monkeypatch, {stage})
    _report_root_owned(monkeypatch, stage)

    with pytest.raises(TartarusError, match="failed to mount"):
        mounts.action_mount(config, "vault", f"{source}:/home/user/src")

    assert [process.host_bin("umount"), str(stage)] in root_calls
    assert not stage.exists()
    assert mounts.read_state(config, "vault") == []


def _hostile_stage(tmp_path: Path, kind: str) -> Path:
    """A staging root whose entry is a symlink, a file or a user-owned dir."""
    root = tmp_path / "vault" / mounts.STAGING_NAME
    root.mkdir(parents=True)
    stage = root / "deadbeef"
    if kind == "symlink":
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        stage.symlink_to(elsewhere, target_is_directory=True)
    elif kind == "file":
        stage.write_text("not a directory", encoding="utf-8")
    else:
        if os.getuid() == 0:  # pragma: no cover - the suite runs unprivileged
            pytest.skip("cannot create a non-root-owned directory as root")
        stage.mkdir()
    return stage


@pytest.mark.parametrize("kind", ["symlink", "file", "user-owned"])
def test_mount_vm_refuses_an_untrusted_stage(monkeypatch, tmp_path, kind):
    """A stage swapped after allocation must be refused before any bind."""
    config = make_config(tmp_path, VAULT)
    source = tmp_path / "src"
    source.mkdir()
    stage = _hostile_stage(tmp_path, kind)
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: True)
    monkeypatch.setattr(mounts.secrets, "token_hex", lambda _n: "deadbeef")
    monkeypatch.setattr(mounts, "_allocate_stage", lambda _root: ("deadbeef", stage))
    _install_fake_remote(monkeypatch)
    monkeypatch.setattr(
        mounts.process,
        "run_root_capture",
        lambda *_a, **_k: pytest.fail("bound onto an untrusted stage"),
    )

    with pytest.raises(TartarusError, match="refusing to bind"):
        mounts._mount_vm(config, "vault", source, "/home/user/src", "rw")

    assert mounts.read_state(config, "vault") == []


def _fake_root_stage_tree(
    monkeypatch, hostile: dict[Path, os.stat_result] | None = None
) -> list[Path]:
    """Fake the root-owned ``/run/tartarus-mounts`` tree the suite cannot create.

    Only paths at or under :data:`mounts.ROOT_STAGING_ROOT` are intercepted:
    ``mkdir``/``chmod`` are recorded instead of touching ``/run``, and
    ``lstat`` reports a root-owned 0755 directory unless ``hostile`` supplies a
    different stat result for that exact path. Every other path falls through
    to the real implementation, so the user state directory is still written
    for real.
    """
    overrides = {Path(path): info for path, info in (hostile or {}).items()}
    created: list[Path] = []
    real_mkdir = os.mkdir
    real_chmod = os.chmod
    real_lstat = os.lstat
    root = str(mounts.ROOT_STAGING_ROOT)

    def _is_root_stage(path: object) -> bool:
        text = os.fspath(path)  # type: ignore[arg-type]
        return text == root or text.startswith(root + os.sep)

    def _mkdir(path, mode=0o777, *args, **kwargs):
        if _is_root_stage(path):
            created.append(Path(path))
            return None
        return real_mkdir(path, mode, *args, **kwargs)

    def _chmod(path, mode, *args, **kwargs):
        if _is_root_stage(path):
            return None
        return real_chmod(path, mode, *args, **kwargs)

    def _lstat(path, *args, **kwargs):
        candidate = Path(path)
        if candidate in overrides:
            return overrides[candidate]
        if _is_root_stage(path):
            return os.stat_result((stat.S_IFDIR | 0o755, 1, 1, 1, 0, 0, 0, 0, 0, 0))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(mounts.os, "mkdir", _mkdir)
    monkeypatch.setattr(mounts.os, "chmod", _chmod)
    monkeypatch.setattr(mounts.os, "lstat", _lstat)
    return created


def _stat_result(mode: int, uid: int) -> os.stat_result:
    """A ``lstat`` result with ``mode``/``uid`` and no other meaningful field."""
    return os.stat_result((mode, 1, 1, 1, uid, 0, 0, 0, 0, 0))


def test_staging_root_follows_the_privilege_level(monkeypatch, tmp_path):
    """Root stages in /run/tartarus-mounts; the state path never moves."""
    config = make_config(tmp_path, VAULT)
    monkeypatch.setattr(mounts.privilege, "effective_root", lambda: False)
    assert (
        mounts.staging_root(config, "vault")
        == tmp_path / "vault" / mounts.STAGING_NAME
    )
    assert mounts.state_path(config, "vault") == tmp_path / "vault" / mounts.STATE_NAME

    monkeypatch.setattr(mounts.privilege, "effective_root", lambda: True)
    assert mounts.ROOT_STAGING_ROOT == Path("/run/tartarus-mounts")
    assert mounts.staging_root(config, "vault") == Path("/run/tartarus-mounts/vault")
    assert mounts.state_path(config, "vault") == tmp_path / "vault" / mounts.STATE_NAME


def test_mount_vm_root_stages_under_run_and_keeps_state_per_user(
    monkeypatch, tmp_path
):
    """A root mount stages in the root-owned tree, not in the user's state dir."""
    config = make_config(tmp_path, VAULT)
    source = tmp_path / "src"
    source.mkdir()
    monkeypatch.setattr(mounts.privilege, "effective_root", lambda: True)
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: True)
    monkeypatch.setattr(mounts.secrets, "token_hex", lambda _n: "deadbeef")
    created = _fake_root_stage_tree(monkeypatch)
    remote = _install_fake_remote(monkeypatch)
    root_calls = _install_fake_root(monkeypatch)
    chowned: list[Path] = []
    monkeypatch.setattr(mounts.privilege, "chown_invoking", chowned.append)

    mounts.action_mount(config, "vault", f"{source}:/home/user/src")

    stage = Path("/run/tartarus-mounts/vault/deadbeef")
    assert stage in created
    assert mounts.staging_root(config, "vault") == stage.parent
    record = mounts.read_state(config, "vault")[0]
    assert record["id"] == "deadbeef"
    assert record["stage"] == str(stage)
    assert root_calls == [
        [process.host_bin("mount"), "--bind", str(source.resolve()), str(stage)]
    ]
    assert remote[1] == [
        mounts.MOUNT_HELPER,
        "mount",
        "deadbeef",
        "/home/user/src",
        "rw",
    ]
    # The state file still lives (and stays chowned) in the user's state dir.
    state = tmp_path / "vault" / mounts.STATE_NAME
    assert state.is_file()
    assert state in chowned
    assert all(mounts.ROOT_STAGING_ROOT not in path.parents for path in chowned)
    assert not (tmp_path / "vault" / mounts.STAGING_NAME).exists()


@pytest.mark.parametrize(
    "hostile",
    ["base-symlink", "guest-symlink", "guest-uid", "guest-writable"],
)
def test_mount_vm_refuses_an_untrusted_root_staging_tree(
    monkeypatch, tmp_path, hostile
):
    """A /run staging component root cannot trust is refused before any bind."""
    config = make_config(tmp_path, VAULT)
    source = tmp_path / "src"
    source.mkdir()
    base = mounts.ROOT_STAGING_ROOT
    paths = {
        "base-symlink": (base, _stat_result(stat.S_IFLNK | 0o777, 0)),
        "guest-symlink": (base / "vault", _stat_result(stat.S_IFLNK | 0o777, 0)),
        "guest-uid": (base / "vault", _stat_result(stat.S_IFDIR | 0o755, 4242)),
        "guest-writable": (base / "vault", _stat_result(stat.S_IFDIR | 0o777, 0)),
    }
    path, info = paths[hostile]
    monkeypatch.setattr(mounts.privilege, "effective_root", lambda: True)
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: True)
    monkeypatch.setattr(mounts.secrets, "token_hex", lambda _n: "deadbeef")
    _fake_root_stage_tree(monkeypatch, {path: info})
    _install_fake_remote(monkeypatch)
    monkeypatch.setattr(
        mounts.process,
        "run_root_capture",
        lambda *_a, **_k: pytest.fail("bound onto an untrusted root staging tree"),
    )

    with pytest.raises(TartarusError, match="refusing to (stage in|bind onto)"):
        mounts.action_mount(config, "vault", f"{source}:/home/user/src")

    assert mounts.read_state(config, "vault") == []


def test_cleanup_vm_mounts_releases_a_run_stage_under_root(monkeypatch, tmp_path):
    """A stage recorded under /run must stay releasable by a root cleanup."""
    config = make_config(tmp_path, VAULT)
    stage = Path("/run/tartarus-mounts/vault/deadbeef")
    monkeypatch.setattr(mounts.privilege, "effective_root", lambda: True)
    _fake_root_stage_tree(monkeypatch)
    mounts.write_state(config, "vault", [{"id": "deadbeef", "stage": str(stage)}])
    root_calls = _install_fake_root_mounts(monkeypatch, {stage})

    assert mounts.cleanup_vm_mounts(config, "vault") == 0

    assert [process.host_bin("umount"), str(stage)] in root_calls
    assert not mounts.state_path(config, "vault").exists()


def test_unmount_vm_running_calls_helper_and_releases_stage(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    stage = tmp_path / "vault" / mounts.STAGING_NAME / "deadbeef"
    stage.mkdir(parents=True)
    record = {
        "id": "deadbeef",
        "kind": "vm",
        "target": "/home/user/src",
        "stage": str(stage),
    }
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: True)
    remote = _install_fake_remote(monkeypatch)
    root_calls = _install_fake_root_mounts(monkeypatch, {stage})

    mounts._unmount_vm(config, "vault", record)

    assert remote == [
        [mounts.MOUNT_HELPER, "umount", "/home/user/src"],
    ]
    assert [process.host_bin("umount"), str(stage)] in root_calls
    assert not stage.exists()


def test_unmount_vm_guest_down_skips_helper_but_releases_stage(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    stage = tmp_path / "vault" / mounts.STAGING_NAME / "deadbeef"
    stage.mkdir(parents=True)
    record = {
        "id": "deadbeef",
        "kind": "vm",
        "target": "/home/user/src",
        "stage": str(stage),
    }
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: False)
    monkeypatch.setattr(
        mounts.ssh,
        "run_remote",
        lambda *_a, **_k: pytest.fail("must not run the guest helper when down"),
    )
    root_calls = _install_fake_root(monkeypatch)
    monkeypatch.setattr(mounts.os.path, "ismount", lambda _path: False)

    mounts._unmount_vm(config, "vault", record)

    assert root_calls == []
    assert not stage.exists()


def test_release_stage_never_deletes_through_a_live_mount(monkeypatch, tmp_path):
    """A stage that cannot be unmounted must not be deleted recursively.

    Removing a live bind's mountpoint walks through the mount and deletes the
    host source directory's contents.
    """
    stage = tmp_path / "stage"
    stage.mkdir()
    precious = stage / "keep.txt"
    precious.write_text("data", encoding="utf-8")

    monkeypatch.setattr(mounts.os.path, "ismount", lambda _path: True)

    def _run(cmd, **_kwargs):
        _assert_no_sudo(cmd, "release stage")
        return _completed(cmd, 1, stderr="target is busy")

    monkeypatch.setattr(mounts.process, "run_root_capture", _run)
    warnings: list[str] = []
    monkeypatch.setattr(mounts, "warn", warnings.append)

    mounts._release_stage(stage)

    assert precious.exists()
    assert stage.exists()
    assert warnings and "leaving it in place" in warnings[0]


def test_release_stage_leaves_a_live_mount_for_a_plain_user(monkeypatch, tmp_path):
    """A non-root cleanup must not escalate: it warns with the exact command."""
    stage = tmp_path / "stage"
    stage.mkdir()
    monkeypatch.setattr(mounts.os.path, "ismount", lambda _path: True)
    monkeypatch.setattr(mounts.privilege, "is_root", lambda: False)
    monkeypatch.setattr(
        mounts.process,
        "run_root_capture",
        lambda *_a, **_k: pytest.fail("a non-root release must not run a host command"),
    )
    warnings: list[str] = []
    monkeypatch.setattr(mounts, "warn", warnings.append)

    assert mounts._release_stage(stage) is False

    assert stage.exists()
    assert warnings and "sudo tartarus unmount" in warnings[0]


def test_unmount_vm_refuses_a_stage_outside_the_staging_root(monkeypatch, tmp_path):
    config = make_config(tmp_path, VAULT)
    outside = tmp_path / "outside"
    outside.mkdir()
    record = {
        "id": "deadbeef",
        "kind": "vm",
        "target": "/home/user/src",
        "stage": str(outside),
    }
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: False)
    monkeypatch.setattr(
        mounts.process,
        "run_root_capture",
        lambda *_a, **_k: pytest.fail("must not touch a path outside staging"),
    )
    warnings: list[str] = []
    monkeypatch.setattr(mounts, "warn", warnings.append)

    mounts._unmount_vm(config, "vault", record)

    assert outside.exists()
    assert any("unexpected staging path" in message for message in warnings)


# --- container runtime path ----------------------------------------------


def _completed_full(
    argv: list[str], code: int, *, stdout: str = "", stderr: str = ""
) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(argv, code, stdout=stdout, stderr=stderr)


def _container_ready(
    monkeypatch,
    *,
    leader: int = 123,
    running: bool = True,
    nested: str | None = None,
    idmap: bool = False,
    stub_nested_host: bool = True,
) -> None:
    if stub_nested_host:
        monkeypatch.setattr(mounts, "_nested_host", lambda *_a, **_k: nested)
    monkeypatch.setattr(mounts.ctn, "is_running", lambda *_a, **_k: running)
    monkeypatch.setattr(mounts, "container_leader", lambda _name: leader)
    monkeypatch.setattr(mounts, "needs_idmap", lambda _leader: idmap)
    monkeypatch.setattr(mounts.secrets, "token_hex", lambda _n: "deadbeef")
    monkeypatch.setattr(mounts.os, "open", lambda *_a, **_k: 3)
    monkeypatch.setattr(mounts.os, "close", lambda _fd: None)


def _install_fake_namespace(monkeypatch, responder=None):
    calls: list[tuple[int, list[str], tuple[int, ...]]] = []

    def _run(leader, argv, *, preserve_fds=()):
        argv = list(argv)
        fds = tuple(preserve_fds)
        calls.append((leader, argv, fds))
        code = responder(leader, argv, fds) if responder is not None else 0
        return _completed_full(argv, code, stderr="namespace boom" if code else "")

    monkeypatch.setattr(mounts, "_namespace_run", _run)
    return calls


def _argv_calls(calls) -> list[list[str]]:
    return [argv for _leader, argv, _fds in calls]


# --- read_id_map / needs_idmap -------------------------------------------


def test_read_id_map_identity(tmp_path):
    path = tmp_path / "uid_map"
    path.write_text("         0          0 4294967295\n")
    assert mounts.read_id_map(path) == (0, 0)


def test_read_id_map_shifted(tmp_path):
    path = tmp_path / "gid_map"
    path.write_text("         0     100000      65536\n")
    assert mounts.read_id_map(path) == (0, 100000)


@pytest.mark.parametrize("payload", ["", "garbage\n", "0\n", "0 nope 5\n"])
def test_read_id_map_malformed_is_none(tmp_path, payload):
    path = tmp_path / "uid_map"
    path.write_text(payload)
    assert mounts.read_id_map(path) is None


def test_read_id_map_missing_is_none(tmp_path):
    assert mounts.read_id_map(tmp_path / "nope") is None


def test_needs_idmap_identity(monkeypatch):
    monkeypatch.setattr(mounts, "read_id_map", lambda _path: (0, 0))
    assert mounts.needs_idmap(1) is False


def test_needs_idmap_shifted(monkeypatch):
    monkeypatch.setattr(mounts, "read_id_map", lambda _path: (0, 100000))
    assert mounts.needs_idmap(1) is True


def test_needs_idmap_unreadable_warns(monkeypatch):
    warnings: list[str] = []
    monkeypatch.setattr(mounts, "read_id_map", lambda _path: None)
    monkeypatch.setattr(mounts, "warn", warnings.append)

    assert mounts.needs_idmap(1) is False
    assert warnings
    assert "nobody/nogroup" in warnings[0]


# --- container_leader -----------------------------------------------------


def test_container_leader_uses_machinectl(monkeypatch):
    calls: list[list[str]] = []

    def _run(argv, **_kwargs):
        calls.append(argv)
        return _completed_full(argv, 0, stdout=" 123 \n")

    monkeypatch.setattr(mounts.subprocess, "run", _run)

    assert mounts.container_leader("box") == 123
    assert calls == [
        [process.host_bin("machinectl"), "show", "box", "-p", "Leader", "--value"]
    ]
    assert calls[0][0].startswith("/")


def test_container_leader_falls_back_to_systemctl_and_children(monkeypatch):
    calls: list[list[str]] = []

    def _run(argv, **_kwargs):
        calls.append(argv)
        if Path(argv[0]).name == "machinectl":
            return _completed_full(argv, 1, stderr="no machinectl")
        return _completed_full(argv, 0, stdout="456\n")

    monkeypatch.setattr(mounts.subprocess, "run", _run)
    monkeypatch.setattr(mounts, "_first_child_pid", lambda pid: 789 if pid == 456 else 0)

    assert mounts.container_leader("box") == 789
    assert [Path(call[0]).name for call in calls] == ["machinectl", "systemctl"]
    assert all(call[0].startswith("/") for call in calls)
    assert calls[1] == [
        process.host_bin("systemctl"),
        "show",
        "-p",
        "MainPID",
        "--value",
        "container@box",
    ]


def test_container_leader_falls_back_to_monitor_when_no_child(monkeypatch):
    def _run(argv, **_kwargs):
        if Path(argv[0]).name == "machinectl":
            return _completed_full(argv, 1)
        return _completed_full(argv, 0, stdout="456\n")

    monkeypatch.setattr(mounts.subprocess, "run", _run)
    monkeypatch.setattr(mounts, "_first_child_pid", lambda _pid: 0)

    assert mounts.container_leader("box") == 456


def test_container_leader_raises_when_both_fail(monkeypatch):
    def _run(argv, **_kwargs):
        return _completed_full(argv, 1, stderr="nope")

    monkeypatch.setattr(mounts.subprocess, "run", _run)

    with pytest.raises(TartarusError, match="cannot resolve the leader"):
        mounts.container_leader("box")


def test_namespace_run_builds_nsenter_without_a_preserve_fds_prefix(monkeypatch):
    calls: list[tuple[list[str], dict]] = []

    def _run(cmd, **kwargs):
        _assert_no_sudo(cmd, "namespace runner")
        calls.append((cmd, kwargs))
        return _completed_full(cmd, 0)

    monkeypatch.setattr(mounts.process, "run_root_capture", _run)

    mounts._namespace_run(42, ["umount", "/mnt"], preserve_fds=(5,))

    cmd, kwargs = calls[0]
    # Running as root directly (no sudo in between) means fds are never
    # renumbered, so the argv starts at the absolute binary and forwards
    # pass_fds as-is.
    assert cmd[0] == process.host_bin("nsenter")
    assert cmd[0].startswith("/")
    assert cmd[1:5] == ["-t", "42", "-m", "-U"]
    assert not any("preserve-fds" in part for part in cmd)
    assert cmd[-3:] == ["--", "umount", "/mnt"]
    assert kwargs == {"pass_fds": (5,)}


# --- container refusals ---------------------------------------------------


def test_mount_container_refuses_nested(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    _container_ready(monkeypatch, nested="ch")

    with pytest.raises(TartarusError, match="nested container"):
        mounts._mount_container(config, "box", tmp_path / "src", "/mnt", "rw")


def test_mount_container_refuses_when_not_running(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    _container_ready(monkeypatch, running=False)

    with pytest.raises(TartarusError, match="not running"):
        mounts._mount_container(config, "box", tmp_path / "src", "/mnt", "rw")


def test_mount_container_does_not_evaluate_flake(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    source = tmp_path / "src"
    source.mkdir()
    _container_ready(monkeypatch, stub_nested_host=False)

    def _fail(*_a, **_k):
        raise AssertionError("flake evaluated")

    monkeypatch.setattr(mounts.ctn, "nested_host", _fail)
    _install_fake_namespace(
        monkeypatch,
        responder=lambda _l, argv, _fds: 1
        if argv[:3] == ["test", "-d", "/home/user/src"]
        else 0,
    )

    record = mounts._mount_container(
        config, "box", source, "/home/user/src", "rw"
    )

    assert record["kind"] == "container"
    assert record["target"] == "/home/user/src"


# --- _mount_container modes ----------------------------------------------


def test_mount_container_rw_identity_bind(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    source = tmp_path / "src"
    source.mkdir()
    _container_ready(monkeypatch, idmap=False)
    calls = _install_fake_namespace(
        monkeypatch,
        responder=lambda _l, argv, _fds: 1 if argv[:3] == ["test", "-d", "/home/user/src"] else 0,
    )

    record = mounts._mount_container(
        config, "box", source, "/home/user/src", "rw"
    )

    stage = "/run/tartarus-mount/staging/deadbeef"
    assert record == {
        "id": "deadbeef",
        "kind": "container",
        "source": str(source),
        "target": "/home/user/src",
        "mode": "rw",
        "stage": stage,
    }

    arguments = _argv_calls(calls)
    assert [
        "mkdir",
        "-p",
        "/run/tartarus-mount/staging",
        "/run/tartarus-mount/overlays",
    ] in arguments
    bind = next(
        argv for argv in arguments if argv[:2] == ["mount", "--bind"] and stage in argv
    )
    assert bind == ["mount", "--bind", "/proc/self/fd/3", stage]
    assert ["mkdir", "-p", "/home/user/src"] in arguments
    assert ["chown", "user:users", "/home/user/src"] in arguments
    assert ["mount", "--bind", stage, "/home/user/src"] in arguments
    assert not any("--map-users" in arg for argv in arguments for arg in argv)

    bind_call = next(call for call in calls if call[1] == bind)
    assert bind_call[2] == (3,)


def test_mount_container_shifted_map_uses_idmap_flags(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    source = tmp_path / "src"
    source.mkdir()
    _container_ready(monkeypatch, idmap=True)
    calls = _install_fake_namespace(monkeypatch)

    mounts._mount_container(config, "box", source, "/home/user/src", "rw")

    stage = "/run/tartarus-mount/staging/deadbeef"
    bind = [
        "mount",
        "--bind",
        "--map-users=0:0:65536",
        "--map-groups=0:0:65536",
        f"/proc/self/fd/3",
        stage,
    ]
    assert bind in _argv_calls(calls)


def test_mount_container_no_idmap_omits_flags_and_warns(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    source = tmp_path / "src"
    source.mkdir()
    _container_ready(monkeypatch, idmap=True)
    warnings: list[str] = []
    monkeypatch.setattr(mounts, "warn", warnings.append)
    calls = _install_fake_namespace(monkeypatch)

    mounts._mount_container(
        config, "box", source, "/home/user/src", "rw", no_idmap=True
    )

    arguments = _argv_calls(calls)
    assert not any("--map-users" in arg for argv in arguments for arg in argv)
    assert any("--no-idmap" in message for message in warnings)
    assert any("nobody/nogroup" in message for message in warnings)


def test_mount_container_idmap_failure_falls_back_to_plain_bind(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    source = tmp_path / "src"
    source.mkdir()
    _container_ready(monkeypatch, idmap=True)
    warnings: list[str] = []
    monkeypatch.setattr(mounts, "warn", warnings.append)

    def _responder(_leader, argv, _fds):
        if argv[:2] == ["mount", "--bind"] and any(
            arg.startswith("--map-") for arg in argv
        ):
            return 1
        return 0

    calls = _install_fake_namespace(monkeypatch, responder=_responder)

    record = mounts._mount_container(
        config, "box", source, "/home/user/src", "rw"
    )

    stage = "/run/tartarus-mount/staging/deadbeef"
    binds = [
        argv
        for argv in _argv_calls(calls)
        if argv[:2] == ["mount", "--bind"] and "/proc/self/fd/3" in argv
    ]
    assert len(binds) == 2
    assert any("--map-users=0:0:65536" in argv for argv in binds)
    assert binds[-1] == ["mount", "--bind", "/proc/self/fd/3", stage]
    assert any("idmapped bind failed" in message for message in warnings)
    assert record["kind"] == "container"


def test_mount_container_plain_bind_failure_releases_and_raises(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    source = tmp_path / "src"
    source.mkdir()
    _container_ready(monkeypatch, idmap=True)
    monkeypatch.setattr(mounts, "warn", lambda _message: None)

    def _responder(_leader, argv, _fds):
        if argv[:2] == ["mount", "--bind"]:
            return 1
        if argv[:1] == ["mountpoint"]:
            return 1
        return 0

    calls = _install_fake_namespace(monkeypatch, responder=_responder)

    with pytest.raises(TartarusError, match="failed to bind"):
        mounts._mount_container(config, "box", source, "/home/user/src", "rw")

    stage = "/run/tartarus-mount/staging/deadbeef"
    arguments = _argv_calls(calls)
    assert ["umount", stage] in arguments
    assert ["rmdir", stage] in arguments


def test_mount_container_ro_remounts_target_read_only(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    source = tmp_path / "src"
    source.mkdir()
    _container_ready(monkeypatch)
    calls = _install_fake_namespace(monkeypatch)

    mounts._mount_container(config, "box", source, "/home/user/src", "ro")

    stage = "/run/tartarus-mount/staging/deadbeef"
    arguments = _argv_calls(calls)
    assert ["mount", "--bind", stage, "/home/user/src"] in arguments
    assert ["mount", "-o", "remount,ro,bind", stage] in arguments
    assert ["mount", "-o", "remount,ro,bind", "/home/user/src"] in arguments


def test_mount_container_overlay_creates_upper_work_and_mounts(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    source = tmp_path / "src"
    source.mkdir()
    _container_ready(monkeypatch)
    calls = _install_fake_namespace(monkeypatch)

    mounts._mount_container(
        config, "box", source, "/home/user/src", "overlay"
    )

    stage = "/run/tartarus-mount/staging/deadbeef"
    overlay = "/run/tartarus-mount/overlays/deadbeef"
    arguments = _argv_calls(calls)
    assert [
        "mkdir",
        "-p",
        f"{overlay}/upper",
        f"{overlay}/work",
    ] in arguments
    assert ["chown", "-R", "user:users", overlay] in arguments

    overlay_mount = next(
        argv for argv in arguments if argv[:4] == ["mount", "-t", "overlay", "overlay"]
    )
    joined = " ".join(overlay_mount)
    assert f"lowerdir={stage}" in joined
    assert f"upperdir={overlay}/upper" in joined
    assert f"workdir={overlay}/work" in joined
    assert "userxattr" in joined
    assert overlay_mount[-1] == "/home/user/src"


# --- _unmount_container ---------------------------------------------------


def test_unmount_container_running_umounts_overlay_and_releases_stage(
    monkeypatch, tmp_path
):
    config = make_config(tmp_path, BOX)
    _container_ready(monkeypatch, running=True)
    calls = _install_fake_namespace(
        monkeypatch,
        responder=lambda _l, argv, _f: 1 if argv[:1] == ["mountpoint"] else 0,
    )
    record = {
        "id": "deadbeef",
        "kind": "container",
        "target": "/home/user/src",
        "mode": "overlay",
        "stage": "/run/tartarus-mount/staging/deadbeef",
    }

    mounts._unmount_container(config, "box", record)

    arguments = _argv_calls(calls)
    assert ["umount", "/home/user/src"] in arguments
    overlay = "/run/tartarus-mount/overlays/deadbeef"
    assert ["rmdir", f"{overlay}/upper"] in arguments
    assert ["rmdir", f"{overlay}/work"] in arguments
    assert ["rmdir", overlay] in arguments
    assert ["umount", "/run/tartarus-mount/staging/deadbeef"] in arguments
    assert ["rmdir", "/run/tartarus-mount/staging/deadbeef"] in arguments
    assert not any(argv[:2] == ["rm", "-rf"] for argv in arguments)


def test_unmount_container_leaves_a_live_stage_mounted(monkeypatch, tmp_path):
    """Never remove a stage that is still mounted: that deletes the source."""
    config = make_config(tmp_path, BOX)
    _container_ready(monkeypatch, running=True)
    warnings: list[str] = []
    monkeypatch.setattr(mounts, "warn", warnings.append)
    calls = _install_fake_namespace(
        monkeypatch,
        responder=lambda _l, argv, _f: 0 if argv[:1] == ["mountpoint"] else 1,
    )
    record = {
        "id": "deadbeef",
        "kind": "container",
        "target": "/home/user/src",
        "mode": "rw",
        "stage": "/run/tartarus-mount/staging/deadbeef",
    }

    mounts._unmount_container(config, "box", record)

    arguments = _argv_calls(calls)
    assert ["rmdir", "/run/tartarus-mount/staging/deadbeef"] not in arguments
    assert not any(argv[:2] == ["rm", "-rf"] for argv in arguments)
    assert any("leaving it mounted" in message for message in warnings)


def test_unmount_container_refuses_tampered_paths(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    _container_ready(monkeypatch, running=True)
    warnings: list[str] = []
    monkeypatch.setattr(mounts, "warn", warnings.append)
    calls = _install_fake_namespace(monkeypatch)
    record = {
        "id": "../evil",
        "kind": "container",
        "target": "/home/user/src",
        "mode": "overlay",
        "stage": "/run/tartarus-mount/staging/../evil",
    }

    mounts._unmount_container(config, "box", record)

    arguments = _argv_calls(calls)
    assert not any(argv[:1] == ["rmdir"] for argv in arguments)
    assert not any(argv[:2] == ["rm", "-rf"] for argv in arguments)
    assert any("invalid id" in message for message in warnings)
    assert any("unexpected staging path" in message for message in warnings)


def test_unmount_container_stopped_is_a_noop(monkeypatch, tmp_path):
    config = make_config(tmp_path, BOX)
    _container_ready(monkeypatch, running=False)
    monkeypatch.setattr(
        mounts,
        "_namespace_run",
        lambda *_a, **_k: pytest.fail("must not enter a stopped container"),
    )

    mounts._unmount_container(
        config,
        "box",
        {
            "id": "deadbeef",
            "kind": "container",
            "target": "/home/user/src",
            "mode": "rw",
            "stage": "/run/tartarus-mount/staging/deadbeef",
        },
    )


# --- cleanup_vm_mounts ----------------------------------------------------


def test_cleanup_vm_mounts_releases_recorded_stages(monkeypatch, tmp_path):
    config = make_config(tmp_path)
    root = mounts.staging_root(config, "vault")
    mounted = root / "a1"
    plain = root / "b2"
    mounted.mkdir(parents=True)
    plain.mkdir()
    mounts.write_state(
        config,
        "vault",
        [
            {"id": "a1", "stage": str(mounted)},
            {"id": "b2", "stage": str(plain)},
        ],
    )
    root_calls = _install_fake_root_mounts(monkeypatch, {mounted})

    mounts.cleanup_vm_mounts(config, "vault")

    assert [process.host_bin("umount"), str(mounted)] in root_calls
    root_flat = [" ".join(call) for call in root_calls]
    assert all(str(plain) not in call for call in root_flat)
    assert not mounted.exists()
    assert not plain.exists()
    assert not mounts.state_path(config, "vault").exists()


def test_cleanup_vm_mounts_removes_untracked_leftover(monkeypatch, tmp_path):
    config = make_config(tmp_path)
    root = mounts.staging_root(config, "vault")
    leftover = root / "leftover"
    leftover.mkdir(parents=True)
    root_calls = _install_fake_root_mounts(monkeypatch, {leftover})

    mounts.cleanup_vm_mounts(config, "vault")

    assert [process.host_bin("umount"), str(leftover)] in root_calls
    assert not leftover.exists()
    assert not mounts.state_path(config, "vault").exists()


def test_cleanup_vm_mounts_ignores_a_stage_outside_the_staging_root(
    monkeypatch, tmp_path
):
    config = make_config(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    precious = outside / "keep.txt"
    precious.write_text("data", encoding="utf-8")
    mounts.write_state(config, "vault", [{"id": "x", "stage": str(outside)}])
    monkeypatch.setattr(
        mounts.process,
        "run_root_capture",
        lambda *_a, **_k: pytest.fail("must not touch a path outside staging"),
    )
    warnings: list[str] = []
    monkeypatch.setattr(mounts, "warn", warnings.append)

    assert mounts.cleanup_vm_mounts(config, "vault") == 1
    assert precious.exists()
    assert any("unexpected stage path" in message for message in warnings)


def test_cleanup_vm_mounts_nothing_is_a_noop(monkeypatch, tmp_path):
    config = make_config(tmp_path)
    monkeypatch.setattr(mounts.os.path, "ismount", lambda _path: False)
    monkeypatch.setattr(
        mounts.process,
        "run_root_capture",
        lambda *_a, **_k: pytest.fail("a privileged command ran with nothing to clean"),
    )

    mounts.cleanup_vm_mounts(config, "vault")

    assert not mounts.state_path(config, "vault").exists()


# --- cleanup_container_mounts --------------------------------------------


def test_cleanup_container_mounts_removes_state_and_staging(tmp_path):
    config = make_config(tmp_path, BOX)
    mounts.write_state(config, "box", [{"id": "b1", "target": "/mnt"}])
    root = mounts.staging_root(config, "box")
    root.mkdir(parents=True)

    mounts.cleanup_container_mounts(config, "box")

    assert not mounts.state_path(config, "box").exists()
    assert not root.exists()

    # Idempotent second pass.
    mounts.cleanup_container_mounts(config, "box")


# --- hostile input: names, binaries and paths from user state -------------

#: Values a caller could pass where a guest name is expected.
HOSTILE_NAMES = ["../../etc", "x;id", "-oProxyCommand=calc", ""]


def _poison_path(monkeypatch, tmp_path: Path, *tools: str) -> Path:
    """Put fake executables of ``tools`` first in ``PATH`` and return their dir."""
    fake_dir = tmp_path / "poisoned-bin"
    fake_dir.mkdir()
    for tool in tools:
        fake = fake_dir / tool
        fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    process.host_bin.cache_clear()
    return fake_dir


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_hostile_guest_name_is_refused_before_any_child(monkeypatch, tmp_path, name):
    """`mount`/`unmount` validate the name before parsing a spec or running root."""
    config = make_config(tmp_path, VAULT)
    source = tmp_path / "src"
    source.mkdir()
    monkeypatch.setattr(mounts.privilege, "is_root", lambda: True)
    monkeypatch.setattr(
        mounts.process,
        "run_root_capture",
        lambda *_a, **_k: pytest.fail(f"a hostile name '{name}' launched a host command"),
    )
    monkeypatch.setattr(
        mounts.ssh,
        "run_remote",
        lambda *_a, **_k: pytest.fail(f"a hostile name '{name}' reached the guest"),
    )

    with pytest.raises(TartarusError) as exc:
        mounts.action_mount(config, name, f"{source}:/home/user/src")
    assert "guest name" in str(exc.value)

    with pytest.raises(TartarusError):
        mounts.action_unmount(config, name, "/home/user/src")


def test_poisoned_path_does_not_select_the_root_umount(monkeypatch, tmp_path):
    """A fake `umount` earlier in PATH must never be what root executes."""
    fake_dir = _poison_path(monkeypatch, tmp_path, "umount", "mount")
    stage = tmp_path / "stage"
    stage.mkdir()
    root_calls = _install_fake_root_mounts(monkeypatch, {stage})

    assert mounts._release_stage(stage) is True

    argv = root_calls[0]
    assert argv[0] == process.host_bin("umount")
    assert argv[0].startswith("/")
    assert not argv[0].startswith(str(fake_dir))


def test_unmount_vm_refuses_a_symlinked_stage(monkeypatch, tmp_path):
    """A stage that resolves outside the staging root is never unmounted."""
    config = make_config(tmp_path, VAULT)
    root = mounts.staging_root(config, "vault")
    root.mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    precious = elsewhere / "keep.txt"
    precious.write_text("data", encoding="utf-8")
    link = root / "deadbeef"
    link.symlink_to(elsewhere, target_is_directory=True)
    record = {
        "id": "deadbeef",
        "kind": "vm",
        "target": "/home/user/src",
        "stage": str(link),
    }
    monkeypatch.setattr(mounts.ssh, "is_running", lambda *_a, **_k: False)
    monkeypatch.setattr(
        mounts.process,
        "run_root_capture",
        lambda *_a, **_k: pytest.fail("must not umount a symlinked stage"),
    )
    warnings: list[str] = []
    monkeypatch.setattr(mounts, "warn", warnings.append)

    mounts._unmount_vm(config, "vault", record)

    assert precious.exists()
    assert any("unexpected staging path" in message for message in warnings)


@pytest.mark.parametrize(
    "target",
    [
        "relative/path",
        "/home/user/../etc",
        "/run/tartarus-mount/staging/x",
        "/",
        None,
        7,
    ],
)
def test_unmount_container_refuses_a_tampered_target(monkeypatch, tmp_path, target):
    """A tampered state target raises before any `umount` in the namespace."""
    config = make_config(tmp_path, BOX)
    _container_ready(monkeypatch, running=True)
    monkeypatch.setattr(
        mounts,
        "container_leader",
        lambda _name: pytest.fail("leader resolved for a tampered target"),
    )
    monkeypatch.setattr(
        mounts,
        "_namespace_run",
        lambda *_a, **_k: pytest.fail("umount ran for a tampered target"),
    )
    record = {
        "id": "deadbeef",
        "kind": "container",
        "target": target,
        "mode": "rw",
        "stage": "/run/tartarus-mount/staging/deadbeef",
    }

    with pytest.raises(TartarusError):
        mounts._unmount_container(config, "box", record)


# --- the state file is user-writable, so root must not follow it ----------


class _FakeInvoking:
    """The subset of ``InvokingUser`` the state-file guard reads."""

    def __init__(self, *, uid: int, home: Path) -> None:
        self.uid = uid
        self.home = home


def _sudoed_as(monkeypatch, *, uid: int, home: Path) -> None:
    """Pretend this process reached ``mounts`` through ``sudo`` from ``home``."""
    monkeypatch.setattr(mounts.privilege, "is_sudoed", lambda: True)
    monkeypatch.setattr(
        mounts.privilege,
        "invoking_user",
        lambda: _FakeInvoking(uid=uid, home=home),
    )


def test_write_state_refuses_a_state_root_outside_the_invoking_home(
    monkeypatch, tmp_path
):
    """The `--state-root` refusal in config.py must hold at the writer too."""
    config = make_config(tmp_path / "state")
    _sudoed_as(monkeypatch, uid=os.getuid(), home=tmp_path / "home")

    with pytest.raises(TartarusError, match="derived from the invoking user"):
        mounts.write_state(config, "vault", [])

    assert not (tmp_path / "state").exists()


def test_write_state_refuses_a_symlinked_state_dir(monkeypatch, tmp_path):
    config = make_config(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / "vault").symlink_to(outside, target_is_directory=True)
    _sudoed_as(monkeypatch, uid=os.getuid(), home=tmp_path)

    with pytest.raises(TartarusError, match="symlink"):
        mounts.write_state(config, "vault", [])

    assert list(outside.iterdir()) == []


def test_write_state_refuses_a_group_or_world_writable_state_file(
    monkeypatch, tmp_path
):
    config = make_config(tmp_path)
    path = tmp_path / "vault" / mounts.STATE_NAME
    path.parent.mkdir(parents=True)
    path.write_text("[]", encoding="utf-8")
    path.chmod(0o666)
    _sudoed_as(monkeypatch, uid=os.getuid(), home=tmp_path)

    with pytest.raises(TartarusError, match="world-writable"):
        mounts.write_state(config, "vault", [])


def test_write_state_refuses_a_state_file_owned_by_another_user(
    monkeypatch, tmp_path
):
    config = make_config(tmp_path)
    path = tmp_path / "vault" / mounts.STATE_NAME
    path.parent.mkdir(parents=True)
    path.write_text("[]", encoding="utf-8")
    path.chmod(0o600)
    # A uid the file is not owned by stands in for another account's file.
    _sudoed_as(monkeypatch, uid=os.getuid() + 4242, home=tmp_path)

    with pytest.raises(TartarusError, match="owned by uid"):
        mounts.write_state(config, "vault", [])
