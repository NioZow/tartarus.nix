"""Tests for :mod:`tartarus.privilege` and the sudo-aware path resolution.

The CLI never escalates, so a privileged command must be typed as
``sudo tartarus <cmd>``. That makes two things testable in isolation:

* the gate itself (:func:`tartarus.privilege.require_root`,
  :func:`~tartarus.privilege.assert_root`,
  :func:`~tartarus.privilege.refuse_sudoed`) refuses a non-root caller and
  names the ``sudo`` command to re-run;
* everything that resolves a *user* path or identity does so for the account
  that typed ``sudo``, not for root. ``is_root`` is patched, never the real
  euid, and the uid-changing syscalls are recorded rather than executed: the
  suite must never actually drop privileges.

Run from the repository root::

    python -m pytest tests/test_privilege.py -v
"""

from __future__ import annotations

import grp
import os
import pwd
import sys
from pathlib import Path

import pytest

# Make the package importable when run with a bare interpreter (no venv).
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tartarus import hooks, privilege, process  # noqa: E402
from tartarus.config import load_config  # noqa: E402
from tartarus.errors import TartarusError  # noqa: E402
from tartarus.privilege import InvokingUser  # noqa: E402

# The passwd entry of the account running this suite: the "invoking user" a
# `sudo tartarus ...` run must resolve to.
ME = pwd.getpwuid(os.getuid())


def fake_sudo(monkeypatch, *, uid: int | None = None, gid: int | None = None) -> None:
    """Make the process look like ``sudo tartarus ...`` run by this user."""
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setenv("SUDO_UID", str(ME.pw_uid if uid is None else uid))
    monkeypatch.setenv("SUDO_GID", str(ME.pw_gid if gid is None else gid))


def fake_root_euid(monkeypatch) -> None:
    """Make the process answer euid 0 to the *kernel* question.

    ``privilege.is_root`` is already patched by the shared ``run_as_root``
    fixture, but the provenance and hook-trust checks deliberately use
    ``privilege.effective_root`` (the real ``os.geteuid``), so a test that
    simulates root must patch that too.
    """
    monkeypatch.setattr(os, "geteuid", lambda: 0)


def clear_config_env(monkeypatch) -> None:
    """Drop the variables that would otherwise win over the built-in defaults."""
    for name in (
        "TARTARUS_CONFIG",
        "TARTARUS_USER",
        "TARTARUS_FLAKE_PATH",
        "TARTARUS_SYSTEM",
        "TARTARUS_STATE_ROOT",
        "TARTARUS_SSH_DIR",
        "TARTARUS_SSH_CA_DIR",
        "TARTARUS_X509_CA_DIR",
        "TARTARUS_HOOKS",
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
    ):
        monkeypatch.delenv(name, raising=False)


def empty_config(tmp_path: Path) -> Path:
    """An empty ``config.toml``, so every value comes from the defaults."""
    path = tmp_path / "config.toml"
    path.write_text("")
    return path


# --- identity matrix ------------------------------------------------------


def test_invoking_user_under_sudo(monkeypatch):
    fake_sudo(monkeypatch)

    user = privilege.invoking_user()

    assert user.uid == ME.pw_uid
    assert user.gid == ME.pw_gid
    assert user.name == ME.pw_name
    assert user.home == Path(ME.pw_dir)
    # `groups` is the supplementary set; the primary gid is always in it.
    assert user.gid in user.groups


def test_invoking_user_plain_root_shell(monkeypatch):
    # `sudo -i`: euid 0 with no SUDO_UID, so root is its own invoking user.
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "getgid", lambda: 0)
    root = pwd.getpwuid(0)

    user = privilege.invoking_user()

    assert (user.uid, user.gid) == (0, 0)
    assert user.name == root.pw_name
    assert user.home == Path(root.pw_dir)


def test_invoking_user_plain_user_ignores_sudo_uid(monkeypatch):
    # An unprivileged process controls its own environment: SUDO_UID is a
    # claim, not a fact, so it must not redirect the identity.
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setenv("SUDO_UID", "424242")

    user = privilege.invoking_user()

    assert user.uid == os.getuid()
    assert user.home == Path(ME.pw_dir)


def test_invoking_user_unresolvable_sudo_uid_raises(monkeypatch):
    absent = 2**31 - 1
    with pytest.raises(KeyError):
        pwd.getpwuid(absent)
    fake_sudo(monkeypatch, uid=absent)

    with pytest.raises(TartarusError) as exc:
        privilege.invoking_user()

    assert "does not resolve to a user" in str(exc.value)
    assert "sudo tartarus" in str(exc.value)


def test_invoking_user_unresolvable_sudo_gid_falls_back_to_primary(monkeypatch):
    absent = 2**31 - 1
    with pytest.raises(KeyError):
        grp.getgrgid(absent)
    fake_sudo(monkeypatch)
    monkeypatch.setenv("SUDO_GID", str(absent))

    assert privilege.invoking_user().gid == ME.pw_gid


def test_invoking_user_rejects_a_gid_the_user_is_not_in(monkeypatch):
    # An existing group the invoking user does not belong to (`sudo -g disk`,
    # `sudo -g kvm`) would be a privilege grant, not an identity, so it is
    # refused instead of adopted.
    mine = set(os.getgrouplist(ME.pw_name, ME.pw_gid))
    foreign = next((group.gr_gid for group in grp.getgrall() if group.gr_gid not in mine), None)
    if foreign is None:  # pragma: no cover - every group would be ours
        pytest.skip("no group outside the invoking user's membership")
    fake_sudo(monkeypatch, gid=foreign)

    with pytest.raises(TartarusError) as exc:
        privilege.invoking_user()

    message = str(exc.value)
    assert f"SUDO_GID={foreign}" in message
    assert "is not one of" in message


def test_is_sudoed_needs_root_and_sudo_uid(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.setenv("SUDO_UID", "0")
    assert privilege.is_sudoed() is True

    monkeypatch.delenv("SUDO_UID")
    assert privilege.is_sudoed() is False

    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setenv("SUDO_UID", "1000")
    assert privilege.is_sudoed() is False


# --- environment ----------------------------------------------------------


def test_adopt_environment_retargets_the_account(monkeypatch):
    fake_sudo(monkeypatch)
    monkeypatch.setenv("HOME", "/root")
    monkeypatch.setenv("USER", "root")
    monkeypatch.setenv("LOGNAME", "root")

    privilege.adopt_environment()

    assert os.environ["HOME"] == ME.pw_dir
    assert os.environ["USER"] == ME.pw_name
    assert os.environ["LOGNAME"] == ME.pw_name


def test_adopt_environment_leaves_a_plain_user_alone(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setenv("HOME", "/tmp/elsewhere")

    privilege.adopt_environment()

    assert os.environ["HOME"] == "/tmp/elsewhere"


def test_child_environment_remaps_root_xdg_dirs(monkeypatch):
    fake_sudo(monkeypatch)
    root_home = Path(pwd.getpwuid(0).pw_dir)
    monkeypatch.setenv("HOME", str(root_home))
    monkeypatch.setenv("USER", "root")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(root_home / ".config"))
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/0")

    environ = privilege.child_environment()

    assert environ["HOME"] == ME.pw_dir
    assert environ["USER"] == ME.pw_name
    assert environ["XDG_CONFIG_HOME"] == str(Path(ME.pw_dir) / ".config")
    # Never faked for a uid the child is not yet running as.
    assert "XDG_RUNTIME_DIR" not in environ


def test_child_environment_is_a_copy_for_a_plain_user(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setenv("HOME", "/tmp/plain")

    environ = privilege.child_environment()

    assert environ["HOME"] == "/tmp/plain"
    environ["HOME"] = "/changed"
    assert os.environ["HOME"] == "/tmp/plain"


def test_child_environment_drops_a_foreign_ssh_agent_socket(monkeypatch, tmp_path):
    # A sudoed process inherits root's agent socket whenever sudo preserves it;
    # handing that to a child would expose root's loaded keys.
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    socket_path = tmp_path / "agent.sock"
    socket_path.write_text("")
    monkeypatch.setenv("SSH_AUTH_SOCK", str(socket_path))
    stranger = InvokingUser(
        uid=os.getuid() + 1,
        gid=os.getgid(),
        name="stranger",
        home=tmp_path,
        groups=[os.getgid()],
    )

    environ = privilege.child_environment(stranger)

    assert "SSH_AUTH_SOCK" not in environ


def test_child_environment_keeps_the_users_own_ssh_agent_socket(monkeypatch, tmp_path):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    socket_path = tmp_path / "agent.sock"
    socket_path.write_text("")
    monkeypatch.setenv("SSH_AUTH_SOCK", str(socket_path))

    environ = privilege.child_environment()

    assert environ["SSH_AUTH_SOCK"] == str(socket_path)


def test_child_environment_drops_an_unstattable_ssh_agent_socket(monkeypatch, tmp_path):
    # "Cannot prove the socket is mine" is the same decision as "it is not".
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setenv("SSH_AUTH_SOCK", str(tmp_path / "missing.sock"))

    environ = privilege.child_environment()

    assert "SSH_AUTH_SOCK" not in environ


def test_child_environment_pins_the_safe_path_under_sudo(monkeypatch):
    # Root's PATH can list a directory the invoking user writes to; a hook shell
    # resolving `systemctl` there would run the user's own program.
    fake_sudo(monkeypatch)
    monkeypatch.setenv("PATH", "/home/user/evil-bin:/usr/bin:/bin")

    environ = privilege.child_environment()

    assert environ["PATH"] == privilege.SAFE_PATH


def test_child_environment_pins_the_safe_path_for_a_plain_user(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setenv("PATH", "/tmp/plain-bin")

    environ = privilege.child_environment()

    assert environ["PATH"] == privilege.SAFE_PATH


def test_child_environment_path_cannot_be_overridden_by_a_caller(monkeypatch):
    # hooks.py hands the result of `child_environment()` to
    # `subprocess.run(env=...)`; the fixed PATH must be what reaches the shell.
    fake_sudo(monkeypatch)
    monkeypatch.setenv("PATH", "/root/.local/bin:/usr/bin")

    environ = privilege.child_environment()
    merged = {**environ, "TARTARUS_EVENT": "start"}

    assert environ["PATH"] == privilege.SAFE_PATH
    assert merged["PATH"] == privilege.SAFE_PATH


# --- the gate -------------------------------------------------------------


def test_sudo_hint_names_the_command(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["/run/current-system/sw/bin/tartarus", "start", "dev"])

    assert privilege.sudo_hint() == "sudo tartarus start dev"


def test_sudo_hint_falls_back_to_the_program_name(monkeypatch):
    # `python -c ...` has argv[0] == "-c" during a manual repro.
    monkeypatch.setattr(sys, "argv", ["-c"])

    assert privilege.sudo_hint() == "sudo tartarus"


def test_require_root_refuses_a_plain_user(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setattr(sys, "argv", ["tartarus", "start", "dev"])

    @privilege.require_root
    def action_start():
        raise AssertionError("the handler must not run")

    with pytest.raises(TartarusError) as exc:
        action_start()

    message = str(exc.value)
    assert "start needs root" in message
    assert "`sudo tartarus start dev`" in message


def test_require_root_runs_the_handler_as_root(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    seen = []

    @privilege.require_root
    def action_start(value):
        seen.append(value)
        return "started"

    assert action_start(3) == "started"
    assert seen == [3]


def test_require_root_preserves_function_metadata():
    def action_restart():
        """Restart the guest."""

    wrapped = privilege.require_root(action_restart)

    assert wrapped.__name__ == "action_restart"
    assert wrapped.__doc__ == "Restart the guest."


def test_require_root_describes_adhoc_creation(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setattr(sys, "argv", ["tartarus", "spawn", "box"])

    @privilege.require_root
    def _create_adhoc():
        raise AssertionError("the handler must not run")

    with pytest.raises(TartarusError, match="creating an ad-hoc container"):
        _create_adhoc()


def test_assert_root_refuses_a_plain_user(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setattr(sys, "argv", ["tartarus", "mount", "dev", "/x"])

    with pytest.raises(TartarusError) as exc:
        privilege.assert_root("mounting")

    message = str(exc.value)
    assert "mounting needs root" in message
    assert "sudo tartarus mount dev /x" in message


def test_assert_root_allows_root(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: True)

    assert privilege.assert_root("mounting") is None


def test_refuse_sudoed_rejects_a_sudoed_run(monkeypatch):
    fake_sudo(monkeypatch)

    with pytest.raises(TartarusError, match="re-run without `sudo`"):
        privilege.refuse_sudoed("build")


def test_refuse_sudoed_allows_a_plain_root_shell(monkeypatch):
    # No SUDO_UID means root is the invoking user; there is nothing to refuse.
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    monkeypatch.delenv("SUDO_UID", raising=False)

    assert privilege.refuse_sudoed("build") is None


def test_refuse_sudoed_allows_a_plain_user(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setenv("SUDO_UID", "1000")

    assert privilege.refuse_sudoed("build") is None


def test_subprocess_identity_is_empty_for_a_plain_user(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)

    assert privilege.subprocess_identity() == {}


def test_subprocess_identity_matches_the_invoking_user(monkeypatch):
    fake_sudo(monkeypatch)

    identity = privilege.subprocess_identity()

    assert identity == {
        "user": ME.pw_uid,
        "group": ME.pw_gid,
        "extra_groups": privilege.invoking_user().groups,
    }


# --- privilege drop -------------------------------------------------------


class ChildExit(Exception):
    """Raised by the patched ``os._exit`` to unwind the simulated child."""


def test_run_as_invoking_drops_groups_then_gid_then_uid(monkeypatch):
    fake_sudo(monkeypatch)
    calls = []

    def work():
        calls.append(("work", dict(os.environ)))

    monkeypatch.setattr(os, "fork", lambda: 0)
    monkeypatch.setattr(os, "setgroups", lambda groups: calls.append(("setgroups", list(groups))))
    monkeypatch.setattr(os, "setgid", lambda gid: calls.append(("setgid", gid)))
    monkeypatch.setattr(os, "setuid", lambda uid: calls.append(("setuid", uid)))
    monkeypatch.setattr(os, "chdir", lambda path: calls.append(("chdir", path)))
    monkeypatch.setattr(os, "_exit", lambda code: (_ for _ in ()).throw(ChildExit(code)))

    snapshot = dict(os.environ)
    try:
        with pytest.raises(ChildExit) as exit_call:
            privilege.run_as_invoking(work)
    finally:
        os.environ.clear()
        os.environ.update(snapshot)

    assert exit_call.value.args == (0,)
    # setgroups/setgid need root, setuid is irrevocable and therefore last;
    # the cwd and PATH are reset before the work runs.
    assert [name for name, _ in calls] == ["setgroups", "setgid", "setuid", "chdir", "work"]
    assert calls[0][1] == privilege.invoking_user().groups
    assert calls[1][1] == ME.pw_gid
    assert calls[2][1] == ME.pw_uid
    # The child starts in the invoking user's home, not in the (possibly
    # user-controlled) directory the root process happened to be in.
    assert calls[3][1] == Path(ME.pw_dir)
    # And `PATH` is the fixed list, so no user-writable directory can decide
    # which binary a name in the child resolves to.
    assert calls[4][1]["PATH"] == privilege.SAFE_PATH


def test_run_as_invoking_reports_a_failed_child(monkeypatch):
    fake_sudo(monkeypatch)
    monkeypatch.setattr(os, "fork", lambda: 4242)
    monkeypatch.setattr(os, "waitpid", lambda pid, options: (pid, 1 << 8))

    with pytest.raises(TartarusError) as exc:
        privilege.run_as_invoking(lambda: None)

    message = str(exc.value)
    assert "failed as" in message
    assert "(exit 1)" in message


def test_run_as_invoking_runs_in_process_without_sudo(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    monkeypatch.setattr(os, "fork", pytest.fail)

    assert privilege.run_as_invoking(lambda value: value * 2, 21) == 42


def test_as_invoking_user_passes_through_without_sudo(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)

    @privilege.as_invoking_user
    def ensure_user_ssh(path):
        """Write the user's key material."""
        return path

    assert ensure_user_ssh("key") == "key"
    assert ensure_user_ssh.__name__ == "ensure_user_ssh"


def test_chown_invoking_is_a_noop_without_sudo(monkeypatch):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    calls = []
    monkeypatch.setattr(os, "chown", lambda *args, **kwargs: calls.append((args, kwargs)))

    privilege.chown_invoking(Path("/tmp/tartarus-test"))

    assert calls == []


def test_chown_invoking_hands_a_root_owned_file_over(monkeypatch):
    fake_sudo(monkeypatch)
    calls = []
    root_owned = os.stat_result((0o644, 0, 0, 1, 0, 0, 0, 0, 0, 0))
    monkeypatch.setattr(os, "lstat", lambda path: root_owned)
    monkeypatch.setattr(os, "chown", lambda *args, **kwargs: calls.append((args, kwargs)))

    privilege.chown_invoking(Path("/tmp/tartarus-test"))

    assert calls == [
        ((Path("/tmp/tartarus-test"), ME.pw_uid, ME.pw_gid), {"follow_symlinks": False})
    ]


def test_chown_invoking_keeps_a_non_root_group(monkeypatch):
    fake_sudo(monkeypatch)
    calls = []
    grouped = os.stat_result((0o644, 0, 0, 1, 0, 1234, 0, 0, 0, 0))
    monkeypatch.setattr(os, "lstat", lambda path: grouped)
    monkeypatch.setattr(os, "chown", lambda *args, **kwargs: calls.append((args, kwargs)))

    privilege.chown_invoking(Path("/tmp/tartarus-host-key"))

    # -1 leaves the group alone: the CA host key is `chgrp kvm`.
    assert calls[0][0] == (Path("/tmp/tartarus-host-key"), ME.pw_uid, -1)


# --- config/state/ssh path resolution ------------------------------------


def test_paths_follow_the_invoking_user_under_sudo(monkeypatch, tmp_path):
    fake_sudo(monkeypatch)
    fake_root_euid(monkeypatch)
    clear_config_env(monkeypatch)
    monkeypatch.setenv("HOME", "/root")

    config = load_config({"config": str(empty_config(tmp_path))})

    home = Path(ME.pw_dir)
    assert config.home_dir == home
    assert config.user == ME.pw_name
    assert config.state_root == home / ".local" / "state" / "tartarus"
    assert config.ssh_dir == home / ".ssh"
    assert config.ssh_ca_dir == home / ".local" / "share" / "tartarus" / "ssh"
    assert config.x509_ca_dir == home / ".local" / "share" / "tartarus" / "x509"


def test_paths_fall_back_to_root_home_without_sudo_uid(monkeypatch, tmp_path):
    monkeypatch.setattr(privilege, "is_root", lambda: True)
    fake_root_euid(monkeypatch)
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "getgid", lambda: 0)
    clear_config_env(monkeypatch)
    root_home = Path(pwd.getpwuid(0).pw_dir)
    monkeypatch.setenv("HOME", str(root_home))

    config = load_config({"config": str(empty_config(tmp_path))})

    assert config.home_dir == root_home
    assert config.user == pwd.getpwuid(0).pw_name
    assert config.state_root == root_home / ".local" / "state" / "tartarus"
    assert config.ssh_dir == root_home / ".ssh"


def test_paths_are_unchanged_for_a_plain_user(monkeypatch, tmp_path):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    clear_config_env(monkeypatch)
    monkeypatch.setenv("HOME", str(tmp_path))

    config = load_config({"config": str(empty_config(tmp_path))})

    assert config.home_dir == tmp_path
    assert config.user == ME.pw_name
    assert config.state_root == tmp_path / ".local" / "state" / "tartarus"
    assert config.ssh_dir == tmp_path / ".ssh"
    assert config.ssh_ca_dir == tmp_path / ".local" / "share" / "tartarus" / "ssh"


def test_environment_paths_are_ignored_under_root(monkeypatch, tmp_path):
    """A root run resolves from passwd, whatever the environment claims.

    ``sudo -E`` (or a plain root shell whose variables were exported by the
    user) can put ``HOME``, ``XDG_*`` and ``TARTARUS_*`` at any path the
    invoking user controls -- ``/tmp/evil`` here, which a textual ``/root``
    blacklist would happily accept.
    """
    fake_sudo(monkeypatch)
    fake_root_euid(monkeypatch)
    clear_config_env(monkeypatch)
    evil = tmp_path / "evil"
    monkeypatch.setenv("HOME", str(evil))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(evil))
    monkeypatch.setenv("XDG_STATE_HOME", str(evil))
    monkeypatch.setenv("TARTARUS_USER", "evil")
    monkeypatch.setenv("TARTARUS_STATE_ROOT", str(evil))
    monkeypatch.setenv("TARTARUS_SSH_DIR", str(evil))
    monkeypatch.setenv("TARTARUS_SSH_CA_DIR", str(evil))
    monkeypatch.setenv("TARTARUS_X509_CA_DIR", str(evil))

    config = load_config({"config": str(empty_config(tmp_path))})

    home = Path(ME.pw_dir)
    assert config.home_dir == home
    assert config.user == ME.pw_name
    assert config.state_root == home / ".local" / "state" / "tartarus"
    assert config.ssh_dir == home / ".ssh"
    assert config.ssh_ca_dir == home / ".local" / "share" / "tartarus" / "ssh"
    assert config.x509_ca_dir == home / ".local" / "share" / "tartarus" / "x509"
    assert not str(config.state_root).startswith(str(evil))


def test_xdg_dirs_outside_root_home_are_ignored_under_root(monkeypatch, tmp_path):
    # An XDG directory outside root's home is no more trustworthy than one
    # inside it: the rule is ownership, not text.
    fake_sudo(monkeypatch)
    fake_root_euid(monkeypatch)
    clear_config_env(monkeypatch)
    monkeypatch.setenv("HOME", "/root")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    config = load_config({"config": str(empty_config(tmp_path))})

    home = Path(ME.pw_dir)
    assert config.state_root == home / ".local" / "state" / "tartarus"


def test_xdg_dirs_still_win_for_a_plain_user(monkeypatch, tmp_path):
    # Unchanged behaviour for the unprivileged case: the account owns both the
    # process and the variables, so a custom XDG location is honoured.
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    clear_config_env(monkeypatch)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    config_path = tmp_path / "config" / "tartarus" / "config.toml"
    config_path.parent.mkdir(parents=True)
    config_path.write_text("")

    config = load_config()

    assert config.config_path == config_path
    assert config.state_root == tmp_path / "state" / "tartarus"


def test_state_root_override_is_refused_under_root(monkeypatch, tmp_path):
    fake_sudo(monkeypatch)
    fake_root_euid(monkeypatch)
    clear_config_env(monkeypatch)

    with pytest.raises(TartarusError) as exc:
        load_config({"config": str(empty_config(tmp_path)), "state_root": str(tmp_path / "state")})

    message = str(exc.value)
    assert "--state-root is not allowed under sudo" in message
    assert "without `--state-root`" in message


def test_xdg_dirs_inside_root_home_are_ignored(monkeypatch, tmp_path):
    fake_sudo(monkeypatch)
    fake_root_euid(monkeypatch)
    clear_config_env(monkeypatch)
    root_home = Path(pwd.getpwuid(0).pw_dir)
    monkeypatch.setenv("HOME", str(root_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(root_home / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(root_home / ".local" / "state"))

    config = load_config({"config": str(empty_config(tmp_path))})

    home = Path(ME.pw_dir)
    assert config.home_dir == home
    assert config.state_root == home / ".local" / "state" / "tartarus"


# --- hooks under root -----------------------------------------------------


def config_with_hook(tmp_path: Path):
    """A config.toml plus a sibling hooks.toml with one matching hook."""
    config_path = tmp_path / "config.toml"
    config_path.write_text("")
    (tmp_path / "hooks.toml").write_text(
        '[[hooks]]\nevent = "start"\nphase = "before"\ncommand = "true"\n'
    )
    return load_config({"config": str(config_path)})


def test_hooks_are_refused_under_root_when_the_file_is_user_owned(monkeypatch, tmp_path):
    fake_sudo(monkeypatch)
    fake_root_euid(monkeypatch)
    clear_config_env(monkeypatch)
    config = config_with_hook(tmp_path)
    assert config.hooks_path == tmp_path / "hooks.toml"
    assert config.hooks

    with pytest.raises(TartarusError) as exc:
        hooks.run_hooks(config, "start", "before", "notes", template="notes", kind="vm")

    # tmp_path is owned by the test's own (non-root) uid: exactly the default
    # ~/.config/tartarus/hooks.toml situation under sudo.
    assert "owned by uid" in str(exc.value)


def test_hooks_are_refused_in_a_plain_root_shell(monkeypatch, tmp_path):
    fake_root_euid(monkeypatch)
    clear_config_env(monkeypatch)
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.delenv("SUDO_GID", raising=False)
    config = config_with_hook(tmp_path)

    with pytest.raises(TartarusError) as exc:
        hooks.run_hooks(config, "start", "before", "notes", template="notes", kind="vm")

    assert "plain root shell" in str(exc.value)


def test_hooks_run_for_an_unprivileged_process(monkeypatch, tmp_path):
    # The gate must not fire for a normal user, whose own file it is.
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    if os.geteuid() == 0:  # pragma: no cover - the suite runs unprivileged
        pytest.skip("cannot simulate an unprivileged process as root")
    clear_config_env(monkeypatch)
    config = config_with_hook(tmp_path)

    assert hooks.run_hooks(config, "start", "before", "notes", template="notes", kind="vm") is None


# --- host binary resolution ----------------------------------------------


def test_host_bin_ignores_a_poisoned_path(monkeypatch, tmp_path):
    fake = tmp_path / "systemctl"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    process.host_bin.cache_clear()

    try:
        resolved = process.host_bin("systemctl")
    except TartarusError:
        resolved = None

    assert resolved != str(fake)
    if resolved is not None:
        assert Path(resolved).parent in [Path(directory) for directory in process.HOST_BIN_DIRS]
        nixos = Path("/run/current-system/sw/bin/systemctl")
        if nixos.exists():
            assert resolved == str(nixos)


def test_host_bin_rejects_a_name_with_a_directory(monkeypatch, tmp_path):
    fake = tmp_path / "systemctl"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    process.host_bin.cache_clear()

    with pytest.raises(TartarusError, match="bare name"):
        process.host_bin(str(fake))


def test_host_bin_raises_for_an_absent_tool():
    process.host_bin.cache_clear()

    with pytest.raises(TartarusError, match="cannot find"):
        process.host_bin("tartarus-no-such-tool")


# --- config parsing ------------------------------------------------------


def test_guest_without_id_is_kept(monkeypatch, tmp_path):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    clear_config_env(monkeypatch)
    path = tmp_path / "config.toml"
    path.write_text(
        '[[guests]]\n'
        'name = "box"\n'
        'kind = "container"\n'
        'proxy = { enable = true, allow_hosts = ["example.com"] }\n'
        '[[guests.relays]]\n'
        "port = 53\n"
        'target_port = "25"\n'
    )

    config = load_config({"config": str(path)})

    guest = config.require_guest("box", "container")
    assert guest.id is None
    assert guest.proxy.enable is True
    assert guest.proxy.allow_hosts == ["example.com"]
    assert guest.relays[0].port == 53
    # Parsed like `port`, so a string from a hand-written file is coerced.
    assert guest.relays[0].target_port == 25


def test_guest_with_an_invalid_id_is_still_rejected(monkeypatch, tmp_path):
    monkeypatch.setattr(privilege, "is_root", lambda: False)
    clear_config_env(monkeypatch)
    path = tmp_path / "config.toml"
    path.write_text('[[guests]]\nname = "box"\nid = 0\n')

    with pytest.raises(TartarusError, match="`id` must be a positive integer"):
        load_config({"config": str(path)})
