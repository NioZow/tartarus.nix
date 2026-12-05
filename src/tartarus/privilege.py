"""Identity of the invoking user, the root gate, and privilege dropping.

The CLI never escalates: a privileged subcommand must be invoked by a human as
``sudo tartarus <cmd>``, and every handler that needs root states so through
:func:`require_root` (a decorator) or :func:`assert_root` (a call inside a
handler whose other branch stays unprivileged). Nothing here reads a password
and nothing here spawns ``sudo``.

Two problems come with running under ``sudo``, and both are solved here:

* **Identity.** ``sudo`` replaces ``HOME``, ``USER`` and ``LOGNAME`` with
  root's, so config, state and ssh paths would resolve inside ``/root``.
  :func:`invoking_user` recovers the real account from ``SUDO_UID``.
* **Ownership.** Root must not write inside the user's tree, because the user
  controls every path and symlink in it. :func:`run_as_invoking` forks, drops
  to the invoking uid/gid, and runs the user-tree work there.

The dropped child keeps the parent's stdout/stderr, so its messages stay
visible in the terminal.

Identity matrix (:func:`invoking_user`):

======================  ======  =========  ===================  ===========
situation               euid    SUDO_UID   uid/gid used         home used
======================  ======  =========  ===================  ===========
``sudo tartarus ...``   0       set        ``SUDO_UID``/``GID`` ``pw_dir``
``sudo -i``/root shell  0       unset      0/0                  ``pw_dir`` of 0
plain user              != 0    ignored    ``ruid``/``rgid``    ``pw_dir``
``SUDO_UID`` unset-able 0       set        raises               raises
======================  ======  =========  ===================  ===========
"""

from __future__ import annotations

import errno
import functools
import grp
import os
import pwd
import shlex
import stat
import subprocess
import sys
import traceback
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from .errors import TartarusError
from .output import warn

# ``XDG_*`` directories carried over from root's environment for the child.
_XDG_HOME_VARS = ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME")

# The only ``PATH`` a dropped child ever sees. The parent ran as root, so its
# own ``PATH`` may contain a user-writable directory; resolving a name from it
# would let the invoking user choose which binary the child executes.
SAFE_PATH = "/run/current-system/sw/bin:/usr/bin:/bin"

# Functions whose name does not read as an action verb, mapped to the wording
# used in the "needs root" message.
_WHAT_BY_NAME = {
    "_create_adhoc": "creating an ad-hoc container",
    "_create": "creating a container",
    "_create_nested": "creating a nested container",
}


@dataclass(frozen=True)
class InvokingUser:
    """The account that started this process (the user who typed ``sudo``)."""

    uid: int
    gid: int
    name: str
    home: Path
    groups: list[int]


def is_root() -> bool:
    """Whether this process runs with euid 0.

    Single source of truth for the privilege level: every other module calls
    ``privilege.is_root()`` through the module object, never through a
    ``from .privilege import is_root`` binding, so patching this one function
    switches the whole gate (that is what the tests do).
    """
    return os.geteuid() == 0


def effective_root() -> bool:
    """The kernel's own answer, with no policy layer on top.

    :func:`is_root` is the CLI's gate and is deliberately patchable: an
    unprivileged test process pretends to be root to exercise the handlers.
    The provenance checks (which environment variables may be trusted, which
    files may be executed) must instead follow what the process can *actually*
    do, so they call this function and a patched gate cannot widen them.
    """
    return os.geteuid() == 0


def is_sudoed() -> bool:
    """Whether a non-root user reached this process through ``sudo``.

    A plain root shell (``sudo -i``, a root login) is *not* sudoed: there is no
    invoking user to fall back to, so it is treated as its own identity.
    """
    return is_root() and os.environ.get("SUDO_UID") not in (None, "")


def invoking_user() -> InvokingUser:
    """Resolve the account this process works for.

    Under ``sudo`` that is ``SUDO_UID``/``SUDO_GID`` from the passwd database,
    never the euid. A plain root shell resolves to root itself. A plain user is
    resolved from the real uid; ``SUDO_UID`` is ignored there because an
    unprivileged process controls its own environment and the variable would be
    a mere claim.

    Raises :class:`~tartarus.errors.TartarusError` when ``SUDO_UID`` is set but
    has no passwd entry: silently falling back to root would put the user's
    config, state and ssh paths under ``/root``.
    """
    if is_sudoed():
        raw_uid = os.environ.get("SUDO_UID", "")
        try:
            uid = int(raw_uid)
            entry = pwd.getpwuid(uid)
        except (ValueError, KeyError):
            raise TartarusError(
                f"SUDO_UID={raw_uid} does not resolve to a user; "
                "run `sudo tartarus ...` from your own account"
            ) from None
        gid = _invoking_gid(entry.pw_name, entry.pw_gid)
        return InvokingUser(
            uid=uid,
            gid=gid,
            name=entry.pw_name,
            home=Path(entry.pw_dir),
            groups=_groups(entry.pw_name, gid),
        )

    uid = os.getuid()
    gid = os.getgid()
    try:
        entry = pwd.getpwuid(uid)
    except KeyError:
        # A uid with no passwd entry (odd containers): there is no account to
        # consult, so keep the environment's own answers rather than fail a
        # command that used to work.
        return InvokingUser(
            uid=uid,
            gid=gid,
            name=os.environ.get("USER") or os.environ.get("LOGNAME") or str(uid),
            home=Path(os.environ.get("HOME") or "~").expanduser(),
            groups=_groups(str(uid), gid),
        )
    return InvokingUser(
        uid=uid,
        gid=gid,
        name=entry.pw_name,
        home=Path(entry.pw_dir),
        groups=_groups(entry.pw_name, entry.pw_gid),
    )


def _invoking_gid(name: str, primary_gid: int) -> int:
    """``SUDO_GID`` when ``name`` is a member of it, else the primary gid.

    ``sudo`` records the caller's gid in ``SUDO_GID``, but that variable is a
    *claim*: ``sudo -g disk`` (or a hand-edited ``SUDO_GID``) would otherwise
    hand the child a group the invoking user does not belong to, which is a
    privilege grant rather than an identity. Membership in the account's own
    group list is therefore required, and only the passwd primary gid plus the
    supplementary groups count.

    Two failure modes are kept distinct on purpose: a gid that names no group
    at all is a stale or bogus value and falls back to the primary gid (the
    historical behaviour), while a gid that *does* exist but is not one of
    ``name``'s groups is refused outright, because silently continuing would
    hide an attempt to widen the child's authority.
    """
    raw_gid = os.environ.get("SUDO_GID") or ""
    if not raw_gid:
        return primary_gid
    try:
        gid = int(raw_gid)
        grp.getgrgid(gid)
    except (ValueError, KeyError):
        return primary_gid
    groups = _groups(name, primary_gid)
    if gid not in groups:
        raise TartarusError(
            f"SUDO_GID={gid} is not one of {name}'s groups; "
            "run `sudo tartarus ...` from your own account without `sudo -g`"
        )
    return gid


def _groups(name: str, gid: int) -> list[int]:
    """The supplementary groups of ``name``, excluding nothing."""
    try:
        return list(os.getgrouplist(name, gid))
    except OSError:
        return [gid]


def adopt_environment() -> None:
    """Point ``HOME``/``USER``/``LOGNAME`` at the invoking user's account.

    Called once at CLI start. Without it a sudoed process expands ``~``, reads
    ``ssh``'s default configuration and hands hooks an environment that all
    belong to root.

    ``XDG_*`` is deliberately left alone here: inventing an ``XDG_RUNTIME_DIR``
    for a uid this process is not would be a lie, and an absent
    ``XDG_CONFIG_HOME`` already falls back to ``$HOME/.config``.
    ``SSH_AUTH_SOCK`` is left alone too: sudo either strips it or keeps it, and
    the root-gated commands authenticate with an explicit identity file rather
    than the agent.
    """
    if not is_sudoed():
        return
    user = invoking_user()
    os.environ["HOME"] = str(user.home)
    os.environ["USER"] = user.name
    os.environ["LOGNAME"] = user.name


def child_environment(user: InvokingUser | None = None) -> dict[str, str]:
    """The current environment retargeted at the invoking user's account.

    ``HOME``/``USER``/``LOGNAME`` come from the passwd entry. An ``XDG_*``
    directory that points inside root's home is remapped to the same relative
    location under the invoking user's home, so a child process neither reads
    nor writes root's configuration. ``XDG_RUNTIME_DIR`` is dropped when it
    belongs to uid 0 rather than faked for a uid the child only soon becomes.

    ``SSH_AUTH_SOCK`` survives only when the socket it names is owned by the
    invoking uid: a sudoed process inherits root's agent socket whenever
    ``sudo`` preserves it, and handing that to a child would let a hook or a
    command use root's loaded keys.

    ``PATH`` is replaced by :data:`SAFE_PATH` unconditionally, for every caller
    and last, so no value inherited from the parent can survive. The parent may
    be root (or carry root's ``PATH`` under ``sudo``), and a directory in that
    list may be writable by the invoking user, which would let them choose
    which binary a name such as ``systemctl`` resolves to. Hooks execute with
    ``SAFE_PATH`` only, for the same reason: they run a shell, and a shell
    resolves every command through ``PATH``.

    A process that is not sudoed gets a copy of the environment with the same
    socket check applied (its own socket passes, so nothing changes in
    practice) and the same fixed ``PATH``.
    """
    environ = dict(os.environ)
    if is_sudoed():
        user = user or invoking_user()
        environ["HOME"] = str(user.home)
        environ["USER"] = user.name
        environ["LOGNAME"] = user.name

        root_home = _root_home()
        for name in _XDG_HOME_VARS:
            value = environ.get(name)
            if not value:
                continue
            relative = _relative_to(value, root_home)
            if relative is not None:
                environ[name] = str(user.home / relative)

        runtime = environ.get("XDG_RUNTIME_DIR")
        if runtime and (runtime.rstrip("/") == "/run/user/0" or _relative_to(runtime, root_home) is not None):
            del environ["XDG_RUNTIME_DIR"]

    _drop_foreign_ssh_auth_sock(environ, user or invoking_user())
    # Set last and unconditionally: this is the only value a child, a hook shell
    # or a dropped process may ever resolve a command name from.
    environ["PATH"] = SAFE_PATH
    return environ


def _drop_foreign_ssh_auth_sock(environ: dict[str, str], user: InvokingUser) -> None:
    """Remove ``SSH_AUTH_SOCK`` from ``environ`` unless ``user`` owns it.

    Any failure to establish ownership (the path is unset, unstattable, or
    owned by another uid) removes the variable: "cannot prove it is mine" is
    the same decision as "it is not mine", and the caller can still fall back
    to an explicit identity file.
    """
    socket_path = environ.get("SSH_AUTH_SOCK")
    if not socket_path:
        return
    try:
        owner_uid = os.stat(socket_path).st_uid
    except OSError:
        del environ["SSH_AUTH_SOCK"]
        return
    if owner_uid != user.uid:
        del environ["SSH_AUTH_SOCK"]


def _root_home() -> Path:
    """Root's home directory, as the passwd database reports it."""
    try:
        return Path(pwd.getpwuid(0).pw_dir)
    except KeyError:
        return Path("/root")


def _relative_to(value: str, home: Path) -> Path | None:
    """``value`` relative to ``home``, or ``None`` when it is outside."""
    try:
        return Path(value).expanduser().relative_to(home)
    except ValueError:
        return None


def sudo_hint() -> str:
    """The command line the user should have typed: ``sudo tartarus <argv…>``.

    Built from ``sys.argv`` so the hint repeats the failing subcommand. Under
    ``python -c`` (a manual repro) ``argv[0]`` is ``-c``, hence the fallback to
    the literal program name.
    """
    program = os.path.basename(sys.argv[0] or "")
    if not program.endswith("tartarus"):
        program = "tartarus"
    return "sudo " + shlex.join([program, *sys.argv[1:]])


def _what(func: Callable[..., Any]) -> str:
    """A human-readable description of ``func`` for the gate message."""
    name = getattr(func, "__name__", "") or "command"
    if name in _WHAT_BY_NAME:
        return _WHAT_BY_NAME[name]
    return name.removeprefix("action_").replace("_", " ").strip() or "command"


def require_root(func: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator: refuse to run ``func`` unless the process is root.

    The refusal names the command the user typed and the exact ``sudo`` form to
    re-run. It never prompts and never escalates.
    """

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if not is_root():
            raise TartarusError(f"{_what(func)} needs root: re-run as `{sudo_hint()}`")
        return func(*args, **kwargs)

    return wrapper


def assert_root(what: str) -> None:
    """The non-decoratable gate, for one branch of a mixed handler.

    ``what`` describes the operation, e.g. ``"starting a container"``. Raises
    the same message :func:`require_root` produces.
    """
    if not is_root():
        raise TartarusError(f"{what} needs root: re-run as `{sudo_hint()}`")


def refuse_sudoed(what: str) -> None:
    """Refuse an unprivileged ``what`` that the user ran through ``sudo``.

    Such a command writes files the user owns (VM state, ssh control sockets),
    so root would leave them owned by root. A plain root shell is not refused:
    there is no dropped identity to fall back to, and root is then the invoking
    user.
    """
    if is_sudoed():
        raise TartarusError(f"{what} must not run as root: re-run without `sudo`")


def subprocess_identity() -> dict[str, Any]:
    """``subprocess.run`` keywords that run the child as the invoking user.

    Empty when not sudoed. Otherwise Python performs ``setgroups``/``setgid``/
    ``setuid`` in the forked child (3.11+), which is safer than ``preexec_fn``.
    """
    if not is_sudoed():
        return {}
    user = invoking_user()
    return {"user": user.uid, "group": user.gid, "extra_groups": user.groups}


def run_as_invoking(
    target: Callable[..., Any] | Sequence[str],
    /,
    *args: Any,
    **kwargs: Any,
) -> Any:
    """Run a callable or a command as the invoking user, never as root.

    Not sudoed: ``target`` runs in-process for a callable, or as a plain
    subprocess for a command list, so nothing changes for a normal run.

    Sudoed: the work is forked into a child that calls ``setgroups`` →
    ``setgid`` → ``setuid`` in that order (the first two need root, the last is
    irrevocable) and then runs ``target``. The parent waits and raises
    :class:`~tartarus.errors.TartarusError` when the child exits non-zero; the
    child keeps the parent's stdout/stderr so its messages remain visible.

    The return value of a callable is lost across the fork: this is for work
    whose success is the exit status (writing key material, creating files),
    not for functions whose result the caller needs.
    """
    if not is_sudoed():
        return _run_unprivileged(target, args, kwargs)

    user = invoking_user()
    label = _label(target)
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child never returns to the caller
        _drop_and_run(target, args, kwargs, user)

    _, status = os.waitpid(pid, 0)
    code = _exit_code(status)
    if code != 0:
        raise TartarusError(f"{label} failed as {user.name} (exit {code})")
    return None


def as_invoking_user(func: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator form of :func:`run_as_invoking` for user-tree work."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return run_as_invoking(func, *args, **kwargs)

    return wrapper


def _run_unprivileged(
    target: Callable[..., Any] | Sequence[str],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> Any:
    """Run ``target`` in this process, or a command list as a child."""
    if not isinstance(target, (list, tuple)):
        return target(*args, **kwargs)
    argv = [str(part) for part in target]
    result = subprocess.run(argv, check=False)
    if result.returncode != 0:
        raise TartarusError(f"{shlex.join(argv)} failed (exit {result.returncode})")
    return result


def _drop_and_run(
    target: Callable[..., Any] | Sequence[str],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    user: InvokingUser,
) -> NoReturn:
    """Become ``user`` in this forked child, run ``target``, and exit."""
    try:
        # `setgroups` and `setgid` need root; `setuid` is last and irrevocable.
        os.setgroups(user.groups)
        os.setgid(user.gid)
        os.setuid(user.uid)

        # Everything below is user-controlled data, so it is reset *after* the
        # drop and *before* the child runs anything: the inherited cwd may be a
        # directory the user can replace, and `child_environment` pins `PATH`
        # to `SAFE_PATH`, so no user-writable directory decides which binary a
        # name like `systemctl` resolves to. The user's own home removes the
        # first lever.
        environ = child_environment(user)
        os.chdir(user.home)
        os.environ.clear()
        os.environ.update(environ)

        if isinstance(target, (list, tuple)):
            argv = [str(part) for part in target]
            os.execvpe(argv[0], argv, environ)
        target(*args, **kwargs)
    except BaseException:  # noqa: BLE001 - the child must report, never raise
        traceback.print_exc()
        _flush()
        os._exit(1)

    _flush()
    os._exit(0)


def _label(target: Callable[..., Any] | Sequence[str]) -> str:
    """A short description of ``target`` for the failure message."""
    if isinstance(target, (list, tuple)):
        return shlex.join(str(part) for part in target)
    return _what(target)


def _exit_code(status: int) -> int:
    """The exit status from ``os.waitpid``, negative when it was signalled."""
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return -os.WTERMSIG(status)
    return 1


def _flush() -> None:
    """Flush the inherited streams before ``os._exit`` skips normal exit."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (AttributeError, ValueError):
            pass


def chown_invoking(path: Path) -> None:
    """Give ``path`` to the invoking user when this process is sudoed root.

    Root must not keep ownership of a file it created inside the user's tree. A
    non-root group on the file is preserved (the CA host key is ``chgrp kvm``).
    The path is not dereferenced, so a user-planted symlink cannot redirect the
    ownership change. Failures warn: stale ownership never justifies failing an
    otherwise completed operation.
    """
    if not is_sudoed():
        return
    user = invoking_user()
    try:
        status = os.lstat(path)
        group = user.gid if status.st_gid == 0 else -1
        os.chown(path, user.uid, group, follow_symlinks=False)
    except OSError as exc:
        warn(f"cannot hand {path} to {user.name}: {exc}")


# Errors that mean "the entry is gone or is no longer what the scan reported",
# which the walk treats as "nothing left to adopt" rather than as a failure.
_REPLACED_ERRNOS = frozenset({errno.ENOENT, errno.ENOTDIR, errno.ELOOP})

# Depth bound for the adoption walk: the tree is attacker-controlled, so an
# unbounded recursion would end in ``RecursionError`` instead of a reportable
# error.
_ADOPT_MAX_DEPTH = 32


def adopt_artifacts(*paths: Path) -> None:
    """Hand root-created key material under ``paths`` to the invoking user.

    ``sudo tartarus ...`` runs as root, so every SSH CA key, host key and X509
    file it creates is owned ``root:root`` inside the user's state directory. A
    later unprivileged ``runuser -u <user> -- tartarus ca ensure ...`` (the
    generated ``ExecStartPre``) then cannot ``chmod`` those files and the guest
    is never created. Called at the start of an ``ensure`` chokepoint this
    repairs a pre-existing root-owned tree *before* the first ``chmod``; called
    again at the end it adopts the files that call created.

    A no-op unless :func:`is_sudoed`: a plain root shell owns what it writes,
    and an unprivileged run can only create its own files. Directories are
    walked fd-relative from an ``O_NOFOLLOW`` open and no entry is ever
    dereferenced, so a user-planted link (or a directory swapped for one
    mid-walk) cannot redirect the ownership change. Modes are left untouched
    (``chown`` does not change them, and no ``chmod`` is issued) and a non-root
    group survives, so the ``chgrp kvm`` on a host key is not undone.

    A path that does not exist yet is ignored, because callers adopt whole trees
    that a later step may create. Any other :class:`OSError` is reported as
    :class:`~tartarus.errors.TartarusError`: unlike :func:`chown_invoking`, this
    runs *before* the operation that would fail on the leftover ownership, so a
    silent failure would only move the error further away.
    """
    if not is_sudoed():
        return
    user = invoking_user()
    for path in paths:
        _adopt_tree(Path(path), user)


def _adopt_tree(root: Path, user: InvokingUser) -> None:
    """``chown`` ``root`` and everything beneath it to ``user``.

    The tree lives in a directory the invoking user controls, so every path in
    it is a potential race: the type that ``lstat`` reports and the type the
    ``chown`` acts on may differ if the user swaps the entry in between. Path
    re-traversal is therefore never used for descent. The root is opened with
    ``O_NOFOLLOW`` and the walk continues fd-relative from it, so a directory
    swapped for a symlink after the type check is not followed at all: the
    ``openat`` fails with ``ELOOP`` and the entry is skipped. The ``chown`` is
    issued under the same open directory and never follows a symlink either
    (see :func:`_adopt_entry`), so a swap can only ever change the ownership of
    a link, never of an attacker-chosen target.

    A symlinked directory is adopted as a link (and skipped by the type filter)
    and never traversed.
    """
    try:
        root_status = os.lstat(root)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise TartarusError(f"cannot hand {root} to {user.name}: {exc}") from exc

    if not stat.S_ISDIR(root_status.st_mode):
        _adopt_entry(root, root_status, user)
        return

    try:
        directory_fd = _open_directory(root)
    except FileNotFoundError:
        return
    except OSError as exc:
        if exc.errno in _REPLACED_ERRNOS:
            # the root was swapped for something that is not a directory after
            # the lstat: adopt the replacement itself, never what it points at
            try:
                replacement = os.lstat(root)
            except OSError:
                return
            _adopt_entry(root, replacement, user)
            return
        raise TartarusError(f"cannot hand {root} to {user.name}: {exc}") from exc

    try:
        status = os.fstat(directory_fd)
        _adopt_entry(root, status, user)
        _adopt_children(directory_fd, status.st_dev, user, 0)
    finally:
        os.close(directory_fd)


def _open_directory(name: str | Path, dir_fd: int | None = None) -> int:
    """Open ``name`` as a directory without following a symlink.

    ``O_NOFOLLOW`` turns a symlink swapped into the path between the type check
    and this call into ``ELOOP``, which every caller treats as "not a directory
    any more" rather than as a reason to fail the whole adoption.
    """
    return os.open(
        name,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
        dir_fd=dir_fd,
    )


def _adopt_children(
    directory_fd: int, device: int, user: InvokingUser, depth: int
) -> None:
    """Adopt every entry of an open directory, descending fd-relative.

    ``directory_fd`` is scanned directly, so the entries come from the directory
    that was opened and not from a path that may since have been re-pointed at
    something else. Subdirectories are opened relative to ``directory_fd`` with
    ``O_NOFOLLOW``, which is what stops a directory swapped for a symlink from
    making root walk (and ``chown``) the link target.

    An entry on a different ``st_dev`` than the scanned directory is skipped
    entirely: a user-mounted FUSE filesystem inside the tree is not key
    material, and descending into it would let the mount's owner decide what
    root touches.

    ``depth`` bounds the recursion. The tree is attacker-controlled, so without
    a cap a crafted deep tree would end in ``RecursionError`` instead of a
    reportable :class:`~tartarus.errors.TartarusError`.
    """
    if depth > _ADOPT_MAX_DEPTH:
        raise TartarusError(
            f"refusing to adopt a tree nested deeper than {_ADOPT_MAX_DEPTH} levels"
        )

    try:
        with os.scandir(directory_fd) as scan:
            entries = list(scan)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise TartarusError(f"cannot read an adopted directory: {exc}") from exc

    for entry in entries:
        try:
            status = entry.stat(follow_symlinks=False)
        except OSError as exc:
            # the user removed or replaced the entry while it was being
            # scanned: nothing to adopt, and not a reason to fail
            if exc.errno in _REPLACED_ERRNOS:
                continue
            raise TartarusError(f"cannot hand {entry.path} to {user.name}: {exc}") from exc
        if status.st_dev != device:
            continue
        _adopt_entry(entry.name, status, user, dir_fd=directory_fd)
        if not stat.S_ISDIR(status.st_mode):
            continue
        try:
            child_fd = _open_directory(entry.name, dir_fd=directory_fd)
        except OSError as exc:
            if exc.errno in _REPLACED_ERRNOS:
                continue
            raise TartarusError(
                f"cannot hand {entry.path} to {user.name}: {exc}"
            ) from exc
        try:
            _adopt_children(child_fd, device, user, depth + 1)
        finally:
            os.close(child_fd)


def _adopt_entry(
    path: str | Path,
    status: os.stat_result,
    user: InvokingUser,
    *,
    dir_fd: int | None = None,
) -> None:
    """Give one regular file or directory to ``user``, mode untouched.

    Only ``S_ISREG`` and ``S_ISDIR`` are adopted: a FIFO, socket or device node
    in a user-writable tree is not key material, and claiming it would hand the
    invoking user something root never created.

    The gid is only replaced when it is root's: a non-root group was set on
    purpose (``chgrp kvm`` on a host key) and must survive.

    With ``dir_fd`` set, ``path`` is an entry name resolved inside that open
    directory rather than a path to re-traverse; either way the ownership
    change never dereferences a symlink. ``follow_symlinks=False`` (or
    ``lchown`` where that keyword is not implemented, e.g. some BSDs) means a
    file swapped for a link between the ``stat`` above and this call cannot
    redirect root into chowning ``/etc/shadow`` to the invoking uid.
    """
    if not (stat.S_ISREG(status.st_mode) or stat.S_ISDIR(status.st_mode)):
        return
    group = user.gid if status.st_gid == 0 else -1
    try:
        _chown_no_follow(path, user.uid, group, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise TartarusError(f"cannot hand {path} to {user.name}: {exc}") from exc


def _chown_no_follow(
    path: str | Path, uid: int, gid: int, *, dir_fd: int | None = None
) -> None:
    """``chown`` ``path`` itself, never a symlink's target.

    ``follow_symlinks=False`` is the portable spelling of ``lchown``; a
    platform whose Python does not implement the keyword raises
    ``NotImplementedError``, where ``lchown`` is the same system call.

    A ``dir_fd`` resolves ``path`` inside an open directory, so the call needs
    no second path lookup and cannot be redirected to another directory.
    """
    if dir_fd is None:
        try:
            os.chown(path, uid, gid, follow_symlinks=False)
        except NotImplementedError:
            os.lchown(path, uid, gid)
        return
    try:
        os.chown(path, uid, gid, dir_fd=dir_fd, follow_symlinks=False)
    except NotImplementedError:
        os.lchown(path, uid, gid, dir_fd=dir_fd)
