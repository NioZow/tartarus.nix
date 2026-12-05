"""Subprocess helpers, including the runners for root-only host commands.

The CLI never escalates: a privileged command must be invoked by a human as
``sudo tartarus <cmd>``, and the handler that needs root is gated by
:func:`tartarus.privilege.require_root` (or a branch-level
:func:`tartarus.privilege.assert_root`). The ``run_root*`` runners below
therefore assume an already-root process, re-check it defensively before
executing, and never prefix an argv with ``sudo``: no password can be prompted
mid-command and no passwordless-sudo grant is needed.

Everything here preserves the original script's conventions:
``stdin`` is redirected from ``/dev/null`` for quiet runs (a MicroVM shutdown
helper blocks forever on an inherited interactive TTY), and failures either
propagate the child's exit code or die with a single clean line.
"""

from __future__ import annotations

import functools
import os
import subprocess
import sys
from pathlib import Path

from . import privilege
from .errors import TartarusError
from .output import die

# The only directories a host tool may be resolved from, in priority order.
# Deliberately absolute and closed: `PATH` is set by whoever invoked the CLI,
# so under `sudo -E` (or a plain root shell whose profile the user edited) it
# can point at a directory the invoking user owns. Resolving `systemctl` there
# would execute user code as root.
HOST_BIN_DIRS = (
    "/run/current-system/sw/bin",
    "/usr/bin",
    "/bin",
    "/sbin",
    "/usr/sbin",
)

# The host tools the root-gated call sites resolve through :func:`host_bin`.
# Kept as data (never resolved at import time) so this module still imports on
# a host that lacks one of them.
HOST_TOOLS = (
    "systemctl",
    "nixos-container",
    "journalctl",
    "machinectl",
    "mount",
    "umount",
    "nsenter",
    "chown",
    "ssh",
    "env",
)


@functools.lru_cache(maxsize=None)
def host_bin(name: str) -> str:
    """Absolute path to host tool ``name``, resolved without consulting ``PATH``.

    Every directory of :data:`HOST_BIN_DIRS` is tried in order and the first
    one holding an existing executable file wins, so ``systemctl`` on NixOS
    resolves to ``/run/current-system/sw/bin/systemctl`` regardless of the
    caller's ``PATH``. No ``PATH`` lookup is ever performed here, whatever
    helper could do one: that lookup *is* the lever this closes.

    ``name`` must be a bare name: a value containing ``/`` would let the caller
    pick the directory, which defeats the fixed list.

    Raises :class:`~tartarus.errors.TartarusError` when no directory holds the
    tool, because the caller is usually about to run it as root and a silent
    fallback would turn into an obscure ``127``.
    """
    if not name or "/" in name:
        raise TartarusError(f"host tool must be a bare name, got {name!r}")
    for directory in HOST_BIN_DIRS:
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise TartarusError(
        f"cannot find {name} in {':'.join(HOST_BIN_DIRS)}; "
        "is the tool installed on this host?"
    )


def run_root(cmd: list[str], *, debug: bool = False) -> None:
    """Run a root-only host command in this already-root process.

    ``cmd`` is used as given: the caller passes the absolute path of the
    binary (resolved with :func:`host_bin`), so a stripped-down root ``PATH``
    cannot turn a privileged command into a ``127``.

    The root gate is asserted again here even though every caller is decorated:
    the runner is the last place before a mutating command, so a future call
    site that forgot its decorator fails closed instead of silently running as
    the plain user.

    ``debug`` inherits stdio; otherwise output is captured and replayed only on
    failure, which is what ``ctn stop`` wants (it prints its own final status
    line). A non-zero exit propagates the child's status, exactly as the old
    wrappers did.
    """
    privilege.assert_root("this command")
    if debug:
        result = subprocess.run(cmd)
        if result.returncode != 0:
            sys.exit(result.returncode)
        return
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        if result.stdout:
            print(result.stdout, end="")
        if result.stderr:
            print(result.stderr, end="", file=sys.stderr)
        sys.exit(result.returncode)


def run_root_capture(
    cmd: list[str],
    *,
    timeout: float | None = None,
    pass_fds: tuple[int, ...] = (),
) -> subprocess.CompletedProcess:
    """Run a root-only host command, capturing output and returning the result.

    Unlike :func:`run_root` this never exits: the caller inspects
    ``returncode``/``stderr`` itself (the runtime-mount helpers and the
    namespace ``nsenter``).

    ``pass_fds`` is forwarded unchanged, so the child inherits the same
    descriptor numbers the caller opened. The previous wrapper forwarded them
    alongside ``sudo --preserve-fds`` because ``sudo`` renumbered them; there is
    no intermediary process any more, so nothing needs renumbering.
    """
    privilege.assert_root("this command")
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        pass_fds=tuple(pass_fds),
    )


def run_quiet(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    debug: bool = False,
    check: bool = False,
    timeout: float | None = None,
) -> None:
    """Run ``cmd`` with stdin always at ``/dev/null``.

    ``microvm-shutdown`` ends in a bare ``cat`` that holds its pipe into socat
    open until the QMP socket itself closes -- it expects stdin to already be
    at EOF, as systemd gives ``ExecStop``. Left inherited, an interactive
    terminal never reaches EOF and this hangs forever regardless of whether
    the guest shut down cleanly.

    ``timeout`` (seconds) bounds the child: on expiry the child is killed and
    ``subprocess.TimeoutExpired`` propagates to the caller. This matters for
    ``microvm-shutdown``, whose graceful path waits out a guest that may never
    honour the ACPI powerdown.
    """
    if debug:
        subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, check=check, timeout=timeout)
        return

    if check:
        result = subprocess.run(
            cmd,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if result.returncode != 0:
            err = result.stderr.strip() or result.stdout.strip()
            die(f"command failed ({result.returncode}): {' '.join(cmd)}\n{err}")
    else:
        subprocess.run(
            cmd,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
        )
