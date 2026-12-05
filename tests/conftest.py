"""Shared test setup for the ``tartarus`` suite.

The root gates on the container (and, from the next phase, mount) handlers
would refuse every pre-existing test that exercises them, because the suite
runs unprivileged. The plan's phase 1 autouse fixture patches the single source
of truth -- :func:`tartarus.privilege.is_root` -- so handlers run as though the
process were root; tests that cover the gate itself re-patch it to ``False``.

``sys.path`` is extended here once so every module can import ``tartarus``
without repeating the insert (the individual test modules keep their own copy,
which is harmless).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tartarus import privilege  # noqa: E402


@pytest.fixture(autouse=True)
def run_as_root(monkeypatch):
    """Pretend the process is root so unrelated tests are not gated out.

    Tests covering the refusal re-patch ``privilege.is_root`` to ``False``; the
    patch is on the module attribute, so the ``require_root`` decorator and
    ``assert_root`` see it.
    """
    monkeypatch.setattr(privilege, "is_root", lambda: True)
