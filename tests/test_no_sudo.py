"""Static guards: the package never escalates and the root gates stay in place.

The CLI used to wrap ``sudo`` itself (``process.run_sudo*``, ``_sudo_bin``).
Removing it is only durable if a regression cannot reintroduce an escalation
call silently, so these tests parse every module under ``src/tartarus`` with
:mod:`ast` and assert two things:

* nothing is *executed* through ``sudo``, ``pkexec`` or ``/usr/bin/sudo``;
* the handlers that genuinely need root still carry ``@privilege.require_root``,
  while the unprivileged handlers stay ungated.

Text is deliberately never matched: the messages tell the human to type
``sudo tartarus <cmd>`` themselves, which is the behaviour this change exists to
produce. Only real argv literals and real identifiers are inspected, so a
docstring or a warning containing ``sudo tartarus`` can never fail the suite.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "tartarus"

sys.path.insert(0, str(ROOT / "src"))

#: Programs that would raise the process's privilege if executed.
ESCALATION_PROGRAMS = frozenset({"sudo", "pkexec", "/usr/bin/sudo"})

#: The ``subprocess`` entry points whose first argument is an argv.
SUBPROCESS_ENTRY_POINTS = frozenset(
    {"run", "call", "check_call", "check_output", "Popen"}
)

#: Helper names the removed implementation exposed; none may come back.
ESCALATION_HELPERS = frozenset(
    {"run_sudo", "run_sudo_capture", "run_sudo_quiet", "_sudo_bin"}
)

#: Handlers that must refuse to run without root, as ``(module, function)``.
GATED_HANDLERS = (
    ("ctn.py", "action_start"),
    ("ctn.py", "action_stop"),
    ("ctn.py", "action_restart"),
    ("ctn.py", "action_spawn"),
    ("ctn.py", "action_logs"),
    ("mounts.py", "action_mount"),
    ("mounts.py", "action_unmount"),
)

#: Handlers that must stay runnable as a plain user, as ``(module, function)``.
UNGATED_HANDLERS = (
    ("listing.py", "action_list"),
    ("vm.py", "action_list"),
    ("mounts.py", "action_mounts"),
    ("ctn.py", "action_status"),
    ("ctn.py", "action_list"),
)


def _source_files() -> list[Path]:
    """Every Python module of the package, sorted, bytecode caches excluded."""
    return sorted(
        path
        for path in PACKAGE.rglob("*.py")
        if "__pycache__" not in path.parts
    )


def _parse(path: Path) -> ast.Module:
    """Parse one module into an AST, decoding it as UTF-8 source."""
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _local_process_names(tree: ast.Module) -> frozenset[str]:
    """Names bound by ``from subprocess import run`` or ``from os import execv``.

    ``subprocess.run(...)`` is recognised by its qualifier, but
    ``from subprocess import run`` followed by ``run(["sudo", ...])`` is not, so
    the imported aliases are collected per module and treated as process calls
    too.

    Args:
        tree: The parsed module.

    Returns:
        The local names that refer to a process-spawning callable.
    """
    names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom) or node.module not in ("os", "subprocess"):
            continue
        for alias in node.names:
            local = alias.asname or alias.name
            if node.module == "subprocess" and alias.name in SUBPROCESS_ENTRY_POINTS:
                names.add(local)
            elif node.module == "os" and (
                alias.name.startswith("exec") or alias.name.startswith("spawn")
            ):
                names.add(local)
    return frozenset(names)


def _process_call(node: ast.AST, local_names: frozenset[str]) -> str | None:
    """Identify a call that spawns a process.

    Args:
        node: Any AST node; only ``ast.Call`` instances can match.
        local_names: Names bound to a spawner by a ``from`` import.

    Returns:
        A short label for the entry point (``"subprocess.run"``, ``"os.execv"``,
        ``"run"`` …), or ``None`` when the node is not a process call.
    """
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    if isinstance(func, ast.Attribute):
        if isinstance(func.value, ast.Name):
            qualifier = f"{func.value.id}.{func.attr}"
            if func.value.id == "subprocess" and func.attr in SUBPROCESS_ENTRY_POINTS:
                return qualifier
            if func.value.id == "os" and (
                func.attr.startswith("exec") or func.attr.startswith("spawn")
            ):
                return qualifier
        return None
    if isinstance(func, ast.Name) and func.id in local_names:
        return func.id
    return None


def _argv_expressions(node: ast.Call, label: str) -> list[ast.expr]:
    """The arguments of a process call that may carry an argv or a program.

    ``subprocess`` calls take the argv as the first positional argument or as
    the ``args`` keyword; ``os.exec*``/``os.spawn*`` take the program (and, for
    the vector forms, the argv list) positionally. Every positional argument is
    returned for the ``os`` forms, which is a superset: an integer mode simply
    never looks like a program literal.

    Args:
        node: The ``ast.Call`` node.
        label: The entry-point label returned by :func:`_process_call`.

    Returns:
        The expressions worth inspecting for an executed program.
    """
    expressions: list[ast.expr] = []
    if label.startswith("subprocess.") or label in SUBPROCESS_ENTRY_POINTS:
        if node.args:
            expressions.append(node.args[0])
        for keyword in node.keywords:
            if keyword.arg in ("args", "executable"):
                expressions.append(keyword.value)
        return expressions
    expressions.extend(node.args)
    return expressions


def _first_string(node: ast.expr) -> str | None:
    """The literal first token of an argv-shaped expression, when literal.

    Args:
        node: An expression that may be a ``str`` constant, a list/tuple
            literal, or a ``["prog"] + rest`` concatenation.

    Returns:
        The program string when the expression starts with a string literal,
        otherwise ``None`` (a computed argv is not statically provable).
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        tokens = node.value.split()
        return tokens[0] if tokens else None
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        head = node.elts[0]
        if isinstance(head, ast.Constant) and isinstance(head.value, str):
            return head.value.strip()
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.left, (ast.List, ast.Tuple)):
        return _first_string(node.left)
    return None


def test_no_argv_literal_names_an_escalation_program():
    """No list or tuple argv anywhere in the package starts with an escalator.

    Every ``["sudo", …]``, ``["pkexec", …]`` or ``["/usr/bin/sudo", …]`` in any
    module is reported, wherever the list is built, so a future helper cannot
    reintroduce the pattern behind a different call site.
    """
    offenders: list[str] = []
    for path in _source_files():
        tree = _parse(path)
        relative = path.relative_to(ROOT)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.List, ast.Tuple)) or not node.elts:
                continue
            head = node.elts[0]
            if not isinstance(head, ast.Constant) or not isinstance(head.value, str):
                continue
            if head.value.strip() in ESCALATION_PROGRAMS:
                offenders.append(f"{relative}:{node.lineno} starts an argv with {head.value!r}")
    assert not offenders, "argv literals escalate through sudo/pkexec:\n" + "\n".join(offenders)


def test_no_process_call_executes_an_escalation_program():
    """No process call passes an escalator as the program it runs.

    Covers ``subprocess.run``/``call``/``check_call``/``check_output``/``Popen``
    (positional argv or the ``args`` keyword), the ``os.exec*``/``os.spawn*``
    family, and the same callables imported by name. Only literal programs are
    provable statically; a computed argv is left to the run-time gates.
    """
    offenders: list[str] = []
    for path in _source_files():
        tree = _parse(path)
        relative = path.relative_to(ROOT)
        local_names = _local_process_names(tree)
        for node in ast.walk(tree):
            label = _process_call(node, local_names)
            if label is None:
                continue
            assert isinstance(node, ast.Call)
            for expression in _argv_expressions(node, label):
                program = _first_string(expression)
                if program in ESCALATION_PROGRAMS:
                    offenders.append(
                        f"{relative}:{node.lineno} runs {program!r} through {label}"
                    )
    assert not offenders, "process calls escalate:\n" + "\n".join(offenders)


def test_escalation_helpers_do_not_exist():
    """``run_sudo*`` and ``_sudo_bin`` are gone, as definitions or references."""
    offenders: list[str] = []
    for path in _source_files():
        tree = _parse(path)
        relative = path.relative_to(ROOT)
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in ESCALATION_HELPERS:
                offenders.append(f"{relative}:{node.lineno} references {node.id}")
            elif isinstance(node, ast.Attribute) and node.attr in ESCALATION_HELPERS:
                offenders.append(f"{relative}:{node.lineno} references .{node.attr}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                node.name in ESCALATION_HELPERS
            ):
                offenders.append(f"{relative}:{node.lineno} defines {node.name}")
    assert not offenders, "escalation helpers came back:\n" + "\n".join(offenders)


def _decorator_names(function: ast.AST) -> set[str]:
    """The bare names of a function's decorators.

    ``@privilege.require_root`` and ``@require_root`` both yield
    ``{"require_root"}``, so the check does not depend on the import style.

    Args:
        function: A function definition node.

    Returns:
        The decorator names with any call parens and module qualifier removed.
    """
    names: set[str] = set()
    for decorator in getattr(function, "decorator_list", []):
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if isinstance(target, ast.Attribute):
            names.add(target.attr)
        elif isinstance(target, ast.Name):
            names.add(target.id)
    return names


def _decorators_of(module_name: str) -> dict[str, set[str]]:
    """Map every top-level function of ``module_name`` to its decorator names.

    Args:
        module_name: File name inside ``src/tartarus`` (e.g. ``"ctn.py"``).

    Returns:
        A mapping of function name to the set of decorator names on it.
    """
    tree = _parse(PACKAGE / module_name)
    return {
        node.name: _decorator_names(node)
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


@pytest.mark.parametrize(("module_name", "function_name"), GATED_HANDLERS)
def test_root_requiring_handler_is_decorated(module_name: str, function_name: str):
    """Each handler that needs root carries ``@privilege.require_root``."""
    decorators = _decorators_of(module_name)
    assert function_name in decorators, f"{module_name} no longer defines {function_name}()"
    assert "require_root" in decorators[function_name], (
        f"{module_name}:{function_name} lost its @privilege.require_root gate"
    )


@pytest.mark.parametrize(("module_name", "function_name"), UNGATED_HANDLERS)
def test_unprivileged_handler_is_not_gated(module_name: str, function_name: str):
    """Each handler that runs as a plain user must not be root-gated."""
    decorators = _decorators_of(module_name)
    assert function_name in decorators, f"{module_name} no longer defines {function_name}()"
    assert "require_root" not in decorators[function_name], (
        f"{module_name}:{function_name} must stay usable without root"
    )
