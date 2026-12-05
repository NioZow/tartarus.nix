"""Durable registry of the guests the CLI spawned (``instances.toml``).

A guest created by ``spawn`` (or by the implicit create a numbered ``start``
performs) has no generated NixOS declaration: ``nixos-container create`` writes
its registration, while a MicroVM only gets a state directory. Nothing recorded
that the guest exists, so once the CLI exited it was invisible -- after a reboot
``list`` showed nothing and there was no handle left to destroy it.

:func:`save` records one entry per spawned guest in
``<state_root>/instances.toml``, :func:`load` reads them back and
:func:`remove` drops one when the guest is destroyed. The file is *user-owned
state*, not runtime state: it lives next to the per-guest state directories, is
written with mode ``0644`` and handed to the invoking user
(:func:`tartarus.privilege.chown_invoking`), so an unprivileged ``list`` can
read what a root-run ``spawn`` wrote.

Format (``version = 1``)::

    version = 1

    [[instance]]
    name = "box-2"
    template = "box"
    kind = "container"
    created = "2026-11-30T10:00:00Z"
    data_dir = "/home/user/.local/state/tartarus/instances/box-2"
    autostart = true
    mounts = ["/home/user/shared:/shared"]

The registry only records facts the CLI could otherwise not recover, so it must
never become a new single point of failure: a missing, empty or unparsable file
degrades to an empty registry with a single warning on stderr, never to an
exception, so a corrupt file cannot brick ``list`` or ``destroy``. Keys this
version does not understand are preserved on rewrite and missing fields fall
back to their defaults, so an entry written by a newer CLI still loads and
survives being rewritten by an older one.
"""

from __future__ import annotations

import json
import math
import os
import re
import tempfile
import tomllib
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import privilege
from .config import Config
from .errors import TartarusError
from .output import warn

#: File name inside ``config.state_root``. The state root itself is the user's
#: (``$XDG_STATE_HOME/tartarus``), so the registry never lands in ``/run``.
REGISTRY_FILENAME = "instances.toml"

#: Schema marker of this writer. A newer file is still read (unknown keys are
#: preserved); the version only tells a future reader how to interpret it.
REGISTRY_VERSION = 1

#: Guest kinds a record may carry, mirroring ``config.Guest.kind``.
KINDS = ("vm", "container")

#: The fields :func:`save` owns. Anything else in an ``[[instance]]`` table is
#: kept verbatim in :attr:`RegistryEntry.extra`, so a newer CLI's field is not
#: discarded by a rewrite.
KNOWN_FIELDS = frozenset(
    {"name", "template", "kind", "created", "data_dir", "autostart", "mounts"}
)

#: TOML bare keys; anything else is written as a quoted key.
_BARE_KEY_RE = re.compile(r"[A-Za-z0-9_-]+")

#: The systemd unit trees a ``container@<instance>.service`` unit could live in.
#: Inspected read-only (no ``systemctl`` child), so an unprivileged ``list``
#: pays nothing for the staleness check. Only the MicroVM branch consults them:
#: NixOS installs a single templated ``container@.service`` for every container,
#: never a per-instance unit file.
SYSTEM_UNIT_DIRS = (Path("/run/systemd/system"), Path("/etc/systemd/system"))


@dataclass
class RegistryEntry:
    """One spawned guest, as recorded in ``instances.toml``.

    Attributes:
        name: The guest's own name (``box-2``), already validated as a guest
            identifier before it is stored or used.
        template: The base guest it was spawned from (``box``). Kept even after
            that template stops being enabled, which is what lets ``list`` mark
            the instance as an orphan instead of losing it.
        kind: ``"vm"`` or ``"container"``.
        created: ISO-8601 UTC creation timestamp, filled by :func:`save`.
        data_dir: The guest's persistent data directory, absolute. Empty means
            "derive it" (:func:`default_data_dir`), so a caller that does not
            know the layout lets the registry fill it.
        autostart: Whether a reboot should bring the guest back. Spawned guests
            are recorded with ``True``; a hand-written entry may omit it.
        mounts: The ``HOST:GUEST`` mount specifications the guest was started
            with, as given on the command line.
        extra: Fields present in the file that this version does not know,
            preserved on rewrite for forward compatibility.
    """

    name: str
    template: str
    kind: str = "vm"
    created: str = ""
    data_dir: str = ""
    autostart: bool = False
    mounts: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)


def registry_path(config: Config) -> Path:
    """The registry file for ``config``: ``<state_root>/instances.toml``."""
    return config.state_root / REGISTRY_FILENAME


def default_data_dir(config: Config, name: str) -> str:
    """The persistent data directory a guest owns, as a string.

    Delegates to :func:`tartarus.ctn.data_dir` so the registry and the wipe path
    can never disagree about where a guest's data lives. Imported lazily because
    ``ctn`` imports this module.
    """
    from .ctn import data_dir

    return str(data_dir(config, name))


def _utc_now() -> str:
    """The current time as an ISO-8601 UTC timestamp (second precision)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def unit_file_exists(name: str) -> bool:
    """Whether a ``container@<name>.service`` unit file exists on this host.

    The unit trees are inspected directly instead of asking ``systemctl``, so the
    check spawns no child and an unprivileged ``list`` can run it.

    Only the unit *file* counts: a ``container@<name>.service.d`` drop-in is
    evidence of an attempt, not of a container -- counting it would hide exactly
    the leftover this check is meant to find.

    This is meaningful for a **MicroVM** only. NixOS generates a single templated
    ``container@.service`` for containers, so the literal per-instance name never
    exists and a container's staleness is decided by its registration, its
    per-container profile and its state directory (:func:`instance_is_stale`).

    Args:
        name: The instance name, whose character set is closed by the callers.

    Returns:
        True when a unit file for that instance exists in any of
        :data:`SYSTEM_UNIT_DIRS`.
    """
    unit = f"container@{name}.service"
    return any(
        (directory / unit).exists() or (directory / unit).is_symlink()
        for directory in SYSTEM_UNIT_DIRS
    )


def instance_is_stale(config: Config, name: str) -> bool:
    """Whether a recorded instance has no runtime state left on this host.

    Staleness is *computed*, never stored: it is the difference between "the
    registry (or an ad-hoc registration) says this instance exists" and "the
    host has nothing for it". The two kinds answer it differently, because they
    are provisioned differently:

    * a **MicroVM** is startable when its state directory exists; the unit file
      check below covers a VM whose state tree is intact but whose systemd unit
      a hand-edited tree has removed;
    * a **container** is startable when `nixos-container start` would have
      something to read: its registration (``/etc/nixos-containers/<name>.conf``,
      the file the binary refuses to work without) or its per-container profile
      (``/nix/var/nix/profiles/per-container/<name>``, the system closure
      `create` linked). NixOS only ever installs the *templated*
      ``container@.service``, so a literal ``container@<name>.service`` file
      never exists for a container: that test could only ever be false and it
      reported a live ``judo`` as stale although its registration and profile
      were both intact.

    Args:
        config: The resolved runtime configuration (locates the registry and the
            VM state directories).
        name: The instance name to check.

    Returns:
        True when the record exists but neither its state directory nor what
        makes it startable does.
    """
    # Imported lazily: `ctn` imports this module at load time.
    from .ctn import CTN_STATE_ROOT, _conf_path, adhoc_conf_exists, container_profile

    entry = load(config).get(name)
    if entry is None and not adhoc_conf_exists(name):
        return False
    state = Path(CTN_STATE_ROOT) / name
    if entry is not None and entry.kind == "vm":
        return not config.state_dir(name).exists() and not unit_file_exists(name)
    return not (state.exists() or _conf_path(name).exists() or container_profile(name).exists())


def _derived_template(name: str) -> str:
    """``box-2`` -> ``box`` for a hand-written entry with no ``template``.

    Mirrors :data:`tartarus.nix.flake.INSTANCE_RE`, imported lazily so this
    module keeps no hard dependency on the flake (and its ``nix eval``).
    """
    from .nix.flake import INSTANCE_RE

    match = INSTANCE_RE.match(name)
    return match.group(1) if match else name


def _validate_name(name: str) -> str:
    """Validate a guest name through the single shared validator.

    Imported lazily: ``ctn`` imports this module at load time, so a module-level
    import would be circular. Every name written to (or removed from) the file
    passes this, exactly like the names that reach unit strings and state paths.
    """
    from .ctn import validate_guest_name

    return validate_guest_name(name)


def _entry_from_table(config: Config, name: str, table: dict[str, Any]) -> RegistryEntry:
    """Build a :class:`RegistryEntry` from one ``[[instance]]`` table.

    Missing or mistyped optional fields fall back to their defaults rather than
    failing the load: the file is user-editable state, and one odd entry must
    not hide every other guest. ``data_dir`` empty means "derive the layout",
    which is what a hand-written entry (and a future writer) relies on.
    """
    template = table.get("template")
    if not isinstance(template, str) or not template:
        template = _derived_template(name)

    kind = table.get("kind")
    if kind not in KINDS:
        kind = "vm"

    created = table.get("created")
    if not isinstance(created, str):
        created = ""

    data_dir = table.get("data_dir")
    if not isinstance(data_dir, str) or not data_dir:
        data_dir = default_data_dir(config, name)

    autostart = table.get("autostart")
    if not isinstance(autostart, bool):
        autostart = False

    raw_mounts = table.get("mounts")
    mounts = (
        [str(item) for item in raw_mounts] if isinstance(raw_mounts, list) else []
    )

    return RegistryEntry(
        name=name,
        template=template,
        kind=kind,
        created=created,
        data_dir=data_dir,
        autostart=autostart,
        mounts=mounts,
        extra={key: value for key, value in table.items() if key not in KNOWN_FIELDS},
    )


def load(config: Config) -> dict[str, RegistryEntry]:
    """Read the registry keyed by guest name.

    Never raises. A missing or empty file yields ``{}`` silently; an unreadable
    or unparsable one yields ``{}`` after a single warning, and an entry whose
    name is not a valid guest identifier is skipped the same way. That
    degradation is deliberate: ``list`` and ``destroy`` must keep working on a
    host whose state file was truncated by a crash or edited by hand.

    Args:
        config: The resolved runtime configuration (its ``state_root`` locates
            the file).

    Returns:
        A mapping of guest name to :class:`RegistryEntry`. An entry with a
        missing field keeps its default (``kind="vm"``, ``autostart=False``,
        ``data_dir`` derived from the guest's own layout).
    """
    path = registry_path(config)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as exc:
        warn(f"cannot read the instance registry {path}: {exc}")
        return {}

    if not text.strip():
        return {}

    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        warn(f"ignoring the unparsable instance registry {path}: {exc}")
        return {}

    instances = data.get("instance", [])
    if not isinstance(instances, list):
        warn(
            f"ignoring the malformed instance registry {path}: "
            "`instance` must be an array of tables ([[instance]])"
        )
        return {}

    entries: dict[str, RegistryEntry] = {}
    for item in instances:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name:
            warn(f"ignoring an unnamed instance entry in {path}")
            continue
        try:
            _validate_name(name)
        except TartarusError:
            warn(f"ignoring the instance registry entry with an invalid name {name!r}")
            continue
        entries[name] = _entry_from_table(config, name, item)
    return entries


def save(config: Config, entry: RegistryEntry) -> None:
    """Record (or update) one spawned guest in the registry.

    The entry is merged into the registry read from disk and the whole file is
    rewritten atomically, so a crash mid-write leaves either the previous file
    or the new one, never a truncated mix. ``created`` is stamped when empty and
    ``data_dir`` is derived when empty, so a caller only has to supply the
    identity of the guest.

    A write failure is reported as a warning and never raised: the guest itself
    was created successfully, and losing the bookkeeping must not turn that into
    a failed command. The entry therefore also keeps any unknown keys already
    recorded for the same name, so a rewrite by an older CLI does not drop a
    newer field.

    Args:
        config: The resolved runtime configuration.
        entry: The guest to record; ``name`` and ``template`` are validated
            before anything is written.

    Raises:
        TartarusError: if the name is not a valid guest identifier or the kind
            is not ``"vm"``/``"container"``.
    """
    _validate_name(entry.name)
    _validate_name(entry.template)
    if entry.kind not in KINDS:
        raise TartarusError(
            f"registry entry '{entry.name}': kind must be \"vm\" or \"container\", "
            f"got {entry.kind!r}"
        )

    known = load(config)
    previous = known.get(entry.name)
    extra = {**previous.extra, **entry.extra} if previous is not None else dict(entry.extra)
    record = replace(
        entry,
        kind=entry.kind,
        created=entry.created or _utc_now(),
        data_dir=entry.data_dir or default_data_dir(config, entry.name),
        autostart=bool(entry.autostart),
        mounts=list(entry.mounts),
        extra=extra,
    )
    known[entry.name] = record
    _write(config, known)


def remove(config: Config, name: str) -> bool:
    """Drop ``name`` from the registry.

    A name that is not recorded is a no-op that leaves the file untouched --
    which is the normal case for a declarative guest (nothing ever registered
    it) and for a legacy instance predating the registry.

    Args:
        config: The resolved runtime configuration.
        name: The guest to forget, validated like every other name.

    Returns:
        Whether an entry was actually removed.

    Raises:
        TartarusError: if ``name`` is not a valid guest identifier.
    """
    _validate_name(name)
    entries = load(config)
    if entries.pop(name, None) is None:
        return False
    _write(config, entries)
    return True


def _write(config: Config, entries: dict[str, RegistryEntry]) -> None:
    """Atomically replace the registry file with ``entries``.

    The new content is written to a temporary file in the *same* directory and
    then :func:`os.replace`d over the target, so a reader sees one complete
    version. The result is mode ``0644`` and handed to the invoking user, since
    a root-run ``spawn`` writes into the user's state directory and an
    unprivileged ``list`` must be able to read it afterwards.

    Never writes through a symlink: the state root belongs to the user, so a
    planted link must not redirect a root-run write outside it. Every failure is
    a warning, never an exception (:func:`save` documents why).
    """
    path = registry_path(config)
    directory = path.parent
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        warn(f"cannot record the instance registry in {directory}: {exc}")
        return

    if path.is_symlink():
        warn(f"refusing to write the instance registry through the symlink {path}")
        return

    temporary: str | None = None
    try:
        handle, temporary = tempfile.mkstemp(
            prefix=".instances.", suffix=".tmp", dir=str(directory)
        )
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(_render(entries))
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
        temporary = None
    except OSError as exc:
        warn(f"cannot record the instance registry in {path}: {exc}")
        return
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass

    privilege.chown_invoking(path)
    privilege.chown_invoking(directory)


def _render(entries: dict[str, RegistryEntry]) -> str:
    """Serialize ``entries`` to TOML text, one ``[[instance]]`` per guest."""
    lines = [f"version = {REGISTRY_VERSION}", ""]
    for name in sorted(entries):
        table = _table_of(entries[name])
        lines.append("[[instance]]")
        lines.extend(f"{_render_key(key)} = {_render_value(value)}" for key, value in table.items())
        lines.append("")
    return "\n".join(lines)


def _table_of(entry: RegistryEntry) -> dict[str, Any]:
    """The mapping written for one entry: known fields first, then the extras."""
    table: dict[str, Any] = {
        "name": entry.name,
        "template": entry.template,
        "kind": entry.kind,
        "created": entry.created,
        "data_dir": entry.data_dir,
        "autostart": entry.autostart,
        "mounts": list(entry.mounts),
    }
    for key in sorted(entry.extra):
        if key not in table:
            table[key] = entry.extra[key]
    return table


def _render_key(key: str) -> str:
    """A TOML key: bare when possible, quoted otherwise."""
    return key if _BARE_KEY_RE.fullmatch(key) else _render_string(key)


def _render_value(value: Any) -> str:
    """Render a Python value as TOML, best-effort for preserved unknown keys.

    Only the shapes the registry itself writes (string, bool, int, float, list)
    are needed for correctness; a preserved unknown key may hold a nested table
    or an array of them, which are handled too. Anything else (a TOML datetime,
    say) is written as a string rather than dropped, so no data is lost even if
    its type is not preserved.
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value) if math.isfinite(value) else _render_string(str(value))
    if isinstance(value, str):
        return _render_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_render_value(item) for item in value) + "]"
    if isinstance(value, dict):
        if not value:
            return "{}"
        inner = ", ".join(
            f"{_render_key(str(key))} = {_render_value(item)}" for key, item in value.items()
        )
        return "{ " + inner + " }"
    return _render_string(str(value))


def _render_string(value: str) -> str:
    """A TOML basic string, escaped via JSON (a subset of TOML's escapes)."""
    return json.dumps(value, ensure_ascii=False)
