#!/usr/bin/env -S python3 -u

from argparse import ArgumentParser
from base64 import b64decode, b64encode
from contextlib import suppress
from dataclasses import dataclass, field
from enum import IntEnum
from fnmatch import fnmatchcase
from hashlib import sha256
from json import dumps as json_dumps, loads as json_loads
from logging import getLogger, basicConfig, DEBUG, INFO
from os import environ, getuid, umask
from pathlib import Path
from re import compile as re_compile
import socket
from socket import socket as Socket, AF_UNIX, SOCK_STREAM
import ssl
import threading

# AF_VSOCK is a Linux-only address family -- the macOS socket module has no
# such constant, so an unconditional `from socket import ... AF_VSOCK` crashes
# at import time on darwin. Import it defensively so the module loads
# cleanly on macOS (ThreadedVsockServer is only ever instantiated on Linux).
try:
    from socket import AF_VSOCK
except ImportError:  # pragma: no cover - macOS
    AF_VSOCK = None
from socketserver import (
    BaseRequestHandler,
    TCPServer,
    ThreadingMixIn,
    UnixStreamServer,
)
from stat import S_ISLNK, S_ISSOCK
from struct import calcsize, pack, unpack
from subprocess import run
import sys
from sys import exit, platform as sys_platform
from tempfile import gettempdir
from threading import Lock, Thread
from time import monotonic, sleep, time
from tomllib import load
from typing import Any, Callable, Optional
from xml.etree import ElementTree

# Cryptography is always required for signature verification in
# session-bind and SSH agent protocol operations.
from cryptography.hazmat.primitives import hashes, hmac as crypto_hmac
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.exceptions import InvalidSignature

# PyCA cryptography is also used for EKU OID enforcement in mTLS.
import cryptography.x509 as x509

# Optional: notification support via the freedesktop org.freedesktop.Notifications
# D-Bus service. Only present on Linux; missing/absent (e.g. macOS) degrades to
# logging-only notifications.
try:
    from dbus import Byte, Interface, SessionBus
except ImportError:
    Byte = None
    Interface = None
    SessionBus = None

try:
    # Optional: only needed when `libvirt_uri` is set in the config, to
    # dynamically resolve a connecting VM's name from its (possibly
    # reassigned-on-restart) VSOCK CID. Plain libvirt introspection only --
    # no mofos-specific XML, no external CLI -- so it works for any
    # libvirt/QEMU domain with a <vsock> device, not just mofos VMs.
    # Linux-only: absent on macOS by design.
    from libvirt import open as libvirt_open, virConnect, libvirtError
except ImportError:
    libvirt_open = None
    virConnect = None
    libvirtError = Exception

# --- Constants ---
DEFAULT_VSOCK_PORT = 65000
HOST_CID = 2
# Default TCP listener. VSOCK is no longer the default: unless `vsock_port`
# is set in the config the proxy listens on TCP (host:port).
DEFAULT_TCP_BIND = "127.0.0.1:65000"
# The single host-side AF_UNIX socket used by the `unix` transport (the host
# dials the guest through an SSH RemoteForward); guest identity comes from the
# certificate (mTLS) or is unset (`none`), never the socket path.
DEFAULT_SOCKET = "%t/ssh-agent-proxy/server.sock"
DEFAULT_SOCKET_DIR_MODE = "0700"
DEFAULT_SOCKET_MODE = "0600"

# `[security]` enums (doc §7 parity with sudo-auth-proxy). `auto` resolves from
# the transport (tcp -> mtls, vsock/unix -> none) so it is never a runtime
# downgrade.
TRANSPORT_ENCRYPTIONS = ("auto", "none", "mtls")
CLIENT_AUTH_METHODS = ("transport", "none")
SERVER_AUTH_METHODS = ("transport", "none")

# Bound the transport connect and the TLS handshake so an unreachable or
# half-open peer fails fast instead of hanging the caller.
DEFAULT_CONNECT_TIMEOUT = 10.0
DEFAULT_HANDSHAKE_TIMEOUT = 10.0
# Seconds to wait for a human decision (0 = wait indefinitely).
DEFAULT_DECISION_TIMEOUT = 120


def _ms(seconds: float) -> str:
    return f"{seconds * 1000:.1f}ms"


def _split_bind(bind: str) -> tuple[str, int]:
    """Split a "host:port" bind string into (host, port)."""
    try:
        host, port = bind.rsplit(":", 1)
        return host, int(port)
    except ValueError as e:
        raise ValueError(f"invalid tcp_bind {bind!r}, expected 'host:port'") from e


DEFAULT_CONFIG_PATH = "~/.config/ssh-agent-proxy/config.toml"
# Upper bound on a single agent message coming from an untrusted guest, so a
# malicious length prefix cannot make the host attempt a huge allocation/read.
MAX_AGENT_MSG_LEN = 256 * 1024
# Bound slowloris / hung upstream: recv() gives up after this many seconds.
SOCKET_TIMEOUT = 300
# Bound the connect() to an upstream agent socket so a hung/dead upstream
# (e.g. Apple's ssh-agent waiting on a keychain-unlock prompt, or a stale
# gpg-agent socket) is skipped quickly instead of making `ssh-add -l` appear to
# hang. Data reads/forwarded requests are NOT bounded by this: a sign request
# may legitimately block on user interaction (an authorization dialog on a host
# proxy, or a YubiKey PIN/touch prompt via gpg-agent) and uses SOCKET_TIMEOUT
# instead.
UPSTREAM_TIMEOUT = 5
# SSH public key algorithms accepted in config (user keys + destination host keys).
_ACCEPTED_KEY_TYPES = {
    "ssh-rsa",
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
}

log = getLogger("ssh-agent-proxy")

# A host/key selector that contains any of these must be evaluated with fnmatch
# instead of exact equality.
_WILDCARD_RE = re_compile(r"[*?\[\]]")


def _as_pattern_list(value: Any, *, field: str) -> list[str]:
    """Normalize a rule selector (`machine`, `listeners`) to a list of strings.

    A bare string is accepted as a one-element list so `match.listeners = "vm-a"`
    and `match.listeners = ["vm-a", "vm-b"]` are both valid; `None`/absent is an
    empty (match-any) selector.
    """
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(p, str) for p in value):
        return list(value)
    raise ValueError(f"match.{field} must be a string or a list of strings, got {value!r}")


def _fingerprint(blob: bytes) -> str:
    """SHA256 fingerprint of a raw public key blob, matching `ssh-keygen -lf`
    output: "SHA256:" prefix + base64 of the digest with '=' padding stripped."""
    digest = b64encode(sha256(blob).digest()).decode("utf8").rstrip("=")
    return f"SHA256:{digest}"


def _ssh_string(data: bytes) -> bytes:
    """Length-prefix `data` in the SSH wire (string / mpint) format."""
    return pack(">I", len(data)) + data


def _public_blob_from_private(msg: bytes) -> tuple[str, Optional[bytes], str]:
    """Reconstruct the public key blob from an `SSH_AGENTC_ADD_IDENTITY` /
    `ADD_ID_CONSTRAINED` message.

    The private-key message carries the public components (for ed25519 the
    public key, for RSA `e`/`n`, for ECDSA the point), so the public blob can be
    rebuilt so a rule can target a key that is already configured by id and the
    human prompt can show a real fingerprint. Returns `(key_type, blob, comment)`
    and, when the key type is unsupported or the payload cannot be parsed,
    `(key_type_or_"", None, "")` -- callers treat a missing blob as "no
    configured match / no fingerprint", never as authorization.
    """
    key_type = ""
    buf = SSHBuffer(msg)
    buf.read_byte()  # message type
    try:
        key_type = buf.read_string().decode("utf-8", "replace")
        kt = key_type.encode()
        if key_type == "ssh-ed25519":
            pub = buf.read_string()
            buf.read_string()  # the private half -- not part of the public blob
            public_blob = _ssh_string(kt) + _ssh_string(pub)
        elif key_type == "ssh-rsa":
            n = buf.read_string()
            e = buf.read_string()
            for _ in range(4):  # d, iqmp, p, q -- not part of the public blob
                buf.read_string()
            public_blob = _ssh_string(kt) + _ssh_string(e) + _ssh_string(n)
        elif key_type.startswith("ecdsa-sha2-"):
            curve = buf.read_string()
            point = buf.read_string()
            public_blob = _ssh_string(kt) + _ssh_string(curve) + _ssh_string(point)
        else:
            return key_type, None, ""
        comment = buf.read_string().decode("utf-8", "replace")
    except Exception:
        return key_type, None, ""
    return key_type, public_blob, comment


# --- Data Modeling ---
@dataclass(frozen=True)
class KeyConfig:
    """An SSH key the proxy can expose. Identity only; usage is governed by rules."""

    id: str
    key_type: str
    public_blob: bytes
    fingerprint: str
    socket: str
    # True when the config pinned this key to `socket` explicitly; an
    # un-pinned key defaults to the first upstream for direct-sign clients but
    # is routed to whichever upstream actually advertised it (see
    # `Handler._sign_via_upstream`).
    explicit_socket: bool = False


@dataclass(frozen=True)
class Rule:
    """A policy binding: which machines may use which key, over which listener.

    A rule matches a (key, machine, listener) triple when the key selector
    matches (an id or "*"), the machine selector matches (machine; an empty
    selector matches any machine) and the listener selector matches (listeners;
    an empty selector matches any listener). Rules are evaluated in file order
    and the first match wins -- it fully defines the policy, there is no merging
    between rules.

    Matching is against the **verified identity** (`Resolution = none` -> no
    identity at all), never against the human display label (which may be an
    `unknown-*`/`local` placeholder). An unauthenticated peer (`identity is
    None`) therefore matches **only** wildcard rules: an empty selector or a
    selector made exclusively of `*` patterns. A specific `machine` pattern
    can never match a peer whose identity was not established.

    The listener selector (`match.listeners`) matches the **name** a listener was
    given in its `[[listeners]]` entry (a listener is a socket; see §3 of the
    docs). A listener is allowed to be unnamed: an unnamed listener matches only
    an empty `listeners` selector (or one made exclusively of `*` patterns), so
    `match.listeners = "vm-a"` never applies to an unnamed listener.

    Per-operation policy (each `"deny" | "ask" | "allow"`): `auth` for SSH
    authentication, `data_signing` for arbitrary data signatures, `add` for
    `SSH_AGENTC_ADD_IDENTITY`/`_CONSTRAINED`, and `remove` for
    `SSH_AGENTC_REMOVE_IDENTITY`/`REMOVE_ALL_IDENTITIES`. `add`/`remove` are
    matched against the added/removed key's id (a configured key id when the
    blob is known, else its comment) and default to `deny`.
    """

    key: str  # a key id, or "*" for any key
    machine: list[str] = field(default_factory=list)
    listeners: list[str] = field(default_factory=list)
    auth: str = "ask"  # "deny" | "ask" | "allow"
    data_signing: str = "deny"  # "deny" | "ask" | "allow"
    add: str = "deny"  # "deny" | "ask" | "allow"
    remove: str = "deny"  # "deny" | "ask" | "allow"
    notify: bool = True
    allowed_host_keys: set[bytes] = field(default_factory=set)

    def matches_key(self, key_id: str) -> bool:
        if not _WILDCARD_RE.search(self.key):
            return self.key == "*" or self.key == key_id
        return fnmatchcase(key_id, self.key)

    def matches_machine(self, identity: Optional[str]) -> bool:
        if identity is None:
            # Identity intentionally unset (resolution = "none", or the peer did
            # not resolve): only wildcard rules apply. A specific name can never
            # match an unauthenticated peer.
            return not self.machine or all(p == "*" for p in self.machine)
        if not self.machine:
            return True  # empty selector -> any machine
        return any(fnmatchcase(identity, pattern) for pattern in self.machine)

    def matches_listener(self, listener_name: Optional[str]) -> bool:
        if not self.listeners:
            return True  # empty selector -> any listener
        if listener_name is None:
            # The accepting listener is unnamed: only a wildcard selector can
            # match it (mirrors the unauthenticated-peer rule above).
            return all(p == "*" for p in self.listeners)
        return any(fnmatchcase(listener_name, pattern) for pattern in self.listeners)


# Fallback policy for a key that isn't governed by any explicit `rule` (see
# `agent_sockets`): any key, any VM, prompt before use, never sign arbitrary
# data. Keeps the proxy usable out of the box with zero `key`/`rule` config --
# explicit rules only need to be added to *override* this for specific keys
# (e.g. allow one without prompting, or restrict/deny it).
DEFAULT_RULE = Rule(key="*")


class KnownHosts:
    """Resolve a hostname or host pattern to its host public key blob(s) from
    known_hosts files.

    Supports plaintext, hashed (|1|salt|hash) entries, and @cert-authority
    lines (used to trust all hosts signed by an SSH CA). Marker lines that do
    not grant a trust relationship (@revoked) are skipped -- those are not
    usable destination host keys here.
    """

    def __init__(self) -> None:
        self._plain: dict[str, set[bytes]] = {}
        self._hashed: list[tuple[bytes, bytes, bytes]] = []  # (salt, hash, blob)
        # @cert-authority lines: (pattern, CA public key blob)
        self._authority: list[tuple[str, bytes]] = []

    def load(self, paths: list[str]) -> None:
        for p in paths:
            path = Path(p).expanduser()
            try:
                text = path.read_text("utf-8", "replace")
            except OSError as e:
                log.warning(f"known_hosts: cannot read {path}: {e}")
                continue
            for line in text.splitlines():
                self._add_line(line)
            log.debug(f"known_hosts: loaded {path}")

    def _add_line(self, line: str) -> None:
        line = line.strip()
        if not line or line.startswith("#"):
            return
        parts = line.split()
        if parts[0].startswith("@"):
            if parts[0] == "@cert-authority" and len(parts) >= 4:
                keytype, blob_b64 = parts[2], parts[3]
                if keytype in _ACCEPTED_KEY_TYPES:
                    try:
                        blob = b64decode(blob_b64)
                    except Exception:
                        return
                    self._authority.append((parts[1], blob))
            return  # any other marker (@revoked, ...) grants no trust
        if len(parts) < 3:
            return  # malformed
        host_field, keytype, blob_b64 = parts[0], parts[1], parts[2]
        if keytype not in _ACCEPTED_KEY_TYPES:
            return
        try:
            blob = b64decode(blob_b64)
        except Exception:
            return
        if host_field.startswith("|1|"):
            try:
                _, _, salt_b64, hash_b64 = host_field.split("|")
                self._hashed.append((b64decode(salt_b64), b64decode(hash_b64), blob))
            except Exception:
                return
        else:
            for pattern in host_field.split(","):
                self._plain.setdefault(pattern, set()).add(blob)

    def lookup(self, hostname: str) -> set[bytes]:
        blobs = set(self._plain.get(hostname, set()))
        for salt, digest, blob in self._hashed:
            h = crypto_hmac.HMAC(salt, hashes.SHA1())
            h.update(hostname.encode("utf-8"))
            try:
                h.verify(digest)
                blobs.add(blob)
            except InvalidSignature:
                pass
        return blobs

    def resolve(self, pattern: str) -> set[bytes]:
        """Resolve an exact hostname or a wildcard pattern to a set of trusted
        destination key blobs.

        Blobs are drawn only from the (trusted) known_hosts files: exact
        hostnames use the explicit/plain + hashed lookup, while patterns also
        pull in the CA public keys from matching @cert-authority lines and the
        explicit plain entries whose stored host pattern matches the query. An
        empty result means nothing is trusted -- the caller fails closed.
        """
        blobs: set[bytes] = set()
        is_pattern = _WILDCARD_RE.search(pattern) is not None

        for auth_pattern, ca_blob in self._authority:
            matched = fnmatchcase(pattern, auth_pattern) or (
                is_pattern and fnmatchcase(auth_pattern, pattern)
            )
            if matched:
                blobs.add(ca_blob)

        for stored, stored_blobs in self._plain.items():
            if _WILDCARD_RE.search(stored) or is_pattern:
                if fnmatchcase(stored, pattern) or fnmatchcase(pattern, stored):
                    blobs |= stored_blobs

        if not is_pattern:
            blobs |= self.lookup(pattern)

        return blobs


@dataclass
class ListenerConfig:
    """One server listener: bind target + resolved security + per-listener identity.

    A proxy-mode `Config` owns a list of these (one per emitted `listeners`
    entry, or a single implicit one for a legacy flat config). Each listener
    resolves its own `[security]`/`[mtls]` and `resolution`, so a single server
    process can bind many listeners with independent security and identity.

    `name` is an optional label (unique per server) that `rule.match.listeners`
    selects on; an unnamed listener matches only an empty/wildcard listener
    selector.

    `scan_agent_socket_dirs`/`resolve_session_socket` are opt-in, `unix`-only
    upstream-resolution strategy flags: the former expands a directory entry in
    the global `agent_sockets` list per connection, the latter (Linux only)
    prefers the connecting peer's `$SSH_AUTH_PROXY_SOCK`.
    """

    transport: str
    host: str
    port: int
    cid: int
    socket: Optional[str]
    socket_dir_mode: str
    socket_mode: str
    connect_timeout: float
    handshake_timeout: float
    decision_timeout: int
    resolution: Optional[str]
    transport_encryption: Optional[str]
    client_auth: Optional[str]
    server_auth: Optional[str]
    mtls_enable: bool
    mtls_ca_file: Optional[str]
    mtls_cert_file: Optional[str]
    mtls_key_file: Optional[str]
    mtls_required_oid: Optional[str]
    mtls_peer_required_oid: Optional[str]
    name: Optional[str] = None
    scan_agent_socket_dirs: bool = False
    resolve_session_socket: bool = False


@dataclass
class UpstreamConfig:
    """One upstream key source the proxy merges for every incoming connection.

    An upstream is the generalized form of a legacy `agent_sockets` entry. A
    proxy server dials every upstream and offers the union of their identities
    to the connecting peer (each identity still governed by `rule`s):

      * `transport = "unix"` dials a local AF_UNIX agent socket (`socket`) --
        the trusted local agent, a `%t/...` per-session forwarded socket, ...;
      * `vsock`/`tcp` dial a *remote* ssh-agent-proxy listener (`cid`/`port` or
        `host`/`port`) whose identities are merged exactly the same way.

    That is what lets a single process merge a local agent **and** an agent
    reached over vsock/tcp, with no separate `mode = "client"` bridge: the
    outbound remote connection is just another upstream. `[security]`/`[mtls]`
    apply to the outbound connection exactly as they do to a listener, and
    `unix + mtls` (TLS inside an SSH RemoteForward) is supported too.

    `id` is the stable identifier used for `key.socket`, de-duplication and the
    add/remove target. It defaults to the configured socket path (unix) or
    `transport:address`, and can be overridden with `name`.
    """

    id: str
    transport: str  # "unix" | "vsock" | "tcp"
    socket: Optional[str]
    host: str
    port: int
    cid: int
    connect_timeout: float
    handshake_timeout: float
    transport_encryption: Optional[str]
    client_auth: Optional[str]
    server_auth: Optional[str]
    mtls_enable: bool
    mtls_ca_file: Optional[str]
    mtls_cert_file: Optional[str]
    mtls_key_file: Optional[str]
    mtls_required_oid: Optional[str]
    mtls_peer_required_oid: Optional[str]

    @property
    def uses_tls(self) -> bool:
        return self.transport_encryption == "mtls"

    @property
    def is_local(self) -> bool:
        """A plain AF_UNIX upstream, dialed per connection (no shared pool)."""
        return self.transport == "unix" and not self.uses_tls


class Config:
    def __init__(self) -> None:
        self.mode: Optional[str] = None
        self.listen_socket: Optional[str] = None
        # `transport` is the single source of truth: "vsock" | "tcp" | "unix".
        # `host`/`port`/`cid` are the callback (client) destination; `socket`
        # is the host-side AF_UNIX bind (server, unix transport) and
        # `connect_socket` the AF_UNIX path the client dials.
        self.transport: str = "tcp"
        self.host: str = "127.0.0.1"
        self.port: int = DEFAULT_VSOCK_PORT
        self.cid: int = HOST_CID
        self.socket: Optional[str] = None
        self.connect_socket: Optional[str] = None
        self.socket_dir_mode: str = DEFAULT_SOCKET_DIR_MODE
        self.socket_mode: str = DEFAULT_SOCKET_MODE

        # `[security]`: resolved to one of auto|none|mtls at load. `None`
        # (unset) is resolved from the transport / legacy `mtls.enable`.
        self.transport_encryption: Optional[str] = None
        self.client_auth: Optional[str] = None
        self.server_auth: Optional[str] = None
        self.connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
        self.handshake_timeout: float = DEFAULT_HANDSHAKE_TIMEOUT
        self.decision_timeout: int = DEFAULT_DECISION_TIMEOUT

        self.dialog_program: Optional[str] = None

        self.mtls_enable: bool = False
        self.mtls_ca_file: Optional[str] = None
        self.mtls_cert_file: Optional[str] = None
        self.mtls_key_file: Optional[str] = None
        self.mtls_required_oid: Optional[str] = None
        self.mtls_peer_required_oid: Optional[str] = None

        # One entry per server listener. Empty until `load()` runs proxy mode;
        # a legacy flat config yields exactly one implicit listener.
        self.listeners: list[ListenerConfig] = []

        self.vsock_port: int = DEFAULT_VSOCK_PORT
        # "host:port" to listen on over TCP, or None to use VSOCK instead.
        # Deprecated aliases for `transport` (derived at load, with a warning).
        self.tcp_bind: Optional[str] = None
        # How to resolve a connecting VM's name: "none" | "certificate" |
        # "tartarus" | "mofos". None (unset in config) means "not loaded yet";
        # load() resolves it to "certificate" if transport_encryption is mtls
        # else "none" unless the config sets it explicitly. Proxy-mode only.
        self.resolution: Optional[str] = None
        # Upstream key sources whose identities are merged for every connection
        # (DEFAULT_RULE: ask, no data signing) -- no `key`/`rule` entries
        # required. Empty until `load()` runs; with none configured the proxy
        # defaults to `[$SSH_AUTH_SOCK]`. A unix upstream is dialed per
        # connection; a vsock/tcp upstream is a shared persistent
        # `RemoteConnection`, so one process can merge a local agent with a
        # remote one without a separate client/bridge. The first upstream (in
        # file order, `[[upstream]]` before legacy `agent_sockets`) is the
        # default target for `key` entries that omit `socket` and for add/remove.
        self.upstreams: list[UpstreamConfig] = []
        self.upstream_by_id: dict[str, UpstreamConfig] = {}
        # Local unix upstream ids (legacy `agent_sockets` shape), derived from
        # `upstreams`; kept for per-connection directory/session resolution and
        # `key.socket` matching.
        self.agent_sockets: list[str] = []
        # Remote (vsock/tcp or unix+mtls) upstream ids; never session-resolved.
        self.remote_ids: list[str] = []
        # Ids in declaration order (the add/remove + `key.socket` default order).
        self.upstream_order: list[str] = []
        # Shared, pooled outbound connections for remote upstreams (keyed by id).
        self.remote_connections: dict[str, "RemoteConnection"] = {}
        self._remote_lock = Lock()
        self.keys: dict[bytes, KeyConfig] = {}
        self.rules: list[Rule] = []
        # VSOCK CID -> VM name, statically declared in config (e.g. generated
        # by modules/virtualisation/microvm/, whose CIDs are fixed at build
        # time). Checked first since it's a plain dict lookup.
        self.vm_by_cid: dict[int, str] = {}
        # Peer IP -> VM name, for the TCP listener. Only meaningful when the
        # proxy is reached over TCP (guests' source IPs on the bridge).
        self.vm_by_ip: dict[str, str] = {}
        # Optional fallback for VMs whose CID isn't statically known/stable
        # (e.g. mofos VMs, whose CID can change across restarts): a libvirt
        # connection URI to query live on a cache miss. None disables it.
        self.libvirt_uri: Optional[str] = None
        # known_hosts files: resolve a hostname in allowed_host_keys to its key(s).
        self.known_hosts = KnownHosts()

    def _parse_host_keys(self, entries: list[str]) -> set[bytes]:
        host_keys: set[bytes] = set()
        for entry in entries:
            entry = entry.strip()
            first = entry.split()[0] if entry else ""
            if first in _ACCEPTED_KEY_TYPES:
                # a literal "keytype base64 [comment]" public key
                _, blob, fp = self._parse_pubkey(entry)
                host_keys.add(blob)
                log.debug(f"Registered allowed destination host key {fp}")
            elif entry:
                # a hostname or wildcard pattern -> resolve its key(s) via the
                # trusted known_hosts files (includes SSH CA authorities).
                found = self.known_hosts.resolve(entry)
                if not found:
                    log.warning(
                        f"allowed_host_keys: no known_hosts entry for host/pattern {entry!r}"
                    )
                host_keys |= found
                log.debug(f"Resolved host/pattern {entry!r} -> {len(found)} host key(s)")
        return host_keys

    def load(self, config_file: str, mode: Optional[str] = None) -> None:
        p = Path(config_file).expanduser()
        if not p.is_absolute():
            p = p.resolve()
        config_dir = p.parent
        log.debug(f"Loading configuration from {p}")

        with p.open("rb") as fp:
            data = load(fp)

        # Merge mode was removed: merging is now a normal proxy server whose
        # transport is a local unix socket and whose rule allows all keys.
        # Refuse legacy merge configs loudly rather than silently binding the
        # wrong transport.
        if data.get("mode") == "merge" or "merge_sockets" in data:
            raise ValueError(
                "merge mode was removed; run a proxy server with a local unix "
                "listener and a wildcard 'allow' rule instead "
                "(see docs/technical/ssh-agent-proxy.md §7)"
            )

        def resolve(value):
            if not isinstance(value, str):
                return value
            if value.startswith("%t/"):
                # %t/... is a runtime placeholder (XDG_RUNTIME_DIR on Linux,
                # DARWIN_USER_TEMP_DIR on macOS), expanded later by
                # _expand_socket_path. Do NOT resolve it relative to the config
                # dir -- that would embed a literal %t directory in the path.
                return value
            if value.startswith("~/"):
                return environ.get("HOME", str(Path.home())) + value[1:]
            pth = Path(value)
            if not pth.is_absolute():
                return str(config_dir / pth)
            return str(pth)

        self.mode = data.get("mode", self.mode)
        if mode is not None:
            self.mode = mode
        self.listen_socket = resolve(data.get("listen_socket", self.listen_socket))
        self.socket = resolve(data.get("socket", self.socket))
        self.socket_dir_mode = data.get("socket_dir_mode", self.socket_dir_mode)
        self.socket_mode = data.get("socket_mode", self.socket_mode)
        self.connect_socket = resolve(data.get("connect_socket", self.connect_socket))
        self.host = data.get("host", self.host)
        self.port = data.get("port", self.port)
        self.cid = data.get("cid", self.cid)
        self.dialog_program = data.get("dialog_program", self.dialog_program)

        # `transport` is authoritative. Legacy configs that only set
        # `tcp_bind`/`vsock_port` derive it (with a warning); one that sets
        # neither keeps the historic default of the callback family.
        transport = data.get("transport")
        if transport is None:
            if data.get("tcp_bind") is not None:
                transport = "tcp"
                log.warning(
                    "tcp_bind is deprecated; set transport = \"tcp\" and host/port"
                )
            elif data.get("vsock_port") is not None:
                transport = "vsock"
                log.warning(
                    "vsock_port is deprecated; set transport = \"vsock\" and port"
                )
            else:
                transport = "tcp"
        if transport not in ("vsock", "tcp", "unix"):
            raise ValueError(f"invalid transport: {transport!r}")
        self.transport = transport

        mtls = data.get("mtls", {})
        if isinstance(mtls, dict):
            self.mtls_enable = mtls.get("enable", False)
            self.mtls_ca_file = resolve(mtls.get("ca_file"))
            self.mtls_cert_file = resolve(mtls.get("cert_file"))
            self.mtls_key_file = resolve(mtls.get("key_file"))
            self.mtls_required_oid = mtls.get("required_oid")
            self.mtls_peer_required_oid = mtls.get("peer_required_oid")

        self.connect_timeout = float(data.get("connect_timeout", self.connect_timeout))
        self.handshake_timeout = float(
            data.get("handshake_timeout", self.handshake_timeout)
        )
        self.decision_timeout = int(data.get("decision_timeout", self.decision_timeout))
        (
            self.transport_encryption,
            self.client_auth,
            self.server_auth,
        ) = validate_security_config(data, self.transport)

        # `mode = "client"` (the old guest-side bridge) is deprecated: it is
        # expressed in the unified model as a local unix listener plus one
        # outbound [[upstream]], and an allow-all wildcard rule so the remote
        # server keeps doing the filtering/prompting (a transparent forwarder).
        # This keeps every existing client config loading while the Nix wiring
        # migrates. A minimal client config carries no policy, so parse nothing
        # below this point (it must not fail on SSH_AUTH_SOCK, etc.).
        if self.mode == "client":
            log.warning(
                "mode = 'client' is deprecated; declare a local unix "
                "[[listeners]] entry and an [[upstream]] remote endpoint instead"
            )
            connect_socket = self.connect_socket
            if self.transport == "unix" and not connect_socket:
                connect_socket = environ.get("SSH_AUTH_PROXY_SOCK")
            remote = self._build_upstream(
                transport=self.transport,
                data={
                    "socket": connect_socket,
                    "host": self.host,
                    "port": self.port,
                    "cid": self.cid,
                    "connect_timeout": self.connect_timeout,
                    "handshake_timeout": self.handshake_timeout,
                    "security": {
                        "transport_encryption": self.transport_encryption,
                        "client_auth": self.client_auth,
                        "server_auth": self.server_auth,
                    },
                    "mtls": {
                        "enable": self.mtls_enable,
                        "ca_file": self.mtls_ca_file,
                        "cert_file": self.mtls_cert_file,
                        "key_file": self.mtls_key_file,
                        "required_oid": self.mtls_required_oid,
                        "peer_required_oid": self.mtls_peer_required_oid,
                    },
                },
                resolve=lambda value: value,
            )
            self._register_upstreams([remote])
            listen_socket = self.listen_socket or "%t/ssh-agent-host"
            self.listeners = [
                ListenerConfig(
                    transport="unix",
                    host="127.0.0.1",
                    port=DEFAULT_VSOCK_PORT,
                    cid=HOST_CID,
                    socket=listen_socket,
                    socket_dir_mode=self.socket_dir_mode,
                    socket_mode=self.socket_mode,
                    connect_timeout=self.connect_timeout,
                    handshake_timeout=self.handshake_timeout,
                    decision_timeout=self.decision_timeout,
                    resolution="none",
                    transport_encryption="none",
                    client_auth="none",
                    server_auth="none",
                    mtls_enable=False,
                    mtls_ca_file=None,
                    mtls_cert_file=None,
                    mtls_key_file=None,
                    mtls_required_oid=None,
                    mtls_peer_required_oid=None,
                )
            ]
            # Transparent pass-through: the remote server already applies its
            # own per-guest policy and prompts; the bridge only relays.
            self.rules = [
                Rule(
                    key="*",
                    auth="allow",
                    data_signing="allow",
                    add="allow",
                    remove="allow",
                    notify=False,
                )
            ]
            log.info(
                f"Loaded deprecated client config from {p}: forwarding "
                f"{listen_socket} -> {remote.id} "
                f"(transport={self.transport}, tls={remote.uses_tls})"
            )
            return

        self.vsock_port = data.get("vsock_port", self.port)
        tcp_bind = data.get("tcp_bind")
        if tcp_bind is not None:
            _split_bind(str(tcp_bind))
        self.tcp_bind = tcp_bind
        # Upstreams: the canonical `[[upstream]]` array (any transport) plus the
        # legacy `agent_sockets` shorthand (a list of strings == unix upstreams,
        # or tables for the general form). `[[upstream]]` entries come first so
        # the local agent is the default `key.socket` / add/remove target.
        raw_upstreams = list(data.get("upstream", []) or [])
        raw_upstreams += list(data.get("agent_sockets", []) or [])
        if not raw_upstreams:
            # Unset -> default to the ambient agent socket ($SSH_AUTH_SOCK), so
            # the proxy is useful with zero key/rule config.
            env_sock = environ.get("SSH_AUTH_SOCK")
            if env_sock:
                raw_upstreams = [env_sock]
        self._register_upstreams(
            [self._parse_upstream(entry, resolve) for entry in raw_upstreams]
        )
        if not self.upstreams:
            raise ValueError(
                "Failed to load path to the actual SSH agent socket "
                "(no upstream/agent_sockets configured and SSH_AUTH_SOCK empty)"
            )
        self.libvirt_uri = data.get("libvirt_uri")
        if self.libvirt_uri and libvirt_open is None:
            raise ValueError(
                "libvirt_uri is set but the `libvirt` python module isn't "
                "installed -- add it to the ssh-agent-proxy package's pythonEnv"
            )

        self.resolution = data.get("resolution", self.resolution)
        if self.resolution not in (None, "none", "certificate", "tartarus", "mofos"):
            raise ValueError(f"invalid resolution: {self.resolution!r}")
        if self.resolution is None:
            self.resolution = (
                "certificate" if self.transport_encryption == "mtls" else "none"
            )
        if self.transport == "unix" and self.resolution in ("tartarus", "mofos"):
            # There is no CID/IP on the SSH-forwarded path: identity comes from
            # the certificate or is unset (plan §1.1, locked decision 1).
            raise ValueError(
                f"resolution = {self.resolution!r} is not valid on the unix "
                "transport (use 'certificate' or 'none')"
            )

        log.debug(
            f"Config: mode={self.mode}, transport={self.transport}, "
            f"vsock_port={self.vsock_port}, agent_sockets={self.agent_sockets}, "
            f"libvirt_uri={self.libvirt_uri}, resolution={self.resolution}, "
            f"transport_encryption={self.transport_encryption}"
        )

        for entry in data.get("vm", []):
            cid = entry.get("cid")
            name = entry.get("name")
            if not isinstance(cid, int) or cid <= HOST_CID:
                raise ValueError(f"vm entry has invalid cid: {cid!r}")
            if not name:
                raise ValueError(f"vm entry for cid {cid} is missing a name")
            if cid in self.vm_by_cid:
                raise ValueError(f"Duplicate vm cid {cid}: already bound to {self.vm_by_cid[cid]!r}")
            self.vm_by_cid[cid] = name
            log.debug(f"Registered VM {name!r} at CID {cid}")

        for entry in data.get("tcp_vm", []):
            ip = entry.get("ip")
            name = entry.get("name")
            if not isinstance(ip, str) or not ip:
                raise ValueError(f"tcp_vm entry is missing an ip: {entry!r}")
            if not name:
                raise ValueError(f"tcp_vm entry for {ip!r} is missing a name")
            self.vm_by_ip[ip] = name
            log.debug(f"Registered VM {name!r} at peer IP {ip}")

        # Load known_hosts first so allowed_host_keys can reference hostnames.
        self.known_hosts.load([resolve(path) for path in data.get("known_hosts_files", [])])

        for entry in data.get("key", []):
            socket_path = resolve(entry.get("socket", self.upstream_order[0]))
            k_type, blob, fingerprint = self._parse_pubkey(entry.get("pubkey", ""))

            if blob in self.keys:
                existing_id = self.keys[blob].id
                raise ValueError(
                    f"Duplicate public key: '{entry.get('id')}' is identical to '{existing_id}'."
                )

            self.keys[blob] = KeyConfig(
                id=entry.get("id", "unnamed-key"),
                key_type=k_type,
                public_blob=blob,
                fingerprint=fingerprint,
                socket=socket_path,
                explicit_socket="socket" in entry,
            )
            log.debug(f"Registered key {entry.get('id')} ({fingerprint})")

        key_ids = {k.id for k in self.keys.values()}
        for entry in data.get("rule", []):
            key_sel = entry.get("key", "*")
            if key_sel != "*" and key_sel not in key_ids:
                raise ValueError(f"rule references unknown key {key_sel!r}")
            match = entry.get("match", {})
            # The selectors were renamed (`vm_names` -> `machine`, `listener` ->
            # `listeners`). A silently-ignored old key would widen the rule to
            # every machine/listener, so refuse it loudly instead.
            for old, new in (("vm_names", "machine"), ("listener", "listeners")):
                if old in match:
                    raise ValueError(
                        f"rule match.{old!r} was renamed to match.{new!r}; "
                        f"update the configuration"
                    )
            self.rules.append(
                Rule(
                    key=key_sel,
                    machine=_as_pattern_list(match.get("machine"), field="machine"),
                    listeners=_as_pattern_list(match.get("listeners"), field="listeners"),
                    auth=self._policy(entry, "auth", "ask"),
                    data_signing=self._policy(entry, "data_signing", "deny"),
                    add=self._policy(entry, "add", "deny"),
                    remove=self._policy(entry, "remove", "deny"),
                    notify=entry.get("notify", True),
                    allowed_host_keys=self._parse_host_keys(
                        entry.get("allowed_host_keys", [])
                    ),
                )
            )

        # Global policy above is shared by every listener. Now build the
        # listener list: the `[[listeners]]` array (each entry self-contained),
        # or a single implicit listener for a legacy flat config. The old
        # `transports`/`transport_defaults` names and the removed
        # `[listener_defaults]` block are rejected loudly rather than silently
        # ignored.
        if "transports" in data or "transport_defaults" in data:
            raise ValueError(
                "the 'transports'/'transport_defaults' keys were renamed to "
                "'listeners' (one [[listeners]] entry is one listener); update "
                "the configuration"
            )
        if "listener_defaults" in data:
            raise ValueError(
                "'[listener_defaults]' was removed: every [[listeners]] entry is "
                "self-contained (move its values into the entry, or rely on the "
                "built-in defaults)"
            )
        raw_listeners = data.get("listeners")
        if isinstance(raw_listeners, list) and raw_listeners:
            for flat_key in ("transport", "tcp_bind", "vsock_port", "security", "mtls"):
                if flat_key in data:
                    raise ValueError(
                        f"listeners cannot be combined with the flat "
                        f"{flat_key!r} key (the configuration is ambiguous)"
                    )
            for index, entry in enumerate(raw_listeners):
                if not isinstance(entry, dict):
                    raise ValueError(
                        f"listeners[{index}] must be a table, "
                        f"got {type(entry).__name__}"
                    )
            self.listeners = [
                self._parse_listener(entry, resolve) for entry in raw_listeners
            ]
        else:
            self.listeners = [self._parse_listener_from_flat(data)]

        # Listener names are optional but, when present, identify a listener for
        # `match.listeners` rules, so they must be unique.
        seen_names: set[str] = set()
        for listener in self.listeners:
            if listener.name is None:
                continue
            if listener.name in seen_names:
                raise ValueError(f"duplicate listener name: {listener.name!r}")
            seen_names.add(listener.name)

        log.info(
            f"Loaded {len(self.keys)} key(s) and {len(self.rules)} rule(s) from {p}"
        )

    @staticmethod
    def _policy(entry: dict[str, Any], field: str, default: str) -> str:
        val = entry.get(field, default)
        if val not in ("deny", "ask", "allow"):
            raise ValueError(
                f"rule for key {entry.get('key')!r}: "
                f"{field} must be deny|ask|allow, got {val!r}"
            )
        return val

    def _register_upstreams(self, upstreams: list[UpstreamConfig]) -> None:
        """Store the parsed upstreams and derive the id-keyed views.

        `agent_sockets` (local unix ids) drives the per-connection
        directory/session resolution and `key.socket` matching that predates
        this refactor; `remote_ids` are the never-session-resolved remote
        upstreams; `upstream_order` is declaration order, used as the add/remove
        and default-`key.socket` order.
        """
        seen: set[str] = set()
        for up in upstreams:
            if up.id in seen:
                raise ValueError(f"duplicate upstream id: {up.id!r}")
            seen.add(up.id)
        self.upstreams = upstreams
        self.upstream_by_id = {up.id: up for up in upstreams}
        self.agent_sockets = [up.id for up in upstreams if up.transport == "unix"]
        self.remote_ids = [up.id for up in upstreams if up.transport != "unix"]
        self.upstream_order = [up.id for up in upstreams]

    def _parse_upstream(
        self, entry: Any, resolve: Callable[[Any], Any]
    ) -> UpstreamConfig:
        """Build one `UpstreamConfig` from a `[[upstream]]`/`agent_sockets` entry.

        A bare string is the legacy unix shorthand (`"<path>"`); a table is the
        general form and may name any `transport`.
        """
        if isinstance(entry, str):
            return self._build_upstream(
                transport="unix", data={"socket": resolve(entry)}
            )
        if not isinstance(entry, dict):
            raise ValueError(
                "an upstream entry must be a string (unix socket path) or a "
                f"table, got {type(entry).__name__}"
            )
        transport = entry.get("transport") or entry.get("type")
        if transport is None:
            transport = "unix" if entry.get("socket") is not None else None
        if transport not in ("vsock", "tcp", "unix"):
            raise ValueError(f"invalid upstream transport: {transport!r}")
        return self._build_upstream(transport=transport, data=entry, resolve=resolve)

    def _build_upstream(
        self,
        *,
        transport: str,
        data: dict,
        resolve: Optional[Callable[[Any], Any]] = None,
    ) -> UpstreamConfig:
        """Construct an `UpstreamConfig` from a resolved table (or the client
        deprecation shim's synthesized fields)."""
        resolve = resolve or (lambda value: value)
        transport_encryption, client_auth, server_auth = validate_security_config(
            data, transport
        )
        mtls = data.get("mtls", {})
        if not isinstance(mtls, dict):
            raise ValueError("'[mtls]' must be a table")

        name = data.get("name")
        if name is not None and (not isinstance(name, str) or not name):
            raise ValueError(f"upstream name must be a non-empty string, got {name!r}")
        socket = resolve(data.get("socket"))
        host = data.get("host", "127.0.0.1")
        port = int(data.get("port", DEFAULT_VSOCK_PORT))
        cid = int(data.get("cid", HOST_CID))

        if name:
            upstream_id = name
        elif transport == "unix":
            if not socket:
                raise ValueError("a unix upstream requires 'socket'")
            upstream_id = socket
        elif transport == "vsock":
            upstream_id = f"vsock:{cid}:{port}"
        else:
            upstream_id = f"tcp:{host}:{port}"

        return UpstreamConfig(
            id=upstream_id,
            transport=transport,
            socket=socket,
            host=host,
            port=port,
            cid=cid,
            connect_timeout=float(
                data.get("connect_timeout", DEFAULT_CONNECT_TIMEOUT)
            ),
            handshake_timeout=float(
                data.get("handshake_timeout", DEFAULT_HANDSHAKE_TIMEOUT)
            ),
            transport_encryption=transport_encryption,
            client_auth=client_auth,
            server_auth=server_auth,
            mtls_enable=bool(mtls.get("enable", False)),
            mtls_ca_file=resolve(mtls.get("ca_file")),
            mtls_cert_file=resolve(mtls.get("cert_file")),
            mtls_key_file=resolve(mtls.get("key_file")),
            mtls_required_oid=mtls.get("required_oid"),
            mtls_peer_required_oid=mtls.get("peer_required_oid"),
        )

    def shared_remote(self, upstream: UpstreamConfig) -> "RemoteConnection":
        """Return the process-wide pooled `RemoteConnection` for a remote
        upstream, creating (and eagerly connecting) it on first use.

        Pooling is what makes a merged remote upstream cheap: one TLS/vsock
        connection is shared by every incoming connection (serialized by the
        connection's own lock), instead of a fresh handshake per request.
        """
        with self._remote_lock:
            conn = self.remote_connections.get(upstream.id)
            if conn is not None:
                return conn
            ssl_ctx = create_ssl_context(upstream, server=False)
            if upstream.transport == "unix":
                host: Any = upstream.socket
            elif upstream.transport == "tcp":
                host = upstream.host
                if host == "_gateway":
                    host = resolve_default_gateway()
            else:
                host = upstream.cid
            conn = RemoteConnection(
                host, upstream.port, upstream.transport, ssl_ctx, upstream
            )
            conn.ensure_connected()
            self.remote_connections[upstream.id] = conn
            return conn

    def _parse_pubkey(self, line: str) -> tuple[str, bytes, str]:
        parts = line.split()
        if len(parts) < 2:
            raise ValueError(f"Invalid public key line: {line}")

        key_type = parts[0]
        if key_type not in _ACCEPTED_KEY_TYPES:
            raise ValueError(f"Unsupported key type: {key_type}")

        try:
            public_blob = b64decode(parts[1])
        except Exception as e:
            raise ValueError(f"Failed to decode base64 for key: {line}") from e

        return key_type, public_blob, _fingerprint(public_blob)

    def _parse_listener(
        self, data: dict, resolve: Callable[[Any], Any]
    ) -> ListenerConfig:
        """Build one `ListenerConfig` from a self-contained `listeners` entry.

        Security and identity are resolved **per listener**: each entry resolves
        its own `[security]`/`[mtls]` through `validate_security_config` and its
        own `resolution`; any field the entry omits falls back to the built-in
        default. Relative mTLS paths are resolved against the config directory
        by the `resolve` closure.
        """
        transport = data.get("type") or data.get("transport")
        if transport not in ("vsock", "tcp", "unix"):
            raise ValueError(f"invalid transport: {transport!r}")

        name = data.get("name")
        if name is not None and (not isinstance(name, str) or not name):
            raise ValueError(f"listener name must be a non-empty string, got {name!r}")

        transport_encryption, client_auth, server_auth = validate_security_config(
            data, transport
        )

        mtls = data.get("mtls", {})
        if not isinstance(mtls, dict):
            raise ValueError("'[mtls]' must be a table")

        resolution = data.get("resolution")
        if resolution not in (None, "none", "certificate", "tartarus", "mofos"):
            raise ValueError(f"invalid resolution: {resolution!r}")
        if resolution is None:
            resolution = "certificate" if transport_encryption == "mtls" else "none"
        if transport == "unix" and resolution in ("tartarus", "mofos"):
            raise ValueError(
                f"resolution = {resolution!r} is not valid on the unix transport "
                "(use 'certificate' or 'none')"
            )

        scan_agent_socket_dirs = bool(data.get("scan_agent_socket_dirs", False))
        resolve_session_socket = bool(data.get("resolve_session_socket", False))
        if transport != "unix" and (
            scan_agent_socket_dirs or resolve_session_socket
        ):
            raise ValueError(
                "scan_agent_socket_dirs/resolve_session_socket are only valid "
                f"on the unix transport (got {transport!r})"
            )

        return ListenerConfig(
            transport=transport,
            host=data.get("host", "127.0.0.1"),
            port=int(data.get("port", DEFAULT_VSOCK_PORT)),
            cid=int(data.get("cid", HOST_CID)),
            socket=resolve(data.get("socket")),
            socket_dir_mode=data.get("socket_dir_mode", DEFAULT_SOCKET_DIR_MODE),
            socket_mode=data.get("socket_mode", DEFAULT_SOCKET_MODE),
            connect_timeout=float(
                data.get("connect_timeout", DEFAULT_CONNECT_TIMEOUT)
            ),
            handshake_timeout=float(
                data.get("handshake_timeout", DEFAULT_HANDSHAKE_TIMEOUT)
            ),
            decision_timeout=int(
                data.get("decision_timeout", DEFAULT_DECISION_TIMEOUT)
            ),
            resolution=resolution,
            transport_encryption=transport_encryption,
            client_auth=client_auth,
            server_auth=server_auth,
            mtls_enable=bool(mtls.get("enable", False)),
            mtls_ca_file=resolve(mtls.get("ca_file")),
            mtls_cert_file=resolve(mtls.get("cert_file")),
            mtls_key_file=resolve(mtls.get("key_file")),
            mtls_required_oid=mtls.get("required_oid"),
            mtls_peer_required_oid=mtls.get("peer_required_oid"),
            name=name,
            scan_agent_socket_dirs=scan_agent_socket_dirs,
            resolve_session_socket=resolve_session_socket,
        )

    def _parse_listener_from_flat(self, data: dict) -> ListenerConfig:
        """Build the single implicit listener of a legacy flat proxy config.

        Uses the flat fields already parsed into `self.*` (including the
        `vsock_port`/`tcp_bind` aliases) so every existing hand-written config
        keeps binding exactly the same target as before. `data` is accepted to
        mirror `_parse_listener`'s signature.
        """
        host, port = self.host, self.port
        if self.transport == "vsock":
            port = self.vsock_port
        elif self.tcp_bind:
            host, port = _split_bind(self.tcp_bind)
        scan_agent_socket_dirs = bool(data.get("scan_agent_socket_dirs", False))
        resolve_session_socket = bool(data.get("resolve_session_socket", False))
        if self.transport != "unix" and (
            scan_agent_socket_dirs or resolve_session_socket
        ):
            raise ValueError(
                "scan_agent_socket_dirs/resolve_session_socket are only valid "
                f"on the unix transport (got {self.transport!r})"
            )
        name = data.get("name")
        if name is not None and (not isinstance(name, str) or not name):
            raise ValueError(f"listener name must be a non-empty string, got {name!r}")
        return ListenerConfig(
            transport=self.transport,
            host=host,
            port=port,
            cid=self.cid,
            socket=self.socket,
            socket_dir_mode=self.socket_dir_mode,
            socket_mode=self.socket_mode,
            connect_timeout=self.connect_timeout,
            handshake_timeout=self.handshake_timeout,
            decision_timeout=self.decision_timeout,
            resolution=self.resolution,
            transport_encryption=self.transport_encryption,
            client_auth=self.client_auth,
            server_auth=self.server_auth,
            mtls_enable=self.mtls_enable,
            mtls_ca_file=self.mtls_ca_file,
            mtls_cert_file=self.mtls_cert_file,
            mtls_key_file=self.mtls_key_file,
            mtls_required_oid=self.mtls_required_oid,
            mtls_peer_required_oid=self.mtls_peer_required_oid,
            name=name,
            scan_agent_socket_dirs=scan_agent_socket_dirs,
            resolve_session_socket=resolve_session_socket,
        )


# --- Protocol Helpers ---


class SSHBuffer:
    """Helper class to parse SSH protocol wire format."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def read_int(self) -> int:
        val = unpack(">I", self.data[self.offset : self.offset + 4])[0]
        self.offset += 4
        return val

    def read_string(self) -> bytes:
        length = self.read_int()
        val = self.data[self.offset : self.offset + length]
        self.offset += length
        return val

    def read_byte(self) -> int:
        val = self.data[self.offset]
        self.offset += 1
        return val

    def read_mpint(self) -> int:
        data = self.read_string()
        return int.from_bytes(data, "big") if data else 0

    def has_data(self) -> bool:
        return self.offset < len(self.data)


class AgentMsg(IntEnum):
    FAILURE = 5
    SUCCESS = 6
    REQUEST_IDENTITIES = 11
    IDENTITIES_ANSWER = 12
    SIGN_REQUEST = 13
    SIGN_RESPONSE = 14
    ADD_IDENTITY = 17
    REMOVE_IDENTITY = 18
    REMOVE_ALL_IDENTITIES = 19
    ADD_ID_CONSTRAINED = 25
    EXTENSION = 27


# --- OS & System Utilities ---


def _expand_socket_path(path: str) -> str:
    """Expand platform-specific placeholders in socket paths.

    Supported placeholders:
      - __APPLE_SSH_AUTH_SOCK__  -> launchctl SSH_AUTH_SOCK (macOS only)
      - %t                       -> $XDG_RUNTIME_DIR (Linux) or
                                    DARWIN_USER_TEMP_DIR (macOS)
      - ~                        -> user home directory
    """
    if path == "__APPLE_SSH_AUTH_SOCK__":
        import subprocess

        # Ask launchd for the per-session SSH_AUTH_SOCK pointing at the
        # com.apple.launchd.* Unix socket.
        res = subprocess.run(
            ["/bin/launchctl", "getenv", "SSH_AUTH_SOCK"],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
        # Fallback: use the well-known path on modern macOS versions.
        return "/var/run/com.apple.launchd/Listeners"
    if path.startswith("%t/"):
        if sys_platform == "darwin":
            import subprocess

            result = subprocess.run(
                ["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"],
                capture_output=True,
                text=True,
            )
            runtime_dir = result.stdout.strip() if result.returncode == 0 else gettempdir()
        else:
            runtime_dir = environ.get("XDG_RUNTIME_DIR", "/run/user/" + str(environ.get("UID", 0)))
        path = f"{runtime_dir}/{path[3:]}"
    return str(Path(path).expanduser())


def resolve_default_gateway() -> str:
    """Read the default IPv4 gateway from /proc/net/route.

    Guests behind macOS's QEMU vmnet-shared get a DHCP-assigned subnet that
    isn't known at config-generation time -- it shifts depending on what
    else on the host is using vmnet (e.g. 192.168.2.0/24 instead of the
    usual 192.168.64.0/24 if that range is already taken). The host is
    always reachable at that subnet's gateway, so resolving it at connect
    time is the only way a static guest config can keep working across
    reboots/subnet changes. Used when the client config sets host = "_gateway".
    """
    with open("/proc/net/route") as f:
        next(f)  # header line
        for line in f:
            fields = line.split()
            if len(fields) < 3:
                continue
            _iface, dest, gateway = fields[0], fields[1], fields[2]
            if dest == "00000000":
                return socket.inet_ntoa(pack("<L", int(gateway, 16)))
    raise RuntimeError("no default gateway found in /proc/net/route")


# `mofos` resolution: `mofos ls --json` prints a JSON array of VM objects
# (`{"cid": 4, "name": "template-nixos", "ipv4_address": "192.168.90.147",
# ...}`). The connecting peer is matched to a VM by VSOCK CID (int peer) or by
# `ipv4_address` (TCP peer), and the VM's `name` becomes the identity. The
# listing is cached briefly so a burst of requests does not fork `mofos` per
# connection; a missing binary, a non-zero exit or malformed JSON simply yields
# no name (resolution never gates anything -- the wildcard-only rule makes an
# unresolved peer safe).
MOFOS_CACHE_TTL = 30
MOFOS_TIMEOUT = 10.0
_mofos_cache: Optional[tuple] = None


def _mofos_vms() -> list:
    """Return `mofos ls --json` as a list of dicts (cached for `MOFOS_CACHE_TTL`)."""
    global _mofos_cache
    now = time()
    if _mofos_cache is not None and now - _mofos_cache[0] < MOFOS_CACHE_TTL:
        return _mofos_cache[1]
    vms: list = []
    try:
        result = run(
            ["mofos", "ls", "--json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=MOFOS_TIMEOUT,
        )
        if result.returncode != 0:
            log.debug(f"mofos ls failed: {result.stderr.strip()}")
        else:
            parsed = json_loads(result.stdout)
            if isinstance(parsed, list):
                vms = [entry for entry in parsed if isinstance(entry, dict)]
    except (OSError, ValueError) as error:
        log.debug(f"mofos resolution failed: {error!r}")
    _mofos_cache = (now, vms)
    return vms


def resolve_mofos_name(peer) -> Optional[str]:
    """`peer` (VSOCK CID int, or TCP peer IP str) -> the mofos VM name."""
    if peer is None:
        return None
    for vm in _mofos_vms():
        matched = (
            vm.get("cid") == peer
            if isinstance(peer, int)
            else vm.get("ipv4_address") == peer
        )
        if matched:
            name = vm.get("name")
            if isinstance(name, str) and name:
                return name
    return None


class LibvirtResolver:
    """Dynamic CID -> VM name lookup via a live libvirt connection.

    Fallback for VMs not in the statically-declared `vm` table -- notably
    mofos VMs, whose CID isn't guaranteed stable across restarts. Always
    queries live (no caching), so a reassigned CID is picked up immediately.
    Reads the domain's own <devices><vsock><cid address="N"/> XML, so it
    works for any libvirt/QEMU domain with a vsock device, not just mofos.
    """

    _conn: Optional["virConnect"] = None
    _lock = Lock()

    @classmethod
    def _get_connection(cls, uri: str) -> "virConnect":
        with cls._lock:
            if cls._conn is None:
                cls._conn = libvirt_open(uri)
            else:
                try:
                    cls._conn.getLibVersion()
                except libvirtError:
                    log.debug("Libvirt connection lost, reconnecting...")
                    cls._conn = libvirt_open(uri)
            return cls._conn

    @classmethod
    def resolve_cid(cls, uri: str, cid: int) -> Optional[str]:
        try:
            conn = cls._get_connection(uri)
            for dom in conn.listAllDomains():
                try:
                    xml = ElementTree.fromstring(dom.XMLDesc())
                except ElementTree.ParseError:
                    continue
                cid_el = xml.find("./devices/vsock/cid")
                if cid_el is not None and cid_el.get("address") == str(cid):
                    return dom.name()
        except libvirtError as e:
            log.error(f"Libvirt error resolving CID {cid}: {e}")
            with cls._lock:
                cls._conn = None
        except Exception:
            log.exception(f"Unexpected error resolving CID {cid} via libvirt")
        return None


def notify(title: str, message: str, critical: bool = False) -> None:
    if SessionBus is None:
        log.warning(f"{title}: {message}")
        return
    try:
        urgency = Byte(2) if critical else Byte(1)
        timeout = 0 if critical else -1
        bus = SessionBus()
        obj = bus.get_object(
            "org.freedesktop.Notifications", "/org/freedesktop/Notifications"
        )
        interface = Interface(obj, "org.freedesktop.Notifications")
        interface.Notify(
            "ssh-agent-proxy",
            0,
            "pgp-keys",
            title,
            message,
            [],
            {"urgency": urgency},
            timeout,
        )
    except Exception as e:
        log.warning(f"Notification failed: {e}")


def prompt_for_confirmation(title: str, message: str, dialog_program: str) -> bool:
    """Ask the user to authorize an operation. Returns True if approved.

    `dialog_program` picks the confirmation mechanism explicitly (one of
    "swiftdialog", "osascript", "zenity") -- set via config, not
    auto-detected. Detecting swiftDialog at request time meant spawning a
    throwaway "dialog" subprocess before the real one on every single
    request, which noticeably delayed the prompt appearing.
    """
    if dialog_program == "swiftdialog":
        res = run(
            [
                "dialog",
                "--title", "Privilege Elevation",
                "--message", message.replace("\n", "  "),
                # Bare "lock.shield.fill" isn't a valid --icon value (it's
                # neither a file path nor a builtin keyword), so swiftDialog
                # silently fell back to its own logo -- a speech-bubble icon
                # that reads as a chat message, not an auth prompt. SF
                # Symbols require the "SF=" prefix.
                "--icon", "SF=lock.shield.fill,colour=accent,weight=medium",
                "--iconsize", "70",
                "--iconalttext", "Authentication required",
                "--button1text", "Authorize",
                "--button2text", "Deny",
                "--width", "480",
                "--height", "260",
                "--ontop",
                "--blurscreen",
                "--messagefont", "size=15",
                "--titlefont", "size=20,weight=heavy",
                "--centericon",
                "--position", "center",
            ],
            capture_output=True,
        )
        return res.returncode == 0

    if dialog_program == "osascript":
        script = (
            f'display dialog {json_dumps(message)} with title '
            f'{json_dumps(title)} with icon caution '
            'buttons {"No", "Yes"} default button "Yes" cancel button "No"'
        )
        res = run(
            ["osascript", "-e", script],
            capture_output=True,
        )
        return res.returncode == 0

    if dialog_program == "zenity":
        res = run(
            [
                "zenity",
                "--title",
                title,
                "--question",
                "--no-markup",
                "--text",
                message,
                "--ok-label",
                "Authorize",
                "--cancel-label",
                "Deny",
            ],
            capture_output=True,
        )
        return res.returncode == 0

    raise ValueError(f"unknown dialog_program: {dialog_program!r}")


# --- Security model (`[security]`) and AF_UNIX helpers ---


def validate_security_config(
    config: dict, transport: str
) -> tuple[str, str, str]:
    """Resolve `[security]` to `(transport_encryption, client_auth, server_auth)`.

    Fail-closed and never a silent downgrade (plan §1.3): `transport_encryption`
    defaults to `mtls` on `tcp` and `none` on `vsock`/`unix`; `mtls.enable = true`
    is the legacy spelling of `transport_encryption = "mtls"`. Under mTLS both
    auth knobs are forced to `transport`; `transport` auth without mTLS is
    rejected. Unlike sudo there is no ACL pairing, so a missing `[security]`
    table (every existing config) resolves leniently rather than erroring -- but
    an explicit contradiction is always fatal.
    """
    security = config.get("security")
    if security is None:
        security = {}
    if not isinstance(security, dict):
        raise ValueError("'[security]' must be a table")

    mtls = config.get("mtls")
    mtls_enabled = isinstance(mtls, dict) and bool(mtls.get("enable", False))

    transport_encryption = security.get("transport_encryption")
    if transport_encryption in (None, "auto"):
        if mtls_enabled:
            transport_encryption = "mtls"
        elif transport == "tcp" and security:
            # An explicit `[security]` table on tcp defaults to mTLS; a legacy
            # config with no `[security]` at all keeps running plaintext rather
            # than breaking on load (plan §6).
            transport_encryption = "mtls"
        else:
            transport_encryption = "none"
    if transport_encryption not in TRANSPORT_ENCRYPTIONS:
        raise ValueError(
            f"unknown transport_encryption {transport_encryption!r} "
            f"(expected one of {', '.join(TRANSPORT_ENCRYPTIONS)})"
        )
    if mtls_enabled and transport_encryption != "mtls":
        raise ValueError(
            "mtls.enable = true conflicts with transport_encryption = "
            f"{transport_encryption!r}; refusing to downgrade"
        )

    client_auth = security.get("client_auth")
    server_auth = security.get("server_auth")
    if client_auth is not None and client_auth not in CLIENT_AUTH_METHODS:
        raise ValueError(
            f"unknown client_auth {client_auth!r} "
            f"(expected one of {', '.join(CLIENT_AUTH_METHODS)})"
        )
    if server_auth is not None and server_auth not in SERVER_AUTH_METHODS:
        raise ValueError(
            f"unknown server_auth {server_auth!r} "
            f"(expected one of {', '.join(SERVER_AUTH_METHODS)})"
        )

    if transport_encryption == "mtls":
        if client_auth not in (None, "transport"):
            raise ValueError(
                "under transport_encryption = 'mtls', client_auth must be "
                f"'transport', not {client_auth!r} (mTLS forces it)"
            )
        if server_auth not in (None, "transport"):
            raise ValueError(
                "under transport_encryption = 'mtls', server_auth must be "
                f"'transport', not {server_auth!r} (mTLS forces it)"
            )
        client_auth = "transport"
        server_auth = "transport"
    else:
        if client_auth == "transport":
            raise ValueError(
                "client_auth = 'transport' requires transport_encryption = 'mtls'"
            )
        if server_auth == "transport":
            raise ValueError(
                "server_auth = 'transport' requires transport_encryption = 'mtls'"
            )
        client_auth = client_auth or "none"
        server_auth = server_auth or "none"

    return transport_encryption, client_auth, server_auth


def _parse_mode(value: Optional[str], default: str) -> int:
    if value is None:
        return int(default, 8)
    try:
        return int(str(value), 8)
    except ValueError as e:
        raise ValueError(f"invalid socket mode {value!r}") from e


def _prepare_unix_socket(path: str, dir_mode: int) -> None:
    """Create/verify the parent dir and remove a stale socket before bind.

    The parent directory is forced to `dir_mode` (`0700`) and a bind target
    that is a symlink or a non-socket owned by another uid is refused; only a
    socket we own is unlinked. (The `lstat` checks are not atomic with `bind()`;
    the real guard is the 0700 directory plus the peer-uid check on accept.)
    """
    target = Path(path)
    parent = target.parent
    if not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)
    if parent.is_symlink():
        raise RuntimeError(f"refusing to bind {path}: parent {parent} is a symlink")
    parent.chmod(dir_mode)
    try:
        info = target.lstat()
    except FileNotFoundError:
        return
    if S_ISLNK(info.st_mode):
        raise RuntimeError(f"refusing to bind {path}: path is a symlink")
    if not S_ISSOCK(info.st_mode):
        raise RuntimeError(f"refusing to bind {path}: path exists and is not a socket")
    if info.st_uid != getuid():
        raise RuntimeError(f"refusing to bind {path}: socket is not owned by uid {getuid()}")
    target.unlink()


# AF_UNIX peer credentials. Linux exposes SO_PEERCRED (pid, uid, gid); Darwin
# only getpeereid/LOCAL_PEERCRED (uid). The uid is what we check; there is no
# pid, so no /proc and no guest-identity inference (plan locked decision 1).
LOCAL_PEERCRED = 0x001  # Darwin `SOL_LOCAL` socket option


def _darwin_peer_uid(sock) -> Optional[int]:
    """Best-effort uid of an AF_UNIX peer on Darwin, or None if unavailable."""
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.getpeereid.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_uint),
            ctypes.POINTER(ctypes.c_uint),
        ]
        libc.getpeereid.restype = ctypes.c_int
        uid = ctypes.c_uint()
        gid = ctypes.c_uint()
        if libc.getpeereid(sock.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0:
            return int(uid.value)
    except (AttributeError, OSError, ValueError):
        pass
    try:
        _version, uid = unpack("2i", sock.getsockopt(0, LOCAL_PEERCRED, calcsize("2i")))
        return uid
    except (OSError, ValueError, AttributeError):
        return None


def _unix_peer_cred(sock, *, platform: Optional[str] = None):
    """Return `(pid, uid, gid)` for an AF_UNIX peer, or None if unavailable."""
    if platform is None:
        platform = sys_platform
    if platform != "darwin" and hasattr(socket, "SO_PEERCRED"):
        try:
            pid, uid, gid = unpack(
                "3i",
                sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, calcsize("3i")),
            )
            return pid, uid, gid
        except (OSError, ValueError):
            return None
    if platform == "darwin":
        uid = _darwin_peer_uid(sock)
        if uid is None:
            return None
        return -1, uid, -1
    return None


def _unix_peer_uid(sock) -> Optional[int]:
    """Best-effort uid of an AF_UNIX peer, or None when unavailable."""
    cred = _unix_peer_cred(sock)
    return cred[1] if cred is not None else None


def authorize_unix_peer(
    sock, *, expected_uid: Optional[int] = None, platform: Optional[str] = None
) -> Optional[int]:
    """Refuse an AF_UNIX peer that is neither the server user nor uid 0.

    Linux `SO_PEERCRED` is authoritative, so a missing credential or a different
    uid fails closed (`RuntimeError`). Darwin can only report a uid and, when it
    cannot, degrades to the socket mode/ownership guarantee (the 0600 socket is
    the real guard) rather than accepting an unverifiable identity.

    Root is accepted alongside the server user. It holds CAP_DAC_OVERRIDE, so the
    0600 socket never blocked it and it could read the key material directly;
    admitting it therefore grants no privilege it did not already have. This is
    what lets `sudo` rebuilds reuse a preserved `SSH_AUTH_SOCK`.
    """
    if expected_uid is None:
        expected_uid = getuid()
    if platform is None:
        platform = sys_platform
    cred = _unix_peer_cred(sock, platform=platform)
    if cred is None:
        if platform == "darwin" or not hasattr(socket, "SO_PEERCRED"):
            log.debug(
                "unix peer credential unavailable; relying on the socket "
                "mode/ownership guarantee"
            )
            return None
        raise RuntimeError(
            "cannot read the unix peer's credentials; refusing the connection"
        )
    _pid, uid, _gid = cred
    if uid != expected_uid and uid != 0:
        raise RuntimeError(
            f"unix peer uid {uid} is not the server user uid {expected_uid} "
            "and is not root"
        )
    return uid


# --- mTLS / EKU Helpers ---


def _cert_has_oid(cert: "x509.Certificate", oid: str) -> bool:
    try:
        ekus = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        return any(eku.dotted_string == oid for eku in ekus)
    except x509.ExtensionNotFound:
        return False


def verify_cert_file(path: str, oid: str, label: str) -> None:
    with open(path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    if not _cert_has_oid(cert, oid):
        raise ValueError(f"{label} certificate {path} missing required EKU OID {oid}")


def verify_cert_der(der: bytes, oid: str, label: str) -> None:
    cert = x509.load_der_x509_certificate(der)
    if not _cert_has_oid(cert, oid):
        raise ValueError(f"{label} certificate missing required EKU OID {oid}")


def _cert_common_name(cert: dict) -> Optional[str]:
    """Extract the subject commonName from ssl.SSLSocket.getpeercert()'s
    dict form (as opposed to the DER form used for OID verification)."""
    subject = dict(rdn[0] for rdn in cert.get("subject", ()))
    return subject.get("commonName")


# Ad-hoc container instances (`tartarus start <template> --name <instance>`) get
# an ephemeral id, so the Nix-generated `vm_by_ip` map -- built from *declared*
# guests only -- has no entry for them and their peer would never match a
# `match.machine` rule. The generated `/etc/nixos-containers/<name>.conf` files
# are the authoritative address list for the containers that actually exist on
# the host, so they are joined with the instance registry to recover the
# template a peer belongs to.
CONTAINERS_CONF_DIR = "/etc/nixos-containers"
# Rebuilt when the per-file stamps below change, and in any case after this long,
# so a pathological stamp collision cannot pin a stale map for the whole process.
AD_HOC_CACHE_TTL = 30
# `(stamp, by_ip, built_at)` published as ONE value: connections are served by
# concurrent threads without a lock, so a new stamp must never be visible next to
# the previous map.
_ad_hoc_cache: Optional[tuple] = None


def _file_stamp(path: Path) -> Optional[tuple]:
    """`(mtime_ns, size)` of `path` (file or directory), or None if it is absent."""
    try:
        path_stat = path.stat()
    except OSError:
        return None
    return (path_stat.st_mtime_ns, path_stat.st_size)


def _registry_path() -> Path:
    """Path of the tartarus instance registry (`instances.toml`)."""
    state_home = environ.get("XDG_STATE_HOME") or str(
        Path.home() / ".local" / "state"
    )
    return Path(state_home) / "tartarus" / "instances.toml"


def _container_conf_address(conf_path: Path) -> Optional[str]:
    """`LOCAL_ADDRESS=` value from one `/etc/nixos-containers/<name>.conf` file.

    The recorded value carries the container subnet's prefix (the CLI writes
    `10.201.0.150/24` so `ip addr add` does not default to a `/32`), while the
    peer addresses matched against it are bare, so the prefix is dropped.
    """
    try:
        text = conf_path.read_text(errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip() == "LOCAL_ADDRESS":
            address = value.strip().strip("'\"")
            if address:
                return address.split("/", 1)[0]
    return None


def _instance_templates() -> dict[str, Optional[str]]:
    """Registry `name` -> `template` (None when the entry declares no template)."""
    try:
        with _registry_path().open("rb") as registry_file:
            document = load(registry_file)
    except (OSError, ValueError):
        return {}
    entries = document.get("instance")
    if not isinstance(entries, list):
        return {}
    templates: dict[str, Optional[str]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        instance_name = entry.get("name")
        if not isinstance(instance_name, str) or not instance_name:
            continue
        template = entry.get("template")
        templates[instance_name] = (
            template if isinstance(template, str) and template else None
        )
    return templates


def _ad_hoc_stamp(conf_dir: Path) -> tuple:
    """Cache key: every `.conf`'s `(name, stamp)` plus the registry's own stamp.

    Per-file entries are required: rewriting an existing `<name>.conf` in place
    (a restarted instance picking up a new ephemeral id) leaves the directory's
    own mtime and size untouched, and the two addresses usually have the same
    length, so a directory-level stamp would keep serving the old address.
    """
    conf_stamps = tuple(
        (conf_path.name, _file_stamp(conf_path))
        for conf_path in sorted(conf_dir.glob("*.conf"))
    )
    return (conf_stamps, _file_stamp(_registry_path()))


def _ad_hoc_peer_map() -> dict[str, tuple[str, str]]:
    """Container peer IP -> `(instance name, template)` (cached, fail-closed).

    Every failure (absent directory, unreadable or malformed registry, bad conf
    file, unresolvable home directory) degrades to an empty map, which leaves the
    caller with no identity and therefore the wildcard-only behaviour it had
    before. An instance whose registry entry declares no template is dropped
    entirely: the instance name is user-chosen, so it must never be an identity.
    """
    global _ad_hoc_cache
    try:
        conf_dir = Path(CONTAINERS_CONF_DIR)
        stamp = _ad_hoc_stamp(conf_dir)
        cached = _ad_hoc_cache
        if (
            cached is not None
            and cached[0] == stamp
            and monotonic() - cached[2] < AD_HOC_CACHE_TTL
        ):
            return cached[1]
        templates = _instance_templates()
        by_ip: dict[str, tuple[str, str]] = {}
        for conf_path in sorted(conf_dir.glob("*.conf")):
            template = templates.get(conf_path.stem) or ""
            if not template:
                continue
            address = _container_conf_address(conf_path)
            if address:
                by_ip[address] = (conf_path.stem, template)
        _ad_hoc_cache = (stamp, by_ip, monotonic())
        return by_ip
    except Exception as error:  # never let identity resolution break a connection
        log.debug(f"ad-hoc instance scan failed: {error!r}")
        return {}


def _lookup_ad_hoc_template(peer_ip: str) -> Optional[tuple[str, str]]:
    """Container peer IP -> `(instance name, template)`, or None if unknown.

    Only covers named children of a template that is still in the instance
    registry, i.e. instances present both in `/etc/nixos-containers/` and in the
    registry with a `template`; a declared guest is resolved by the
    Nix-generated `vm_by_ip` map instead.
    """
    try:
        return _ad_hoc_peer_map().get(peer_ip)
    except Exception as error:
        log.debug(f"ad-hoc instance lookup failed: {error!r}")
        return None


def resolve_peer(
    resolution: str,
    ssl_ctx: Optional[ssl.SSLContext],
    request: Any,
    static_name: Optional[str],
    unknown_label: str,
    peer: Any,
) -> tuple[str, Optional[str]]:
    """Resolve a connecting peer to `(display_label, matching_identity)`.

    The two are deliberately separate: `display_label` is always a non-empty
    human string for logs/dialogs (falling back to `unknown_label`, e.g.
    `unknown-cid-7`), while `matching_identity` is the value `Rule.matches_machine`
    sees and is **None** whenever no identity was established. `none`
    resolution always yields `(unknown_label, None)`; `certificate` uses the
    verified mTLS CN; `tartarus` the static/libvirt bookkeeping; `mofos` the
    `mofos ls --json` name -- each gating only when it actually resolves.
    """
    if resolution == "none":
        return unknown_label, None
    if resolution == "certificate" and ssl_ctx and hasattr(request, "getpeercert"):
        cert = request.getpeercert()
        if cert:
            cn = _cert_common_name(cert)
            if cn:
                return cn, cn
    if resolution == "tartarus" and static_name is not None:
        return static_name, static_name
    if resolution == "mofos" and peer is not None:
        name = resolve_mofos_name(peer)
        if name:
            return name, name
    log.warning(
        f"Connection from unresolvable peer; only wildcard rules apply ({unknown_label})"
    )
    return unknown_label, None


def create_ssl_context(
    config: "Config | ListenerConfig", *, server: bool
) -> Optional[ssl.SSLContext]:
    # Decide from the resolved `transport_encryption`, not the legacy
    # `mtls.enable` flag alone: a transport configured for mTLS can never fall
    # back to plaintext (plan §1.3).
    transport_encryption = getattr(config, "transport_encryption", None)
    if transport_encryption is None:
        transport_encryption = "mtls" if config.mtls_enable else "none"
    if transport_encryption != "mtls":
        return None
    ca_file = config.mtls_ca_file
    cert_file = config.mtls_cert_file
    key_file = config.mtls_key_file

    if not all([ca_file, cert_file, key_file]):
        log.error("mTLS enabled but missing ca_file, cert_file, or key_file")
        exit(1)

    required_oid = config.mtls_required_oid
    if required_oid:
        try:
            verify_cert_file(cert_file, required_oid, "Local")
        except (ValueError, RuntimeError) as e:
            log.error(f"ssh-agent-proxy: {e}")
            exit(1)

    purpose = ssl.Purpose.CLIENT_AUTH if server else ssl.Purpose.SERVER_AUTH
    context = ssl.create_default_context(purpose)
    if not server:
        # Peer identity here is enforced by the EKU OID check above/below
        # (verify_cert_file/verify_cert_der against the shared CA), not by
        # hostname/IP matching -- the guest's host address is a DHCP lease
        # under macOS vmnet-shared (or a VSOCK CID, not a hostname at all)
        # and the server cert's CN is a template name, not an address, so
        # standard hostname verification can never succeed here and isn't
        # the actual trust mechanism in use.
        context.check_hostname = False
    context.load_cert_chain(cert_file, key_file)
    context.load_verify_locations(ca_file)
    context.verify_mode = ssl.CERT_REQUIRED
    return context


# --- Request Handler ---


class AgentIO:
    """Shared SSH agent protocol framing, used by both the policy-enforcing
    server Handler and the client Handler."""

    def _recv_exactly(self, sock: socket, n: int) -> Optional[bytes]:
        """Read exactly n bytes, looping over short reads. None on EOF."""
        chunks = []
        remaining = n
        while remaining > 0:
            chunk = sock.recv(remaining)
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _recv_msg(self, sock: socket) -> Optional[bytes]:
        try:
            rawlen = self._recv_exactly(sock, 4)
            if not rawlen:
                return None
            length = unpack(">I", rawlen)[0]
            if length == 0:
                return b""
            if length > MAX_AGENT_MSG_LEN:
                log.warning(
                    f"Rejecting oversized agent message ({length} bytes) from {getattr(self, 'vm_name', '?')}"
                )
                return None
            return self._recv_exactly(sock, length)
        except Exception as e:
            log.debug(f"Socket receive error: {e}")
            return None

    def _send_msg(self, sock: socket, payload: bytes) -> None:
        sock.sendall(pack(">I", len(payload)) + payload)

    def _pipe(self, a: socket, b: socket) -> None:
        """Bidirectionally forward raw data between two stream sockets."""

        def forward(src: socket, dst: socket) -> None:
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except (OSError, ConnectionResetError, BrokenPipeError):
                pass
            finally:
                try:
                    src.shutdown(socket.SHUT_RD)
                except OSError:
                    pass
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=forward, args=(b, a))
        t.start()
        forward(a, b)
        t.join()


class AgentLink:
    """A one-request-at-a-time channel to one upstream agent.

    Both the proxy's per-connection AF_UNIX socket and a shared remote
    `RemoteConnection` are reached through this interface, so the handler
    (identities / sign / add / remove) is transport-agnostic.
    """

    def request(self, msg: bytes) -> Optional[bytes]:
        raise NotImplementedError

    def close(self) -> None:
        pass


class SocketLink(AgentLink):
    """A per-connection AF_UNIX upstream socket.

    Framing reuses the handler's `AgentIO` helpers so the wire behavior is
    identical to the pre-refactor inline send/recv.
    """

    def __init__(self, sock: socket.socket, io: "AgentIO") -> None:
        self.sock = sock
        self._io = io

    def request(self, msg: bytes) -> Optional[bytes]:
        try:
            self._io._send_msg(self.sock, msg)
            return self._io._recv_msg(self.sock)
        except Exception as e:
            log.debug(f"Upstream socket error: {e}")
            return None

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


class RemoteLink(AgentLink):
    """A `RemoteConnection` to a remote proxy listener.

    By default the connection is shared and pooled, so `close()` is a no-op: one
    connection serves every incoming connection and is closed only at process
    shutdown. `owned=True` marks a per-connection `RemoteConnection` (a
    unix+mtls upstream) that this link must close when the inbound connection
    ends.
    """

    def __init__(self, remote: "RemoteConnection", owned: bool = False) -> None:
        self.remote = remote
        self.owned = owned

    def request(self, msg: bytes) -> Optional[bytes]:
        return self.remote.request(msg)

    def close(self) -> None:
        if self.owned:
            self.remote.close()


class Handler(AgentIO, BaseRequestHandler):
    def setup(self) -> None:
        t0 = monotonic()
        self.config: Config = self.server.app_config
        self._abort = False

        ssl_ctx = getattr(self.server, "ssl_context", None)
        if ssl_ctx:
            peer_oid = getattr(self.server, "_mtls_config", {}).get("peer_required_oid")
            if peer_oid and hasattr(self.request, "getpeercert"):
                der = self.request.getpeercert(binary_form=True)
                if der:
                    try:
                        verify_cert_der(der, peer_oid, "Peer")
                    except (ValueError, RuntimeError) as e:
                        log.warning(f"ssh-agent-proxy: {e}")
                        self._abort = True
                        return

        address_family = getattr(self.server, "address_family", AF_UNIX)
        resolution = self.server.listener_config.resolution
        # The accepting listener's optional name, used by `rule.match.listeners`
        # (None when the listener is unnamed -> only wildcard/empty selectors).
        self.listener_name = self.server.listener_config.name
        if address_family == AF_VSOCK:
            cid, _ = self.client_address
            static_name = self.config.vm_by_cid.get(cid)
            if static_name is None and self.config.libvirt_uri:
                static_name = LibvirtResolver.resolve_cid(self.config.libvirt_uri, cid)
            peer = cid
            unknown_label = f"unknown-cid-{cid}"
        elif address_family == AF_UNIX:
            # Host-dials-guest (SSH RemoteForward) or the local bridge. There
            # is no CID/IP; refusal of a foreign-uid local peer is
            # defence-in-depth and the 0600 socket is the real guard.
            try:
                authorize_unix_peer(self.request)
            except RuntimeError as e:
                log.warning(f"ssh-agent-proxy: {e}")
                self._abort = True
                return
            static_name = None
            peer = None
            unknown_label = "local"
        else:
            # TCP listener: a guest's source IP is not a reliable identity --
            # under macOS vmnet-shared it's a DHCP lease that can differ from
            # what was known at config-generation time (see the tcp_vm
            # option's docstring), so an IP-based mapping can silently never
            # match there.
            peer_ip = self.client_address[0]
            static_name = self.config.vm_by_ip.get(peer_ip)
            if static_name is None and resolution == "tartarus":
                # Not a declared guest: it may be an ad-hoc child of a template.
                # Inherit the template's name so a rule scoped to the template
                # covers every child of it (falling back to the instance name
                # when the registry entry declares none).
                ad_hoc = _lookup_ad_hoc_template(peer_ip)
                if ad_hoc is not None:
                    instance_name, template_name = ad_hoc
                    static_name = template_name
                    log.info(
                        f"Ad-hoc instance {instance_name} "
                        f"(template {template_name}) "
                        f"resolved for {peer_ip}"
                    )
            peer = peer_ip
            unknown_label = f"unknown-ip-{peer_ip}"
        # `vm_name` is the human display label (logs/dialogs/notifications);
        # `vm_identity` is the verified identity used for rule matching and is
        # None whenever no identity was established (wildcard rules only).
        self.vm_name, self.vm_identity = resolve_peer(
            resolution, ssl_ctx, self.request, static_name, unknown_label, peer
        )
        log.debug(
            f"setup: resolved vm_name={self.vm_name!r} identity={self.vm_identity!r} "
            f"(resolution={resolution}) in {_ms(monotonic() - t0)}"
        )
        self.allowed_keys_for_client: dict[bytes, KeyConfig] = {}
        self.allowed_sockets: list[str] = []
        # public-key blob -> upstream id that advertised it on this connection,
        # so a sign request goes to an agent that actually holds the key.
        self.key_upstream: dict[bytes, str] = {}
        # session identifier -> verified target host key (from session-bind)
        self.bound_destinations: dict[bytes, bytes] = {}
        # usable key blob -> the rule that governs its use for this VM
        self.key_rule: dict[bytes, Rule] = {}

        for blob, k_cfg in self.config.keys.items():
            rule = self._match_rule(k_cfg.id)
            if rule is None:
                continue
            self.allowed_keys_for_client[blob] = k_cfg
            self.key_rule[blob] = rule
            if k_cfg.socket not in self.allowed_sockets:
                self.allowed_sockets.append(k_cfg.socket)

        # Upstreams are always probed, regardless of whether any explicit rule
        # matched above -- identities coming back from them are admitted
        # opportunistically in _handle_identities/_maybe_autoregister, governed
        # by an explicit rule if one matches or DEFAULT_RULE otherwise. A
        # listener with `scan_agent_socket_dirs`/`resolve_session_socket` set
        # replaces the *local* part of this list per connection in `handle`
        # (remote upstreams are static and never session-resolved).
        for upstream_id in self.config.upstream_order:
            if upstream_id not in self.allowed_sockets:
                self.allowed_sockets.append(upstream_id)
        self.resolved_agent_sockets: list[str] = list(self.config.upstream_order)

        log.debug(
            f"Client {self.vm_name} initialized with "
            f"{len(self.allowed_keys_for_client)} pre-ruled key(s) via "
            f"{len(self.allowed_sockets)} agent socket(s)"
        )

    def _match_rule(self, key_id: str) -> Optional[Rule]:
        # First rule (in file order) matching this key, identity and listener
        # defines the policy. Matching uses the verified identity and the
        # listener's name, never the display label.
        for rule in self.config.rules:
            if (
                rule.matches_key(key_id)
                and rule.matches_machine(self.vm_identity)
                and rule.matches_listener(self.listener_name)
            ):
                return rule
        return None

    def _maybe_autoregister(
        self, key_blob: bytes, comment: bytes, socket_path: str
    ) -> Optional[KeyConfig]:
        """Admit a key discovered from an upstream agent that wasn't already
        pre-ruled in setup() (see agent_sockets). Only keys arriving from an
        agent upstream resolved for this connection (`resolved_agent_sockets`,
        which a directory scan / per-session selector may have expanded) are
        eligible. A configured `key` entry for
        this blob keeps its declared id (so rules can target it reliably even
        without a match at connection setup, e.g. a rule scoped to a different
        VM); an unrecognized blob is named after its agent comment (falling
        back to its fingerprint). Either way, the first explicit rule matching
        that id and this VM governs it, or DEFAULT_RULE if none matches.
        """
        if socket_path not in self.resolved_agent_sockets:
            return None

        named = self.config.keys.get(key_blob)
        if named is not None:
            k_cfg = named
        else:
            fingerprint = _fingerprint(key_blob)
            key_id = comment.decode("utf-8", "replace") or fingerprint
            key_type = SSHBuffer(key_blob).read_string().decode("utf-8", "replace")
            k_cfg = KeyConfig(
                id=key_id,
                key_type=key_type,
                public_blob=key_blob,
                fingerprint=fingerprint,
                socket=socket_path,
            )

        rule = self._match_rule(k_cfg.id) or DEFAULT_RULE
        self.allowed_keys_for_client[key_blob] = k_cfg
        self.key_rule[key_blob] = rule
        log.debug(
            f"Auto-registered forwarded key {k_cfg.id!r} ({k_cfg.fingerprint}) "
            f"via {socket_path} for {self.vm_name} (rule auth={rule.auth})"
        )
        return k_cfg

    def handle(self) -> None:
        if self._abort:
            return

        client = self.request
        client.settimeout(SOCKET_TIMEOUT)
        log.info(f"Connection from {self.vm_name}")

        # Per-connection upstream resolution: a `unix` listener may opt into
        # expanding directory entries and/or preferring the connecting peer's
        # own per-session socket. Off by default, so the static global
        # `agent_sockets` list is used unchanged everywhere else.
        listener = self.server.listener_config
        if listener.scan_agent_socket_dirs or listener.resolve_session_socket:
            session_socket = (
                _peer_env_socket(self.request)
                if listener.resolve_session_socket
                else None
            )
            resolved = _resolve_agent_sockets(
                self.config.agent_sockets,
                scan_dirs=listener.scan_agent_socket_dirs,
                session_socket=session_socket,
            )
            # Remote upstreams are static: never directory-scanned or replaced
            # by the per-session socket -- always appended unchanged.
            self.resolved_agent_sockets = resolved + self.config.remote_ids
            key_sockets = [
                p
                for p in self.allowed_sockets
                if p not in self.config.agent_sockets
                and p not in self.config.remote_ids
            ]
            self.allowed_sockets = key_sockets + resolved + self.config.remote_ids

        real_agents: dict[str, AgentLink] = {}
        for path in self.allowed_sockets:
            # `path` is the upstream id (also used to key `real_agents` and to
            # match `key.socket`). A vsock/tcp upstream goes through one shared,
            # pooled `RemoteConnection`; every unix upstream is dialed per
            # connection -- a plain unix socket directly (its path may be a
            # `%t/...` placeholder, or come from the per-session
            # `SSH_AUTH_PROXY_SOCK`), a unix+mtls one (TLS inside an SSH
            # RemoteForward) through a fresh `RemoteConnection` closed with this
            # connection. A directory/session entry `_resolve_agent_sockets`
            # produced has no `UpstreamConfig` and is dialed as a plain socket.
            upstream = self.config.upstream_by_id.get(path)
            target = path
            try:
                if upstream is not None and upstream.transport != "unix":
                    real_agents[path] = RemoteLink(self.config.shared_remote(upstream))
                    log.debug(f"Connected to upstream {path}")
                    continue
                if upstream is not None:
                    target = upstream.socket or environ.get("SSH_AUTH_PROXY_SOCK")
                    if not target:
                        log.error(
                            f"Could not connect to upstream agent {path}: no "
                            "socket configured and SSH_AUTH_PROXY_SOCK is unset"
                        )
                        continue
                    if upstream.uses_tls:
                        ssl_ctx = create_ssl_context(upstream, server=False)
                        conn = RemoteConnection(
                            target, upstream.port, "unix", ssl_ctx, upstream
                        )
                        conn.ensure_connected()
                        real_agents[path] = RemoteLink(conn, owned=True)
                        log.debug(f"Connected to upstream {path}")
                        continue
                target = _expand_socket_path(target)
                sock = Socket(AF_UNIX, SOCK_STREAM)
                sock.settimeout(UPSTREAM_TIMEOUT)
                sock.connect(target)
                sock.settimeout(SOCKET_TIMEOUT)
                real_agents[path] = SocketLink(sock, self)
                log.debug(f"Connected to upstream agent at {target}")
            except Exception as e:
                log.error(f"Could not connect to upstream agent {path}: {e}")

        try:
            while True:
                msg = self._recv_msg(client)
                if not msg:
                    break

                mtype = msg[0]
                mname = (
                    AgentMsg(mtype).name
                    if mtype in list(AgentMsg)
                    else f"UNKNOWN({mtype})"
                )
                log.debug(f"Received {mname} from {self.vm_name}")

                match mtype:
                    case AgentMsg.REQUEST_IDENTITIES:
                        self._handle_identities(client, msg, real_agents)
                    case AgentMsg.SIGN_REQUEST:
                        self._handle_sign_request(client, msg, real_agents)
                    case AgentMsg.ADD_IDENTITY | AgentMsg.ADD_ID_CONSTRAINED:
                        self._handle_add(client, msg, real_agents)
                    case AgentMsg.REMOVE_IDENTITY | AgentMsg.REMOVE_ALL_IDENTITIES:
                        self._handle_remove(client, msg, real_agents)
                    case AgentMsg.EXTENSION:
                        self._handle_extension(client, msg)
                    case _:
                        self._handle_unknown(client, mtype)
        except Exception:
            log.exception("Error in client handler loop")
        finally:
            for link in real_agents.values():
                link.close()
            client.close()
            log.debug(f"Connection with {self.vm_name} closed")

    def _collect_identities(
        self, real_agents: dict[str, "AgentLink"], request_msg: bytes
    ) -> list[tuple[bytes, bytes]]:
        """Ask every connected upstream for its identities and admit what this
        client may see.

        This is the single discovery path. `_handle_identities` uses it to
        answer the client, and `_handle_sign_request` uses it to learn a key on
        a connection that never sent `REQUEST_IDENTITIES` (a sign-only client),
        so admission never depends on connection-local history.

        Records the advertising upstream in `key_upstream` so a later sign goes
        to the agent that really holds the key, and admits each eligible blob
        through `_maybe_autoregister` (which applies the matching rule or
        `DEFAULT_RULE`; it never admits a blob the rules reject).

        Args:
            real_agents: Connected upstream links, keyed by upstream id.
            request_msg: The raw `SSH_AGENTC_REQUEST_IDENTITIES` message to
                forward unchanged.

        Returns:
            The allowed `(key_blob, comment)` pairs, in upstream order and
            de-duplicated by pair.
        """
        aggregated_identities: list[tuple[bytes, bytes]] = []
        for path, link in real_agents.items():
            resp = link.request(request_msg)
            if not resp or resp[0] != AgentMsg.IDENTITIES_ANSWER:
                continue

            buf = SSHBuffer(resp)
            buf.read_byte()
            count = buf.read_int()
            log.debug(f"Upstream {path} returned {count} identities")

            for _ in range(count):
                key_blob = buf.read_string()
                comment = buf.read_string()
                # Record which upstream really owns this blob. A configured
                # `key` that omits `socket` defaults to the first upstream, but
                # the key may live in another merged agent (e.g. a YubiKey key
                # in gpg-agent next to the keychain agent); signing must follow
                # the agent that advertised it.
                self.key_upstream.setdefault(key_blob, path)
                admitted = key_blob in self.allowed_keys_for_client or self._maybe_autoregister(
                    key_blob, comment, path
                )
                if admitted:
                    if (key_blob, comment) not in aggregated_identities:
                        aggregated_identities.append((key_blob, comment))
                else:
                    log.debug(
                        f"Filtered out unauthorized identity from upstream: {comment.decode(errors='replace')}"
                    )

        return aggregated_identities

    def _handle_identities(
        self, client: socket, raw_msg: bytes, real_agents: dict[str, "AgentLink"]
    ) -> None:
        """Answer `SSH_AGENTC_REQUEST_IDENTITIES` with the admitted keys."""
        aggregated_identities = self._collect_identities(real_agents, raw_msg)

        payload = pack(">BI", AgentMsg.IDENTITIES_ANSWER, len(aggregated_identities))
        for blob, comment in aggregated_identities:
            payload += pack(">I", len(blob)) + blob
            payload += pack(">I", len(comment)) + comment

        log.info(f"Returning {len(aggregated_identities)} identities to {self.vm_name}")
        self._send_msg(client, payload)

    def _handle_sign_request(
        self, client: socket, raw_msg: bytes, real_agents: dict[str, "AgentLink"]
    ) -> None:
        buf = SSHBuffer(raw_msg)
        buf.read_byte()
        key_blob = buf.read_string()
        data_to_sign = buf.read_string()
        purpose = self._determine_purpose(data_to_sign)
        is_auth = purpose == "SSH Server Authentication"
        title = f"SSH Agent proxy: {self.vm_name}"

        if key_blob not in self.allowed_keys_for_client:
            # Admission must not depend on what this connection happened to ask
            # first. A sign-only caller (`ssh-keygen -Y sign`, `ssh-add -T`, a
            # library) never sends REQUEST_IDENTITIES, so wildcard/auto keys
            # were never discovered for it. Learn them now through the same
            # upstream fan-out the identities path uses, then re-evaluate
            # admission below. Exactly one refresh per sign request: a key that
            # stays unknown is refused without retrying. A key the config
            # pre-admits never reaches this branch, and every policy check
            # (deny, ask, data-signing default, session-bind) below runs
            # unchanged on whatever the refresh admits.
            log.debug(
                f"Unknown key for {self.vm_name}; refreshing identities before "
                "deciding the sign request"
            )
            self._collect_identities(
                real_agents, bytes([AgentMsg.REQUEST_IDENTITIES])
            )

        if key_blob not in self.allowed_keys_for_client:
            log_msg = f"Forbidden key request: VM={self.vm_name}, Purpose={purpose}"
            log.warning(log_msg)
            notify(title, log_msg, critical=True)
            self._send_msg(client, bytes([AgentMsg.FAILURE]))
            return

        k_cfg = self.allowed_keys_for_client[key_blob]
        rule = self.key_rule[key_blob]
        # Per-usage policy ("deny" | "ask" | "allow") from the matched rule.
        # data_signing defaults to "deny" so a guest cannot get arbitrary data
        # signed unless a rule enables it.
        policy = rule.auth if is_auth else rule.data_signing

        if policy == "deny":
            log_msg = f"Refused {purpose}: VM={self.vm_name}, key={k_cfg.id}"
            log.warning(log_msg)
            notify(title, log_msg, critical=True)
            self._send_msg(client, bytes([AgentMsg.FAILURE]))
            return

        # Destination validation: only for SSH auth, only when the rule restricts
        # it. Fail closed -- no verified session-bind => refuse.
        if is_auth and rule.allowed_host_keys:
            if not self._destination_allowed(data_to_sign, rule.allowed_host_keys):
                log_msg = (
                    f"Forbidden destination: VM={self.vm_name} attempted auth to a "
                    "non-allowlisted / unverified host"
                )
                log.warning(log_msg)
                notify(title, log_msg, critical=True)
                self._send_msg(client, bytes([AgentMsg.FAILURE]))
                return

        prompt = f"Allow {self.vm_name} to use key '{k_cfg.id}'?\nPurpose: {purpose}\nFingerprint: {k_cfg.fingerprint}"

        # "allow" -> silent; "ask" -> prompt the user (destination already validated).
        dialog_program = self.config.dialog_program or (
            "swiftdialog" if sys_platform == "darwin" else "zenity"
        )
        is_authorized = policy == "allow" or prompt_for_confirmation(
            title, prompt, dialog_program
        )

        if is_authorized:
            resp, answered_by, refusal_reason = self._sign_via_upstream(
                key_blob, k_cfg, raw_msg, real_agents
            )
            if resp is None:
                log.warning(
                    f"Upstream agent closed before responding for key {k_cfg.id}: "
                    f"VM={self.vm_name}, Purpose={purpose}, "
                    f"Last={answered_by}, Reason={refusal_reason}"
                )
                self._send_msg(client, bytes([AgentMsg.FAILURE]))
                return
            if resp[0] == AgentMsg.FAILURE:
                # Policy allowed it, but every upstream declined (e.g. a
                # cancelled touch/PIN prompt on the agent that owns the key).
                log.warning(
                    f"Upstream agent refused signing: VM={self.vm_name}, "
                    f"Key={k_cfg.id}, Purpose={purpose}, Last={answered_by}, "
                    f"Reason={refusal_reason}"
                )
                self._send_msg(client, resp)
                return
            log.info(
                f"Access granted: VM={self.vm_name}, Key={k_cfg.id}, Fingerprint={k_cfg.fingerprint}, Purpose={purpose}, Upstream={answered_by}"
            )
            self._send_msg(client, resp)
            if rule.notify:
                notify(title, f"{self.vm_name} used key '{k_cfg.id}' for {purpose}")
            return
        else:
            log.warning(
                f"Access refused: VM={self.vm_name}, Key={k_cfg.id}, Fingerprint={k_cfg.fingerprint}, Purpose={purpose}"
            )

        self._send_msg(client, bytes([AgentMsg.FAILURE]))

    def _sign_via_upstream(
        self,
        key_blob: bytes,
        k_cfg: "KeyConfig",
        raw_msg: bytes,
        real_agents: dict[str, "AgentLink"],
    ) -> tuple[Optional[bytes], Optional[str]]:
        """Relay a sign request to an upstream that actually holds the key.

        A configured `key` that omits `socket` defaults to the first upstream
        (`key.socket`), but that agent may not hold the key: on a merge socket
        the first agent is often the local keychain/file agent while the key
        lives in another upstream (e.g. a YubiKey key in `gpg-agent`). Identities
        advertised on this connection map each blob to its real owner, so try
        that owner first. An explicitly pinned `key.socket` wins, and every
        other connected upstream is tried too, taking the first answer that is
        not `SSH_AGENT_FAILURE` (the documented relay behaviour). An upstream
        that returns nothing (dead connection) is skipped rather than treated as
        a refusal, and the key's owner is retried once when it went silent.
        Returns `(response, upstream_id, reason)`; the response is None only
        when no upstream answered and the owner's retry also failed. On a
        FAILURE, `upstream_id` is the agent that actually refused (the key's
        owner or its pinned socket) and `reason` says why it failed; `reason` is
        empty on success.
        """
        owner = self.key_upstream.get(key_blob)
        preferred = k_cfg.socket if k_cfg.explicit_socket else (owner or k_cfg.socket)
        candidates = [preferred] + [owner or preferred]
        candidates += [path for path in real_agents if path not in candidates]
        log.debug(
            f"sign routing: key={k_cfg.id} owner={owner!r} "
            f"socket={k_cfg.socket!r} explicit={k_cfg.explicit_socket} "
            f"candidates={candidates!r}"
        )

        last: Optional[bytes] = None
        last_path: Optional[str] = None
        # First refusal, i.e. the pinned socket or the key's real owner. A later
        # FAILURE only means "I don't hold this key", so it must never overwrite
        # the meaningful upstream in the log.
        first_refusal: Optional[tuple[bytes, str]] = None
        owner_silent = False
        seen: set[str] = set()
        for path in candidates:
            if path in seen or path not in real_agents:
                continue
            seen.add(path)
            resp = real_agents[path].request(raw_msg)
            last_path = path
            if not resp:
                # The upstream went silent (dead pooled connection, reconnect
                # failed). That is not a refusal: keep looking.
                if path == owner:
                    owner_silent = True
                continue
            if resp[0] != AgentMsg.FAILURE:
                return resp, path, ""
            last = resp
            if first_refusal is None:
                first_refusal = (resp, path)
        # A FAILURE from an agent that does not own the key says nothing about
        # the key: it is only "I don't have it". When the real owner went silent
        # (a pooled vsock/tcp link torn down by a concurrent request), retry it
        # once instead of relaying the other agent's FAILURE as "agent refused
        # operation" for a key the owner actually holds.
        if owner_silent and owner is not None and owner in real_agents:
            resp = real_agents[owner].request(raw_msg)
            if resp:
                if resp[0] != AgentMsg.FAILURE:
                    return resp, owner, ""
                # The owner answered this time -- that refusal is the cause.
                first_refusal = (resp, owner)
        if first_refusal is not None:
            refused_resp, refused_path = first_refusal
            if refused_path == owner:
                reason = "the upstream that owns the key refused"
            elif refused_path == preferred:
                reason = "the pinned/first upstream refused"
            else:
                reason = f"{refused_path} refused"
            return refused_resp, refused_path, reason
        if last is not None:
            return last, last_path, "every upstream refused"
        return None, last_path, "no upstream answered"

    def _dialog_program(self) -> str:
        return self.config.dialog_program or (
            "swiftdialog" if sys_platform == "darwin" else "zenity"
        )

    def _authorize_mutation(self, policy: str, title: str, prompt: str) -> bool:
        """Whether a rule's `add`/`remove` policy authorizes a key mutation.

        `deny` and `allow` never prompt; `ask` prompts the human. A declined
        dialog returns False. The caller logs and replies FAILURE on False.
        """
        if policy == "deny":
            return False
        if policy == "allow":
            return True
        return prompt_for_confirmation(title, prompt, self._dialog_program())

    def _mutation_target(self, real_agents: dict[str, "AgentLink"]) -> Optional[str]:
        """The upstream agent an add/remove is forwarded to.

        The first upstream (in declaration order: `[[upstream]]` then legacy
        `agent_sockets`) that is connected -- so a local agent listed first
        receives the key -- else the first connected upstream. None when no
        upstream is reachable -> the mutation fails closed. Keys are never
        stored by the proxy itself: the forwarded agent holds the private key in
        memory.
        """
        for path in self.config.upstream_order:
            if path in real_agents:
                return path
        return next(iter(real_agents), None)

    def _forward_mutation(
        self, client: socket, raw_msg: bytes, real_agents: dict[str, "AgentLink"]
    ) -> bool:
        """Forward one add/remove message to the default upstream and relay its
        raw response. Returns True only when the upstream answered SUCCESS."""
        target = self._mutation_target(real_agents)
        if target is None:
            log.warning(
                f"No upstream agent to forward {AgentMsg(raw_msg[0]).name} "
                f"from {self.vm_name}"
            )
            self._send_msg(client, bytes([AgentMsg.FAILURE]))
            return False
        resp = real_agents[target].request(raw_msg)
        if resp is None:
            log.warning(f"Upstream agent {target} closed before responding")
            self._send_msg(client, bytes([AgentMsg.FAILURE]))
            return False
        ok = bool(resp) and resp[0] == AgentMsg.SUCCESS
        if ok:
            log.info(
                f"Forwarded {AgentMsg(raw_msg[0]).name} for {self.vm_name} to {target}"
            )
        self._send_msg(client, resp)
        return ok

    def _handle_add(
        self, client: socket, raw_msg: bytes, real_agents: dict[str, "AgentLink"]
    ) -> None:
        # `SSH_AGENTC_ADD_IDENTITY` / `_CONSTRAINED`: `ssh-add` transmits the
        # private key to the agent. The proxy has no storage -- it enforces the
        # matched rule's `add` policy and forwards to the default upstream,
        # which holds the key in memory for the session.
        key_type, public_blob, comment = _public_blob_from_private(raw_msg)
        named = self.config.keys.get(public_blob) if public_blob else None
        if named is not None:
            key_id = named.id
            fingerprint = named.fingerprint
        else:
            fingerprint = _fingerprint(public_blob) if public_blob else "unknown"
            key_id = comment or fingerprint
        safe_id = "".join(c for c in key_id if c.isprintable())[:64]

        rule = self._match_rule(key_id) or DEFAULT_RULE
        title = f"SSH Agent proxy: {self.vm_name}"
        if not self._authorize_mutation(
            rule.add,
            title,
            f"Allow {self.vm_name} to add key '{safe_id}' to the agent?\n"
            f"Type: {key_type or 'unknown'}\nFingerprint: {fingerprint}",
        ):
            log_msg = (
                f"{'Refused' if rule.add == 'deny' else 'Denied'} ADD of key "
                f"'{key_id}' ({fingerprint}) from VM={self.vm_name}"
            )
            log.warning(log_msg)
            notify(title, log_msg, critical=True)
            self._send_msg(client, bytes([AgentMsg.FAILURE]))
            return

        if self._forward_mutation(client, raw_msg, real_agents) and rule.notify:
            notify(title, f"{self.vm_name} added key '{safe_id}' to the agent")

    def _handle_remove(
        self, client: socket, raw_msg: bytes, real_agents: dict[str, "AgentLink"]
    ) -> None:
        title = f"SSH Agent proxy: {self.vm_name}"
        if raw_msg[0] == AgentMsg.REMOVE_ALL_IDENTITIES:
            # No key to name, so the wildcard-key rule governs: a rule scoped to
            # a specific key never authorizes removing every key.
            rule = self._match_rule("*") or DEFAULT_RULE
            action = "remove ALL keys from the agent"
        else:
            try:
                buf = SSHBuffer(raw_msg)
                buf.read_byte()
                key_blob = buf.read_string()
            except Exception:
                self._send_msg(client, bytes([AgentMsg.FAILURE]))
                return
            named = self.config.keys.get(key_blob)
            key_id = named.id if named else _fingerprint(key_blob)
            rule = self._match_rule(key_id) or DEFAULT_RULE
            safe_id = "".join(c for c in key_id if c.isprintable())[:64]
            action = f"remove key '{safe_id}' from the agent"

        if not self._authorize_mutation(
            rule.remove, title, f"Allow {self.vm_name} to {action}?"
        ):
            log_msg = (
                f"{'Refused' if rule.remove == 'deny' else 'Denied'} REMOVE "
                f"({action}) from VM={self.vm_name}"
            )
            log.warning(log_msg)
            notify(title, log_msg, critical=True)
            self._send_msg(client, bytes([AgentMsg.FAILURE]))
            return

        if self._forward_mutation(client, raw_msg, real_agents) and rule.notify:
            notify(title, f"{self.vm_name} did {action}")

    def _determine_purpose(self, data_to_sign: bytes) -> str:
        try:
            if data_to_sign.startswith(b"SSHSIG"):
                sig_buf = SSHBuffer(data_to_sign[6:])
                namespace = sig_buf.read_string().decode("utf-8", "replace")
                if namespace == "git":
                    return "Git Signing"
                # namespace is guest-controlled -> strip to printable + cap length so
                # it can't inject newlines/markup into the confirmation dialog.
                safe = "".join(c for c in namespace if c.isprintable())[:48]
                return f"Data Sign ({safe})"
            inner_buf = SSHBuffer(data_to_sign)
            inner_buf.read_string()
            if inner_buf.has_data() and inner_buf.read_byte() == 50:
                return "SSH Server Authentication"
        except Exception:
            pass
        return "Unknown Purpose (UNSAFE)"

    def _handle_extension(self, client: socket, raw_msg: bytes) -> None:
        buf = SSHBuffer(raw_msg)
        buf.read_byte()  # message type
        try:
            ext_name = buf.read_string().decode("utf-8", "replace")
        except Exception:
            self._send_msg(client, bytes([AgentMsg.FAILURE]))
            return
        if ext_name == "session-bind@openssh.com":
            self._handle_session_bind(client, buf)
        else:
            # unsupported extension -> FAILURE (clients degrade gracefully)
            self._send_msg(client, bytes([AgentMsg.FAILURE]))

    def _handle_session_bind(self, client: socket, buf: SSHBuffer) -> None:
        # session-bind@openssh.com payload (after the extension name):
        #   string hostkey, string session_id, string signature, bool is_forwarding
        try:
            hostkey = buf.read_string()
            session_id = buf.read_string()
            signature = buf.read_string()
            is_forwarding = buf.read_byte()
        except Exception:
            self._send_msg(client, bytes([AgentMsg.FAILURE]))
            return

        # The signature proves the client really completed a KEX with a server
        # holding this host key -- it cannot be forged without the host private
        # key (or a signature from a trusted CA). Refuse to record an
        # unverifiable bind.
        trust = self._verify_bind_sig(hostkey, session_id, signature)
        if trust is None:
            log.warning(
                f"session-bind: invalid signature from {self.vm_name}; refusing"
            )
            self._send_msg(client, bytes([AgentMsg.FAILURE]))
            return

        self.bound_destinations[session_id] = trust
        log.debug(
            f"session-bind: {self.vm_name} bound a session to a host key "
            f"(forwarding={bool(is_forwarding)})"
        )
        self._send_msg(client, bytes([AgentMsg.SUCCESS]))

    def _verify_bind_sig(
        self, hostkey: bytes, session_id: bytes, signature: bytes
    ) -> Optional[bytes]:
        """Verify a session-bind signature and return the destination's
        "trust blob" -- the identifier matched against allowed_host_keys.

        For a plain host key the trust blob is the host key itself. For a host
        key that is a certificate (ssh-*-cert-v01@openssh.com) the signature is
        verified against the embedded per-host public key while the trust blob
        is the embedded CA public key, so an SSH-CA-trusted wildcard can
        authorize it.
        """
        try:
            key_blob, trust_blob = self._split_hostkey(hostkey)
            if key_blob is None:
                log.warning("session-bind: unsupported host key type")
                return None
            if not self._verify_key_signature(key_blob, signature, session_id):
                return None
            return trust_blob
        except Exception:
            log.debug("session-bind: signature verification failed", exc_info=True)
            return None

    @staticmethod
    def _split_hostkey(
        hostkey: bytes,
    ) -> tuple[Optional[bytes], Optional[bytes]]:
        """Split a host key into the blob used to verify its signature and the
        blob used as the destination trust identifier.

        Returns (key_blob, trust_blob). For plain keys both are the host key
        itself; for a certificate the signature key is the embedded per-host
        public key and the trust blob is the embedded CA public key. Returns
        (None, None) for an unsupported key type.
        """
        try:
            kb = SSHBuffer(hostkey)
            keytype = kb.read_string().decode("utf-8", "replace")

            if keytype.endswith("-cert-v01@openssh.com"):
                # PROTOCOL.certkeys: after the cert type string:
                #   string nonce
                #   string key            <- string alg, string data (per-host pubkey)
                #   uint64 serial, uint32 type, string key_id
                #   string valid_principals, uint64 valid_after, uint64 valid_before
                #   string critical_options, string extensions, string reserved
                #   string signature_key  <- string alg, string data (CA pubkey)
                kb.read_string()  # nonce
                inner_key = kb.read_string()
                if inner_key is None:
                    return None, None
                kb.read_mpint()  # serial
                kb.read_int()  # type
                kb.read_string()  # key id
                kb.read_string()  # valid principals
                kb.read_mpint()  # valid after
                kb.read_mpint()  # valid before
                kb.read_string()  # critical options
                kb.read_string()  # extensions
                kb.read_string()  # reserved
                sig_key = kb.read_string()  # CA public key blob
                return inner_key, sig_key

            # plain host key: signature and trust identity are the whole blob
            return hostkey, hostkey
        except (InvalidSignature, Exception):
            return None, None

    def _verify_key_signature(
        self, pubkey_blob: bytes, signature_blob: bytes, session_id: bytes
    ) -> bool:
        """Verify a signature over session_id using a public key blob that is
        already in 'string alg, string data' form (per-host key of a cert, or
        a plain host key).
        """
        try:
            kb = SSHBuffer(pubkey_blob)
            keytype = kb.read_string().decode("utf-8", "replace")
            sb = SSHBuffer(signature_blob)
            sigtype = sb.read_string().decode("utf-8", "replace")

            if keytype == "ssh-ed25519":
                pub = kb.read_string()  # 32-byte public key
                Ed25519PublicKey.from_public_bytes(pub).verify(
                    sb.read_string(), session_id
                )
                return True

            if keytype == "ssh-rsa":
                e = kb.read_mpint()
                n = kb.read_mpint()
                hash_alg = {
                    "ssh-rsa": hashes.SHA1(),
                    "rsa-sha2-256": hashes.SHA256(),
                    "rsa-sha2-512": hashes.SHA512(),
                }[sigtype]
                rsa.RSAPublicNumbers(e, n).public_key().verify(
                    sb.read_string(), session_id, padding.PKCS1v15(), hash_alg
                )
                return True

            if keytype.startswith("ecdsa-sha2-"):
                curve_name = kb.read_string().decode("utf-8", "replace")
                point = kb.read_string()
                curve, hash_alg = {
                    "nistp256": (ec.SECP256R1(), hashes.SHA256()),
                    "nistp384": (ec.SECP384R1(), hashes.SHA384()),
                    "nistp521": (ec.SECP521R1(), hashes.SHA512()),
                }[curve_name]
                # the ecdsa signature blob wraps mpint r || mpint s
                inner = SSHBuffer(sb.read_string())
                der = encode_dss_signature(inner.read_mpint(), inner.read_mpint())
                ec.EllipticCurvePublicKey.from_encoded_point(curve, point).verify(
                    der, session_id, ec.ECDSA(hash_alg)
                )
                return True

            log.warning(f"session-bind: unsupported host key type {keytype!r}")
            return False
        except (InvalidSignature, Exception):
            log.debug("session-bind: signature verification failed", exc_info=True)
            return False

    def _destination_allowed(
        self, data_to_sign: bytes, allowed_hosts: set[bytes]
    ) -> bool:
        # For SSH auth, the first field of the signed data is the session id.
        try:
            session_id = SSHBuffer(data_to_sign).read_string()
        except Exception:
            return False
        dest = self.bound_destinations.get(session_id)
        if dest is None:
            log.warning(
                f"No verified session-bind for this sign request from {self.vm_name}"
            )
            return False
        return dest in allowed_hosts

    def _handle_unknown(self, client: socket, mtype: int) -> None:
        msg = f"Filtered operation {mtype} from {self.vm_name}"
        log.warning(msg)
        notify("SSH Proxy Warning", msg, critical=True)
        self._send_msg(client, bytes([AgentMsg.FAILURE]))


def _peer_env_socket(sock, var: str = "SSH_AUTH_PROXY_SOCK") -> Optional[str]:
    """Linux only: the per-session forwarded socket of the process that connected
    to the local unix listener, read from its environment.

    The client (`ssh`, `git`, ...) inherits `SSH_AUTH_PROXY_SOCK` from the SSH
    session (the host wrapper's `SetEnv`, accepted by the guest `sshd`), so
    naming exactly that socket avoids unioning every session's forwarded socket.
    The peer pid/uid come from `SO_PEERCRED` (Linux has it; Darwin's
    `getpeereid` has no pid), and the variable is read from
    `/proc/<pid>/environ`.

    Returns the path when it exists, else `None`. Any unavailable piece -- a
    non-Linux platform, a peer that is not the same uid, an unreadable environ,
    or a missing variable/socket -- yields `None`, and the caller falls back to
    scanning configured directories (the macOS path, and the Linux safety net).
    """
    if not sys_platform.startswith("linux") or not hasattr(socket, "SO_PEERCRED"):
        return None
    try:
        pid, uid, _gid = unpack(
            "3i",
            sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, calcsize("3i")),
        )
    except (OSError, ValueError):
        return None
    if pid <= 0 or uid != getuid():
        return None
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return None
    prefix = (var + "=").encode()
    for item in raw.split(b"\0"):
        if item.startswith(prefix):
            value = item[len(prefix) :].decode("utf-8", "replace")
            if value and Path(value).exists():
                return value
            return None
    return None


def _resolve_agent_sockets(
    entries: list[str],
    *,
    scan_dirs: bool = False,
    session_socket: Optional[str] = None,
) -> list[str]:
    """Resolve upstream `agent_sockets` entries to an ordered, de-duplicated
    list of AF_UNIX socket paths, evaluated **per client connection**.

    An entry is one of:

      * a **directory** -- scanned (non-recursive) for socket files *right now*
        when `scan_dirs` is set, so per-session forwarded sockets that
        appear/disappear between sessions are picked up without a restart;
      * an existing socket path -- used as-is;
      * anything absent -- skipped (a not-yet-created directory or agent is not
        an error; it simply contributes no upstream this time).

    `session_socket` is an already-resolved, authoritative per-session socket
    (Linux `_peer_env_socket`). When it is known it is added first and directory
    entries are **not** scanned: the exact session socket replaces the broad
    union of every session's forwarded socket.

    De-duplication is by resolved real path, so the same socket reached through
    both a directory scan and a literal entry is connected only once. Identity
    de-duplication (the same public key offered by two upstreams) is handled in
    the handler, which keys on the public-key blob.
    """
    paths: list[str] = []
    seen: set[str] = set()

    def add(candidate: str) -> None:
        try:
            # De-duplicate on the real, expanded path so the same socket reached
            # through a `%t/...` literal and a directory scan is connected once.
            real = str(Path(_expand_socket_path(candidate)).resolve())
        except OSError:
            real = candidate
        if real in seen:
            return
        seen.add(real)
        # Keep the un-expanded `candidate` as the returned identifier so it
        # still matches `key.socket` and `resolved_agent_sockets` verbatim; the
        # consumer expands it again at connect time.
        paths.append(candidate)

    if session_socket is not None:
        add(session_socket)

    for entry in entries:
        # `%t/...` (XDG_RUNTIME_DIR / DARWIN_USER_TEMP_DIR) is a runtime
        # placeholder: expand it before touching the filesystem, but keep
        # returning the configured entry as the socket identifier.
        p = Path(_expand_socket_path(entry))
        try:
            if p.is_dir():
                if session_socket is not None or not scan_dirs:
                    continue  # exact session socket already added, or scan off
                for child in sorted(p.iterdir()):
                    try:
                        if S_ISSOCK(child.stat().st_mode):
                            add(str(child))
                    except OSError:
                        continue
            elif p.exists():
                add(entry)
            else:
                log.warning(f"agent_sockets: upstream {entry!r} is absent; skipping")
        except OSError as e:
            log.warning(f"agent_sockets: cannot inspect upstream {entry!r}: {e}")
    return paths


class ThreadedVsockServer(ThreadingMixIn, TCPServer):
    address_family = AF_VSOCK
    allow_reuse_address = True

    def get_request(self):
        sock, addr = TCPServer.get_request(self)
        if getattr(self, "ssl_context", None):
            try:
                sock = self.ssl_context.wrap_socket(sock, server_side=True)
            except ssl.SSLError as e:
                log.warning(f"SSL handshake failed from {addr}: {e}")
                sock.close()
                raise
        return sock, addr


class ThreadedTcpServer(ThreadingMixIn, TCPServer):
    allow_reuse_address = True

    def get_request(self):
        sock, addr = TCPServer.get_request(self)
        if getattr(self, "ssl_context", None):
            try:
                sock = self.ssl_context.wrap_socket(sock, server_side=True)
            except ssl.SSLError as e:
                log.warning(f"SSL handshake failed from {addr}: {e}")
                sock.close()
                raise
        return sock, addr


class ThreadedUnixServer(ThreadingMixIn, UnixStreamServer):
    allow_reuse_address = True

    def get_request(self):
        sock, addr = UnixStreamServer.get_request(self)
        # unix + mtls: TLS runs over the SSH channel (plan §2.2), so the same
        # per-connection server-side wrap as ThreadedTcpServer applies here.
        if getattr(self, "ssl_context", None):
            try:
                sock = self.ssl_context.wrap_socket(sock, server_side=True)
            except ssl.SSLError as e:
                log.warning(f"SSL handshake failed from {addr}: {e}")
                sock.close()
                raise
        return sock, addr


class RemoteConnection(AgentIO):
    """A single persistent connection to the host's ssh-agent-proxy, shared
    across every local (guest-side) client connection.

    A TLS/mTLS handshake is expensive (asymmetric crypto + cert validation);
    doing a fresh one per agent request would make every `ssh`/`git`
    invocation pay that cost on top of its own work. One instance is pooled per
    remote upstream (`Config.shared_remote`), connected eagerly on first use so
    the first real request doesn't pay the handshake either, and transparently
    reconnected if the remote side drops it. Only one agent request is ever in
    flight on it at a time -- the SSH agent wire protocol carries no request ID
    to demultiplex concurrent ones -- enforced by `lock`.
    """

    def __init__(
        self, host: "str | int", port: int, transport: str,
        ssl_ctx: Optional[ssl.SSLContext], config: Config
    ) -> None:
        self.host = host
        self.port = port
        self.transport = transport
        self.ssl_ctx = ssl_ctx
        self.config = config
        self.lock = Lock()
        self.sock: Optional[socket.socket] = None

    @property
    def peer(self) -> str:
        if self.transport == "unix":
            return f"unix:{self.host}"
        return f"{self.transport}:{self.host}:{self.port}"

    def _connect(self) -> socket.socket:
        t0 = monotonic()
        connect_timeout = getattr(self.config, "connect_timeout", SOCKET_TIMEOUT)
        if self.transport == "unix":
            family = AF_UNIX
            address = str(self.host)
            server_hostname = None
        else:
            family = AF_VSOCK if self.transport == "vsock" else socket.AF_INET
            address = (self.host, self.port)
            server_hostname = self.host if self.transport == "tcp" else None
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(connect_timeout)
        sock.connect(address)
        t1 = monotonic()
        if self.ssl_ctx:
            sock = self.ssl_ctx.wrap_socket(sock, server_hostname=server_hostname)

            peer_oid = self.config.mtls_peer_required_oid
            if peer_oid and hasattr(sock, "getpeercert"):
                der = sock.getpeercert(binary_form=True)
                if der:
                    verify_cert_der(der, peer_oid, "Server")
        # The long read timeout applies to the request/response exchange.
        sock.settimeout(SOCKET_TIMEOUT)
        t2 = monotonic()

        log.debug(f"client: connect={_ms(t1 - t0)} tls={_ms(t2 - t1)}")
        log.info(f"client: connected to {self.peer} (tls={self.ssl_ctx is not None})")
        return sock

    def ensure_connected(self) -> None:
        """Connect now, so the connection (and its handshake) is already
        warm before the first real agent request arrives."""
        with self.lock:
            if self.sock is None:
                try:
                    self.sock = self._connect()
                except Exception as e:
                    log.warning(
                        f"client: initial connection to {self.peer} failed "
                        f"({e}); will retry on first request"
                    )

    def request(self, msg: bytes) -> Optional[bytes]:
        """Send one framed agent message and return the framed response, or
        None on failure. Reconnects once transparently before giving up."""
        with self.lock:
            for _attempt in range(2):
                if self.sock is None:
                    try:
                        self.sock = self._connect()
                    except Exception as e:
                        log.error(f"client: connection to {self.peer} failed: {e}")
                        return None
                try:
                    t0 = monotonic()
                    self._send_msg(self.sock, msg)
                    resp = self._recv_msg(self.sock)
                    if resp is None:
                        raise ConnectionError("remote closed the connection")
                    log.debug(f"client: roundtrip={_ms(monotonic() - t0)}")
                    return resp
                except Exception as e:
                    log.warning(f"client: request to {self.peer} failed ({e}); reconnecting")
                    try:
                        self.sock.close()
                    except Exception:
                        pass
                    self.sock = None
            return None

    def close(self) -> None:
        """Close the underlying socket (used by per-connection, non-pooled
        `RemoteConnection`s; pooled ones live until process shutdown)."""
        if self.sock is not None:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


def _listener_target(listener: ListenerConfig) -> str:
    """Human-readable bind target for a listener's log line."""
    if listener.transport == "unix":
        return f"unix:{_expand_socket_path(listener.socket or DEFAULT_SOCKET)}"
    if listener.transport == "tcp":
        return f"tcp:{listener.host}:{listener.port}"
    return f"vsock:{HOST_CID}:{listener.port}"


def _bind_listener(listener: ListenerConfig, ssl_ctx) -> TCPServer:
    """Bind one server listener and attach its per-listener server attributes.

    Raises on any bind failure (address in use, unavailable `AF_VSOCK`, a
    non-socket path, ...) so `run_proxy` can close every already-bound listener
    and abort before serving a single request. `app_config` (the shared policy)
    is set by the caller.
    """
    if listener.transport == "unix":
        path = _expand_socket_path(listener.socket or DEFAULT_SOCKET)
        _prepare_unix_socket(
            path, _parse_mode(listener.socket_dir_mode, DEFAULT_SOCKET_DIR_MODE)
        )
        old_umask = umask(0o177)
        try:
            server = ThreadedUnixServer(path, Handler)
        finally:
            umask(old_umask)
        Path(path).chmod(_parse_mode(listener.socket_mode, DEFAULT_SOCKET_MODE))
    elif listener.transport == "tcp":
        server = ThreadedTcpServer((listener.host, listener.port), Handler)
    else:
        server = ThreadedVsockServer((HOST_CID, listener.port), Handler)
    server.listener_config = listener  # type: ignore[attr-defined]
    server.ssl_context = ssl_ctx  # type: ignore[attr-defined]
    server._mtls_config = {  # type: ignore[attr-defined]
        "peer_required_oid": listener.mtls_peer_required_oid
    }
    return server


def _unlink_listener_socket(listener: ListenerConfig) -> None:
    """Best-effort removal of a unix listener's bound socket path on shutdown."""
    if listener.transport != "unix":
        return
    Path(_expand_socket_path(listener.socket or DEFAULT_SOCKET)).unlink(
        missing_ok=True
    )


def run_proxy(config: Config) -> None:
    """Serve every listener in `config.listeners` from one process.

    All listeners are bound (and their mTLS contexts built) before any of them
    starts serving, so a failure on listener *k* closes listeners `0..k-1` and
    aborts the whole server rather than exposing a half-initialised one.
    """
    bound: list[tuple[TCPServer, ListenerConfig]] = []
    try:
        for listener in config.listeners:
            ssl_ctx = create_ssl_context(listener, server=True)
            server = _bind_listener(listener, ssl_ctx)
            server.app_config = config  # type: ignore[attr-defined]
            bound.append((server, listener))
        for server, listener in bound:
            log.info(
                f"SSH Agent Proxy listening on {_listener_target(listener)} "
                f"(tls={server.ssl_context is not None})"
            )
    except BaseException:
        # Fail the WHOLE server before serving a single request.
        for server, listener in bound:
            with suppress(Exception):
                server.server_close()
            with suppress(Exception):
                _unlink_listener_socket(listener)
        raise

    threads = [
        Thread(target=server.serve_forever, daemon=True) for server, _ in bound
    ]
    for thread in threads:
        thread.start()
    # Set only on the intended-shutdown path, so the exit-code decision below
    # can tell "we asked the listeners to stop" from "a listener died on its
    # own".
    shutdown_requested = threading.Event()
    # Snapshot of the listeners found dead *before* cleanup runs. The `finally`
    # block calls `shutdown()`, which blocks until every `serve_forever`
    # returns, so after cleanup every thread is dead -- including on a clean
    # Ctrl-C. Liveness must therefore be sampled here, not after the `finally`.
    dead: list[str] = []
    # An empty listener list would make the `all(...)` wait loop below spin
    # forever: `all([])` is `True`, so there is nothing to serve and no way to
    # notice. Treat it as a fatal misconfiguration instead.
    if not threads:
        log.error("SSH Agent Proxy: no listeners configured; nothing to serve")
        sys.exit(1)
    try:
        # Poll instead of joining, so a listener that dies while the others
        # keep serving is noticed instead of blocking the process forever.
        while all(thread.is_alive() for thread in threads):
            sleep(0.5)
        dead = [
            _listener_target(listener)
            for thread, (_server, listener) in zip(threads, bound)
            if not thread.is_alive()
        ]
    except KeyboardInterrupt:
        shutdown_requested.set()
        dead = []
        log.info("Shutting down...")
    finally:
        for server, listener in bound:
            with suppress(Exception):
                server.shutdown()
            with suppress(Exception):
                server.server_close()
            with suppress(Exception):
                _unlink_listener_socket(listener)
        # Close the pooled outbound connections to remote upstreams.
        for remote in config.remote_connections.values():
            with suppress(Exception):
                if getattr(remote, "sock", None):
                    remote.sock.close()

    # A `serve_forever` thread only returns on `shutdown()` or on a fatal error
    # in its accept loop. A listener found dead before any shutdown was
    # requested died while the process was still "serving": exit non-zero so
    # systemd's `Restart=on-failure` brings the proxy back.
    if not shutdown_requested.is_set() and dead:
        log.error(f"SSH Agent Proxy listener(s) stopped unexpectedly: {', '.join(dead)}")
        sys.exit(1)


def main() -> None:
    parser = ArgumentParser(description="SSH Agent Proxy")
    parser.add_argument(
        "-c", "--config", default=DEFAULT_CONFIG_PATH, help="Path to config file"
    )
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    parser.add_argument(
        "--mode",
        choices=["proxy", "client"],
        default=None,
        help="Deprecated: mode comes from the config; there is no client/server "
        "split (a client is a unix listener + a remote upstream).",
    )
    args = parser.parse_args()

    log_level = DEBUG if args.debug else INFO
    basicConfig(level=log_level, format="%(asctime)s - %(levelname)s - %(message)s")

    config = Config()
    try:
        config.load(args.config, mode=args.mode)
    except Exception as e:
        log.error(f"Configuration error: {e}")
        exit(1)

    run_proxy(config)


if __name__ == "__main__":
    main()
