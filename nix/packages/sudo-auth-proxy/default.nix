# sudo-auth-proxy: a PAM client (guest side) that asks a remote server to
# confirm privilege elevation, plus the server itself (host side).
#
# Flattened from nixcfg's `modules/security/sudo-auth-proxy.nix` (PAM client)
# and `modules/services/user/sudo-auth-proxy.nix` (server). Exposed as a
# standalone package plus a NixOS module (PAM client) and a home-manager module
# (server). Every unit is created with `nix-service` (PLAN.md §3.7).
#
# Standalone exposure:
#   nixosModules."sudo-auth-proxy"       PAM client (legacy name, kept for nixcfg)
#   nixosModules."sudo-auth-proxy-pam"   same PAM client under an explicit name
#   homeManagerModules."sudo-auth-proxy" server (host side)
# Both NixOS outputs are the identical `pamNixosModule`; neither requires the
# tartarus host module or a tartarus guest.
#
#   tartarus.sudo-auth-proxy          PAM client (NixOS / guest)
#   tartarus.sudo-auth-proxy.server   server      (home-manager / host)
{inputs}: let
  # The standalone binary. `-P` keeps Python from scanning the store root for
  # the script's own directory (a multi-second listdir otherwise); see nixcfg's
  # packages/sudo-auth-proxy/default.nix for the original rationale.
  mkPackage = {
    pkgs,
    lib ? pkgs.lib,
  }: let
    pythonEnv = pkgs.python3.withPackages (ps: [ps.cryptography]);
  in
    pkgs.writeShellApplication {
      name = "sudo-auth-proxy";
      runtimeInputs =
        [pythonEnv]
        ++ lib.optionals (!pkgs.stdenv.hostPlatform.isDarwin) [
          # zenity is the Linux dialog; macOS uses swiftDialog (not packaged
          # here) or osascript.
          pkgs.zenity
        ];
      text = ''
        exec ${pythonEnv.interpreter} -P ${./sudo-auth-proxy.py} "$@"
      '';
    };

  # nix-service's factory. It must be built from an *external* platform signal
  # (`system`), never from `pkgs`: the unit schema (systemd vs launchd) is part
  # of the module's option shape, so deriving it from `pkgs` would recurse
  # through `_module.args`. For NixOS the platform is Linux by definition.
  mkServiceFor = {
    lib,
    isDarwin,
    username,
    homeManager,
  }:
    inputs.nix-service.lib.mkService {
      inherit lib isDarwin username homeManager;
    };

  # Reusable `[security]` option set. The client's top-level
  # `tartarus.sudo-auth-proxy.security` and every server listener share this
  # exact shape (doc §7); every knob carries its real default, so a listener
  # entry that omits it is self-contained.
  #
  # mTLS is the ONLY authentication/signature mechanism (doc §7). The removed
  # `ssh` / `x509` requester methods and the `signature` host-signing method
  # took every key reference with them; mTLS carries its own `[mtls]` section.
  mkSecurityOptions = {lib}: let
    inherit (lib) mkOption types;
  in {
    transportEncryption = mkOption {
      type = types.enum ["auto" "none" "mtls"];
      default = "auto";
      description = ''
        Whether the byte stream is encrypted and integrity-protected (doc
        §7.4). `auto` (default) follows the listener's `type`: `tcp` → `mtls`,
        `vsock`/`unix` → `none`. `mtls` is an explicit choice and never a
        runtime fallback.
      '';
    };
    clientAuth = mkOption {
      type = types.enum ["transport" "none"];
      default = "transport";
      description = ''
        How the server authenticates the requester (doc §7.3). `transport`
        means the identity comes from the mTLS handshake; `none` disables
        requester authentication entirely: it is an explicit, warned choice
        and is rejected under `transportEncryption = "mtls"`. Use it only on a
        transport that is private by construction (vsock, SSH tunnel, local
        Unix socket). Setting it to `none` is required — with
        `transport_encryption = "none"` the Python refuses to run without an
        explicit `none` on both auth knobs rather than silently disabling
        authentication.
      '';
    };
    serverAuth = mkOption {
      type = types.enum ["transport" "none"];
      default = "transport";
      description = ''
        How the client authenticates the server's messages (doc §7.2).
        `transport` requires `transportEncryption = "mtls"` (and is then
        forced); `none` means nothing authenticates the response and is only
        accepted alongside `clientAuth = "none"`.
      '';
    };
    responseTtl = mkOption {
      type = types.int;
      default = 30;
      description = "Seconds a response remains valid (doc §6.6).";
    };
    clockSkew = mkOption {
      type = types.int;
      default = 5;
      description = "Clock-skew allowance, in seconds, when checking response freshness.";
    };
  };

  # Reusable `[mtls]` option set for one listener. `requiredOid`/`peerOid`
  # carry the sudo-specific EKU OIDs; every field carries its real default so a
  # listener is self-contained.
  mkMtlsOptions = {
    lib,
    requiredOid,
    peerOid,
  }: let
    inherit (lib) mkOption types;
  in {
    enable = mkOption {
      type = types.bool;
      default = false;
      description = "Enable mutual TLS for this listener. Equivalent to `security.transportEncryption = \"mtls\"`.";
    };
    caFile = mkOption {
      type = types.str;
      default = "./ca.crt";
      description = "Path to the CA certificate. Relative to the config file directory.";
    };
    certFile = mkOption {
      type = types.str;
      default = "./server.crt";
      description = "Path to the server certificate. Relative to the config file directory.";
    };
    keyFile = mkOption {
      type = types.str;
      default = "./server.key";
      description = "Path to the server private key. Relative to the config file directory.";
    };
    requiredOid = mkOption {
      type = types.str;
      default = requiredOid;
      description = "EKU OID the local server certificate must contain.";
    };
    peerOid = mkOption {
      type = types.str;
      default = peerOid;
      description = "EKU OID the peer (client) certificate must contain.";
    };
  };

  # Reusable `pubkey` option set: the no-CA mode. Each side presents a
  # *self-signed* leaf certificate and whitelists the peer's self-signed
  # certificate(s); the peer certs are concatenated into the emitted
  # `[mtls] ca_file` trust bundle, so no CA (and no CA private key) exists.
  #
  # Mutually exclusive with `mtls`; setting it forces the effective transport
  # to mTLS. The internal TOML still uses `[mtls]`/`ca_file` names (the Python
  # config is unchanged), but `ca_file` points at peer certificates, not a CA.
  # A self-signed cert only works as a trust anchor when it carries the
  # standard `serverAuth`/`clientAuth` EKU in addition to the service OID.
  mkPubkeyOptions = {lib}: let
    inherit (lib) mkOption types;
  in {
    certFile = mkOption {
      type = types.path;
      description = "This side's self-signed certificate (public; usually a Nix store path).";
    };
    keyFile = mkOption {
      type = types.path;
      description = "This side's private key (local or /etc; never in the Nix store).";
    };
    trustedPeerCerts = mkOption {
      type = types.nonEmptyListOf types.path;
      description = ''
        One or more peer self-signed certificates to whitelist. They are
        concatenated (in order) into the `ca_file` trust bundle.
      '';
    };
    requiredOid = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "EKU OID the local certificate must contain. Defaults to the role's OID.";
    };
    peerOid = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "EKU OID the peer certificate must contain. Defaults to the role's OID.";
    };
  };

  # The document-level approval rules (`[[rule]]`) and `[labels]` display map —
  # server-only, emitted once per server document and **never per listener**. A
  # rule scopes itself to a listener with `match.listeners`. This is the same
  # engine as `ssh-agent-proxy`: the mTLS transport authenticates the requester
  # and the ordered rule list decides allow/ask/deny.
  #
  # **First match wins; there is no merging between rules.** A permissive rule
  # written above a restrictive one takes precedence, so rule order is a policy
  # decision, not a formatting detail.
  mkRuleType = lib:
    lib.types.listOf (lib.types.submodule {
      options = {
        match = lib.mkOption {
          type = lib.types.submodule {
            options = {
              machine = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [];
                description = ''
                  Requester patterns (fnmatch): the resolved friendly name, the
                  `labels` entry and the verified credential fingerprint. Empty
                  matches any requester.
                '';
              };
              listeners = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [];
                description = ''
                  Accepting listener name patterns (fnmatch). Empty matches every
                  listener; an unnamed listener matches only an empty selector or
                  one made exclusively of `*` patterns.
                '';
              };
              targetUser = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [];
                description = "Target (PAM) user patterns (fnmatch).";
              };
              invokingUser = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [];
                description = "Invoking user patterns (fnmatch).";
              };
              service = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [];
                description = "PAM service patterns (fnmatch: sudo/su/login).";
              };
            };
          };
          default = {};
        };
        policy = lib.mkOption {
          type = lib.types.enum ["allow" "ask" "deny"];
          default = "ask";
          description = ''
            Decision for a matching request: `allow`/`deny` answer immediately
            without a dialog, `ask` shows the confirmation prompt. Rules are
            evaluated in order and the first match wins; no match means `ask`.
          '';
        };
      };
    });

  # `[labels]`: fingerprint -> display label. Display/log only; it is never an
  # authorization input and is never accepted from a peer.
  mkLabelType = lib: lib.types.attrsOf lib.types.str;

  # The client-side `[acl]`: which **server** the client trusts to answer. A
  # fake or wrong-service server is refused even if CA-signed. Crypto material
  # only (never request metadata).
  mkClientAclOptions = {lib}: let
    inherit (lib) mkOption types;
  in {
    trustedFingerprints = mkOption {
      type = types.listOf types.str;
      default = [];
      description = ''
        Server leaf SubjectPublicKeyInfo fingerprints (`SHA256:...`) the client
        will accept. A match is authoritative on its own.
      '';
    };
    trustedNames = mkOption {
      type = types.listOf types.str;
      default = [];
      description = ''
        `fnmatch` patterns matched against the server certificate's CN/DNS SAN.
        A match is authoritative on its own. At least one of
        `trustedFingerprints`/`trustedNames` is required when `[acl]` is set.
      '';
    };
  };

  # One per-listener option set. Every entry is **self-contained**: each field
  # carries its real default, so an entry that omits it is complete on its own
  # and there is no shared `[listener_defaults]` block. `type` is required and
  # `name` is the optional label `rule.*.match.listeners` selects on.
  mkListenerOptions = {
    lib,
    requiredOid,
    peerOid,
  }: let
    inherit (lib) mkOption types;
  in {
    type = mkOption {
      type = types.enum ["vsock" "tcp" "unix"];
      description = "Transport this listener binds (required for every entry).";
    };
    name = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = ''
        Optional name for this listener, unique across the server.
        `rule.*.match.listeners` selects listeners by this name; an unnamed
        listener matches only an empty selector or one made exclusively of
        `*` patterns.
      '';
    };
    # Address / bind target. Each is meaningful only for its own `type`, but
    # all are accepted on every listener (the old flat options had the same
    # shape), so one entry can be retargeted without knowing the `type`.
    port = mkOption {
      type = types.port;
      default = 65001;
      description = "Port the listener binds. Used with tcp/vsock.";
    };
    cid = mkOption {
      type = types.int;
      default = 2;
      description = "VSOCK context ID to bind to (2 = host). Only used with vsock.";
    };
    host = mkOption {
      type = types.str;
      default = "127.0.0.1";
      description = "TCP address to bind to. Only used with tcp.";
    };
    socket = mkOption {
      type = types.str;
      default = "%t/sudo-auth-proxy/server.sock";
      description = ''
        Unix socket the listener binds. Guest identity comes from the request
        credentials, never the socket path.
      '';
    };
    socketDirMode = mkOption {
      type = types.str;
      default = "0700";
      description = "Mode of the unix socket's parent directory.";
    };
    socketMode = mkOption {
      type = types.str;
      default = "0600";
      description = "Mode of the unix server socket.";
    };
    # Timeouts and pre-auth resource bounds.
    connectTimeout = mkOption {
      type = types.float;
      default = 0.2;
      description = "Seconds to wait for the transport connect before failing fast.";
    };
    decisionTimeout = mkOption {
      type = types.int;
      default = 120;
      description = "Seconds to wait for the human decision (0 = wait indefinitely).";
    };
    recvTimeout = mkOption {
      type = types.float;
      default = 0.5;
      description = "Seconds to wait for the first response bytes.";
    };
    maxConnections = mkOption {
      type = types.ints.positive;
      default = 64;
      description = ''
        Maximum number of handler threads the listener runs at once (audit
        A3). An over-cap connection is refused before a handler thread is
        spawned; the cap also bounds stalled TLS handshakes. Emitted as
        `max_connections`; the default matches the Python
        `DEFAULT_MAX_CONNECTIONS`.
      '';
    };
    serverReadTimeout = mkOption {
      type = types.float;
      default = 10.0;
      description = ''
        Seconds an accepted connection may stall before authentication --
        the TLS handshake and the pre-auth request read -- before it is
        dropped (audit A3/N2). Emitted as `server_read_timeout`; the default
        matches the Python `DEFAULT_SERVER_READ_TIMEOUT`.
      '';
    };
    # Per-listener identity resolution (`unix` cannot do tartarus/mofos).
    resolution = mkOption {
      type = types.nullOr (types.enum ["none" "certificate" "tartarus" "mofos"]);
      default = null;
      description = ''
        How to resolve a connecting client's name shown in the elevation
        dialog and offered to the `match.machine` selector:
        `none` (no resolution), `certificate` (verified peer cert CN/SAN),
        `tartarus` (local VM id/name bookkeeping via the state directory), or
        `mofos` (`mofos ls --json`, matching the peer's VSOCK CID or
        `ipv4_address` to a VM name). `null` (the default) leaves the choice
        to the Python's per-listener fallback.
      '';
    };
    # Per-listener transport security (there is no per-listener ACL: the
    # document-level `server.rule` list scopes itself with `match.listeners`).
    security = mkSecurityOptions {inherit lib;};
    mtls = mkMtlsOptions {inherit lib requiredOid peerOid;};
    pubkey = mkOption {
      type = types.nullOr (types.submodule {options = mkPubkeyOptions {inherit lib;};});
      default = null;
      description = ''
        No-CA trust mode: a self-signed local certificate whose peer is
        whitelisted by certificate. Mutually exclusive with `mtls`; setting it
        forces the effective transport to mTLS. See `mkPubkeyOptions`.
      '';
    };
  };

  # Reusable `server` option set. Every `listeners` entry is self-contained;
  # the genuinely non-transport options stay flat. The old flat
  # transport/host/port/... options are removed outright: a partially-migrated
  # config fails evaluation loudly rather than binding the wrong transport.
  mkServerOptions = {
    lib,
    pkgs,
  }: let
    inherit (lib) mkEnableOption mkOption types;
    requiredOid = "1.3.6.1.4.1.99999.1.1"; # sudo server cert EKU
    peerOid = "1.3.6.1.4.1.99999.1.2"; # sudo client cert EKU
  in {
    enable = mkEnableOption "the sudo-auth-proxy server (host side)";

    configPath = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Path to the server configuration file. Defaults to `~/.config/sudo-auth-proxy/config.toml` (`~/.config/sudo-auth-proxy/<name>.toml` for `extraServer`).";
    };

    dialogProgram = mkOption {
      type = types.enum ["swiftdialog" "osascript" "zenity"];
      default =
        if pkgs.stdenv.hostPlatform.isDarwin
        then "swiftdialog"
        else "zenity";
      description = "Program used to show the privilege-elevation confirmation prompt.";
    };

    debug = mkOption {
      type = types.bool;
      default = false;
      description = "Log connection/handshake/request timing to stderr for latency debugging.";
    };

    extraSettings = mkOption {
      type = types.attrs;
      default = {};
      description = "Extra top-level keys merged into the generated TOML configuration.";
    };

    # Document-level, never per listener. The ordered approval rules (first
    # match wins) and the fingerprint -> display-label map.
    rule = mkOption {
      type = mkRuleType lib;
      default = [];
      description = ''
        Ordered approval rules (`[[rule]]`), evaluated against every listener;
        the first matching rule wins and no rule matching means `ask`. A rule
        scopes itself to a listener with `match.listeners` (there is no
        per-listener ACL).
      '';
    };

    labels = mkOption {
      type = mkLabelType lib;
      default = {};
      description = "Fingerprint (`SHA256:...`) -> display-label map. Display/log only, never an authorization input.";
    };

    listeners = mkOption {
      type = types.listOf (types.submodule {
        options = mkListenerOptions {
          inherit lib requiredOid peerOid;
        };
      });
      default = [];
      description = ''
        One entry per transport this server binds, all in the single server
        process. Every entry is self-contained (its fields carry real defaults),
        so there is no shared `[listener_defaults]` block. Multiple entries of
        the same `type` are allowed (e.g. two `unix` listeners with different
        transport security). Empty means the server binds nothing and, when
        enabled, the module rejects the configuration.
      '';
    };
  };

  # Recursively drop `null` attributes (the spec's `pruneNulls`). Needed because
  # `pkgs.formats.toml` (json2toml) refuses `null`, and a listener's `name` /
  # `resolution` are optional (`nullOr`).
  mkPruneNulls = lib: let
    prune = v:
      if builtins.isAttrs v
      then lib.mapAttrs (_: prune) (lib.filterAttrs (_: x: x != null) v)
      else if builtins.isList v
      then map prune v
      else v;
  in
    prune;

  # Resolve the effective (transport_encryption, client_auth, server_auth)
  # triple for one listener entry from the entry alone. This mirrors the Python
  # exactly: `mtls.enable` forces mTLS; `auto` follows the type (tcp → mtls else
  # none); and mTLS forces both auths to "transport".
  resolveListener = entry: let
    requested = entry.security.transportEncryption;
    effectiveTransportEncryption =
      if entry.mtls.enable || entry.pubkey != null
      then "mtls"
      else if requested != "auto"
      then requested
      else if entry.type == "tcp"
      then "mtls"
      else "none";
    forceTransportAuth = effectiveTransportEncryption == "mtls";
    effectiveClientAuth =
      if forceTransportAuth
      then "transport"
      else entry.security.clientAuth;
    effectiveServerAuth =
      if forceTransportAuth
      then "transport"
      else entry.security.serverAuth;
  in {
    inherit
      effectiveTransportEncryption
      effectiveClientAuth
      effectiveServerAuth
      ;
  };

  # Render the whole server TOML document for one server instance:
  # `mode`/`dialog_program`/`debug`, then one fully-rendered `[[listeners]]`
  # entry per listener. `pkgs.formats.toml` is fed the already-pruned attrset
  # (json2toml is fatal on `null`).
  renderServerToml = {
    lib,
    pkgs,
    server,
  }: let
    prune = mkPruneNulls lib;

    # One self-contained `[[listeners]]` entry: its own type/name, bind target,
    # timeouts, resolved `[security]` and, when it resolves to mTLS, its own
    # `[mtls]` block. `enable` is always true in an emitted mTLS block.
    renderListener = entry: let
      resolved = resolveListener entry;

      security = prune {
        transport_encryption = resolved.effectiveTransportEncryption;
        client_auth = resolved.effectiveClientAuth;
        server_auth = resolved.effectiveServerAuth;
        response_ttl = entry.security.responseTtl;
        clock_skew = entry.security.clockSkew;
      };

      mtls =
        if resolved.effectiveTransportEncryption != "mtls"
        then null
        else if entry.pubkey != null
        then {
          enable = true;
          # `ca_file` is the concatenation of the peer's self-signed certs:
          # the trust anchor is the peer certificate itself, not a CA.
          ca_file = pkgs.concatText "trusted-peer-certs.pem" entry.pubkey.trustedPeerCerts;
          cert_file = entry.pubkey.certFile;
          key_file = entry.pubkey.keyFile;
          required_oid =
            if entry.pubkey.requiredOid != null
            then entry.pubkey.requiredOid
            else entry.mtls.requiredOid;
          peer_required_oid =
            if entry.pubkey.peerOid != null
            then entry.pubkey.peerOid
            else entry.mtls.peerOid;
        }
        else {
          enable = true;
          ca_file = entry.mtls.caFile;
          cert_file = entry.mtls.certFile;
          key_file = entry.mtls.keyFile;
          required_oid = entry.mtls.requiredOid;
          peer_required_oid = entry.mtls.peerOid;
        };

      scalars = {
        port = entry.port;
        cid = entry.cid;
        host = entry.host;
        socket = entry.socket;
        socket_dir_mode = entry.socketDirMode;
        socket_mode = entry.socketMode;
        connect_timeout = entry.connectTimeout;
        decision_timeout = entry.decisionTimeout;
        recv_timeout = entry.recvTimeout;
        max_connections = entry.maxConnections;
        server_read_timeout = entry.serverReadTimeout;
        resolution = entry.resolution;
      };
    in
      prune (
        {type = entry.type;}
        // lib.optionalAttrs (entry.name != null) {name = entry.name;}
        // scalars
        // {security = security;}
        // lib.optionalAttrs (mtls != null) {mtls = mtls;}
      );

    # One `[[rule]]` entry: `match` (pruned to the selectors that are set) plus
    # the policy. Emitted document-level, never per listener.
    renderRule = r:
      prune {
        match = prune {
          machine = r.match.machine;
          listeners = r.match.listeners;
          target_user = r.match.targetUser;
          invoking_user = r.match.invokingUser;
          service = r.match.service;
        };
        policy = r.policy;
      };

    document =
      {
        mode = "server";
        dialog_program = server.dialogProgram;
      }
      // lib.optionalAttrs server.debug {debug = true;}
      // lib.optionalAttrs (server.rule != []) {rule = map renderRule server.rule;}
      // lib.optionalAttrs (server.labels != {}) {labels = server.labels;}
      // {listeners = map renderListener server.listeners;}
      // server.extraSettings;
  in
    prune document;

  # Per-listener assertions for one server instance (doc §2.4). Every entry must
  # satisfy `transport_encryption = "none" ⇒ client_auth = server_auth = "none"`,
  # resolving the auths from the entry itself so one that only sets
  # `transportEncryption = "none"` fails loudly instead of silently
  # disabling authentication. An enabled server with no listeners is rejected.
  mkServerAssertions = {
    lib,
    server,
  }: let
    namedListeners = lib.filter (n: n != null) (map (e: e.name) server.listeners);
    duplicateNames = lib.unique (
      lib.filter (n: lib.count (m: m == n) namedListeners > 1) namedListeners
    );
  in
    lib.concatMap (entry: let
      resolved = resolveListener entry;
    in [
      {
        assertion =
          resolved.effectiveTransportEncryption
          != "none"
          || (resolved.effectiveClientAuth == "none" && resolved.effectiveServerAuth == "none");
        message = ''
          tartarus.sudo-auth-proxy.server.listeners: transport_encryption = "none"
          requires client_auth = server_auth = "none" (entry type = ${entry.type}).
        '';
      }
      {
        assertion = !(entry.pubkey != null && entry.mtls.enable);
        message = "tartarus.sudo-auth-proxy.server.listeners: pubkey and mtls are mutually exclusive (entry type = ${entry.type}).";
      }
    ])
    server.listeners
    ++ lib.optional (server.enable && server.listeners == []) {
      assertion = false;
      message = "tartarus.sudo-auth-proxy.server.enable = true requires at least one entry in server.listeners.";
    }
    ++ lib.optional (duplicateNames != []) {
      assertion = false;
      message = "tartarus.sudo-auth-proxy.server.listeners: duplicate listener name(s): ${lib.concatStringsSep ", " duplicateNames}.";
    };

  optionsModule = {
    config,
    lib,
    pkgs,
    ...
  }: let
    inherit
      (lib)
      mkEnableOption
      mkOption
      types
      ;
    tomlFormat = pkgs.formats.toml {};
  in {
    options.tartarus.sudo-auth-proxy = {
      enable = mkEnableOption "the sudo-auth-proxy PAM client (guest side)";

      restart = mkOption {
        type = types.str;
        default = "on-failure";
        description = ''
          systemd `Restart=` policy for the server units. `"on-failure"` restarts
          on non-zero exit, on death by an unrequested signal, and on timeout,
          but not on a clean exit 0 and not after a stop requested by systemd.
          Ignored on macOS (launchd).
        '';
      };

      restartSec = mkOption {
        type = types.int;
        default = 60;
        description = ''
          systemd `RestartSec=` delay in seconds between restart attempts.
          Ignored on macOS (launchd).
        '';
      };

      transport = mkOption {
        type = types.enum ["vsock" "tcp" "unix"];
        default = "tcp";
        description = "Transport to connect to the authentication proxy server.";
      };

      host = mkOption {
        type = types.str;
        default = "127.0.0.1";
        description = "TCP host to connect to. Only used when transport is tcp.";
      };

      port = mkOption {
        type = types.port;
        default = 65001;
        description = "Port to connect to.";
      };

      cid = mkOption {
        type = types.int;
        default = 2;
        description = "VSOCK CID to connect to. Only used when transport is vsock.";
      };

      socket = mkOption {
        type = types.str;
        default = "%t/sudo-auth-proxy/server.sock";
        description = ''
          Unix socket the *server* binds. The client ignores this key: in
          `unix` transport it connects only to `$SUDO_AUTH_PROXY_SOCK` (the
          SSH RemoteForward selector) and fails closed when that is unset.
        '';
      };

      socketDirMode = mkOption {
        type = types.str;
        default = "0700";
        description = "Mode of the unix socket's parent directory.";
      };

      socketMode = mkOption {
        type = types.str;
        default = "0600";
        description = "Mode of the unix server socket.";
      };

      connectTimeout = mkOption {
        type = types.float;
        default = 0.2;
        description = "Seconds to wait for the transport connect before failing fast.";
      };

      decisionTimeout = mkOption {
        type = types.int;
        default = 120;
        description = "Seconds to wait for the human decision (0 = wait indefinitely).";
      };

      recvTimeout = mkOption {
        type = types.float;
        default = 0.5;
        description = "Seconds to wait for the first response bytes.";
      };

      configPath = mkOption {
        type = types.str;
        default = "/etc/sudo-auth-proxy/config.toml";
        description = "Path to the client configuration file passed to the binary.";
      };

      configDirMode = mkOption {
        type = types.str;
        default = "0750";
        description = ''
          Mode of the `/etc/sudo-auth-proxy` client config directory (doc §9.2).
          `0750` with `configDirGroup` set to the guest login group lets the PAM
          helper (which runs as the invoking user) traverse the directory and
          read the config, while keeping filenames and key material off the
          world. The historical value was `0755`.
        '';
      };

      configDirGroup = mkOption {
        type = types.str;
        default = "root";
        description = ''
          Group owning the `/etc/sudo-auth-proxy` client config directory (doc
          §9.2). Standalone configs default to `root`; the guest module sets the
          guest login user's group so the PAM helper can read the config.
        '';
      };

      mtls = {
        enable = mkEnableOption "mutual TLS authentication";
        caFile = mkOption {
          type = types.str;
          default = "./ca.crt";
          description = "Path to the CA certificate. Relative to the config file directory.";
        };
        certFile = mkOption {
          type = types.str;
          default = "./client.crt";
          description = "Path to the client certificate. Relative to the config file directory.";
        };
        keyFile = mkOption {
          type = types.str;
          default = "./client.key";
          description = "Path to the client private key. Relative to the config file directory.";
        };
        requiredOid = mkOption {
          type = types.str;
          default = "1.3.6.1.4.1.99999.1.2";
          description = "EKU OID the local client certificate must contain.";
        };
        peerOid = mkOption {
          type = types.str;
          default = "1.3.6.1.4.1.99999.1.1";
          description = "EKU OID the peer (server) certificate must contain.";
        };
      };

      # No-CA trust mode for the client (see the server listener `pubkey`). The
      # client presents its self-signed cert and whitelists the server's
      # self-signed cert(s). Mutually exclusive with `mtls`; forces mTLS.
      pubkey = mkOption {
        type = types.nullOr (types.submodule {options = mkPubkeyOptions {inherit lib;};});
        default = null;
        description = ''
          No-CA trust mode: a self-signed client certificate whose server is
          whitelisted by certificate. Mutually exclusive with `mtls`; setting
          it forces the effective transport to mTLS. See `mkPubkeyOptions`.
        '';
      };

      # Client-side `[acl]`: which server the client trusts to answer. Optional;
      # without it the client still verifies the server chain + EKU, but any
      # CA-signed server is accepted.
      acl = mkClientAclOptions {inherit lib;};

      # Shared `[security]` group (doc §7.2–§7.5). The three knobs are resolved
      # per transport: `transport = tcp` defaults to mTLS, `vsock`/`unix`
      # default to none; setting `mtls.enable = true` is equivalent to
      # `transportEncryption = "mtls"`. Under mTLS both auth methods are forced
      # to "transport" and nothing is layered on top. The key/keyring paths are
      # the Phase 3 plumbing (doc §7.7–§7.8); unreferenced options are simply
      # not emitted into the generated TOML. The option set is defined once in
      # `mkSecurityOptions`, also instantiated as `extraServer.security`.
      security = mkSecurityOptions {inherit lib;};

      settings = mkOption {
        type = types.submodule {freeformType = tomlFormat.type;};
        default = {};
        description = "Extra settings merged into the generated TOML configuration.";
      };

      debug = mkOption {
        type = types.bool;
        default = false;
        description = "Log connection/handshake/request timing to stderr for latency debugging.";
      };

      # Terminal diagnostics from the PAM helper. Off by default: the helper
      # then behaves exactly as before, and `pam_exec.so` prints its generic
      # `failed: exit code N` line on every non-zero exit. Enabling this adds
      # the `quiet` and `stdout` options to `pam_exec.so` and makes the helper
      # print its own reason instead (`stdout` routes both stdout and stderr
      # through `pam_info`). The generic `pam_exec` line cannot be suppressed
      # per case, so it is replaced wholesale whenever this is enabled.
      pamDiagnostics = {
        enable = mkEnableOption "helper-printed PAM diagnostics (`pam_exec.so quiet stdout`)";
        warnUnproxiedSsh = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Warn on the terminal when an SSH session is detected but
            `SUDO_AUTH_PROXY_SOCK` is absent. Requires
            `pamDiagnostics.enable = true`.
          '';
        };
      };

      server = mkServerOptions {inherit lib pkgs;};

      # A second, independent server instance. It has its own `listeners` and
      # config file, and runs as a unit named
      # `sudo-auth-proxy-<name>`; the `server` above stays the default instance.
      # This lets one host run, for example, the tartarus guest callback server
      # alongside an SSH-forwarded `unix` server for a remote host.
      #
      # Modelled as a plain nested option set (like `server`) rather than an
      # `attrsOf (submodule)`: reading an `attrsOf submodule` value inside the
      # same module graph forces the root config and recurses, whereas a nested
      # option set resolves like `server.enable` does.
      extraServer =
        mkServerOptions {inherit lib pkgs;}
        // {
          name = mkOption {
            type = types.str;
            default = "extra";
            description = ''
              Instance name. Used for the service unit
              (`sudo-auth-proxy-<name>`), the runtime directory and the default
              config path (`~/.config/sudo-auth-proxy/<name>.toml`).
            '';
          };
        };
    };
  };

  # The guest-side PAM client: installs the client config and wires
  # `pam_exec.so` into the `sudo`/`login`/`su` stacks. It is self-contained
  # (only its own `tartarus.sudo-auth-proxy.*` options, `pkgs`, `lib` and the
  # nix-service library) and needs neither the tartarus host module nor a
  # guest VM. There is no reuse proxy any more (redesign Phase 1, review log
  # S2); the client opens a fresh connection per invocation.
  #
  # Exposed both as the legacy `nixosModules."sudo-auth-proxy"` (what nixcfg
  # imports) and under the explicit `nixosModules."sudo-auth-proxy-pam"` so a
  # third-party config can depend on just the PAM side by name.
  pamNixosModule = {
    config,
    lib,
    pkgs,
    username ? "tartarus",
    ...
  }: let
    inherit
      (lib)
      filterAttrs
      genAttrs
      mkIf
      optionalAttrs
      recursiveUpdate
      ;
    cfg = config.tartarus.sudo-auth-proxy;
    package = mkPackage {inherit pkgs;};
    tomlFormat = pkgs.formats.toml {};

    # Resolve the three knobs for this transport. `mtls.enable` is the legacy
    # spelling of `transport_encryption = "mtls"`; `auto` follows the transport
    # (tcp → mtls, vsock/unix → none). Under mTLS both auths are forced to
    # "transport" so the Python layer's no-downgrade rules are satisfied
    # without a build-time contradiction.
    effectiveTransportEncryption =
      if cfg.mtls.enable || cfg.pubkey != null
      then "mtls"
      else if cfg.security.transportEncryption != "auto"
      then cfg.security.transportEncryption
      else if cfg.transport == "tcp"
      then "mtls"
      else "none";
    forceTransportAuth = effectiveTransportEncryption == "mtls";
    effectiveClientAuth =
      if forceTransportAuth
      then "transport"
      else cfg.security.clientAuth;
    effectiveServerAuth =
      if forceTransportAuth
      then "transport"
      else cfg.security.serverAuth;

    # No key/keyring paths are emitted under `[security]` any more: mTLS reads
    # its own `[mtls]` section, and the removed ssh/x509/signature methods took
    # every `ssh_signing_key` / `trusted_server_keys` / `client_cert` /
    # `server_signing_key` / `ca_file` / `client_required_oid` key with them.
    securitySettings = {
      transport_encryption = effectiveTransportEncryption;
      server_auth = effectiveServerAuth;
      client_auth = effectiveClientAuth;
      response_ttl = cfg.security.responseTtl;
      clock_skew = cfg.security.clockSkew;
    };

    connectionSettings =
      {
        transport = cfg.transport;
        port = cfg.port;
      }
      // optionalAttrs (cfg.transport == "vsock") {cid = cfg.cid;}
      // optionalAttrs (cfg.transport == "tcp") {host = cfg.host;}
      // optionalAttrs (effectiveTransportEncryption == "mtls") {
        mtls =
          if cfg.pubkey != null
          then {
            enable = true;
            # Peer certificate(s), not a CA: the self-signed server cert is the
            # trust anchor.
            ca_file = pkgs.concatText "trusted-peer-certs.pem" cfg.pubkey.trustedPeerCerts;
            cert_file = cfg.pubkey.certFile;
            key_file = cfg.pubkey.keyFile;
            required_oid =
              if cfg.pubkey.requiredOid != null
              then cfg.pubkey.requiredOid
              else cfg.mtls.requiredOid;
            peer_required_oid =
              if cfg.pubkey.peerOid != null
              then cfg.pubkey.peerOid
              else cfg.mtls.peerOid;
          }
          else {
            enable = true;
            ca_file = cfg.mtls.caFile;
            cert_file = cfg.mtls.certFile;
            key_file = cfg.mtls.keyFile;
            required_oid = cfg.mtls.requiredOid;
            peer_required_oid = cfg.mtls.peerOid;
          };
      };

    settings =
      recursiveUpdate
      ({
          mode = "client";
          socket = cfg.socket;
          socket_dir_mode = cfg.socketDirMode;
          socket_mode = cfg.socketMode;
          connect_timeout = cfg.connectTimeout;
          decision_timeout = cfg.decisionTimeout;
          recv_timeout = cfg.recvTimeout;
          security = securitySettings;
          debug =
            if cfg.debug
            then true
            else null;
        }
        // connectionSettings
        // optionalAttrs
        (cfg.acl.trustedFingerprints != [] || cfg.acl.trustedNames != [])
        {
          acl = {
            trusted_fingerprints = cfg.acl.trustedFingerprints;
            trusted_names = cfg.acl.trustedNames;
          };
        })
      cfg.settings;
    cleanSettings = filterAttrs (_: v: v != null) settings;
    configFile = tomlFormat.generate "sudo-auth-proxy-client.toml" cleanSettings;

    # The PAM hook fires on *every* `sudo`, so the no-tunnel path must be
    # effectively free. Two zero-cost guards run here, before spawning Python:
    # the recursion guard (mirroring the Python's `recursion_guard_active()`)
    # and, for the `unix` transport, the selector + socket-existence check
    # (doc §10.2; review log Rank 5/R7). Both exit non-zero and PAM continues.
    # With `pamDiagnostics.enable` the helper prints the reason first; without
    # it the checks stay silent and `pam_exec.so` prints its generic failure.
    #
    # Fall-through semantics (doc §10.3; review log F5). The control flag is
    # `[success=done default=ignore]`: an `allow` (exit 0) finishes the stack,
    # while *every* non-zero exit is ignored so the next method runs. Critically,
    # `pam_exec.so` collapses any non-zero exit to one generic failure, so PAM
    # cannot tell a human `deny` from `unavailable`; both therefore fall
    # through. Consequences, stated plainly:
    #   - the proxy is an *additional, optional* authentication path, not a
    #     hard gate over the account;
    #   - if any other auth method is enabled (e.g. a local password), a
    #     deliberate `deny` can be bypassed by using it;
    #   - a non-ignorable `deny` is **not implementable with `pam_exec`** and
    #     requires the native PAM module (future work, doc §17). There is
    #     deliberately no "strict mode" option here and no fake enforcement.
    #
    # The connect/handshake bound lives in the Python client
    # (`connect_timeout`), and the receive and decision bounds (`recv_timeout`,
    # `decision_timeout`) are now implemented there too (Phase 6), so a stale
    # bound-but-unlistened socket cannot hang the read.
    clientScript = pkgs.writeShellScript "sudo-auth-proxy-pam-client" ''
      # Recursion guard: the same `SUDO_AUTH_PROXY_ACTIVE` check the Python
      # enforces on entry (doc §10.4). A nested `sudo`/`su` exits non-zero
      # immediately -- no second dialog -- so PAM falls through. Note that
      # `pam_exec` gives this script only the PAM environment, so the guard is
      # only effective if something (not this script) already exported the
      # variable into the invoking environment; see the selector note below.
      [ -n "''${SUDO_AUTH_PROXY_ACTIVE:-}" ] && exit 1
      ${lib.optionalString (cfg.transport == "unix") ''
        __sap_diagnostics=${
          if cfg.pamDiagnostics.enable
          then "1"
          else "0"
        }
        __sap_warn_ssh=${
          if cfg.pamDiagnostics.enable && cfg.pamDiagnostics.warnUnproxiedSsh
          then "1"
          else "0"
        }
        # `pam_exec.so` starts this helper with only the PAM environment
        # (`PAM_USER`, `PAM_TTY`, ...), *not* the invoking shell's or sudo's
        # environment. Linux-PAM creates the PAM environment empty and sudo
        # only injects `SUDO_PROMPT`; `Defaults env_keep` affects the command
        # environment built after authentication, so it cannot make the
        # selector visible here. The selector is still fail-closed: recover it
        # from the invoking process ancestry (the login shell is sudo's
        # parent and inherited it from sshd's `SetEnv`). This is the caller's
        # own process chain, not a static path, a directory scan, or "the
        # newest socket"; if no ancestor has it, exit non-zero below.
        if [ -z "''${SUDO_AUTH_PROXY_SOCK:-}" ]; then
          __sap_pid=''${PPID:-0}
          __sap_hops=0
          __sap_ssh=""
          while [ "$__sap_pid" -gt 1 ] && [ "$__sap_hops" -lt 4 ]; do
            if [ -r "/proc/$__sap_pid/environ" ]; then
              while IFS= read -r -d "" __sap_line; do
                case "$__sap_line" in
                  SUDO_AUTH_PROXY_SOCK=*)
                    SUDO_AUTH_PROXY_SOCK=''${__sap_line#SUDO_AUTH_PROXY_SOCK=}
                    export SUDO_AUTH_PROXY_SOCK
                    break 2
                    ;;
                  SSH_CONNECTION=* | SSH_CLIENT=*)
                    [ "$__sap_diagnostics" = 1 ] && __sap_ssh=1
                    ;;
                esac
              done < "/proc/$__sap_pid/environ"
            fi
            __sap_ppid=""
            while read -r __sap_key __sap_val __sap_rest; do
              if [ "$__sap_key" = "PPid:" ]; then
                __sap_ppid=$__sap_val
                break
              fi
            done < "/proc/$__sap_pid/status"
            [ -n "$__sap_ppid" ] || break
            __sap_pid=$__sap_ppid
            __sap_hops=$((__sap_hops + 1))
          done
          if [ "$__sap_diagnostics" = 1 ] && [ "$__sap_warn_ssh" = 1 ] \
            && [ -z "''${SUDO_AUTH_PROXY_SOCK:-}" ] && [ -n "''${__sap_ssh:-}" ]; then
            echo "sudo-auth-proxy: this SSH session does not carry SUDO_AUTH_PROXY_SOCK; not using the proxy"
          fi
          unset __sap_line __sap_key __sap_val __sap_rest __sap_ppid __sap_pid __sap_hops __sap_ssh
        fi
        [ -n "''${SUDO_AUTH_PROXY_SOCK:-}" ] || exit 1
        if [ ! -S "$SUDO_AUTH_PROXY_SOCK" ]; then
          if [ "$__sap_diagnostics" = 1 ]; then
            echo "sudo-auth-proxy: proxy socket $SUDO_AUTH_PROXY_SOCK is not available; is the SSH tunnel up?"
          fi
          exit 1
        fi
      ''}
      exec ${package}/bin/sudo-auth-proxy --config ${cfg.configPath}
    '';
  in {
    imports = [optionsModule];

    config = mkIf cfg.enable {
      # Fail at evaluation time, not inside PAM. With `transport_encryption =
      # "none"` there is no authentication mechanism left to fall back on, and
      # the `clientAuth`/`serverAuth` defaults are the secure `"transport"`
      # value: emitting that combination would make the Python refuse to start
      # at `sudo` time, which `pam_exec` turns into a silent fall-through.
      # Requiring the explicit `"none"` here keeps the decision visible in the
      # config (doc §7.5).
      assertions = [
        {
          assertion =
            effectiveTransportEncryption
            != "none"
            || (cfg.security.clientAuth == "none" && cfg.security.serverAuth == "none");
          message = ''
            tartarus.sudo-auth-proxy: transport_encryption = "none" requires
            security.clientAuth = "none" and security.serverAuth = "none".
            Authentication is never disabled implicitly; set both explicitly, or
            use transport_encryption = "mtls".
          '';
        }
        {
          assertion = !(cfg.pubkey != null && cfg.mtls.enable);
          message = "tartarus.sudo-auth-proxy: pubkey and mtls are mutually exclusive; use one trust mode.";
        }
        {
          assertion = !cfg.pamDiagnostics.warnUnproxiedSsh || cfg.pamDiagnostics.enable;
          message = "tartarus.sudo-auth-proxy.pamDiagnostics.warnUnproxiedSsh requires pamDiagnostics.enable = true.";
        }
        # A `configDirGroup` that is not a declared group cannot be resolved by
        # `systemd-tmpfiles`, which then leaves `/etc/sudo-auth-proxy` owned by
        # `root:<group-as-written>` or `root:root` at 0750. The symptom is
        # runtime-only: the PAM helper (running as the invoking user) fails with
        # `PermissionError: [Errno 13] ... config.toml`. Fail at build time
        # instead. `root` is exempt because it always exists and is the default.
        (mkIf (cfg.configDirGroup != "root") {
          assertion = builtins.hasAttr cfg.configDirGroup config.users.groups;
          message = ''
            tartarus.sudo-auth-proxy.configDirGroup = "${cfg.configDirGroup}" is
            not a declared group (users.groups). The PAM helper runs as the
            invoking user and needs to traverse /etc/sudo-auth-proxy, so set
            configDirGroup to a group that login user is a member of.
          '';
        })
      ];

      # `pam_exec.so` runs this PAM helper as the invoking user, which must be
      # able to read the config and the mTLS cert/key paths it references. The
      # directory is `0750 root <group>` (doc §9.2), not the historic
      # world-readable `0755`: the guest module sets `configDirGroup` to the
      # guest login group so the helper keeps working while filenames and key
      # material stay off the world.
      systemd.tmpfiles.rules = [
        "d /etc/sudo-auth-proxy ${cfg.configDirMode} root ${cfg.configDirGroup} -"
      ];

      environment.etc."sudo-auth-proxy/config.toml".source = configFile;

      # The `unix` transport is an SSH `RemoteForward`, so the peer's ssh
      # delivers the session selector and the recursion guard with `SetEnv`;
      # this machine's `sshd` forwards them into the session only if it accepts
      # them (doc §4.3, §10.4). The tartarus guest module sets the same in
      # `nix/guest/base.nix`; the standalone PAM module must not depend on it.
      # `mkAfter` (not a plain assignment) so the sshd default `AcceptEnv`
      # entries (`LANG`, `LC_*`) stay in effect; the two selectors are appended.
      services.openssh.settings.AcceptEnv = mkIf (cfg.transport == "unix") (
        lib.mkAfter ["SUDO_AUTH_PROXY_SOCK" "SUDO_AUTH_PROXY_ACTIVE"]
      );

      # `sudo`'s default `env_reset` strips the selector and the recursion
      # guard from the *command* environment. Keep them with the usual
      # `env_keep` lines, appended with `mkAfter` exactly as the guest module
      # does, so a later `sudoers.d` fragment cannot negate them. Note that
      # `pam_exec` does not inherit this environment at all: the wrapper
      # recovers the selector from the invoking process ancestry (see
      # `clientScript`), and the `env_keep` entry for the recursion guard only
      # reaches a nested sudo if something else exported it (doc §10.4/T18).
      # Nothing else needs keeping: signer keys and agent sockets went with
      # the removed ssh/x509 methods.
      security.sudo.extraConfig = mkIf (cfg.transport == "unix") (lib.mkAfter ''
        Defaults env_keep += "SUDO_AUTH_PROXY_SOCK"
        Defaults env_keep += "SUDO_AUTH_PROXY_ACTIVE"
      '');

      # The first auth rule: a verified `allow` (exit 0) finishes the stack
      # (`success=done`); every non-zero exit -- including a human `deny` and
      # an `unavailable` -- is ignored and the stack continues
      # (`default=ignore`). `pam_exec` cannot distinguish the two, so this is
      # an optional path, not a hard gate (doc §10.3; review log F5).
      security.pam.services = genAttrs ["sudo" "login" "su"] (_: {
        rules.auth.sudo-auth-proxy = {
          order = -1000;
          control = "[success=done default=ignore]";
          modulePath = "pam_exec.so";
          args = lib.optionals cfg.pamDiagnostics.enable ["quiet" "stdout"] ++ ["${clientScript}"];
        };
      });
    };
  };

  # Emits the extra server instance (`tartarus.sudo-auth-proxy.extraServer`).
  # It lives in its own module, referenced from `homeManagerModule.imports`,
  # because it reads `config.tartarus.sudo-auth-proxy` from its own `config` to
  # build the unit; doing the same inside the module that also declares those
  # options (and reads them in its `let`) trips an infinite recursion in the
  # module fixpoint.
  namedServersModule = {
    config,
    lib,
    pkgs,
    ...
  } @ args: let
    inherit
      (lib)
      concatStringsSep
      mkIf
      mkMerge
      ;
    system = args.system or builtins.currentSystem;
    username = config.home.username;
    cfg = config.tartarus.sudo-auth-proxy;
    package = mkPackage {inherit pkgs;};
    tomlFormat = pkgs.formats.toml {};
    mkService = mkServiceFor {
      inherit lib username;
      isDarwin = lib.hasSuffix "-darwin" system;
      homeManager = true;
    };

    # Build the config path + generated TOML for one named server instance.
    mkServerFiles = {
      name,
      server,
    }: let
      configPath =
        if server.configPath != null
        then server.configPath
        else "${config.home.homeDirectory}/.config/sudo-auth-proxy/${name}.toml";
    in {
      inherit configPath;
      configFile = tomlFormat.generate "sudo-auth-proxy-server-${name}.toml" (renderServerToml {inherit lib pkgs server;});
    };

    instance =
      {
        name = "sudo-auth-proxy-${cfg.extraServer.name}";
        runtimeDir = "sudo-auth-proxy-${cfg.extraServer.name}";
        server = cfg.extraServer;
      }
      // (mkServerFiles {
        name = cfg.extraServer.name;
        server = cfg.extraServer;
      });
  in {
    config = mkIf cfg.extraServer.enable (mkMerge [
      {
        assertions = mkServerAssertions {
          inherit lib;
          server = cfg.extraServer;
        };
      }
      {home.packages = [package];}
      (mkService {
        name = instance.name;
        description = "sudo authentication proxy server (${concatStringsSep "," (map (t: t.type) instance.server.listeners)})";
        command = "${package}/bin/sudo-auth-proxy --config ${instance.configPath}";
        # The server needs the approver's GUI: zenity/swiftDialog must inherit
        # the compositor's DISPLAY/WAYLAND_DISPLAY, which UWSM imports into the
        # systemd user manager only after default.target. A default.target unit
        # therefore starts too early and every prompt fails with "Failed to open
        # display"; ordering it into the graphical session fixes that. Darwin
        # ignores these Linux-only keys (launchd agents already run in the GUI
        # session).
        after = ["graphical-session.target"];
        partOf = ["graphical-session.target"];
        wantedBy = ["graphical-session.target"];
        restart = cfg.restart;
        restartSec = cfg.restartSec;
        # Its own runtime dir, matching the `sudo-auth-proxy-<name>` unit; the
        # Python re-creates/chmods it regardless (doc §9.1).
        extraSystemdServiceConfig = {
          RuntimeDirectory = instance.runtimeDir;
          RuntimeDirectoryMode = "0700";
        };
        # The server reads its config once at startup, so a changed
        # `[[listeners]]`/`security`/`[[rule]]` document must restart the unit.
        # `home-manager switch` only diffs the *unit*, not the files it reads;
        # pinning the generated config path into `X-Restart-Triggers` makes the
        # unit change whenever the config content does, so sd-switch restarts it.
        extraSystemdUnitConfig = {
          X-Restart-Triggers = [instance.configFile];
        };
      })
      {
        home.file.${instance.configPath}.source = instance.configFile;
      }
    ]);
  };

  homeManagerModule = {
    config,
    lib,
    pkgs,
    ...
  } @ args: let
    inherit
      (lib)
      concatStringsSep
      mkIf
      mkMerge
      ;
    system = args.system or builtins.currentSystem;
    username = config.home.username;
    mkService = mkServiceFor {
      inherit lib username;
      isDarwin = lib.hasSuffix "-darwin" system;
      homeManager = true;
    };
    cfg = config.tartarus.sudo-auth-proxy;
    server = cfg.server;
    package = mkPackage {inherit pkgs;};
    tomlFormat = pkgs.formats.toml {};

    configPath =
      if server.configPath != null
      then server.configPath
      else "${config.home.homeDirectory}/.config/sudo-auth-proxy/config.toml";

    # The generated server TOML: one self-contained `[[listeners]]` entry per
    # entry in `server.listeners`. See `renderServerToml`.
    configFile = tomlFormat.generate "sudo-auth-proxy-server.toml" (renderServerToml {inherit lib pkgs server;});
  in {
    imports = [optionsModule namedServersModule];

    config = mkIf (cfg.enable || server.enable) (mkMerge [
      # Fail at evaluation time, not inside the server (doc §7.5). Every
      # listener must not disable authentication without saying so explicitly,
      # and an enabled server needs at least one listener.
      {
        assertions = mkServerAssertions {
          inherit lib server;
        };
      }
      (mkService {
        name = "sudo-auth-proxy";
        description = "sudo authentication proxy server (${concatStringsSep "," (map (t: t.type) server.listeners)})";
        command = "${package}/bin/sudo-auth-proxy --config ${configPath}";
        # The server needs the approver's GUI: zenity/swiftDialog must inherit
        # the compositor's DISPLAY/WAYLAND_DISPLAY, which UWSM imports into the
        # systemd user manager only after default.target. A default.target unit
        # therefore starts too early and every prompt fails with "Failed to open
        # display"; ordering it into the graphical session fixes that. Darwin
        # ignores these Linux-only keys (launchd agents already run in the GUI
        # session).
        after = ["graphical-session.target"];
        partOf = ["graphical-session.target"];
        wantedBy = ["graphical-session.target"];
        restart = cfg.restart;
        restartSec = cfg.restartSec;
        # The server binds `%t/sudo-auth-proxy/server.sock`, so the per-user
        # runtime directory must be `0700` and owned by the server user (doc
        # §9.1). systemd creates and owns it for the user unit; on macOS
        # `extraSystemdServiceConfig` is a no-op (nix-service ignores Linux-only
        # params) and the Python creates the directory itself. The Python also
        # re-creates/chmods it, so a nix-service version that drops this key
        # cannot widen it silently.
        extraSystemdServiceConfig = {
          RuntimeDirectory = "sudo-auth-proxy";
          RuntimeDirectoryMode = "0700";
        };
        # Restart the server when its generated config changes; see the
        # `extraServer` instance above for why `home-manager switch` needs this.
        extraSystemdUnitConfig = {
          X-Restart-Triggers = [configFile];
        };
      })
      {
        home.packages = [package];
        home.file.${configPath}.source = configFile;
      }
    ]);
  };
in {
  package = mkPackage;
  inherit homeManagerModule pamNixosModule;
  # `sudo-auth-proxy` is a backwards-compatible alias for the PAM client
  # module; `pamNixosModule` is the canonical, explicitly-named export.
  nixosModule = pamNixosModule;
}
