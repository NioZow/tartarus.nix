# The unified `tartarus.*` host option surface: `tartarus.proxy` holds only
# global transport config (never filtering), and `tartarus.guests.<name>` holds
# the per-guest metadata + host-enforced networking.
{
  lib,
  config,
  ...
}: let
  inherit
    (lib)
    mkEnableOption
    mkOption
    types
    ;
  shared = import ../lib/types.nix {inherit lib;};

  # The outer (host) config, captured before the guest submodule shadows the
  # name with its own per-guest `config`.
  hostConfig = config;

  # A `--private-users` value: nspawn's modes plus a numeric UID/GID base.
  # Shared by the host-wide default and the per-guest override.
  privateUsersType = types.either types.ints.u32 (types.enum ["no" "identity" "pick"]);
in {
  options.tartarus.proxy = {
    enable = mkEnableOption "the tartarus HTTP proxy";

    location = mkOption {
      type = types.str;
      default = "host";
      description = ''
        Where the proxy runs: `"host"` (default) or the name of an enabled
        `kind = "vm"` or `kind = "container"` guest with `internet = true`.
        Darwin hosts only support `"host"`. This is global transport config
        only -- filtering is per guest.
      '';
    };

    port = mkOption {
      type = types.port;
      default = 3128;
      description = "TCP port the proxy listens on.";
    };

    listenAddresses = mkOption {
      type = types.nullOr (types.listOf types.str);
      default = null;
      description = ''
        Addresses the proxy binds. When null, they are derived from the enabled
        guest kinds (the trs bridges, or the vmnet gateway on Darwin); the
        proxy never binds loopback.
      '';
    };

    log = mkOption {
      type = types.bool;
      default = false;
      description = "Log proxy metadata (client IP, CONNECT host) to journald.";
    };
  };

  options.tartarus.dns = {
    location = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = ''
        Name of the enabled guest that is the resolver for all guests on this
        host. When set, the firewall accepts DNS traffic (UDP/TCP 53) from every
        guest kind to that resolver. `null` (default) disables the carve-out.
      '';
    };
  };

  # Passwordless sudo for the `container@<name>` units the tartarus CLI drives.
  # Starting/stopping a container is a root operation (`sudo systemctl start
  # container@<name>`, see src/tartarus/ctn.py), so without this every
  # `tartarus start`/`stop` prompts. Enabling it adds a scoped `NOPASSWD` rule
  # for `systemctl <verb> container@*` only; nothing else is unlocked.
  options.tartarus.containers.sudoNoPassword = {
    enable = mkEnableOption "passwordless sudo for `systemctl <verb> container@*` (starting/stopping tartarus containers)";

    verbs = mkOption {
      type = types.listOf (types.enum ["start" "stop" "restart"]);
      default = ["start"];
      description = "`systemctl` verbs granted without a password.";
    };

    users = mkOption {
      type = types.listOf (types.either types.str types.int);
      default = [];
      description = "Users granted the passwordless container rule.";
    };

    groups = mkOption {
      type = types.listOf (types.either types.str types.int);
      default = ["wheel"];
      description = "Groups granted the passwordless container rule.";
    };
  };

  # Host-wide default user namespace for every `kind = "container"` guest. The
  # per-guest `tartarus.guests.<name>.privateUsers` overrides it (including back
  # to `"no"`); VMs ignore it entirely.
  options.tartarus.containers.privateUsers = mkOption {
    type = privateUsersType;
    default = "no";
    description = ''
      Give every `kind = "container"` guest on this host its own user namespace
      (`systemd-nspawn --private-users`), unless the guest overrides it. The
      container's internal UIDs/GIDs are then shifted into a disjoint host
      range, so the container's root maps to a high (non-zero) host UID;
      networking, bridges and nftables are unchanged.

      `"no"` (default) disables it. `"identity"` maps UIDs 1:1 and only
      provides process-capability isolation. `"pick"` lets nspawn choose a
      disjoint UID range per container automatically (the recommended mode);
      a number pins the range's base (usually 65536 or above). `"pick"`/a
      number is the real UID isolation but requires the kernel and the
      bind-mount source filesystems to support ID-mapped mounts: tartarus
      attaches the `idmap` mount option to its CA/shares bind mounts so their
      host ownership stays visible inside the guest. A share whose source
      filesystem cannot be ID-mapped (notably agenix's ramfs `/run/agenix`)
      must set `idmap = false`; otherwise nspawn fails to start the container
      with `Failed to clone ...: Invalid argument`. A guest opts out (or picks
      a different range) with `tartarus.guests.<name>.privateUsers`.
    '';
  };

  # Host-wide default container-host VM for every `kind = "container"` guest.
  # This is what makes "native container on Linux, nested container on macOS"
  # transparent to the guest author: a guest is declared once (host = null) and
  # a host that needs nesting sets this single option instead of annotating
  # every container with `kind`/`host`. A guest's own `host` still wins.
  options.tartarus.containers.containerHost = mkOption {
    type = types.nullOr types.str;
    default = null;
    description = ''
      Name of the enabled `kind = "vm"` guest with `vm.containerHost.enable =
      true` that every `kind = "container"` guest without an explicit `host` is
      nested into. `null` (default) leaves them as native host-side containers.

      A Linux host keeps containers native and leaves this unset; a Darwin host
      has no native container support, so it sets this to its container-host VM
      (e.g. `"ch"`). A guest that must nest elsewhere (or run natively on a host
      that sets a default) still overrides it with its own `host`.
    '';
  };

  # Host-wide lifecycle hooks. Rendered by `nix/host/hooks.nix` into
  # `~/.config/tartarus/hooks.toml` (event/phase + command + filters) and run by
  # the CLI around every create/start/stop/remove/build. They apply to every
  # enabled guest unless narrowed with `guests`/`kinds`.
  options.tartarus.hooks = mkOption {
    type = shared.hooksType;
    default = {};
    description = ''
      Host-wide lifecycle hooks, keyed by event (`create`, `start`, `stop`,
      `remove`, `build`) and phase (`before`, `after`). Each entry runs a
      shell command on the host with the instance name, template, kind, id,
      event and phase available as `{token}` substitutions and as
      `TARTARUS_*` environment variables.

      `guests` glob-filters by instance name / base template (with `!`
      exclusions) and `kinds` by `"vm"`/`"container"`; both default to
      everything. Commands run as the invoking host user, never as root, and
      are retried according to `retries`/`retryDelay`. A failing hook warns
      (`onFailure = "warn"`, default) or aborts the command (`"abort"`).

      Example: a `start.after` entry whose `command` is a `rex-tunnel up
      {name}` invocation, with `timeout = 20` and `retries = 15` so it can
      wait for the just-booted guest's sshd.
    '';
  };

  # Per-guest persistent data. The Python side (`ctn.data_root`) is the
  # authoritative resolver and computes `<stateRoot>/instances`, so this default
  # matches it exactly; a host that overrides it must keep the two equal, or the
  # declarative bind below would point at a directory the CLI never creates or
  # wipes. It is deliberately not `$XDG_DATA_HOME`: the CLI derives every state
  # path (including this one) from `tartarus.stateRoot`.
  options.tartarus.dataRoot = mkOption {
    type = types.str;
    default = "${config.tartarus.stateRoot}/instances";
    description = ''
      Per-guest persistent data: `<dataRoot>/<name>`, owned by the invoking
      user, mode `0755`, created on the guest's first start, mounted inside the
      guest at `/var/lib/tartarus/persist`. It survives stop/start and reboot
      and is wiped by `tartarus destroy`.

      Must equal the CLI's own path, `<stateRoot>/instances` -- the Python
      value is authoritative. The default already matches it, and the CLI never
      reads this option, so overriding it alone would diverge from the
      directory the CLI creates and wipes. It follows `tartarus.stateRoot`
      because that is where the CLI derives it from.
    '';
  };

  options.tartarus.guests = mkOption {
    type = types.attrsOf (types.submodule ({
      name,
      config,
      ...
    }: {
      options = {
        enable = mkEnableOption "this tartarus guest";

        kind = mkOption {
          type = types.enum ["vm" "container"];
          default = "vm";
          description = "Guest kind: a QEMU/vfkit MicroVM or a systemd-nspawn container.";
        };

        vmOnly = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Pin this guest to `kind = "vm"`. Declared next to the guest content
            (e.g. because it needs its own kernel, such as Docker), it fails
            evaluation if the guest is ever switched to a `kind = "container"`.
          '';
        };

        role = mkOption {
          type = types.nullOr (types.enum ["template" "service"]);
          default = null;
          description = ''
            What this guest is for. `null` (the default) means an ordinary guest
            that may be started and spawned from freely.

            `"template"` marks a spawn source only: `start` and `ssh` refuse it,
            while `spawn`/`new` read it. It must be enabled (a disabled template
            is invisible to the CLI) and cannot `autostart` or declare
            `requires`, both of which only matter to a guest that starts.

            `"service"` marks a long-lived singleton that owns a fixed resource
            (a port, the host resolver). `spawn`/`new` refuse it; `start` and
            `ssh` are unaffected.

            The CLI refuses the disallowed command with a non-zero exit, and
            there is deliberately no override flag.
          '';
        };

        id = mkOption {
          type = shared.idType;
          default = null;
          description = ''
            Force a specific guest ID, which determines its IP, MAC, and (for
            VMs) VSOCK CID. Valid static IDs are 3-100; when null the ID is
            auto-assigned starting at 101.
          '';
        };

        host = mkOption {
          type = types.nullOr types.str;
          # Defaults to the host-wide `tartarus.containers.containerHost`, so a
          # host only has to name its container-host VM once and every
          # container guest nests into it without per-guest `kind`/`host`
          # boilerplate. `null` on a host that leaves the option unset keeps the
          # guest a native host-side container. Only containers inherit it; a
          # VM keeps `host = null` (the option is container-only).
          default =
            if config.kind == "container"
            then hostConfig.tartarus.containers.containerHost
            else null;
          description = ''
            Run this `kind = "container"` guest nested inside the named
            container-host VM (`kind = "vm"` with `vm.containerHost.enable =
            true`). Defaults to the host-wide
            `tartarus.containers.containerHost`; set it explicitly to nest a
            single guest elsewhere. Required on Darwin unless the host-wide
            option is set.
          '';
        };

        privateUsers = mkOption {
          type = types.nullOr privateUsersType;
          default = null;
          description = ''
            Per-container override for the user namespace
            (`systemd-nspawn --private-users`). When `null` (default) the guest
            inherits the host-wide `tartarus.containers.privateUsers`; set it
            here to give one container a different range (or `"no"` to opt a
            single container out of a host-wide default).

            The container still starts as root on the host -- networking,
            bridges and nftables are unchanged -- but its internal UIDs/GIDs no
            longer map 1:1 to the host's. `"identity"` maps UIDs 1:1 and only
            provides process-capability isolation; `"pick"`/a number is the real
            UID isolation but requires ID-mapped-mount support on the CA/share
            source filesystems (tartarus attaches `idmap` to its binds
            automatically).

            Containers only (VMs cannot use it).
          '';
        };

        # systemd-nspawn passthroughs for a `kind = "container"` guest. Each maps
        # one-to-one onto the nixpkgs `containers.<name>` option of the same
        # name; `containers.nix` (native) and `guest/container-host.nix`
        # (nested) forward them when the container is declared. Ignored for VMs.
        container = mkOption {
          type = types.submodule {
            options = {
              allowedDevices = mkOption {
                type = types.listOf (types.submodule {
                  options = {
                    node = mkOption {
                      type = types.str;
                      description = "Device node path, e.g. `/dev/fuse`.";
                    };
                    modifier = mkOption {
                      type = types.str;
                      default = "rwm";
                      description = "Permission modifier applied to the node (`r`, `w`, `m`).";
                    };
                  };
                });
                default = [];
                description = ''
                  Device nodes the container may access
                  (`containers.<name>.allowedDevices`), e.g. `/dev/fuse` for
                  fuse-overlayfs (rootless podman storage).
                '';
              };

              additionalCapabilities = mkOption {
                type = types.listOf types.str;
                default = [];
                description = ''
                  Extra capabilities granted to the container's root
                  (`containers.<name>.additionalCapabilities`), e.g. `CAP_NET_ADMIN`.
                '';
              };

              enableTun = mkOption {
                type = types.bool;
                default = false;
                description = ''
                  Grant the container `CAP_NET_ADMIN` and access to
                  `/dev/net/tun` (`containers.<name>.enableTun`), which
                  slirp4netns/pasta need for rootless podman networking.
                '';
              };

              extraFlags = mkOption {
                type = types.listOf types.str;
                default = [];
                description = ''
                  Extra `systemd-nspawn` arguments, appended after the
                  engine's own bind-mount flags (they never replace them).
                  Trusted input: passed to nspawn verbatim, and it may not be
                  used to override flags the engine derives (a guest that does
                  fails evaluation).
                '';
              };
            };
          };
          default = {};
          description = "systemd-nspawn passthroughs for `kind = \"container\"` guests; ignored for VMs.";
        };

        graphical = mkEnableOption "graphical remote-display support for this guest";

        internet = mkOption {
          type = types.bool;
          default = true;
          description = ''
            Allow this guest direct internet egress via NAT. Mutually exclusive
            with `proxy.enable = true`.
          '';
        };

        sharedFolder = mkOption {
          type = types.bool;
          default = false;
          description = "Mount a per-guest host directory at ~/shared inside the guest.";
        };

        shares = mkOption {
          type = types.listOf shared.shareType;
          default = [];
          description = ''
            Extra host<->guest directory shares, passed through to the guest
            engine (microvm.shares). Each entry needs at least `tag`, `source`
            and `mountPoint`. `proto` defaults to `virtiofs` on both platforms;
            macOS/vfkit always forces it, while Linux honours an explicit
            `proto = "9p"` (writable 9p shares then get the `mapped` security
            model plus an ownership fixup).

            `readOnly = true` makes the share read-only for the guest. On Linux
            the hypervisor enforces this; on macOS/vfkit, which ignores it, the
            engine instead copies `source` into the Nix store and shares that,
            since store paths are root-owned and non-writable (see
            `docs/technical/shares.md`). Because that copy is world-readable, set
            `snapshot = false` on a read-only share that contains secrets;
            sources under `/nix/store` and `/run` are never copied.

            When the guest is a `privateUsers` container, its share binds are
            id-mapped so host ownership stays visible. Set `idmap = false` for
            a source filesystem that does not support ID-mapped mounts (e.g.
            agenix's ramfs `/run/agenix`), which would otherwise make nspawn
            fail with `Failed to clone ...: Invalid argument`.

            `overlay = true` makes the share a writable overlay view of
            `source`: the guest sees a normal writable directory at
            `mountPoint`, while `source` is exported read-only as the overlay
            lower at `/run/tartarus/lower/<tag>` and every write lands in
            `~/.local/state/tartarus/overlay-shares/<tag>/{upper,work}`. This is
            tartarus-only (the field is stripped before shares reach
            `microvm.shares`) and Linux-only: on Darwin evaluation fails,
            because vfkit ignores `readOnly` and the store snapshot is
            root-owned. `readOnly` is forced on the lower; the upper/work layer
            persists with `vm.persistentHome` (VMs) or the container rootfs
            (containers). The `tag` must match `[A-Za-z0-9._-]+` and the
            `mountPoint` must not be `/`, the guest home root, or a parent of
            its own lower/upper/work tree.
          '';
        };

        apps = mkOption {
          type = types.listOf shared.appType;
          default = [];
          description = ".desktop applications created on the host that run inside this guest via the graphical tunnel.";
        };

        autostart = mkOption {
          type = types.bool;
          default = false;
          description = "Start this guest automatically on login via a tartarus user service.";
        };

        requires = mkOption {
          type = types.listOf types.str;
          default = [];
          description = "Names of other enabled guests that must be started before this one. tartarus start/spawn/autostart start them first; the graph must be acyclic.";
        };

        relays = mkOption {
          type = types.listOf shared.relay;
          default = [];
          description = ''
            Host-side port forwards into this guest. On Darwin a userspace
            `socat` relay binds the vmnet gateway (guests have no path to each
            other and the host cannot route to a guest service through the
            gateway). On Linux the host firewall DNATs the port: a guest dials
            its bridge gateway (`10.200.0.1` on trs0, `10.201.0.1` on trs1) --
            its service hostname (e.g. `litellm-proxy`) resolves there -- and a
            host-local client dials `127.0.0.1`; the destination is rewritten to
            the guest's bridge IP. Set `host` on a relay to bind specific
            addresses instead. Privileged ports (< 1024) run as a root service
            on Darwin.
          '';
        };

        services = mkOption {
          type = shared.serviceFlags;
          default = {};
          description = "Tartarus-owned guest/host service integrations.";
        };

        allowTo = mkOption {
          type = types.listOf shared.allowTo;
          default = [];
          description = ''
            Guests this guest may reach despite the same-bridge drop, as
            `{ to; port; protocol; }`. Rendered as a source-scoped `accept`
            ahead of `drop-<kind>-to-<kind>`, so it grants the port to this
            guest only. Prefer it over `relays` when a peer, not the host,
            needs the port.
          '';
        };

        vm = mkOption {
          type = shared.vmExtras;
          default = {};
          description = "VM-only extras (vcpu, mem, ballooning, persistent home, nix store overlay); ignored for containers.";
        };

        firewall = mkOption {
          type = shared.firewall;
          default = {};
          description = "Tartarus-managed firewall for this guest.";
        };

        proxy = mkOption {
          type = shared.proxyPerGuest;
          default = {};
          description = "Per-guest proxy filtering, merged with the global `tartarus.proxy` transport config.";
        };

        hooks = mkOption {
          type = shared.hooksType;
          default = {};
          description = ''
            Lifecycle hooks scoped to this guest, same shape as the host-wide
            `tartarus.hooks` (event -> phase -> list of entries).

            This is sugar: the renderer forces `guests = ["<name>"]` and
            `kinds = ["<guest kind>"]` on every entry, so a hook declared here
            only ever fires for this guest's own instances (including numbered
            `-N` ones) and the guest's own kind wins over any `guests`/`kinds`
            written in the entry. Use the host-wide `tartarus.hooks` when a
            hook should cover several guests.
          '';
        };

        systemConfig = mkOption {
          type = types.unspecified;
          default = {};
          description = "User-defined NixOS configuration for this guest (packages, secrets, overlays, ...).";
        };

        guestConfig = mkOption {
          type = types.unspecified;
          default = {};
          description = ''
            Structured guest content: a NixOS module that *declares*
            `tartarus.guest.*` options (installed into the guest's own
            `options` path, see nix/guest/default.nix) rather than defining
            them.

            Deliberately separate from `systemConfig`. `systemConfig` is
            `types.unspecified` and composed as a single entry of the guest's
            `imports` list, so a host that must hand the guest build-time data
            cannot merge an extra definition into the guest module's own
            `systemConfig` without replacing it wholesale -- and with it the
            whole guest body it depends on. `guestConfig` is merged with the
            guest module's definition instead: the bodies of both must satisfy
            `mkMerge body = body` (asserted during evaluation), so the body
            keeps its `lib.mkDefault systemConfig` and the options it reads
            still see the values set here.

            This is what makes a guest a plain-data surface: a guest module
            declares `options.tartarus.guest.extraTrsHosts`, and a host that
            must hand the resolver its `.trs` peers writes
            `guestConfig.extraTrsHosts = {...}` without re-importing the
            resolver body.
          '';
        };

        userConfig = mkOption {
          type = types.unspecified;
          default = {};
          description = "User-defined home-manager configuration for this guest.";
        };
      };
    }));
    default = {};
    description = "Declarative tartarus guest definitions.";
  };
}
