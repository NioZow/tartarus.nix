# Eval-level test suite for tartarus (PLAN.md Phase 8).
#
# Pure evaluation only: no VM boots, no KVM, no network, no builds. Every check
# is exercised through the same code paths a consumer hits:
#
#   * `nix/lib/ids.nix` / `nix/lib/names.nix` / `nix/guest/platform.nix` directly;
#   * the host `tartarus.*` module through `lib.nixosSystem`, reading
#     `config.assertions` and the rendered `networking.nftables.tables`;
#   * the Squid renderer (`nix/host/proxy.nix` `mode = "squidConfig"`) directly;
#   * `tartarus.lib.mkGuests` for output names/ids and the generated
#     `environment.d` proxy variables.
#
# This file is a pure function so it can serve both entry points:
#   * `tests/default.nix` (standalone `nix eval --impure`), and
#   * the flake's `checks.<system>` output (see `nix/default.nix`).
{
  inputs,
  self,
}: let
  lib = inputs.nixpkgs.lib;
  inherit
    (lib)
    all
    attrNames
    concatStringsSep
    filter
    hasInfix
    hasPrefix
    hasSuffix
    head
    splitString
    ;

  evalSystem = "x86_64-linux";
  pkgs = import inputs.nixpkgs {
    system = evalSystem;
    config.allowUnfree = true;
  };

  ids = import ../nix/lib/ids.nix {inherit lib;};
  names = import ../nix/lib/names.nix {inherit lib;};
  platform = import ../nix/guest/platform.nix {inherit lib;};
  sharePolicy = import ../nix/lib/shares.nix {inherit lib;};
  mountsLib = import ../nix/lib/mounts.nix {inherit lib;};
  renderSquid = import ../nix/host/proxy.nix {mode = "squidConfig";};

  # ==== test-record helpers ==============================================
  # A test is `{ ok, message }`. Tests are attributes of the `tests` set keyed
  # by name: an attrset (unlike a list) keeps each `T ...` a single expression,
  # so the calls do not have to be parenthesised.
  T = ok: message: {inherit ok message;};
  inStr = needle: hay: T (hasInfix needle hay) "missing substring: ${needle}";
  notInStr = needle: hay: T (!hasInfix needle hay) "unexpected substring: ${needle}";

  # A guest module absorbing `tartarusGuest.dnsResolver` into an env var, so
  # the suite can read the engine-resolved resolver address per client kind.
  dnsResolverProbe = {tartarusGuest, ...}: {
    environment.variables.TARTARUS_DNS_RESOLVER = let
      resolver = tartarusGuest.dnsResolver or null;
    in
      if resolver == null
      then "none"
      else resolver;
  };

  # A guest module absorbing the engine-resolved proxy host into an env var, so
  # the suite can read the per-client proxy address (nested vs host-side).
  proxyHostProbe = {tartarusGuest, ...}: {
    environment.variables.TARTARUS_PROXY_HOST = let h = tartarusGuest.proxy.host or "none"; in h;
  };

  # ==== host-system evaluation ==========================================
  # The module's platform split is driven by the `system` specialArg, never by
  # `pkgs`; the common tests all use a Linux evaluator.
  base = {...}: {
    system.stateVersion = "26.05";
    networking.hostName = "tartarus-test";
    fileSystems."/" = {
      device = "/dev/sda1";
      fsType = "ext4";
    };
    boot.loader.grub.enable = false;
    # The host modules write `home-manager.*`; giving the test user an account
    # and a stateVersion keeps home-manager's config forceable without a host.
    users.users.user = {
      name = "user";
      isNormalUser = true;
      home = "/home/user";
    };
    home-manager.users.user.home.stateVersion = "26.05";
  };

  mkHost = {
    hostSystem ? evalSystem,
    hostPkgs ? pkgs,
    proxy ? {},
    guests ? {},
    modules ? [],
  }:
    lib.nixosSystem {
      system = hostSystem;
      pkgs = hostPkgs;
      specialArgs = {
        username = "user";
        homeDir =
          if hasSuffix "-darwin" hostSystem
          then "/Users/user"
          else "/home/user";
        system = hostSystem;
      };
      modules =
        [
          inputs.home-manager.nixosModules.home-manager
          self.nixosModules.tartarus
          base
          {
            tartarus.proxy = proxy;
            tartarus.guests = guests;
          }
        ]
        ++ modules;
    };

  # Evaluate only tartarus's own assertion predicates (exposed read-only as
  # `tartarus.internalAssertions`), never nixpkgs'. Some nixpkgs assertion
  # *messages* only make sense on failure and raise unforceable attribute
  # errors that `tryEval` cannot catch in this Nix, so mixing them in would make
  # the suite brittle. Type errors (e.g. an out-of-range id) surface while
  # forcing the submodule value and are caught by `tryEval`.
  assertionBools = host: map (a: a.assertion) host.config.tartarus.internalAssertions;
  assertionsPass = host: let
    r = builtins.tryEval (all (x: x) (assertionBools host));
  in
    r.success && r.value;

  # `assertionsPass` only reads the plain instances map, which never touches
  # `vm.mem` / `vm.vcpu`, so an invalid resource ceiling must be forced
  # explicitly for its type check to run. `deepSeq` forces the nested values.
  resourceFieldsOk = host: let
    r = builtins.tryEval (
      builtins.deepSeq
      (builtins.map (g: [g.vm.mem g.vm.vcpu]) (lib.attrValues host.config.tartarus.guests))
      true
    );
  in
    r.success && r.value;

  # ==== sample guest sets ===============================================
  fullProxy = {
    enable = true;
    location = "host";
    port = 3128;
    log = false;
  };

  hostOk = mkHost {
    proxy = fullProxy;
    guests = {
      # internet=false + proxy=true  -> proxy-only (accept + drop egress).
      vault = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = false;
        proxy = {
          enable = true;
          allowHosts = ["example.com" ".example.com"];
        };
        firewall = {
          enable = true;
          location = "host";
          allow = ["10.200.0.99"];
        };
      };
      # internet=false + proxy=false -> no egress at all.
      locked = {
        enable = true;
        kind = "vm";
        id = 4;
        internet = false;
      };
      # internet=true  + proxy=false -> NAT.
      net = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
      };
      # internet=true  + proxy=false -> NAT (container).
      box = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
      };
      # internet=false + proxy=true  -> proxy-only (container).
      pbox = {
        enable = true;
        kind = "container";
        id = 7;
        internet = false;
        proxy = {
          enable = true;
          allowHosts = ["ctn.example"];
        };
      };
      # Disabled: must NOT reach the generated config.toml (the CLI guard treats
      # absence from config.toml as "not enabled on this host").
      ghost = {
        enable = false;
        kind = "vm";
        id = 42;
        internet = true;
      };
    };
  };

  hostGuestProxy = mkHost {
    proxy = {
      enable = true;
      location = "proxyvm";
      port = 3128;
    };
    guests = {
      proxyvm = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
      };
      vclient = {
        enable = true;
        kind = "vm";
        id = 8;
        internet = false;
        proxy = {
          enable = true;
          allowHosts = ["a.example"];
        };
      };
      cclient = {
        enable = true;
        kind = "container";
        id = 9;
        internet = false;
        proxy = {
          enable = true;
          allowHosts = ["b.example"];
        };
      };
    };
  };

  # A Darwin host needs no nix-darwin input for the eval-level checks: a
  # `lib.nixosSystem` evaluated with `system = "aarch64-darwin"` plus test-local
  # stubs for the two nix-darwin-only options tartarus writes (`launchd.*` from
  # nix-service, `nix.linux-builder` from ./linux-builder.nix) is enough. The
  # assertions read via `internalAssertions` never touch nixpkgs' own list.
  darwinStub = {lib, ...}: {
    options.nix.linux-builder.enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
    };
    options.launchd.agents = lib.mkOption {
      type = lib.types.attrsOf lib.types.unspecified;
      default = {};
    };
    options.launchd.daemons = lib.mkOption {
      type = lib.types.attrsOf lib.types.unspecified;
      default = {};
    };
    options.launchd.user.agents = lib.mkOption {
      type = lib.types.attrsOf lib.types.unspecified;
      default = {};
    };
  };
  mkDarwinHostWith = {
    guests ? {},
    modules ? [],
  }:
    lib.nixosSystem {
      system = "aarch64-darwin";
      pkgs = import inputs.nixpkgs {
        system = "aarch64-darwin";
        config.allowUnfree = true;
      };
      specialArgs = {
        username = "user";
        homeDir = "/Users/user";
        system = "aarch64-darwin";
      };
      modules =
        [
          inputs.home-manager.nixosModules.home-manager
          self.nixosModules.tartarus
          darwinStub
          base
          {
            tartarus.ca.enable = false;
            tartarus.ssh.enable = false;
            tartarus.guests = guests;
          }
        ]
        ++ modules;
    };
  mkDarwinHost = guests: mkDarwinHostWith {inherit guests;};
  hostBadFirewallDarwin = mkDarwinHost {
    x = {
      enable = true;
      kind = "vm";
      id = 3;
      internet = false;
      firewall = {
        enable = true;
        location = "host";
      };
    };
  };
  hostDarwinGuestFw = mkDarwinHost {
    x = {
      enable = true;
      kind = "vm";
      id = 3;
      internet = false;
      firewall = {
        enable = true;
        location = "guest";
      };
    };
  };
  # Darwin with a valid guest-hosted proxy now passes (vmnet-shared guests
  # can reach each other).
  hostDarwinGuestProxyOk = lib.nixosSystem {
    system = "aarch64-darwin";
    pkgs = import inputs.nixpkgs {
      system = "aarch64-darwin";
      config.allowUnfree = true;
    };
    specialArgs = {
      username = "user";
      homeDir = "/Users/user";
      system = "aarch64-darwin";
    };
    modules = [
      inputs.home-manager.nixosModules.home-manager
      self.nixosModules.tartarus
      darwinStub
      base
      {
        tartarus.ca.enable = false;
        tartarus.ssh.enable = false;
        tartarus.proxy = {
          enable = true;
          location = "proxyvm";
          port = 3128;
        };
        tartarus.guests = {
          proxyvm = {
            enable = true;
            kind = "vm";
            id = 5;
            internet = true;
          };
          client = {
            enable = true;
            kind = "vm";
            id = 8;
            internet = false;
            proxy = {
              enable = true;
              allowHosts = ["a.example"];
            };
          };
        };
      }
    ];
  };

  # Darwin relays: a privileged port (53) becomes a root launch daemon, the
  # rest user launch agents.
  hostDarwinRelays = mkDarwinHost {
    x = {
      enable = true;
      kind = "vm";
      id = 20;
      internet = true;
      relays = [
        {
          port = 53;
          protocol = "udp";
        }
        {
          port = 53;
          protocol = "tcp";
        }
        {
          port = 3128;
        }
      ];
    };
  };

  # A Darwin relay into a nested container is two-hop: the host socat targets
  # the container-host VM's NAT address (vm id 5 -> 192.168.64.47), and the VM
  # DNATs the port on to the inner container.
  hostDarwinNestedRelay = mkDarwinHost {
    ch = {
      enable = true;
      kind = "vm";
      id = 5;
      internet = true;
      vm.containerHost.enable = true;
    };
    inner = {
      enable = true;
      kind = "container";
      id = 6;
      internet = true;
      host = "ch";
      relays = [{port = 8080;}];
    };
  };
  darwinNestedRelayArgs =
    concatStringsSep " "
    hostDarwinNestedRelay.config.launchd.user.agents."tartarus-relay-inner-tcp-8080".serviceConfig.ProgramArguments;

  hostBadInternetProxy = mkHost {
    proxy = fullProxy;
    guests.x = {
      enable = true;
      kind = "vm";
      id = 3;
      internet = true;
      proxy.enable = true;
    };
  };
  hostBadProxyNoGlobal = mkHost {
    proxy.enable = false;
    guests.x = {
      enable = true;
      kind = "vm";
      id = 3;
      internet = false;
      proxy.enable = true;
    };
  };
  hostBadLocationMissing = mkHost {
    proxy = {
      enable = true;
      location = "nope";
    };
    guests.x = {
      enable = true;
      kind = "vm";
      id = 3;
      internet = true;
    };
  };
  hostLocationContainer = mkHost {
    proxy = {
      enable = true;
      location = "box";
    };
    guests.box = {
      enable = true;
      kind = "container";
      id = 6;
      internet = true;
    };
  };
  hostBadLocationNoInternet = mkHost {
    proxy = {
      enable = true;
      location = "locked";
    };
    guests.locked = {
      enable = true;
      kind = "vm";
      id = 4;
      internet = false;
    };
  };

  # A native container proxy host (`10.201.0.4`) with a VM client: the client's
  # cross-kind forward rule must target the container's `trs1` IP, and the NAT
  # table must exempt it from masquerading.
  hostProxyCtn = mkHost {
    proxy = {
      enable = true;
      location = "proxy";
      port = 3128;
    };
    guests = {
      proxy = {
        enable = true;
        kind = "container";
        id = 4;
        internet = true;
      };
      vclient = {
        enable = true;
        kind = "vm";
        id = 8;
        internet = false;
        proxy = {
          enable = true;
          allowHosts = ["c.example"];
        };
      };
    };
  };

  # A proxy container nested inside a container-host VM (`ch`, id 5 -> its
  # trunk IP `10.200.0.5`): the host reaches it at the VM's address, never at
  # the container's `trs1` IP.
  hostProxyInVm = mkHost {
    proxy = {
      enable = true;
      location = "proxy";
      port = 3128;
    };
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      proxy = {
        enable = true;
        kind = "container";
        id = 4;
        internet = true;
        host = "ch";
      };
      vclient = {
        enable = true;
        kind = "vm";
        id = 8;
        internet = false;
        proxy = {
          enable = true;
          allowHosts = ["d.example"];
        };
      };
    };
  };

  # DNS service guest (native container, id 3 -> `10.201.0.3`) with a VM client.
  hostDnsNative = mkHost {
    guests = {
      dns = {
        enable = true;
        kind = "container";
        id = 3;
        internet = true;
      };
      dev = {
        enable = true;
        kind = "vm";
        id = 7;
        internet = true;
        systemConfig = dnsResolverProbe;
      };
    };
    modules = [{tartarus.dns.location = "dns";}];
  };

  # DNS service guest nested inside a container-host VM (`netvm`, id 9): the
  # host resolves at the VM's trunk IP `10.200.0.9`; the nested client keeps
  # its own dnsmasq gateway.
  hostDnsNested = mkHost {
    guests = {
      netvm = {
        enable = true;
        kind = "vm";
        id = 9;
        internet = true;
        vm.containerHost.enable = true;
      };
      dns = {
        enable = true;
        kind = "container";
        id = 3;
        internet = true;
        host = "netvm";
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "netvm";
        systemConfig = dnsResolverProbe;
      };
      dev = {
        enable = true;
        kind = "vm";
        id = 7;
        internet = true;
        systemConfig = dnsResolverProbe;
      };
    };
    modules = [{tartarus.dns.location = "dns";}];
  };

  # A resolver that is itself a VM (id 3 -> `10.200.0.3`).
  hostDnsVmResolver = mkHost {
    guests = {
      dnsvm = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
      };
      dev = {
        enable = true;
        kind = "vm";
        id = 7;
        internet = true;
        systemConfig = dnsResolverProbe;
      };
    };
    modules = [{tartarus.dns.location = "dnsvm";}];
  };

  # `tartarus.dns.location` naming a guest that is not enabled must be refused.
  hostDnsMissing = mkHost {
    guests.dns = {
      enable = true;
      kind = "container";
      id = 3;
      internet = true;
    };
    modules = [{tartarus.dns.location = "ghost";}];
  };

  # Darwin: a VM client resolves at a nested resolver's container-host VM vmnet
  # address (`netvm`, id 9 -> `192.168.64.51`).
  hostDnsNestedDarwin = mkDarwinHostWith {
    guests = {
      netvm = {
        enable = true;
        kind = "vm";
        id = 9;
        internet = true;
        vm.containerHost.enable = true;
      };
      dns = {
        enable = true;
        kind = "container";
        id = 3;
        internet = true;
        host = "netvm";
      };
      dev = {
        enable = true;
        kind = "vm";
        id = 7;
        internet = true;
        systemConfig = dnsResolverProbe;
      };
    };
    modules = [{tartarus.dns.location = "dns";}];
  };

  # Nested `dns`/`proxy` service containers hosted by `ch` (id 5). §3(c): the
  # container-host VM must DNAT :53/:3128 on eth0 inward to the inner
  # container, and its dnsmasq upstream must be configurable. Built from a REAL
  # evaluated host so `tartarus.dns.location` / `tartarus.proxy.location` reach
  # the guest engine.
  chDnsProxyGuestSet = containerHost: {
    ch = {
      enable = true;
      kind = "vm";
      id = 5;
      internet = true;
      vm.containerHost = containerHost;
    };
    dns = {
      enable = true;
      kind = "container";
      id = 3;
      internet = true;
      host = "ch";
    };
    proxy = {
      enable = true;
      kind = "container";
      id = 4;
      internet = true;
      host = "ch";
    };
  };
  chDnsProxyModules = [
    {tartarus.dns.location = "dns";}
    {
      tartarus.proxy = {
        enable = true;
        location = "proxy";
        port = 3128;
      };
    }
  ];
  hostChDnsProxy = mkHost {
    guests = chDnsProxyGuestSet {enable = true;};
    modules = chDnsProxyModules;
  };
  hostChDnsProxyUpstream = mkHost {
    guests = chDnsProxyGuestSet {
      enable = true;
      dns.upstream = "192.168.64.51";
    };
    modules = chDnsProxyModules;
  };
  hostChDnsProxyDisabled = mkHost {
    guests = chDnsProxyGuestSet {
      enable = true;
      dns.enable = false;
    };
    modules = chDnsProxyModules;
  };

  # §3(c) fix D: a nested proxy host reached by two client kinds. The nested
  # client (`litellm`) stays on its own gateway; the host-side VM (`dev`) must
  # target the container-host VM's trunk IP, not the container's `trs1` IP.
  hostNestedProxyClient = mkHost {
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      proxy = {
        enable = true;
        kind = "container";
        id = 4;
        internet = true;
        host = "ch";
      };
      litellm = {
        enable = true;
        kind = "container";
        id = 12;
        internet = false;
        host = "ch";
        proxy = {
          enable = true;
          allowHosts = ["nested.example"];
        };
        systemConfig = proxyHostProbe;
      };
      dev = {
        enable = true;
        kind = "vm";
        id = 7;
        internet = false;
        proxy = {
          enable = true;
          allowHosts = ["dev.example"];
        };
        systemConfig = proxyHostProbe;
      };
    };
    modules = [
      {
        tartarus.proxy = {
          enable = true;
          location = "proxy";
          port = 3128;
        };
      }
    ];
  };

  # Darwin counterpart: the container-host VM `ch` (id 5) is reached at its
  # deterministic vmnet-shared address (5 + 42 = 192.168.64.47).
  hostNestedProxyClientDarwin = mkDarwinHostWith {
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      proxy = {
        enable = true;
        kind = "container";
        id = 4;
        internet = true;
        host = "ch";
      };
      dev = {
        enable = true;
        kind = "vm";
        id = 7;
        internet = false;
        proxy = {
          enable = true;
          allowHosts = ["dev.example"];
        };
        systemConfig = proxyHostProbe;
      };
    };
    modules = [
      {
        tartarus.proxy = {
          enable = true;
          location = "proxy";
          port = 3128;
        };
      }
    ];
  };

  hostBadStatic101 = mkHost {
    guests.big = {
      enable = true;
      kind = "vm";
      id = 101;
      internet = true;
    };
  };
  hostBadDup = mkHost {
    guests = {
      a = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
      };
      b = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
      };
    };
  };
  hostBadType = mkHost {
    guests.low = {
      enable = true;
      kind = "vm";
      id = 2;
      internet = true;
    };
  };

  # A guest that declares a `role` must be enabled: config.toml lists enabled
  # guests alone, so a disabled guest's role would silently do nothing. These
  # two hosts prove the assertion reads the full guest set, not the enabled one.
  hostRoleDisabledService = mkHost {
    guests = {
      svc = {
        enable = false;
        kind = "container";
        id = 12;
        role = "service";
      };
    };
  };
  hostRoleDisabledTemplate = mkHost {
    guests = {
      tmpl = {
        enable = false;
        kind = "vm";
        id = 3;
        role = "template";
      };
    };
  };
  # The same service enabled must evaluate cleanly, so the assertion is not
  # simply rejecting every service.
  hostRoleEnabledService = mkHost {
    guests = {
      svc = {
        enable = true;
        kind = "container";
        id = 12;
        role = "service";
      };
    };
  };

  # requires tests
  hostRequiresMissing = mkHost {
    guests = {
      a = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
        requires = ["ghost"];
      };
    };
  };
  hostRequiresCycle = mkHost {
    guests = {
      a = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
        requires = ["b"];
      };
      b = {
        enable = true;
        kind = "vm";
        id = 4;
        internet = true;
        requires = ["c"];
      };
      c = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        requires = ["a"];
      };
    };
  };

  # ==== container-host / resource-ceiling hosts =========================
  # Darwin argument containers need a Linux kernel, so one with no `host`
  # pointer must be rejected.
  hostDarwinContainerNoHost = mkDarwinHost {
    c = {
      enable = true;
      kind = "container";
      id = 4;
      internet = true;
    };
  };

  # Linux: a container-host VM plus an inner container pointing at it passes.
  hostContainerHostOk = mkHost {
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
      };
    };
  };

  # The named host does not exist.
  hostContainerUnknown = mkHost {
    guests.inner = {
      enable = true;
      kind = "container";
      id = 6;
      internet = true;
      host = "ghost";
    };
  };

  # The named guest exists but is a plain VM (containerHost disabled).
  hostContainerNotHost = mkHost {
    guests = {
      plain = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "plain";
      };
    };
  };

  # `vm.containerHost.enable` is VM-only.
  hostContainerHostOnContainer = mkHost {
    guests.bad = {
      enable = true;
      kind = "container";
      id = 6;
      internet = true;
      vm.containerHost.enable = true;
    };
  };

  # The host-wide `tartarus.containers.containerHost` default: a container with
  # no explicit `host` inherits it, so native-vs-nested stays transparent to the
  # guest author (Linux leaves it unset, Darwin names its container-host VM).
  hostCtnHostDefault = mkHost {
    modules = [{tartarus.containers.containerHost = "ch";}];
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
      };
    };
  };

  # A host-wide `containerHost` naming a plain VM (no `vm.containerHost`) is a
  # mistake and must be rejected rather than silently nesting nowhere.
  hostCtnHostDefaultBad = mkHost {
    modules = [{tartarus.containers.containerHost = "plain";}];
    guests = {
      plain = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
      };
    };
  };

  # `host` is container-only; a VM using it fails even when the target is a
  # valid container host.
  hostHostOnVm = mkHost {
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      v = {
        enable = true;
        kind = "vm";
        id = 7;
        internet = true;
        host = "ch";
      };
    };
  };

  # ==== P3: host-side predicate coverage ================================
  # A container-host VM `ch` with a nested `inner` and a native `box`. Only
  # `box` is host-side; `inner` lives on the VM's inner bridge (`10.202.0.6`)
  # and must never appear on the host container bridge (`trs1`).
  hostNestedAndNative = mkHost {
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
      };
      box = {
        enable = true;
        kind = "container";
        id = 7;
        internet = true;
      };
    };
  };
  nestedAndNativeNft = nftOf hostNestedAndNative;
  nestedAndNativeCtn = nestedAndNativeNft.tartarus_container.content;

  # ==== passwordless container sudo + container user namespacing =========
  # Feature 1: `tartarus.containers.sudoNoPassword` adds a scoped NOPASSWD rule
  # for the `container@<name>` units the CLI drives.
  hostSudoCtn = mkHost {
    guests.dns = {
      enable = true;
      kind = "container";
      id = 4;
      internet = true;
    };
    modules = [{tartarus.containers.sudoNoPassword.enable = true;}];
  };

  # Feature 2: a native container asking for its own user namespace.
  hostCtnPrivate = mkHost {
    guests.dns = {
      enable = true;
      kind = "container";
      id = 4;
      internet = true;
      privateUsers = "pick";
    };
  };

  # A share source whose filesystem cannot be ID-mapped (agenix's ramfs
  # `/run/agenix`) opts out so nspawn does not reject the bind with EINVAL.
  hostCtnPrivateShare = mkHost {
    guests.secrets = {
      enable = true;
      kind = "container";
      id = 5;
      internet = true;
      privateUsers = "pick";
      shares = [
        {
          tag = "secrets";
          source = "/run/agenix/example";
          mountPoint = "/etc/example-secrets";
          readOnly = true;
          idmap = false;
        }
      ];
    };
  };

  # A native container with an overlay share: the host domain binds the source
  # read-only at its lower path, never at the share's own mount point, and the
  # container evaluates the overlay mount + prepare service itself.
  hostCtnOverlay = mkHost {
    guests.oc = {
      enable = true;
      kind = "container";
      id = 7;
      internet = true;
      shares = [
        {
          tag = "opencode";
          source = "/host/opencode";
          mountPoint = "/home/user/.config/opencode";
          overlay = true;
          # Must still render the lower read-only.
          readOnly = false;
        }
      ];
    };
  };
  ctnOverlayGuests = mkGuestsFromHost hostCtnOverlay;
  ctnOverlay = ctnOverlayGuests.nixosConfigurations."ctn-oc";
  ctnOverlayFs = ctnOverlay.config.fileSystems."/home/user/.config/opencode";

  # The same overlay share in a private user namespace must render as an
  # id-mapped read-only bind of the lower.
  hostCtnOverlayPrivate = mkHost {
    guests.oc = {
      enable = true;
      kind = "container";
      id = 7;
      internet = true;
      privateUsers = "pick";
      shares = [
        {
          tag = "opencode";
          source = "/host/opencode";
          mountPoint = "/home/user/.config/opencode";
          overlay = true;
        }
      ];
    };
  };

  # Feature 3: a host-wide `tartarus.containers.privateUsers` default applies to
  # every container (native and nested) unless the guest overrides it. `box` is
  # a VM and must be left untouched by the default.
  hostCtnPrivateDefault = mkHost {
    modules = [{tartarus.containers.privateUsers = "pick";}];
    guests = {
      dns = {
        enable = true;
        kind = "container";
        id = 4;
        internet = true;
      };
      over = {
        enable = true;
        kind = "container";
        id = 5;
        internet = true;
        privateUsers = "no";
      };
      box = {
        enable = true;
        kind = "vm";
        id = 6;
        internet = true;
      };
    };
  };

  # `privateUsers` is container-only; a VM asking for it must be rejected.
  hostBadPrivateVm = mkHost {
    guests.box = {
      enable = true;
      kind = "vm";
      id = 5;
      internet = true;
      privateUsers = "pick";
    };
  };

  # A nested container that opts into the host proxy. The step-7 assertion
  # rejects it, but the option-level `tartarus.proxy.clients` must exclude it
  # defensively -- hence this host is only ever inspected through the option,
  # never through `assertionsPass` (the nested-proxy rejection has its own
  # fixture below).
  hostProxyNested = mkHost {
    proxy = {
      enable = true;
      location = "host";
      port = 3128;
      log = false;
    };
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = false;
        host = "ch";
        proxy = {
          enable = true;
          allowHosts = ["nested.example"];
        };
      };
      box = {
        enable = true;
        kind = "container";
        id = 7;
        internet = false;
        proxy = {
          enable = true;
          allowHosts = ["box.example"];
        };
      };
    };
  };
  proxyNestedClientNames = map (c: c.name) hostProxyNested.config.tartarus.proxy.clients;

  # A nested container with `autostart = true`: the autostart entry must be for
  # the host VM `ch`, not for `inner` (which the VM starts itself).
  hostNestedAutostart = mkHost {
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
        autostart = true;
      };
    };
  };
  nestedAutostartNames = map (g: g.name) hostNestedAutostart.config.tartarus.instances.autostart;

  # Both the host VM and its nested container ask for autostart: the two
  # requests must collapse to a single host VM unit.
  hostNestedAutostartDup = mkHost {
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        autostart = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
        autostart = true;
      };
    };
  };
  nestedAutostartDupNames = map (g: g.name) hostNestedAutostartDup.config.tartarus.instances.autostart;

  # Step-7 rejections: a nested container may not declare host-side relays or
  # route through the host proxy yet. Host services ARE supported: the
  # container-host VM stands in for its nested containers (DNAT to the host).
  hostNestedRelays = mkHost {
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
        relays = [{port = 8080;}];
      };
    };
  };
  hostNestedService = mkHost {
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
        services.sudoAuthProxy = true;
      };
    };
  };

  # ---- T6: host-side multi-listener derivation --------------------------
  # The host wiring collapses the requesting guests' transport markers into a
  # `server.listeners` list (one listener per distinct kind), replacing the
  # removed single-transport `lib.warn`/`throw`. Each fixture below forces one
  # interesting mix; the checks read the generated list off the host's HM user
  # config (the login username in this suite is `user`).

  # Two enabled host guests requesting sudo: a Linux VM (vsock) and a container
  # (tcp). The server must bind both listeners in one process.
  hostSudoMixedTransports = mkHost {
    guests = {
      vsockVm = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
        services.sudoAuthProxy = true;
      };
      tcpCtn = {
        enable = true;
        kind = "container";
        id = 4;
        internet = true;
        services.sudoAuthProxy = true;
      };
    };
  };

  # One guest asks for the SSH-forwarded `unix` transport, a second keeps the
  # default vsock callback. The old `unix`+callback combination threw; both
  # listeners must now coexist.
  hostSudoUnixPlusCallback = mkHost {
    guests = {
      unixVm = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
        services = {
          sudoAuthProxy = true;
          sudoAuthProxyTransport = "unix";
        };
      };
      vsockVm = {
        enable = true;
        kind = "vm";
        id = 4;
        internet = true;
        services.sudoAuthProxy = true;
      };
    };
  };

  # ssh-agent-proxy analogues: mixed vsock+tcp and unix+vsock.
  hostSshMixedTransports = mkHost {
    guests = {
      vsockVm = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
        services.sshAgentProxy = true;
      };
      tcpCtn = {
        enable = true;
        kind = "container";
        id = 4;
        internet = true;
        services.sshAgentProxy = true;
      };
    };
  };

  hostSshUnixPlusCallback = mkHost {
    guests = {
      unixVm = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
        services = {
          sshAgentProxy = true;
          sshAgentProxyTransport = "unix";
        };
      };
      vsockVm = {
        enable = true;
        kind = "vm";
        id = 4;
        internet = true;
        services.sshAgentProxy = true;
      };
    };
  };

  # clipboard-bridge analogue: its server used to collapse to a single
  # transport (vsock won), leaving the container with connection refused.
  hostClipMixedTransports = mkHost {
    guests = {
      vsockVm = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
        services.clipboardBridge = true;
      };
      tcpCtn = {
        enable = true;
        kind = "container";
        id = 4;
        internet = true;
        services.clipboardBridge = true;
      };
    };
  };

  # Two TCP callback kinds on one host: a `disableVsock` VM binds the VM bridge
  # and a container binds the container bridge. Both entries must get distinct
  # listener names or the module's unique-name assertion rejects the host.
  hostClipMixedTcpKinds = mkHost {
    guests = {
      tcpVm = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
        services = {
          clipboardBridge = true;
          disableVsock = true;
        };
      };
      tcpCtn = {
        enable = true;
        kind = "container";
        id = 4;
        internet = true;
        services.clipboardBridge = true;
      };
    };
  };

  # Force the home-manager assertions the nested host config carries (the host
  # level `internalAssertions` covers only tartarus's own list).
  homeAssertionsPass = host: let
    r = builtins.tryEval (
      all (assertion: assertion.assertion)
      host.config.home-manager.users.user.assertions
    );
  in
    r.success && r.value;

  # A container-host stand-in VM (`ch` serving its inner container's sudo
  # request, `disableVsock = true`) must yield exactly one `tcp` listener. This
  # is the same shape as `hostNestedService`, so reuse it rather than pay for a
  # second identical host evaluation.
  hostStandInTcpOnly = hostNestedService;

  # Read a host HM service's generated server `listeners` list, or `[]` when
  # forcing it throws (guards against a regression of the removed
  # mixed-transport `throw`). `deepSeq` forces every entry's `type`.
  hostServerListeners = host: svc: let
    value = host.config.home-manager.users.user.tartarus.${svc}.server.listeners;
    r = builtins.tryEval (builtins.deepSeq value value);
  in
    if r.success
    then r.value
    else [];

  hostServerKinds = host: svc: map (t: t.type) (hostServerListeners host svc);
  hasKind = kinds: kind: lib.elem kind kinds;

  # Nullable / "host" sentinel ceilings must type-check.
  hostMemNullHost = mkHost {
    guests = {
      a = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm = {
          mem = null;
          vcpu = "host";
        };
      };
      b = {
        enable = true;
        kind = "vm";
        id = 6;
        internet = true;
        vm = {
          mem = "host";
          vcpu = null;
        };
      };
    };
  };

  # A non-positive mem must fail the type check when the value is forced.
  hostMemBad = mkHost {
    guests.a = {
      enable = true;
      kind = "vm";
      id = 5;
      internet = true;
      vm.mem = -1;
    };
  };

  # ==== lifecycle hooks =================================================
  # A minimal host with one VM (`notes`), one container (`box`) and one
  # disabled VM (`ghost`). Host-wide hooks cover both kinds; `notes` carries a
  # per-guest hook; `ghost` carries one that must never be rendered.
  hostHooks = mkHost {
    guests = {
      notes = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
        hooks.start.after = [
          {
            command = "notes-up {name}";
            description = "Per-guest notes hook";
          }
        ];
      };
      box = {
        enable = true;
        kind = "container";
        id = 4;
        internet = true;
      };
      ghost = {
        enable = false;
        kind = "vm";
        id = 5;
        internet = true;
        hooks.start.after = [{command = "ghost-up {name}";}];
      };
    };
    modules = [
      {
        tartarus.hooks = {
          start.after = [
            {
              command = "host-up {name}";
              guests = ["*" "!vpn"];
              kinds = ["container"];
              timeout = 20;
              retries = 15;
              retryDelay = 2.0;
              description = "Host-wide hook";
            }
          ];
          stop.before = [{command = "host-down {name}";}];
        };
      }
    ];
  };

  hooksToml = hostHooks.config.home-manager.users.user.home.file.".config/tartarus/hooks.toml".text;
  # A hook-less host still renders the file (header only) when it has guests.
  hooksNoHooksToml =
    (mkHost {
      guests.only = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
      };
    })
    .config.home-manager.users.user.home.file.".config/tartarus/hooks.toml"
    .text;

  # One complete rendered host-wide block (`start.after`, every field set) and
  # the forced per-guest block for `notes` (`start.after`).
  hooksHostBlock = ''
    [[hooks]]
    event = "start"
    phase = "after"
    command = "host-up {name}"
    guests = ["*", "!vpn"]
    kinds = ["container"]
    timeout = 20.0
    retries = 15
    retry_delay = 2.0
    on_failure = "warn"
    description = "Host-wide hook"'';

  hooksGuestBlock = ''
    [[hooks]]
    event = "start"
    phase = "after"
    command = "notes-up {name}"
    guests = ["notes"]
    kinds = ["vm"]
    timeout = 30.0
    retries = 0
    retry_delay = 2.0
    on_failure = "warn"
    description = "Per-guest notes hook"'';

  # File offset of `block` inside `text`: everything before the first match is
  # `matchToString`'s captured prefix, so its `stringLength` is the block's
  # position. `99999` (past any realistic file) means "not found", which makes
  # an ordering comparison fail loudly instead of silently passing.
  hooksOffset = block: text: let
    found = builtins.match "(.*)${lib.strings.escapeRegex block}(.*)" text;
  in
    if found == null
    then 99999
    else builtins.stringLength (builtins.head found);

  # ==== rendered nftables ===============================================
  nftOf = host: host.config.networking.nftables.tables;
  # Split a kind's table content at the forward chain: everything before it is
  # the input chain (so "same chain as the guest rules" is a real assertion),
  # everything after it is the forward chain.
  inputPart = kind: content: head (splitString "chain ${kind}_forward {" content);
  forwardPart = kind: content: lib.elemAt (splitString "chain ${kind}_forward {" content) 1;

  hostOkNft = nftOf hostOk;
  # The generated CLI config. `nix/host/config.nix` emits only enabled guests,
  # so a disabled guest's name must never appear -- that absence is exactly what
  # the CLI guard (`Config.require_guest`) treats as "not enabled".
  configToml = hostOk.config.home-manager.users.user.home.file.".config/tartarus/config.toml".text;
  # A container-host VM (`ch`) plus its nested container (`inner`), rendered
  # through the same host module as configToml.
  containerHostToml = hostContainerHostOk.config.home-manager.users.user.home.file.".config/tartarus/config.toml".text;
  vmContent = hostOkNft.tartarus_vm.content;
  vmForward = forwardPart "vm" vmContent;
  ctnContent = hostOkNft.tartarus_container.content;
  ctnForward = forwardPart "container" ctnContent;
  natContent = hostOkNft.tartarus_nat.content;

  hostGuestNft = nftOf hostGuestProxy;
  vmForwardGuest = forwardPart "vm" hostGuestNft.tartarus_vm.content;
  ctnForwardGuest = forwardPart "container" hostGuestNft.tartarus_container.content;
  natGuest = hostGuestNft.tartarus_nat.content;
  vmInputGuest = inputPart "vm" hostGuestNft.tartarus_vm.content;

  # Native container proxy host + VM client.
  hostProxyCtnNft = nftOf hostProxyCtn;
  vmForwardProxyCtn = forwardPart "vm" hostProxyCtnNft.tartarus_vm.content;
  natProxyCtn = hostProxyCtnNft.tartarus_nat.content;

  # Nested container proxy host inside `ch`.
  hostProxyNestedNft = nftOf hostProxyInVm;
  vmForwardProxyNested = forwardPart "vm" hostProxyNestedNft.tartarus_vm.content;
  natProxyNested = hostProxyNestedNft.tartarus_nat.content;

  # DNS resolver firewall rules.
  hostDnsNativeNft = nftOf hostDnsNative;
  vmForwardDnsNative = forwardPart "vm" hostDnsNativeNft.tartarus_vm.content;
  ctnForwardDnsNative = forwardPart "container" hostDnsNativeNft.tartarus_container.content;
  hostDnsNestedNft = nftOf hostDnsNested;
  vmForwardDnsNested = forwardPart "vm" hostDnsNestedNft.tartarus_vm.content;

  # Engine-resolved resolver addresses per client kind (host -> guest chain).
  dnsNativeRecord = hostDnsNative.config.tartarus.instances.dnsResolver;
  dnsNativeGuests = mkGuestsFromHost hostDnsNative;
  dnsNestedGuests = mkGuestsFromHost hostDnsNested;
  dnsVmResolverGuests = mkGuestsFromHost hostDnsVmResolver;
  dnsNestedDarwinGuests = mkGuestsFromHostOn "aarch64-darwin" hostDnsNestedDarwin;

  # ==== rendered Squid config ===========================================
  squidClients = [
    {
      name = "vault";
      kind = "vm";
      ip = "10.200.0.3";
      allowHosts = ["example.com" ".example.com"];
    }
    {
      name = "box-net";
      kind = "container";
      ip = "10.201.0.6";
      allowHosts = [];
    }
  ];
  squidDefault = renderSquid {
    inherit lib;
    listenAddresses = ["10.200.0.1" "10.201.0.1"];
    port = 3128;
    log = false;
    clients = squidClients;
  };
  squidLogged = renderSquid {
    inherit lib;
    listenAddresses = ["10.200.0.1"];
    port = 3128;
    log = true;
    clients = squidClients;
  };

  # ==== mkGuests samples ================================================
  mkGuests = {
    hostSystem ? evalSystem,
    globalProxy,
    guests,
    # Host-level ceilings for `vm.mem = "host"` / `vm.vcpu = "host"` (P5). Left
    # out of the sample config entirely when null so the "option unset" path is
    # exercised faithfully.
    hostMemoryMiB ? null,
    hostCores ? null,
    # Host-wide `tartarus.containers.privateUsers`; omitted when null so the
    # "option unset" path is exercised faithfully.
    containersPrivateUsers ? null,
  }:
    self.lib.mkGuests {
      inherit inputs;
      nixpkgs = inputs.nixpkgs;
      system = evalSystem;
      inherit hostSystem;
      pkgs = pkgs;
      hostPkgs = pkgs;
      homeDir = "/home/user";
      config = {
        tartarus =
          {
            proxy = globalProxy;
            guests = guests;
          }
          // (lib.optionalAttrs (hostMemoryMiB != null) {inherit hostMemoryMiB;})
          // (lib.optionalAttrs (hostCores != null) {inherit hostCores;})
          // (lib.optionalAttrs (containersPrivateUsers != null) {
            containers.privateUsers = containersPrivateUsers;
          });
      };
    };

  # Like `mkGuests` but fed a *real* evaluated host config, so the engine sees
  # the derived `tartarus.instances` (notably `dnsResolver`). Used by the DNS
  # resolver probes, which need the full host -> engine chain.
  mkGuestsFromHostOn = hostSystem: host:
    self.lib.mkGuests {
      inherit inputs;
      nixpkgs = inputs.nixpkgs;
      system = evalSystem;
      inherit hostSystem;
      pkgs = pkgs;
      hostPkgs = pkgs;
      homeDir = "/home/user";
      config = host.config;
    };
  mkGuestsFromHost = mkGuestsFromHostOn evalSystem;

  dnsResolverOf = guests: namespace:
    guests.nixosConfigurations.${namespace}.config.environment.variables.TARTARUS_DNS_RESOLVER;

  # §3(c) nested dns/proxy DNAT + dnsmasq upstream, read off the evaluated VM.
  chDnsProxyGuests = mkGuestsFromHost hostChDnsProxy;
  chDnsProxyNft = chDnsProxyGuests.nixosConfigurations."vm-ch".config.networking.nftables.tables.tartarus_inner.content;
  chDnsProxyDnsmasq = chDnsProxyGuests.nixosConfigurations."vm-ch".config.services.dnsmasq.settings.server;
  chDnsProxyUpstreamGuests = mkGuestsFromHost hostChDnsProxyUpstream;
  chDnsProxyUpstreamDnsmasq = chDnsProxyUpstreamGuests.nixosConfigurations."vm-ch".config.services.dnsmasq.settings.server;
  chDnsProxyDisabledGuests = mkGuestsFromHost hostChDnsProxyDisabled;
  chDnsProxyDisabledEnable = chDnsProxyDisabledGuests.nixosConfigurations."vm-ch".config.services.dnsmasq.enable;

  # §3(c) fix D: a nested proxy host's client-specific address.
  nestedProxyClientGuests = mkGuestsFromHost hostNestedProxyClient;
  nestedProxyClientDarwinGuests = mkGuestsFromHostOn "aarch64-darwin" hostNestedProxyClientDarwin;
  proxyHostOf = guests: namespace:
    guests.nixosConfigurations.${namespace}.config.environment.variables.TARTARUS_PROXY_HOST;

  # The guest-side ssh-agent-proxy wiring: a single local allow-all proxy
  # server whose upstreams are the guest-local agent and the host's agent
  # (reached directly over vsock/tcp, or the SSH-forwarded unix socket) -- no
  # separate bridge process. Forcing the generated server TOML and its
  # `SSH_AUTH_SOCK` env file exercises the whole guest configuration.
  sshAgentGuestVmHome =
    (mkGuestsFromHost hostSshMixedTransports)
    .nixosConfigurations."vm-vsockVm".config.home-manager.users.user;
  sshAgentGuestServerOk = let
    r = builtins.tryEval (
      builtins.seq
      sshAgentGuestVmHome.home.file."/home/user/.config/ssh-agent-proxy/server.toml".source.drvPath
      true
    );
  in
    r.success && r.value;
  sshAgentGuestAuthSockOk = let
    r = builtins.tryEval (
      sshAgentGuestVmHome.home.file.".config/environment.d/60-tartarus-ssh-agent-server.conf".text
    );
  in
    r.success && r.value != "";

  # Host-side native container provisioning: the host declares the container as
  # a NixOS `containers.<name>` (what writes the /etc/nixos-containers/<name>.conf
  # registration), and the container gets a default route on its host bridge.
  dnsNativeCtn = dnsNativeGuests.nixosConfigurations."ctn-dns";

  envText = guests: name:
    guests.nixosConfigurations."vm-${name}".config.home-manager.users.user.home.file.".config/environment.d/10-tartarus.conf".text;

  envLinuxGuests = mkGuests {
    globalProxy = fullProxy;
    guests.vault = {
      enable = true;
      kind = "vm";
      id = 3;
      internet = false;
      proxy = {
        enable = true;
        allowHosts = ["example.com"];
      };
    };
  };
  envLinux = envText envLinuxGuests "vault";

  envGuestProxyGuests = mkGuests {
    globalProxy = {
      enable = true;
      location = "proxyvm";
      port = 3128;
    };
    guests = {
      proxyvm = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
      };
      vault = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = false;
        proxy.enable = true;
      };
    };
  };
  envGuestProxy = envText envGuestProxyGuests "vault";

  envDarwinGuests = mkGuests {
    hostSystem = "aarch64-darwin";
    globalProxy = fullProxy;
    guests.vault = {
      enable = true;
      kind = "vm";
      id = 3;
      internet = false;
      proxy.enable = true;
    };
  };
  envDarwin = envText envDarwinGuests "vault";

  # A Darwin guest with a firewall and all three host services: the in-guest
  # nftables output chain must accept the service ports at the vmnet gateway.
  fwDarwinGuests = mkGuests {
    hostSystem = "aarch64-darwin";
    globalProxy = fullProxy;
    guests.svc = {
      enable = true;
      kind = "vm";
      id = 20;
      internet = false;
      proxy.enable = true;
      firewall = {
        enable = true;
        location = "guest";
      };
      services = {
        sudoAuthProxy = true;
        sshAgentProxy = true;
        clipboardBridge = true;
      };
    };
  };
  fwDarwinNft = fwDarwinGuests.nixosConfigurations."vm-svc".config.networking.nftables.tables.tartarus.content;

  namesGuests = mkGuests {
    globalProxy.enable = false;
    guests = {
      vault = {
        enable = true;
        kind = "vm";
        id = 3;
        internet = true;
      };
      work = {
        enable = true;
        kind = "vm";
        id = null;
        internet = true;
      };
      box = {
        enable = true;
        kind = "container";
        id = 4;
        internet = true;
      };
      abox = {
        enable = true;
        kind = "container";
        id = null;
        internet = true;
      };
    };
  };

  # A container-host VM (`ch`) with one nested container (`inner`). Proves the
  # build engine declares `containers.inner` inside the VM's config and that the
  # inner container evaluates with inner-bridge addressing.
  chGuests = mkGuests {
    globalProxy.enable = false;
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
      };
    };
  };
  chVm = chGuests.nixosConfigurations."vm-ch";
  chInner = chGuests.nixosConfigurations."ctn-inner";

  # The same VM with one inner container opting into `autostart`, so the
  # per-inner `autoStart` mirroring (only opted-in inners autostart) can be
  # asserted against `chGuests`, where `inner` does not opt in.
  chAutoGuests = mkGuests {
    globalProxy.enable = false;
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
        autostart = true;
      };
    };
  };
  chAutoVm = chAutoGuests.nixosConfigurations."vm-ch";

  # The same nesting with the inner container asking for its own user namespace,
  # so its nested binds must be re-expressed as id-mapped `extraFlags` too.
  chPrivateGuests = mkGuests {
    globalProxy.enable = false;
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
        privateUsers = "pick";
      };
    };
  };
  chPrivateVm = chPrivateGuests.nixosConfigurations."vm-ch";

  # The host-wide `privateUsers` default must reach a *nested* container (whose
  # declaration lives inside the VM, with no access to the host's option).
  chPrivateDefaultGuests = mkGuests {
    globalProxy.enable = false;
    containersPrivateUsers = "pick";
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
      };
    };
  };
  chPrivateDefaultVm = chPrivateDefaultGuests.nixosConfigurations."vm-ch";

  # A container-host VM whose nested container requests host services, declares
  # a host relay, and has user shares + sharedFolder -- the feature-parity
  # fixture for the inner DNAT, share and bind-mount wiring.
  chRichGuests = mkGuests {
    globalProxy.enable = false;
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
        sharedFolder = true;
        services = {
          sudoAuthProxy = true;
          sshAgentProxy = true;
        };
        relays = [
          {port = 8080;}
          {
            port = 53;
            protocol = "udp";
          }
        ];
        shares = [
          {
            tag = "notes";
            source = "/host/notes";
            mountPoint = "/home/user/notes";
            readOnly = true;
          }
          {
            tag = "work";
            source = "/host/work";
            mountPoint = "/home/user/work";
          }
        ];
      };
    };
  };
  chRichVm = chRichGuests.nixosConfigurations."vm-ch";
  chRichNft = chRichVm.config.networking.nftables.tables.tartarus_inner.content;
  chRichBinds = chRichVm.config.containers.inner.bindMounts;

  # A proxy-only nested container: the VM must DNAT the proxy port to the host
  # gateway and drop the container's other direct egress.
  chProxyGuests = mkGuests {
    globalProxy = {
      enable = true;
      location = "host";
      port = 3128;
    };
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = false;
        host = "ch";
        proxy = {
          enable = true;
          allowHosts = ["nested.example"];
        };
      };
    };
  };
  chProxyVm = chProxyGuests.nixosConfigurations."vm-ch";
  chProxyNft = chProxyVm.config.networking.nftables.tables.tartarus_inner.content;
  chProxyFilter = chProxyVm.config.networking.nftables.tables.tartarus_inner_filter.content;

  # A Darwin container-host: a read-only inner share is store-snapshotted and so
  # must NOT cost a virtiofs device (Apple caps them at 26); the container binds
  # the snapshot path straight from /nix/store.
  chDarwinGuests = mkGuests {
    hostSystem = "aarch64-darwin";
    globalProxy.enable = false;
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
        shares = [
          {
            tag = "rosnap";
            # A non-store source. A repo-relative path becomes a /nix/store
            # path under `nix flake check`, and store paths are already
            # immutable, so they are never re-snapshotted.
            source = "/var/empty";
            mountPoint = "/home/user/rosnap";
            readOnly = true;
          }
        ];
      };
    };
  };
  chDarwinVm = chDarwinGuests.nixosConfigurations."vm-ch";
  chDarwinBinds = chDarwinVm.config.containers.inner.bindMounts;

  # Share transport: the engine defaults every VM share to virtiofs, while an
  # explicit Linux `proto = "9p"` opt-in is still honoured (and keeps the
  # mapped ownership fixup for writable shares).
  protoGuests = mkGuests {
    hostSystem = "x86_64-linux";
    globalProxy.enable = false;
    guests.v = {
      enable = true;
      kind = "vm";
      id = 7;
      internet = true;
      services.sshAgentProxy = true;
      shares = [
        {
          tag = "modern";
          source = "/host/modern";
          mountPoint = "/home/user/modern";
        }
        {
          tag = "legacy";
          source = "/host/legacy";
          mountPoint = "/home/user/legacy";
          proto = "9p";
        }
        {
          tag = "secrets";
          source = "/run/agenix/tartarus-dev";
          mountPoint = "/etc/tartarus-secrets";
          proto = "virtiofs";
          readOnly = true;
        }
      ];
    };
  };
  protoVm = protoGuests.nixosConfigurations."vm-v";

  # Runtime-mount staging share: Linux VMs get it, Darwin VMs and containers
  # must not.
  mountGuests = mkGuests {
    globalProxy.enable = false;
    guests.dev = {
      enable = true;
      kind = "vm";
      id = 3;
      internet = true;
    };
  };
  mountVm = mountGuests.nixosConfigurations."vm-dev";
  mountDarwinGuests = mkGuests {
    hostSystem = "aarch64-darwin";
    globalProxy.enable = false;
    guests.dev = {
      enable = true;
      kind = "vm";
      id = 3;
      internet = true;
    };
  };
  mountDarwinVm = mountDarwinGuests.nixosConfigurations."vm-dev";
  mountCtnGuests = mkGuests {
    globalProxy.enable = false;
    guests.dev = {
      enable = true;
      kind = "container";
      id = 4;
      internet = true;
    };
  };
  mountCtn = mountCtnGuests.nixosConfigurations."ctn-dev";

  # Overlay shares: the host source is exported read-only at
  # /run/tartarus/lower/<tag>, never at the share's own mount point, and the
  # guest mounts a writable overlay there. `readOnly = false` must not make the
  # lower writable.
  overlayGuests = mkGuests {
    hostSystem = "x86_64-linux";
    globalProxy.enable = false;
    guests.v = {
      enable = true;
      kind = "vm";
      id = 7;
      internet = true;
      shares = [
        {
          tag = "opencode";
          source = "/host/opencode";
          mountPoint = "/home/user/.config/opencode";
          overlay = true;
          readOnly = false;
        }
        {
          tag = "plain";
          source = "/host/plain";
          mountPoint = "/home/user/plain";
        }
      ];
    };
  };
  overlayVm = overlayGuests.nixosConfigurations."vm-v";
  overlayVmShares = overlayVm.config.microvm.shares;
  overlayVmFs = overlayVm.config.fileSystems."/home/user/.config/opencode";
  overlayVmPrepare = overlayVm.config.systemd.services."tartarus-overlay-prepare-opencode";

  # A Darwin host must reject any overlay share (vfkit ignores `readOnly` and
  # the store snapshot is root-owned).
  hostDarwinOverlay = mkDarwinHost {
    x = {
      enable = true;
      kind = "vm";
      id = 3;
      internet = true;
      shares = [
        {
          tag = "opencode";
          source = "/Users/user/.config/opencode";
          mountPoint = "/home/user/.config/opencode";
          overlay = true;
        }
      ];
    };
  };

  # A nested container's overlay share: the container-host VM exports the
  # source read-only under the inner directory, binds it into the nested
  # container at /run/tartarus/lower/<tag>, and the container mounts the
  # writable overlay itself.
  chOverlayGuests = mkGuests {
    hostSystem = "x86_64-linux";
    globalProxy.enable = false;
    guests = {
      ch = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.containerHost.enable = true;
      };
      inner = {
        enable = true;
        kind = "container";
        id = 6;
        internet = true;
        host = "ch";
        shares = [
          {
            tag = "opencode";
            source = "/host/opencode";
            mountPoint = "/home/user/.config/opencode";
            overlay = true;
          }
        ];
      };
    };
  };
  chOverlayVm = chOverlayGuests.nixosConfigurations."vm-ch";
  chOverlayCtn = chOverlayGuests.nixosConfigurations."ctn-inner";
  chOverlayBinds = chOverlayVm.config.containers.inner.bindMounts;

  # ==== P5: resource-ceiling resolution =================================
  # A plain VM keeps the numeric defaults (768 MiB / 1 vCPU) passed straight to
  # microvm.nix -- the regression guard for the retyped `vm.mem`/`vm.vcpu`.
  memDefaultVm =
    (mkGuests {
      globalProxy.enable = false;
      guests.v = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
      };
    })
    .nixosConfigurations."vm-v";

  # Explicit `null` must omit the definition so microvm.nix's own defaults win.
  # Pinned source: `nixos-modules/microvm/options.nix` -> mem default 512, vcpu
  # default 1.
  memNullVm =
    (mkGuests {
      globalProxy.enable = false;
      guests.v = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm = {
          mem = null;
          vcpu = null;
        };
      };
    })
    .nixosConfigurations."vm-v";

  # `"host"` resolves through the explicit host options at evaluation time.
  memHostVm =
    (mkGuests {
      globalProxy.enable = false;
      hostMemoryMiB = 4096;
      hostCores = 8;
      guests.v = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm = {
          mem = "host";
          vcpu = "host";
        };
      };
    })
    .nixosConfigurations."vm-v";

  # `"host"` with the matching host option unset must fail evaluation, not
  # silently fall back to a hypervisor default.
  memHostUnsetVm =
    (mkGuests {
      globalProxy.enable = false;
      guests.v = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm = {
          mem = "host";
          vcpu = "host";
        };
      };
    })
    .nixosConfigurations."vm-v";

  # ==== P6: memory ballooning ===========================================
  # Ballooning is on by default (Linux/QEMU VMs). These fixtures cover the
  # default, the opt-out, the `deflateOnOOM` override, and the Darwin gate.
  memBalloonDefaultVm =
    (mkGuests {
      globalProxy.enable = false;
      guests.v = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
      };
    })
    .nixosConfigurations."vm-v";

  memBalloonOffVm =
    (mkGuests {
      globalProxy.enable = false;
      guests.v = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.balloon.enable = false;
      };
    })
    .nixosConfigurations."vm-v";

  memBalloonNoDeflateVm =
    (mkGuests {
      globalProxy.enable = false;
      guests.v = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
        vm.balloon.deflateOnOOM = false;
      };
    })
    .nixosConfigurations."vm-v";

  # vfkit has no balloon device and throws if asked, so the engine must not wire
  # `microvm.balloon` on Darwin even though the option defaults to true.
  memBalloonDarwinVm =
    (mkGuests {
      hostSystem = "aarch64-darwin";
      globalProxy.enable = false;
      guests.v = {
        enable = true;
        kind = "vm";
        id = 5;
        internet = true;
      };
    })
    .nixosConfigurations."vm-v";

  # ==== standalone service modules ======================================
  # The three service packages must be usable from *any* NixOS/home-manager
  # config with no tartarus host/guest module anywhere in the closure. Each
  # check imports exactly one service module into a bare system/home config
  # and forces a derivation path; success proves the module is self-contained.
  bareNixos = {...}: {
    system.stateVersion = "26.05";
    networking.hostName = "standalone";
    fileSystems."/" = {
      device = "/dev/sda1";
      fsType = "ext4";
    };
    boot.loader.grub.enable = false;
  };

  mkStandaloneNixos = mod: cfg:
    lib.nixosSystem {
      system = evalSystem;
      modules = [bareNixos mod cfg];
    };

  # Force the full system derivation; a throw anywhere in the enabled module
  # makes `tryEval` return success=false.
  nixosDrvOk = host: let
    r = builtins.tryEval (builtins.seq host.config.system.build.toplevel.drvPath true);
  in
    r.success && r.value;

  # `_module.args.system` pins the platform independently of the evaluator so
  # the HM module's `isDarwin` branch matches the Linux `pkgs` used here.
  homeBase = {
    _module.args.system = evalSystem;
    home.username = "user";
    home.homeDirectory = "/home/user";
    home.stateVersion = "26.05";
  };

  mkStandaloneHm = mod: cfg:
    inputs.home-manager.lib.homeManagerConfiguration {
      inherit pkgs;
      modules = [mod homeBase cfg];
    };

  hmDrvOk = hm: let
    r = builtins.tryEval (builtins.seq hm.config.home.activationPackage.drvPath true);
  in
    r.success && r.value;

  # ---- nix/lib/shares.nix fixtures -------------------------------------
  darwin = platform.mk {
    hostSystem = "aarch64-darwin";
    kind = "vm";
    id = 3;
  };
  linux = platform.mk {
    hostSystem = "x86_64-linux";
    kind = "vm";
    id = 3;
  };
  vmReadOnlyShare = {
    tag = "zsh";
    source = "/home/user/.config/zsh";
    mountPoint = "/home/user/.config/zsh";
    proto = "virtiofs";
    readOnly = true;
  };
in {
  tests = {
    # ---- ids.nix: stable assignment ------------------------------------
    "ids/static-honored" =
      T (ids.assignIds {vault = {id = 3;};} == {vault = 3;}) "static id 3 not honored";
    "ids/auto-start-101" =
      T (ids.assignIds {work = {id = null;};} == {work = 101;}) "auto id does not start at 101";
    "ids/auto-sorted" =
      T
      (ids.assignIds {
          c = {id = null;};
          a = {id = null;};
          b = {id = null;};
        }
        == {
          a = 101;
          b = 102;
          c = 103;
        })
      "auto ids are not assigned in stable sorted order";

    # A forced id (3) does not push the autos around, lowering another guest
    # does not shift them, and removing the forced guest leaves them alone.
    # This is the "no shifting" invariant: autos are a pure function of the
    # sorted auto names and the *set* of forced ids, not of their values.
    "ids/forced-does-not-shift-autos" =
      T
      (let
        withForced3 = ids.assignIds {
          vault = {id = 3;};
          a = {id = null;};
          b = {id = null;};
        };
        withForced5 = ids.assignIds {
          vault = {id = 5;};
          a = {id = null;};
          b = {id = null;};
        };
        withoutForced = ids.assignIds {
          a = {id = null;};
          b = {id = null;};
        };
      in
        withForced3
        == {
          vault = 3;
          a = 101;
          b = 102;
        }
        && withForced5
        == {
          vault = 5;
          a = 101;
          b = 102;
        }
        && withoutForced
        == {
          a = 101;
          b = 102;
        })
      "lowering/removing a forced guest shifted an auto id";

    "ids/auto-skips-forced" =
      T
      (ids.assignIds {
          a = {id = null;};
          b = {id = 5;};
          c = {id = null;};
        }
        == {
          a = 101;
          b = 5;
          c = 102;
        })
      "auto assignment did not skip the forced id";

    "ids/formulas" =
      T
      (ids.mkVmIP 3
        == "10.200.0.3"
        && ids.mkVmIPNat 3 == "192.168.64.45"
        && ids.mkCtnIP 7 == "10.201.0.7"
        && ids.mkMac 3 == "02:00:00:00:00:03"
        && ids.mkMac 255 == "02:00:00:00:00:FF"
        && ids.mkCid 3 == 3)
      "id -> IP/MAC/CID formulas changed";

    # ---- names.nix ------------------------------------------------------
    "names/namespace" =
      T
      (names.namespace "vm" "vault"
        == "vm-vault"
        && names.namespace "container" "box" == "ctn-box"
        && names.kindPrefix "container" == "ctn")
      "guest namespace prefixes changed";

    # ---- platform.nix: Linux vs Darwin ----------------------------------
    "platform/linux-vm" =
      T
      (let
        p = platform.mk {
          hostSystem = "x86_64-linux";
          kind = "vm";
          id = 3;
        };
      in
        p.isLinux
        && !p.isDarwin
        && p.useVsock
        && p.guestIP == "10.200.0.3"
        && p.gateway == "10.200.0.1"
        && p.hostGateway == "10.200.0.1"
        && p.serviceHost == "2"
        && p.hypervisor == "qemu"
        && p.shareProto == "virtiofs")
      "Linux VM platform resolution changed";
    "platform/darwin-vm" =
      T
      (let
        p = platform.mk {
          hostSystem = "aarch64-darwin";
          kind = "vm";
          id = 3;
        };
      in
        p.isDarwin
        && !p.vsockAvailable
        && !p.useVsock
        && p.guestIP == "192.168.64.45"
        && p.gateway == "192.168.64.1"
        && p.hostGateway == "192.168.64.1"
        && p.serviceHost == "_gateway"
        && p.hypervisor == "vfkit"
        && p.shareProto == "virtiofs"
        && p.resolvedProxyHost == "192.168.64.1")
      "Darwin VM platform resolution changed";
    "platform/container-no-vsock" =
      T
      (let
        p = platform.mk {
          hostSystem = "x86_64-linux";
          kind = "container";
          id = 4;
        };
      in
        !p.vsockAvailable
        && !p.useVsock
        && p.guestIP == "10.201.0.4"
        && p.gateway == "10.201.0.1"
        && p.hostGateway == "10.201.0.1"
        && p.hypervisor == "qemu")
      "containers must never select VSOCK";

    # ---- nix/lib/shares.nix: macOS read-only snapshot policy ------------
    # Darwin needs a store snapshot for read-only shares (vfkit ignores
    # `readOnly`); Linux does not (the hypervisor enforces it); secrets and
    # the store itself are never copied.
    "shares/darwin-ro-snapshots" =
      T
      (sharePolicy.needsStoreSnapshot darwin vmReadOnlyShare)
      "a read-only Darwin share was not snapshotted";
    "shares/darwin-writable-not-snapshotted" =
      T
      (!sharePolicy.needsStoreSnapshot darwin (vmReadOnlyShare // {readOnly = false;}))
      "a writable Darwin share was snapshotted";
    "shares/linux-ro-not-snapshotted" =
      T
      (!sharePolicy.needsStoreSnapshot linux vmReadOnlyShare)
      "a Linux read-only share was snapshotted (hypervisor enforces it)";
    "shares/opt-out" =
      T
      (!sharePolicy.needsStoreSnapshot darwin (vmReadOnlyShare // {snapshot = false;}))
      "the `snapshot = false` opt-out was ignored";
    "shares/run-never-snapshotted" =
      T
      (!sharePolicy.needsStoreSnapshot darwin (vmReadOnlyShare // {source = "/run/agenix/tartarus-dev";}))
      "a /run source was copied into the store";
    "shares/store-never-snapshotted" =
      T
      (!sharePolicy.needsStoreSnapshot darwin (vmReadOnlyShare // {source = "/nix/store";}))
      "the Nix store was copied into itself";
    "shares/agenix-needs-no-posix-acl" =
      T
      (sharePolicy.needsNoPosixAcl {source = "/run/agenix/tartarus-dev";}
        && sharePolicy.needsNoPosixAcl {source = "/run/agenix.d/3/tartarus-dev";}
        && !(sharePolicy.needsNoPosixAcl {source = "/home/user/.config/zsh";}))
      "agenix ramfs source not flagged for disabling POSIX ACLs";

    "shares/proto-defaults-to-virtiofs" =
      T
      (let
        byTag = tag: lib.findFirst (s: s.tag == tag) null protoVm.config.microvm.shares;
        roStore = byTag "ro-store";
        modern = byTag "modern";
        legacy = byTag "legacy";
      in
        roStore
        != null
        && roStore.proto == "virtiofs"
        && modern != null
        && modern.proto == "virtiofs"
        && legacy != null
        && legacy.proto == "9p"
        && legacy.securityModel == "mapped")
      "share transport did not default to virtiofs / honour the Linux 9p opt-in";

    "shares/agenix-disables-posix-acl" =
      T
      (let
        byTag = tag: lib.findFirst (s: s.tag == tag) null protoVm.config.microvm.shares;
        secrets = byTag "secrets";
        modern = byTag "modern";
      in
        secrets
        != null
        && secrets.posixAcl == false
        && secrets.extraArgs == ["--inode-file-handles=never"]
        && modern.posixAcl == true
        && modern.extraArgs == [])
      "the agenix share did not disable virtiofsd POSIX ACLs / file handles";

    # ---- runtime-mounts staging share -----------------------------------
    "mounts/linux-vm-share" =
      T
      (let
        found = filter (s: s.tag == "tartarus-mounts") mountVm.config.microvm.shares;
        s = head found;
      in
        builtins.length found
        == 1
        && s.mountPoint == "/run/tartarus-mount/staging"
        && s.source == "/home/user/.local/state/tartarus/dev/mounts"
        && !(s.readOnly or false)
        && s.proto == "virtiofs")
      "the Linux VM runtime-mount staging share is missing or wrong";
    "mounts/darwin-vm-no-share" =
      T
      (lib.findFirst (s: s.tag == "tartarus-mounts") null mountDarwinVm.config.microvm.shares == null)
      "a Darwin VM was given the runtime-mount staging share";
    "mounts/container-no-share" =
      T
      (lib.findFirst (s: s.tag == "tartarus-mounts") null (lib.attrByPath ["microvm" "shares"] [] mountCtn.config) == null)
      "a container was given the runtime-mount staging share";
    "mounts/lib-default-root" =
      T
      (mountsLib.resolve {
          hostHome = "/home/user";
          name = "dev";
        }
        == "/home/user/.local/state/tartarus/dev/mounts")
      "the default runtime-mount root changed";
    "mounts/lib-override" =
      T
      (mountsLib.resolve {
          envValue = "/tmp/x";
          hostHome = "/home/user";
          name = "dev";
        }
        == "/tmp/x")
      "TARTARUS_MOUNT_ROOT did not override the runtime-mount root";

    "mounts/linux-vm-service" =
      T
      (let
        service = mountVm.config.systemd.services.tartarus-mount or null;
        asText = value:
          if builtins.isList value
          then concatStringsSep " " (map builtins.toString value)
          else builtins.toString value;
        exec =
          if service == null
          then ""
          else asText (service.serviceConfig.ExecStart or "");
        environment =
          if service == null
          then []
          else (service.serviceConfig.Environment or []);
      in
        service
        != null
        && (service.wantedBy or []) == ["multi-user.target"]
        && hasInfix "tartarus-mount serve" exec
        && service.serviceConfig.RuntimeDirectory == "tartarus-mount"
        && lib.any (entry: hasInfix "TARTARUS_MOUNT_USER=user" entry) environment
        && lib.any (entry: hasInfix "TARTARUS_MOUNT_GROUP=users" entry) environment)
      "the Linux VM runtime-mount helper service is missing or misconfigured";
    "mounts/linux-vm-helper-in-path" =
      T
      (lib.any (p: (p.name or "") == "tartarus-mount") mountVm.config.environment.systemPackages)
      "the runtime-mount helper is not in the guest system PATH";
    "mounts/darwin-vm-no-service" =
      T
      (let
        result = builtins.tryEval (mountDarwinVm.config.systemd.services ? tartarus-mount);
      in
        if result.success
        then !result.value
        else true)
      "a Darwin VM was given the runtime-mount helper service";
    "mounts/container-no-service" =
      T
      (let
        result = builtins.tryEval (mountCtn.config.systemd.services ? tartarus-mount);
      in
        if result.success
        then !result.value
        else true)
      "a container was given the runtime-mount helper service";

    "agent/headless-starts-with-user-manager" =
      T
      (protoVm.config.home-manager.users.user.systemd.user.services.ssh-agent-proxy.Install.WantedBy
        == ["default.target"])
      "the ssh-agent proxy was not moved to default.target in a headless guest";

    # ---- overlay shares -------------------------------------------------
    "shares/overlay-vm-lower" =
      T
      (let
        byTag = tag: lib.findFirst (s: s.tag == tag) null overlayVmShares;
        lower = byTag "opencode";
      in
        lower
        != null
        && lower.mountPoint == "/run/tartarus/lower/opencode"
        && (lower.readOnly or false)
        && lib.all (s: s.mountPoint != "/home/user/.config/opencode") overlayVmShares
        && byTag "plain" != null)
      "an overlay share was not exported as a forced read-only lower";
    "shares/overlay-vm-filesystem" =
      T
      (overlayVmFs.fsType
        == "overlay"
        && overlayVmFs.device == "overlay"
        && lib.any (o: o == "lowerdir=/run/tartarus/lower/opencode") overlayVmFs.options
        && lib.any (o: o == "upperdir=/home/user/.local/state/tartarus/overlay-shares/opencode/upper") overlayVmFs.options
        && lib.any (o: o == "workdir=/home/user/.local/state/tartarus/overlay-shares/opencode/work") overlayVmFs.options
        && lib.any (o: o == "userxattr") overlayVmFs.options
        && lib.any (o: o == "x-systemd.requires=tartarus-overlay-prepare-opencode.service") overlayVmFs.options
        && overlayVmFs.depends == ["/run/tartarus/lower/opencode"])
      "the guest overlay filesystem is not configured correctly";
    "shares/overlay-vm-prepare-service" =
      T
      (overlayVmPrepare.serviceConfig.Type
        == "oneshot"
        && hasInfix "-o user -g users" overlayVmPrepare.serviceConfig.ExecStart
        && hasInfix "/home/user/.local/state/tartarus/overlay-shares/opencode/upper" overlayVmPrepare.serviceConfig.ExecStart
        && hasInfix "/home/user/.local/state/tartarus/overlay-shares/opencode/work" overlayVmPrepare.serviceConfig.ExecStart
        && overlayVmPrepare.unitConfig.DefaultDependencies == false
        && lib.elem "/home/user" overlayVmPrepare.unitConfig.RequiresMountsFor
        && lib.elem "/run/tartarus/lower/opencode" overlayVmPrepare.unitConfig.RequiresMountsFor)
      "the overlay prepare service is missing ownership/ordering";

    "assertions/darwin-overlay-rejected" =
      T (!assertionsPass hostDarwinOverlay) "a Darwin host with an overlay share was accepted";

    # ---- host assertions ------------------------------------------------
    "assertions/good-host-passes" =
      T (assertionsPass hostOk) "a valid host configuration was rejected";
    "assertions/internet-x-proxy-exclusive" =
      T (!assertionsPass hostBadInternetProxy) "internet=true + proxy.enable=true was accepted";
    "assertions/proxy-requires-global" =
      T (!assertionsPass hostBadProxyNoGlobal) "per-guest proxy without global proxy was accepted";
    "assertions/proxy-location-missing" =
      T (!assertionsPass hostBadLocationMissing) "proxy.location naming an unknown guest was accepted";
    "assertions/proxy-location-container" =
      T (assertionsPass hostLocationContainer) "proxy.location naming an enabled internet container was rejected";
    "assertions/proxy-location-no-internet" =
      T (!assertionsPass hostBadLocationNoInternet) "proxy.location naming a non-internet VM was accepted";
    "assertions/proxy-location-guest-ok" =
      T (assertionsPass hostGuestProxy) "a valid guest-hosted proxy was rejected";
    "assertions/id-101-rejected" =
      T (!assertionsPass hostBadStatic101) "static id 101 (auto range) was accepted";
    "assertions/id-duplicate-rejected" =
      T (!assertionsPass hostBadDup) "duplicate static ids were accepted";
    "assertions/id-type-rejected" =
      T (!assertionsPass hostBadType) "id = 2 (reserved) type check did not fire";
    "assertions/darwin-host-firewall-rejected" =
      T (!assertionsPass hostBadFirewallDarwin) "firewall.location=host was accepted on Darwin";
    "assertions/darwin-guest-firewall-ok" =
      T (assertionsPass hostDarwinGuestFw) "firewall.location=guest was rejected on Darwin";
    "assertions/darwin-guest-proxy-ok" =
      T (assertionsPass hostDarwinGuestProxyOk) "valid Darwin guest-hosted proxy was rejected";
    "assertions/requires-missing-rejected" =
      T (!assertionsPass hostRequiresMissing) "requires naming a disabled/missing guest was accepted";
    "assertions/requires-cycle-rejected" =
      T (!assertionsPass hostRequiresCycle) "requires cycle was accepted";

    # ---- guest role: a role requires an enabled guest -------------------
    "assertions/role-disabled-service-rejected" =
      T (!assertionsPass hostRoleDisabledService) "a disabled service guest was accepted";
    "assertions/role-disabled-template-rejected" =
      T (!assertionsPass hostRoleDisabledTemplate) "a disabled template guest was accepted";
    "assertions/role-enabled-service-ok" =
      T (assertionsPass hostRoleEnabledService) "a valid enabled service guest was rejected";

    # ---- container-host pointer + resource ceilings ---------------------
    "assertions/darwin-container-needs-host-rejected" =
      T (!assertionsPass hostDarwinContainerNoHost) "a Darwin container without a host was accepted";
    "assertions/container-host-ok" =
      T (assertionsPass hostContainerHostOk) "a valid container host + inner container was rejected";
    "assertions/container-host-unknown-rejected" =
      T (!assertionsPass hostContainerUnknown) "a container naming an unknown host was accepted";
    "assertions/container-host-not-a-host-rejected" =
      T (!assertionsPass hostContainerNotHost) "a container naming a non-container-host VM was accepted";
    "assertions/containerhost-on-container-rejected" =
      T (!assertionsPass hostContainerHostOnContainer) "vm.containerHost.enable on a container was accepted";
    "assertions/host-on-vm-rejected" =
      T (!assertionsPass hostHostOnVm) "`host` on a kind = \"vm\" guest was accepted";
    "assertions/dns-location-ok" =
      T (assertionsPass hostDnsNative) "a valid `tartarus.dns.location` was rejected";
    "assertions/dns-location-missing-rejected" =
      T (!assertionsPass hostDnsMissing) "`tartarus.dns.location` naming an unknown guest was accepted";
    "types/mem-null-and-host-ok" =
      T (assertionsPass hostMemNullHost && resourceFieldsOk hostMemNullHost) "null/\"host\" mem or vcpu was rejected";
    "types/mem-bad-rejected" =
      T (!resourceFieldsOk hostMemBad) "vm.mem = -1 did not fail the type check";

    # ---- P5: mem/vcpu resolution into microvm.nix -----------------------
    "types/mem-defaults-numeric" =
      T
      (memDefaultVm.config.microvm.mem == 768 && memDefaultVm.config.microvm.vcpu == 1)
      "numeric defaults (768/1) were not passed through to microvm.nix";
    # Pinned microvm.nix default: mem = 512, vcpu = 1.
    "types/mem-null-uses-hypervisor-default" =
      T
      (memNullVm.config.microvm.mem == 512 && memNullVm.config.microvm.vcpu == 1)
      "mem/vcpu = null did not fall through to microvm.nix's defaults (512/1)";
    "types/mem-host-resolves" =
      T
      (memHostVm.config.microvm.mem == 4096 && memHostVm.config.microvm.vcpu == 8)
      "\"host\" did not resolve to tartarus.hostMemoryMiB / tartarus.hostCores";
    "types/mem-host-unset-throws" =
      T
      (let
        r = builtins.tryEval (builtins.deepSeq memHostUnsetVm.config.microvm.mem true);
      in
        !r.success)
      "\"host\" with an unset host option did not fail evaluation";

    # ---- P6: memory ballooning ------------------------------------------
    "types/balloon-default-on" =
      T
      (memBalloonDefaultVm.config.microvm.balloon && memBalloonDefaultVm.config.microvm.deflateOnOOM)
      "memory ballooning is not enabled by default on a Linux VM";
    "types/balloon-opt-out" =
      T (!memBalloonOffVm.config.microvm.balloon) "vm.balloon.enable = false did not disable ballooning";
    "types/balloon-deflate-override" =
      T
      (memBalloonNoDeflateVm.config.microvm.balloon && !memBalloonNoDeflateVm.config.microvm.deflateOnOOM)
      "vm.balloon.deflateOnOOM override did not reach microvm.deflateOnOOM";
    "types/balloon-darwin-gated-off" =
      T
      (!memBalloonDarwinVm.config.microvm.balloon)
      "ballooning was wired on Darwin (vfkit has no balloon device)";

    # ---- inner containers on a container-host VM (P2 build engine) ------
    # A nested container is Linux-inner regardless of the host platform: the
    # darwin hostSystem below must not change its address/bridge.
    "platform/inner-container-addressing" =
      T
      (let
        pl = platform.mk {
          hostSystem = "aarch64-darwin";
          kind = "container";
          id = 6;
          inHostVm = true;
        };
      in
        pl.guestIP
        == "10.202.0.6"
        && pl.gateway == "10.202.0.1"
        && pl.hostGateway == "192.168.64.1"
        && pl.hostIP == "10.202.0.1"
        && pl.subnet == "10.202.0.0/24"
        && !pl.isDarwin
        && !pl.vsockAvailable
        && !pl.useVsock
        && pl.bridge == "trs2")
      "inner-container platform resolution changed";
    "platform/inner-container-constants" =
      T
      (ids.innerBridge
        == "trs2"
        && ids.innerSubnet == "10.202.0.0/24"
        && ids.innerHostIP == "10.202.0.1"
        && ids.mkInnerIP 6 == "10.202.0.6")
      "ids.nix inner constants changed";
    # A nested container on a Linux host reaches the physical host at the host
    # VM's trunk gateway (its own gateway is the inner bridge).
    "platform/inner-container-linux-host-gateway" =
      T
      (let
        pl = platform.mk {
          hostSystem = "x86_64-linux";
          kind = "container";
          id = 6;
          inHostVm = true;
        };
      in
        pl.gateway == "10.202.0.1" && pl.hostGateway == "10.200.0.1")
      "inner-container host gateway on Linux changed";

    "container-host/configurations" =
      T
      (attrNames chGuests.nixosConfigurations
        == ["ctn-inner" "vm-ch"]
        && attrNames chGuests.packages.${evalSystem} == ["vm-ch"])
      "container-host mkGuests output names changed";

    # The VM's config must declare the nested container and wire the bridge
    # model: hostBridge + privateNetwork, persistent state. `autoStart` mirrors
    # the inner guest's own `autostart`, so a non-opted-in inner stays down.
    "container-host/nested-declared" =
      T
      (chVm.config.containers ? inner
        && chVm.config.containers.inner.hostBridge == "trs2"
        && chVm.config.containers.inner.privateNetwork
        && chVm.config.containers.inner.autoStart == false
        && chVm.config.containers.inner.ephemeral == false)
      "containers.inner bridge/network flags changed";

    # Only the nested containers that opt into `autostart` come up with the VM.
    "container-host/nested-autostart-mirrors-guest" =
      T
      (chAutoVm.config.containers.inner.autoStart && !chVm.config.containers.inner.autoStart)
      "a nested container's autoStart does not mirror its own `autostart`";

    # The host CLI drives a nested container's unit over key-only root SSH
    # (`ssh root@<vm> systemctl ... container@<name>`), so the container-host VM
    # permits public-key root login with the same key the `user` account trusts.
    # A non-container-host VM keeps the base default of no root login.
    "container-host/nested-control-root-ssh" =
      T
      (chVm.config.services.openssh.settings.PermitRootLogin
        == "prohibit-password"
        && chVm.config.users.users.root.openssh.authorizedKeys.keys
        == chVm.config.users.users.user.openssh.authorizedKeys.keys
        && envLinuxGuests.nixosConfigurations."vm-vault".config.services.openssh.settings.PermitRootLogin == "no")
      "the container-host VM's root SSH for nested-container control is misconfigured";

    "container-host/nested-bindmounts" =
      T
      (chVm.config.containers.inner.bindMounts ? "/etc/tartarus/ssh"
        && chVm.config.containers.inner.bindMounts ? "/etc/tartarus/x509"
        && chVm.config.containers.inner.bindMounts."/etc/tartarus/ssh".isReadOnly
        && chVm.config.containers.inner.bindMounts."/etc/tartarus/x509".isReadOnly
        # The SSH host key is staged root-owned; the X509 client material binds
        # the live cert share directly (guest-user owned), so the ssh-agent /
        # sudo-auth clients can read `client.key`.
        && chVm.config.containers.inner.bindMounts."/etc/tartarus/ssh".hostPath
        == "/run/tartarus-inner/inner/ssh"
        && chVm.config.containers.inner.bindMounts."/etc/tartarus/x509".hostPath
        == "/var/lib/tartarus-inner/certs/x509/inner")
      "containers.inner key bind mounts are missing or wrong";

    "container-host/nested-private-users-idmap" =
      T
      (chPrivateVm.config.containers.inner.privateUsers
        == "pick"
        && chPrivateVm.config.containers.inner.bindMounts == {}
        && lib.any
        (f: hasInfix ":/etc/tartarus/ssh:idmap" f)
        chPrivateVm.config.containers.inner.extraFlags)
      "a nested privateUsers container did not get id-mapped extraFlags";

    # Native (host-side) containers must be declared as NixOS `containers.<name>`
    # so activation writes the `/etc/nixos-containers/<name>.conf` registration
    # the CLI keys off; without it `trs list` reports "not provisioned".
    "host-containers/native-declared" =
      T
      (hostDnsNative.config.containers ? dns
        && hostDnsNative.config.containers.dns.hostBridge == "trs1"
        && hostDnsNative.config.containers.dns.privateNetwork
        && hostDnsNative.config.containers.dns.ephemeral == false
        && hostDnsNative.config.containers.dns.bindMounts ? "/etc/tartarus/ssh"
        && hostDnsNative.config.containers.dns.bindMounts ? "/etc/tartarus/x509"
        && hostDnsNative.config.containers.dns.bindMounts."/etc/tartarus/ssh".isReadOnly)
      "a native container guest is not declared as a host `containers.<name>`";

    # A native container's CA directories are bind-mounted straight from the
    # per-host machines dir (containers/<name>), unlike the nested path which
    # stages the SSH key inside the container-host VM.
    "host-containers/native-bindmounts" =
      T
      (hostDnsNative.config.containers.dns.bindMounts."/etc/tartarus/ssh".hostPath
        == "${hostDnsNative.config.tartarus.ca.ssh.machinesDir}/containers/dns"
        && hostDnsNative.config.containers.dns.bindMounts."/etc/tartarus/x509".hostPath
        == "${hostDnsNative.config.tartarus.ca.x509.machinesDir}/containers/dns")
      "a native container's CA bind mounts are wrong";

    # Nested-only hosts must declare no host-side container (their `.conf`
    # lives inside the container-host VM, not on the host).
    "host-containers/nested-not-declared" =
      T (hostDnsNested.config.containers == {})
      "a nested container leaked into the host `containers` set";

    # A native container runs on the host bridge with `privateNetwork`, so it
    # needs its default route declared in-guest (nixos-container only installs
    # one in the point-to-point hostAddress/localAddress model).
    "host-containers/native-gateway" =
      T
      (dnsNativeCtn.config.networking.defaultGateway.address
        == "10.201.0.1"
        && dnsNativeCtn.config.networking.defaultGateway.interface == "eth0")
      "a native container did not get a default route via its host bridge";

    # Every guest gets a stable `host`/`host.trs` alias for the physical host,
    # where `relays` are exposed. A native container reaches its bridge gateway;
    # a nested container reaches the container-host VM's upstream gateway (its
    # own gateway only NATs outward); a Darwin VM reaches the vmnet gateway.
    "guest-network/host-alias-native-container" =
      T
      (dnsNativeCtn.config.networking.hosts."10.201.0.1" == ["host" "host.trs"])
      "a native container's `host` alias is missing or points elsewhere";

    "guest-network/host-alias-nested-container" =
      T
      (chInner.config.networking.hosts."10.200.0.1" == ["host" "host.trs"])
      "a nested container's `host` alias is not the physical host gateway";

    "guest-network/host-alias-darwin-vm" =
      T
      (fwDarwinGuests.nixosConfigurations."vm-svc".config.networking.hosts."192.168.64.1"
        == ["host" "host.trs"])
      "a Darwin VM's `host` alias is not the vmnet gateway";

    # Passwordless container sudo: a scoped NOPASSWD rule for `systemctl <verb>
    # container@*` is emitted (and only that command).
    "host-containers/sudo-no-password" =
      T
      (let
        cmds = lib.concatMap (r: r.commands) hostSudoCtn.config.security.sudo.extraRules;
      in
        lib.any
        (c:
          c.command
          == "/run/current-system/sw/bin/systemctl start container@*"
          && lib.elem "NOPASSWD" c.options)
        cmds)
      "tartarus.containers.sudoNoPassword did not add the passwordless container rule";

    # A private user namespace moves the CA binds off plain `bindMounts` onto
    # id-mapped nspawn binds (`extraFlags`) and sets `privateUsers` through.
    "host-containers/private-users-idmap-binds" =
      T
      (hostCtnPrivate.config.containers.dns.privateUsers
        == "pick"
        && hostCtnPrivate.config.containers.dns.bindMounts == {}
        && (let
          flags = hostCtnPrivate.config.containers.dns.extraFlags;
          expected = "--bind-ro=${hostCtnPrivate.config.tartarus.ca.ssh.machinesDir}/containers/dns:/etc/tartarus/ssh:idmap";
        in
          lib.any (f: f == expected) flags))
      "privateUsers did not re-express the CA binds as id-mapped extraFlags";

    # A share can opt out of id-mapping when its source filesystem cannot
    # support it (agenix's ramfs): the bind stays plain while all other binds
    # remain id-mapped.
    "host-containers/private-users-share-idmap-optout" =
      T
      (let
        flags = hostCtnPrivateShare.config.containers.secrets.extraFlags;
        plain = "--bind-ro=/run/agenix/example:/etc/example-secrets";
        idmapped = "${plain}:idmap";
      in
        lib.elem plain flags
        && !(lib.elem idmapped flags)
        && lib.any (f: hasInfix ":/etc/tartarus/ssh:idmap" f) flags)
      "a share with `idmap = false` was still emitted as an id-mapped bind";

    "host-containers/overlay-bind" =
      T
      (hostCtnOverlay.config.containers.oc.bindMounts ? "/run/tartarus/lower/opencode"
        && hostCtnOverlay.config.containers.oc.bindMounts."/run/tartarus/lower/opencode".hostPath == "/host/opencode"
        && hostCtnOverlay.config.containers.oc.bindMounts."/run/tartarus/lower/opencode".isReadOnly
        && !(hostCtnOverlay.config.containers.oc.bindMounts ? "/home/user/.config/opencode"))
      "a native container did not bind the overlay source read-only at its lower";
    "host-containers/overlay-guest-filesystem" =
      T
      (ctnOverlayFs.fsType
        == "overlay"
        && lib.any (o: o == "lowerdir=/run/tartarus/lower/opencode") ctnOverlayFs.options
        && lib.any (o: o == "upperdir=/home/user/.local/state/tartarus/overlay-shares/opencode/upper") ctnOverlayFs.options
        && ctnOverlay.config.systemd.services ? "tartarus-overlay-prepare-opencode")
      "the native container did not evaluate the overlay mount/prepare service";
    "host-containers/overlay-private-users-idmap" =
      T
      (let
        flags = hostCtnOverlayPrivate.config.containers.oc.extraFlags;
      in
        hostCtnOverlayPrivate.config.containers.oc.bindMounts
        == {}
        && lib.elem "--bind-ro=/host/opencode:/run/tartarus/lower/opencode:idmap" flags)
      "a privateUsers overlay share was not rendered as an id-mapped read-only lower bind";

    # A host-wide `tartarus.containers.privateUsers` default applies to every
    # container, is overridable per guest, and leaves VMs alone.
    "host-containers/private-users-host-default" =
      T
      (hostCtnPrivateDefault.config.containers.dns.privateUsers
        == "pick"
        && hostCtnPrivateDefault.config.containers.dns.bindMounts == {}
        && lib.any
        (f: hasInfix ":/etc/tartarus/ssh:idmap" f)
        hostCtnPrivateDefault.config.containers.dns.extraFlags
        && hostCtnPrivateDefault.config.containers.over.privateUsers == "no"
        && hostCtnPrivateDefault.config.containers.over.bindMounts
        ? "/etc/tartarus/ssh")
      "the host-wide privateUsers default was not applied or not overridable";

    "assertions/private-users-host-default-vm-ok" =
      T
      (assertionsPass hostCtnPrivateDefault)
      "a VM on a host with a container privateUsers default was rejected";

    "assertions/private-users-vm-rejected" =
      T (!assertionsPass hostBadPrivateVm) "a VM with `privateUsers` was accepted";

    # A host-wide `tartarus.containers.containerHost` nests every container
    # without an explicit `host`, so the guest author never annotates
    # native-vs-nested per host.
    "host-containers/containerhost-default-resolves" =
      T
      (hostCtnHostDefault.config.tartarus.instances.guests.inner.host
        == "ch"
        && !(lib.elem "inner" hostCtnHostDefault.config.tartarus.instances.container.hostSideNames)
        && lib.elem "inner" hostCtnHostDefault.config.tartarus.instances.container.enabledNames)
      "the host-wide containerHost default did not nest a host-less container";

    "assertions/containerhost-default-bad-rejected" =
      T
      (!(assertionsPass hostCtnHostDefaultBad))
      "a containerHost naming a non-container-host VM was accepted";

    # The host-wide default must also reach a nested (container-host) container.
    "container-host/nested-private-users-host-default" =
      T
      (chPrivateDefaultVm.config.containers.inner.privateUsers
        == "pick"
        && chPrivateDefaultVm.config.containers.inner.bindMounts == {}
        && lib.any
        (f: hasInfix ":/etc/tartarus/ssh:idmap" f)
        chPrivateDefaultVm.config.containers.inner.extraFlags)
      "the host-wide privateUsers default did not reach a nested container";

    # Feature parity: a nested container's services, relays and shares are wired
    # into the container-host VM (the VM DNATs services/relays out to the host /
    # inner address and holds the shares, then bind-mounts them inward).
    "container-host/nested-service-dnat" =
      T
      (hasInfix "ip daddr 10.202.0.1 tcp dport { 65001, 65000 } counter dnat ip to 10.200.0.1" chRichNft)
      "the nested container's host-service ports are not DNATed to the VM gateway";
    "container-host/nested-relay-dnat" =
      T
      (hasInfix "iifname \"eth0\" tcp dport 8080 counter dnat ip to 10.202.0.6:8080" chRichNft
        && hasInfix "iifname \"trs2\" ip daddr 10.202.0.1 udp dport 53 counter dnat ip to 10.202.0.6:53" chRichNft)
      "the nested container's relays are not DNATed (host and inner-service paths)";
    "container-host/nested-shares-mounted" =
      T
      (let
        byTag = tag: lib.findFirst (s: s.tag == tag) null chRichVm.config.microvm.shares;
        notes = byTag "ti6-s-notes";
        work = byTag "ti6-s-work";
        shared = byTag "ti-shared";
        certsSsh = byTag "ti-certs-ssh";
        certsX509 = byTag "ti-certs-x509";
      in
        notes
        != null
        && notes.mountPoint == "/var/lib/tartarus-inner/inner/shares/notes"
        && (notes.readOnly or false)
        && work != null
        && work.mountPoint == "/var/lib/tartarus-inner/inner/shares/work"
        && shared != null
        && shared.mountPoint == "/var/lib/tartarus-inner/shared"
        && certsSsh != null
        && certsSsh.mountPoint == "/var/lib/tartarus-inner/certs/ssh"
        && certsX509 != null
        && certsX509.mountPoint == "/var/lib/tartarus-inner/certs/x509")
      "the nested container's shares were not declared on the container-host VM";
    "container-host/nested-share-bindmounts" =
      T
      (chRichBinds ? "/home/user/notes"
        && chRichBinds ? "/home/user/work"
        && chRichBinds ? "/home/user/shared"
        && chRichBinds."/home/user/notes".isReadOnly
        && !(chRichBinds."/home/user/work".isReadOnly)
        && chRichBinds."/home/user/notes".hostPath == "/var/lib/tartarus-inner/inner/shares/notes"
        && chRichBinds."/home/user/work".hostPath == "/var/lib/tartarus-inner/inner/shares/work"
        && chRichBinds."/home/user/shared".hostPath == "/var/lib/tartarus-inner/shared/inner")
      "the nested container's shares are not bind-mounted at their guest paths";
    "container-host/nested-overlay-lower-device" =
      T
      (let
        lower = lib.findFirst (s: s.tag == "ti6-s-opencode") null chOverlayVm.config.microvm.shares;
      in
        lower
        != null
        && lower.mountPoint == "/var/lib/tartarus-inner/inner/shares/opencode"
        && (lower.readOnly or false))
      "the nested container's overlay lower was not exported read-only by the VM";
    "container-host/nested-overlay-bind" =
      T
      (chOverlayBinds ? "/run/tartarus/lower/opencode"
        && chOverlayBinds."/run/tartarus/lower/opencode".hostPath == "/var/lib/tartarus-inner/inner/shares/opencode"
        && chOverlayBinds."/run/tartarus/lower/opencode".isReadOnly
        && !(chOverlayBinds ? "/home/user/.config/opencode"))
      "the nested container did not bind the overlay source read-only at its lower";
    "container-host/nested-overlay-guest" =
      T
      (let
        fs = chOverlayCtn.config.fileSystems."/home/user/.config/opencode";
      in
        fs.fsType
        == "overlay"
        && lib.any (o: o == "lowerdir=/run/tartarus/lower/opencode") fs.options
        && chOverlayCtn.config.systemd.services ? "tartarus-overlay-prepare-opencode")
      "the nested container did not evaluate its overlay mount/prepare service";
    # Device-budget guard: on Darwin a read-only inner share is store-snapshotted
    # and bound from /nix/store rather than exported as a virtiofs device.
    "container-host/nested-rosnapshot-no-device" =
      T
      (let
        byTag = tag: lib.findFirst (s: s.tag == tag) null chDarwinVm.config.microvm.shares;
      in
        byTag "ti6-s-rosnap"
        == null
        && chDarwinBinds."/home/user/rosnap".isReadOnly
        && builtins.match "/nix/store/.*" chDarwinBinds."/home/user/rosnap".hostPath != null)
      "a store-snapshotted inner share still costs a virtiofs device";
    "container-host/nested-proxy-dnat" =
      T
      (hasInfix "ip daddr 10.202.0.1 tcp dport { 3128 } counter dnat ip to 10.200.0.1" chProxyNft)
      "the nested proxy client's port is not DNATed to the VM gateway";
    "container-host/nested-no-internet-drop" =
      T
      (hasInfix "ip saddr 10.202.0.6 oifname \"eth0\" counter drop comment \"inner-no-internet\"" chProxyFilter
        && hasInfix "ip saddr 10.202.0.6 ip daddr 10.200.0.1 counter accept" chProxyFilter)
      "a proxy-only nested container is not fenced to the VM gateway";

    # §3(c): a resolver/proxy service container nested in this VM is reached at
    # the VM's trunk address and DNATed inward on eth0. This fixture has no
    # dnatPorts/relays, so it also proves the prerouting guard was widened.
    "container-host/nested-dns-dnat" =
      T
      (hasInfix "iifname \"eth0\" udp dport 53 counter dnat ip to 10.202.0.3:53" chDnsProxyNft
        && hasInfix "iifname \"eth0\" tcp dport 53 counter dnat ip to 10.202.0.3:53" chDnsProxyNft)
      "the nested resolver's :53 is not DNATed inward from eth0";
    "container-host/nested-proxy-service-dnat" =
      T
      (hasInfix "iifname \"eth0\" tcp dport 3128 counter dnat ip to 10.202.0.4:3128" chDnsProxyNft)
      "the nested proxy service's :3128 is not DNATed inward from eth0";
    "container-host/dnsmasq-default-upstream" =
      T
      (chDnsProxyDnsmasq == ["10.200.0.1"])
      "dnsmasq upstream does not default to the VM's own gateway";
    "container-host/dnsmasq-upstream-override" =
      T
      (chDnsProxyUpstreamDnsmasq == ["192.168.64.51"])
      "vm.containerHost.dns.upstream was not used as the dnsmasq server";
    "container-host/dnsmasq-disabled" =
      T
      (chDnsProxyDisabledEnable == false)
      "vm.containerHost.dns.enable = false did not disable dnsmasq";

    # §3(c) fix D: the proxy host's address depends on the *client*. A nested
    # client keeps its own gateway; a host-side VM reaches the container-host
    # VM's trunk IP, never the nested container's `trs1` address.
    "container-host/nested-proxy-client-address" =
      T
      (proxyHostOf nestedProxyClientGuests "ctn-litellm"
        == "10.202.0.1"
        && proxyHostOf nestedProxyClientGuests "vm-dev" == "10.200.0.5")
      "a nested proxy host resolves to the wrong address for one of its clients";
    "container-host/nested-proxy-client-address-darwin" =
      T
      (proxyHostOf nestedProxyClientDarwinGuests "vm-dev" == "192.168.64.47")
      "a Darwin host-side client does not resolve the nested proxy at the host VM's vmnet address";

    # Force the nested container's own evaluation: its config must resolve with
    # inner-bridge addressing. `tryEval` so a heavy/fragile nested eval reports
    # rather than crashing the whole suite.
    "container-host/nested-config-addressing" =
      T
      (let
        r = builtins.tryEval (
          chVm.config.containers.inner.config.networking.nameservers
          == ["10.202.0.1"]
          && lib.any (a: a.address == "10.202.0.6")
          chVm.config.containers.inner.config.networking.interfaces.eth0.ipv4.addresses
        );
      in
        r.success && r.value)
      "the nested container config did not evaluate with inner addressing";

    # The inner container is still a standalone `ctn-<name>` configuration, now
    # built with inner-bridge addressing.
    "container-host/inner-standalone-addressing" =
      T
      (lib.any (a: a.address == "10.202.0.6") chInner.config.networking.interfaces.eth0.ipv4.addresses
        && chInner.config.networking.nameservers == ["10.202.0.1"]
        && chInner.config.networking.defaultGateway.address == "10.202.0.1")
      "the inner container did not evaluate with inner-bridge addressing";

    # ---- P3: nested containers are host-side absent ---------------------
    # A host with only a container-host VM and its nested container emits no
    # host `tartarus_container` table and no `trs1` container bridge.
    "p3/nested-only-no-container-table" =
      T
      (!(hostContainerHostOk.config.networking.nftables.tables ? tartarus_container))
      "a nested-only host still emitted the host tartarus_container table";
    "p3/nested-only-no-container-bridge" =
      T
      (!(hostContainerHostOk.config.systemd.network.networks ? "10-trs1"))
      "a nested-only host still declared the trs1 container bridge";
    "p3/nested-only-hostSideNames-empty" =
      T
      (hostContainerHostOk.config.tartarus.instances.container.hostSideNames == [])
      "nested-only host reported a host-side container";

    # With a native container present, the table exists and its constant set
    # lists only the native container's host-bridge address.
    "p3/mixed-container-table-present" =
      T (nestedAndNativeNft ? tartarus_container) "the mixed host did not emit the container table";
    "p3/mixed-set-has-native" =
      inStr "10.201.0.7  comment \"box\"" nestedAndNativeCtn;
    "p3/mixed-set-excludes-nested" =
      T
      (!(hasInfix "10.201.0.6" nestedAndNativeCtn) && !(hasInfix "comment \"inner\"" nestedAndNativeCtn))
      "the nested container leaked into the host container host set";
    "p3/mixed-hostSideNames" =
      T
      (hostNestedAndNative.config.tartarus.instances.container.hostSideNames == ["box"])
      "hostSideNames did not exclude the nested container";
    "p3/nested-address-is-inner" =
      T
      (hostNestedAndNative.config.tartarus.instances.guests.inner.ip
        == "10.202.0.6"
        && hostNestedAndNative.config.tartarus.instances.guests.box.ip == "10.201.0.7")
      "a nested container's plain `ip` is not its inner-bridge address";

    # Id assignment is deliberately unchanged: nested containers still consume
    # ids from the container pool and stay in `enabledNames`/`idByName`.
    "p3/enabledNames-still-full" =
      T
      (hostNestedAndNative.config.tartarus.instances.container.enabledNames == ["box" "inner"])
      "enabledNames no longer includes every enabled container";
    "p3/idByName-still-has-nested" =
      T
      (hostNestedAndNative.config.tartarus.instances.container.idByName.inner == 6)
      "idByName dropped or remapped the nested container id";

    # The host proxy ACL/listen set collapses nested clients into their
    # container-host VM (whose DNAT/SNAT makes the proxy see the VM), never the
    # inner container's own name/address.
    "p3/proxy-clients-nested-stand-in" =
      T
      (lib.elem "box" proxyNestedClientNames
        && lib.elem "ch" proxyNestedClientNames
        && !(lib.elem "inner" proxyNestedClientNames))
      "the proxy client list did not collapse nested clients to their host VM";

    # Autostart of a nested container starts its host VM, with no unit that
    # tries to start the inner container directly.
    "p3/nested-autostart-targets-host" =
      T (nestedAutostartNames == ["ch"]) "nested autostart did not target its host VM";
    "p3/nested-autostart-no-inner-unit" =
      T
      (!(hostNestedAutostart.config.systemd.user.services ? "tartarus-autostart-inner")
        && hostNestedAutostart.config.systemd.user.services ? "tartarus-autostart-ch")
      "nested autostart generated an inner unit (or omitted the host unit)";
    "p3/autostart-duplicates-deduped" =
      T (nestedAutostartDupNames == ["ch"]) "host + nested autostart were not deduped to one unit";

    # Step-7 rejections: only host proxy routing remains unimplemented for
    # nested containers.
    "p3/nested-relays-stand-in" =
      T (assertionsPass hostNestedRelays) "a nested container with relays was rejected";
    "p3/nested-service-stand-in" =
      T (assertionsPass hostNestedService) "a nested container requesting a host service was rejected";
    "p3/nested-service-stand-in-enables-server" =
      T
      (hostNestedService.config.home-manager.users.user.tartarus.sudo-auth-proxy.server.enable == true)
      "the container-host VM did not stand in for its nested container's host-service request";
    "p3/nested-proxy-stand-in" =
      T (assertionsPass hostProxyNested) "a nested container with proxy.enable was rejected";
    "p3/nested-proxy-stand-in-allowlist" =
      T
      (let
        c = lib.findFirst (x: x.name == "ch") null hostProxyNested.config.tartarus.proxy.clients;
      in
        c != null && lib.elem "nested.example" c.allowHosts)
      "the container-host VM did not carry its nested proxy client's allowlist";

    # ---- T6: host-side multi-listener derivation -----------------------
    # The enabled guests' transport markers must collapse into a
    # `server.listeners` list (one listener per distinct kind) instead of the
    # removed single-transport warn/throw.
    "hostSudoMixedTransports" =
      T
      (let
        listeners = hostServerListeners hostSudoMixedTransports "sudo-auth-proxy";
        kinds = map (t: t.type) listeners;
        tcp = lib.findFirst (t: t.type == "tcp") null listeners;
      in
        hasKind kinds "vsock"
        && hasKind kinds "tcp"
        && tcp != null
        && tcp.host == ids.ctnHostIP)
      "the sudo server did not bind both a vsock and a tcp listener for a mixed host, or bound the tcp listener on the VM bridge instead of the container bridge";
    "hostSshMixedTransports" =
      T
      (let
        listeners = hostServerListeners hostSshMixedTransports "ssh-agent-proxy";
        kinds = map (t: t.type) listeners;
        tcp = lib.findFirst (t: t.type == "tcp") null listeners;
      in
        hasKind kinds "vsock"
        && hasKind kinds "tcp"
        && tcp != null
        && tcp.host == ids.ctnHostIP)
      "the ssh-agent server did not bind both a vsock and a tcp listener for a mixed host, or bound the tcp listener on the VM bridge instead of the container bridge";
    "hostClipMixedTransports" =
      T
      (let
        listeners = hostServerListeners hostClipMixedTransports "clipboard-bridge";
        kinds = map (t: t.type) listeners;
        tcp = lib.findFirst (t: t.type == "tcp") null listeners;
      in
        hasKind kinds "vsock"
        && hasKind kinds "tcp"
        && tcp != null
        && tcp.host == ids.ctnHostIP)
      "the clipboard server did not bind both a vsock and a tcp listener for a mixed host, or bound the tcp listener on the container bridge";
    # Two TCP binds (a `disableVsock` VM on the VM bridge and a container on the
    # container bridge) must have distinct listener names, and the whole host
    # (including the nested HM assertions) must evaluate.
    "hostClipMixedTcpKinds" =
      T
      (let
        listeners = hostServerListeners hostClipMixedTcpKinds "clipboard-bridge";
        tcp = filter (listener: listener.type == "tcp") listeners;
        hosts = map (listener: listener.host) tcp;
        names = map (listener: listener.name) tcp;
      in
        lib.length tcp
        == 2
        && lib.length (lib.unique hosts) == 2
        && lib.length (lib.unique names) == 2
        && lib.elem ids.vmHostIP hosts
        && lib.elem ids.ctnHostIP hosts
        && assertionsPass hostClipMixedTcpKinds
        && homeAssertionsPass hostClipMixedTcpKinds
        && nixosDrvOk hostClipMixedTcpKinds)
      "the clipboard server duplicated a tcp listener name or the mixed-TCP host did not evaluate";
    # `unix` (host-dials-guest) and a callback transport used to throw; both
    # listeners must now coexist.
    "hostSudoUnixPlusCallback" =
      T
      (let
        kinds = hostServerKinds hostSudoUnixPlusCallback "sudo-auth-proxy";
      in
        hasKind kinds "unix" && hasKind kinds "vsock")
      "the sudo server did not bind both unix and vsock listeners";
    "hostSshUnixPlusCallback" =
      T
      (let
        kinds = hostServerKinds hostSshUnixPlusCallback "ssh-agent-proxy";
      in
        hasKind kinds "unix" && hasKind kinds "vsock")
      "the ssh-agent server did not bind both unix and vsock listeners";
    # A container-host stand-in VM (`disableVsock`) contributes tcp only; the
    # inner container must not add a second listener.
    "hostStandInTcpOnly" =
      T
      (hostServerKinds hostStandInTcpOnly "sudo-auth-proxy" == ["tcp"])
      "the container-host stand-in did not yield exactly one tcp listener";
    # A vsock host service listener needs `vhost_vsock` loaded on the Linux
    # host; a stand-in whose real requester is a nested container uses tcp and
    # must not pull the module in.
    "hostSshMixedTransports-loads-vhost-vsock" =
      T
      (lib.elem "vhost_vsock" hostSshMixedTransports.config.boot.kernelModules)
      "the host did not load vhost_vsock for a vsock ssh-agent listener";
    "hostNestedService-omits-vhost-vsock" =
      T
      (!(lib.elem "vhost_vsock" hostNestedService.config.boot.kernelModules))
      "the host loaded vhost_vsock for a tcp-only container-host stand-in";

    # ---- Darwin guest firewall: host-service allowances ----------------
    # A proxy-only guest that opts into an in-guest firewall must still reach
    # the host's user services (their ports are outside the trs subnets on
    # Darwin).
    "guest-fw/host-services" =
      T
      (all (p: hasInfix "ip daddr 192.168.64.1 tcp dport ${p} counter accept" fwDarwinNft) ["65001" "65000" "27795"])
      "a firewalled guest did not allow the host service ports at the gateway";

    # ---- Darwin host relays -------------------------------------------
    "relay/darwin-udp-privileged" =
      T
      (hasInfix "UDP4-RECVFROM:53,bind=192.168.64.1,reuseaddr,fork UDP4:192.168.64.62:53" (concatStringsSep " " hostDarwinRelays.config.launchd.daemons."tartarus-relay-x-udp-53".serviceConfig.ProgramArguments))
      "Darwin privileged UDP relay args changed";
    "relay/darwin-tcp-privileged" =
      T (hostDarwinRelays.config.launchd.daemons ? "tartarus-relay-x-tcp-53") "privileged TCP relay is not a root launch daemon";
    "relay/darwin-user-agent" =
      T (hostDarwinRelays.config.launchd.user.agents ? "tartarus-relay-x-tcp-3128") "non-privileged relay is not a user launch agent";
    "relay/darwin-not-system-agent" =
      T (!(hostDarwinRelays.config.launchd.agents ? "tartarus-relay-x-tcp-3128")) "non-privileged relay was emitted as a system-wide (/Library/LaunchAgents) agent";
    "relay/darwin-proxy-auto" =
      T (hostDarwinGuestProxyOk.config.launchd.user.agents ? "tartarus-relay-proxyvm-tcp-3128") "the guest-hosted proxy relay was not generated automatically";
    "relay/darwin-nested-targets-host-vm" =
      T
      (hostDarwinNestedRelay.config.launchd.user.agents ? "tartarus-relay-inner-tcp-8080"
        && hasInfix "TCP4-LISTEN:8080,bind=192.168.64.1,reuseaddr,fork TCP4:192.168.64.47:8080" darwinNestedRelayArgs)
      "a nested container's relay did not target its container-host VM";

    # ---- rendered Squid config -----------------------------------------
    "squid/src-acl" = inStr "acl g_vault src 10.200.0.3/32" squidDefault;
    "squid/dstdomain-acl" = inStr "acl g_vault_hosts dstdomain example.com .example.com" squidDefault;
    "squid/connect-allow" = inStr "http_access allow g_vault CONNECT g_vault_hosts SSL_ports" squidDefault;
    "squid/per-guest-deny" = inStr "http_access deny g_vault" squidDefault;
    "squid/deny-all-tail" = inStr "http_access deny all" squidDefault;
    "squid/https-only" = inStr "acl SSL_ports port 443" squidDefault;
    "squid/no-plain-http" = notInStr "SSL_ports port 80" squidDefault;
    "squid/cache-deny-all" = inStr "cache deny all" squidDefault;
    # The header comment mentions `never_direct`; look for a real directive line.
    "squid/no-never-direct" = notInStr "\nnever_direct" squidDefault;
    "squid/log-off-none" = inStr "access_log none" squidDefault;
    "squid/log-on-stderr" = inStr "access_log stdio:/dev/stderr" squidLogged;
    "squid/http-port-per-listen" = inStr "http_port 10.201.0.1:3128" squidDefault;
    "squid/empty-allowlist-invalid" = inStr "acl g_box_net_hosts dstdomain .invalid" squidDefault;
    "squid/no-loopback" = notInStr "http_port 127.0.0.1" squidDefault;

    # ---- nftables snapshots: internet x proxy matrix --------------------
    # The Phase-5B priority-bug fix: the proxy accept lives in the *same* guest
    # input chain as the guest rules, not a separate priority-0 table.
    "nft/proxy-accept-in-vm-input" =
      T
      (hasInfix "ip saddr 10.200.0.3 ip daddr 10.200.0.1 tcp dport 3128 counter accept comment \"vault-proxy\"" (inputPart "vm" vmContent)
        && !hasInfix "vault-proxy" vmForward)
      "host proxy accept is not inside the vm input chain";
    "nft/proxy-accept-in-ctn-input" =
      T
      (hasInfix "ip saddr 10.201.0.7 ip daddr 10.201.0.1 tcp dport 3128 counter accept comment \"pbox-proxy\"" (inputPart "container" ctnContent)
        && !hasInfix "pbox-proxy" ctnForward)
      "host proxy accept is not inside the container input chain";
    "nft/no-separate-squid-table" =
      T (!(hostOk.config.networking.nftables.tables ? squid)) "a separate squid table still exists (priority bug)";
    "nft/proxy-only-guest-drops-egress" =
      T
      (hasInfix "iifname \"trs0\" ip saddr 10.200.0.3 oifname != \"trs0\" counter drop comment \"vault-no-internet\"" vmForward)
      "a proxy-only guest has no egress drop rule";
    "nft/no-internet-guest-drops-egress" =
      T
      (hasInfix "ip saddr 10.200.0.4 oifname != \"trs0\" counter drop comment \"locked-no-internet\"" vmForward)
      "a no-internet guest has no egress drop rule";
    "nft/internet-guest-not-dropped" = notInStr "net-no-internet" vmForward;
    "nft/nat-vm-masq" = inStr "ip saddr 10.200.0.0/24 oifname != \"trs0\"" natContent;
    "nft/nat-ctn-masq" = inStr "ip saddr 10.201.0.0/24 oifname != \"trs0\" oifname != \"trs1\"" natContent;
    "nft/firewall-host-allow-emitted" =
      T (hasInfix "ip saddr 10.200.0.99 counter accept" (inputPart "vm" vmContent)) "firewall.allow (location=host) rule was not emitted";
    "nft/resolved-listen-host" =
      T (lib.sort (a: b: a < b) hostOk.config.tartarus.proxy.resolvedListenAddresses == ["10.200.0.1" "10.201.0.1"]) "host proxy did not bind both bridges";

    # ---- nftables snapshots: cross-kind guest-hosted proxy -------------
    "nft-cross/cross-kind-forward" =
      inStr "iifname \"trs1\" ip saddr 10.201.0.9 ip daddr 10.200.0.5 tcp dport 3128 counter accept comment \"cclient-to-proxy\"" ctnForwardGuest;
    "nft-cross/same-kind-forward" =
      inStr "iifname \"trs0\" ip saddr 10.200.0.8 ip daddr 10.200.0.5 tcp dport 3128 counter accept comment \"vclient-to-proxy\"" vmForwardGuest;
    "nft-cross/no-masq-exception" =
      inStr "ip daddr 10.200.0.5 counter return comment \"proxy-no-masq\"" natGuest;
    "nft-cross/no-host-proxy-input" =
      notInStr "vclient-proxy" vmInputGuest;
    # A container proxy target: the VM client's rule keeps the client bridge
    # (`trs0`) and targets the container's `trs1` IP, and the NAT table exempts
    # that target from masquerading (R2).
    "nft-cross/vm-client-to-container-proxy" =
      inStr "iifname \"trs0\" ip saddr 10.200.0.8 ip daddr 10.201.0.4 tcp dport 3128 counter accept comment \"vclient-to-proxy\"" vmForwardProxyCtn;
    "nft-cross/container-proxy-no-masq" =
      inStr "ip daddr 10.201.0.4 counter return comment \"proxy-no-masq\"" natProxyCtn;
    # A nested container proxy is reached at its container-host VM's address,
    # never at the container's own `trs1` IP.
    "nft-cross/nested-target-is-host-vm" =
      T
      (hasInfix "ip daddr 10.200.0.5 counter return comment \"proxy-no-masq\"" natProxyNested
        && !hasInfix "10.201.0.4" natProxyNested)
      "a nested container proxy target did not resolve to its container-host VM";
    "nft-cross/vm-client-to-nested-proxy" =
      inStr "iifname \"trs0\" ip saddr 10.200.0.8 ip daddr 10.200.0.5 tcp dport 3128 counter accept comment \"vclient-to-proxy\"" vmForwardProxyNested;
    # The explicit /32 host route follows the target's subnet: the container
    # bridge for a native target, the vm bridge for a nested one, and never a
    # bridge that does not own the address.
    "nft-cross/container-proxy-route-on-ctn-bridge" =
      T (lib.any (r: r.Destination == "10.201.0.4/32") hostProxyCtn.config.systemd.network.networks."10-trs1".routes) "the container proxy /32 route is not on the container bridge";
    "nft-cross/container-proxy-route-not-on-vm-bridge" =
      T (hostProxyCtn.config.systemd.network.networks."10-trs0".routes == []) "the container proxy /32 route leaked onto the vm bridge";
    "nft-cross/nested-proxy-route-on-vm-bridge" =
      T (lib.any (r: r.Destination == "10.200.0.5/32") hostProxyInVm.config.systemd.network.networks."10-trs0".routes) "a nested proxy's host-VM /32 route is missing from the vm bridge";
    "nft-cross/resolved-listen-guest-proxy" =
      T (lib.sort (a: b: a < b) hostGuestProxy.config.tartarus.proxy.resolvedListenAddresses == ["10.200.0.1" "10.201.0.1"]) "guest-hosted proxy listen addresses changed";

    # ---- nftables snapshots: DNS service guest --------------------------
    # The allowance is source-matched per guest subnet, so it holds across the
    # bridges (`trs0` -> `trs1`) and same-bridge (`trs1` -> `trs1`). A nested
    # client needs no `10.202.0.0/24` rule: its container-host VM masquerades
    # the query, so it arrives with a `10.200.0.x` source on `trs0`.
    "nft-dns/native-resolver-vm-client-udp" =
      inStr "ip saddr 10.200.0.0/24 ip daddr 10.201.0.3 udp dport 53 counter accept comment \"dns-resolver\"" vmForwardDnsNative;
    "nft-dns/native-resolver-vm-client-tcp" =
      inStr "ip saddr 10.200.0.0/24 ip daddr 10.201.0.3 tcp dport 53 counter accept comment \"dns-resolver\"" vmForwardDnsNative;
    "nft-dns/native-resolver-container-client-udp" =
      inStr "ip saddr 10.201.0.0/24 ip daddr 10.201.0.3 udp dport 53 counter accept comment \"dns-resolver\"" ctnForwardDnsNative;
    "nft-dns/native-resolver-container-client-tcp" =
      inStr "ip saddr 10.201.0.0/24 ip daddr 10.201.0.3 tcp dport 53 counter accept comment \"dns-resolver\"" ctnForwardDnsNative;
    "nft-dns/native-resolver-nested-client-udp" =
      inStr "ip saddr 10.200.0.0/24 ip daddr 10.201.0.3 udp dport 53 counter accept comment \"dns-resolver\"" vmForwardDnsNative;
    "nft-dns/native-resolver-not-bridge-scoped" =
      notInStr "iifname \"trs0\" ip daddr 10.201.0.3 udp dport 53" vmForwardDnsNative;
    "nft-dns/native-resolver-not-bridge-scoped-tcp" =
      notInStr "iifname \"trs0\" ip daddr 10.201.0.3 tcp dport 53" vmForwardDnsNative;
    "nft-dns/native-resolver-not-bridge-scoped-container" =
      notInStr "iifname \"trs1\" ip daddr 10.201.0.3 udp dport 53" ctnForwardDnsNative;
    "nft-dns/native-resolver-not-bridge-scoped-container-tcp" =
      notInStr "iifname \"trs1\" ip daddr 10.201.0.3 tcp dport 53" ctnForwardDnsNative;
    # A nested resolver is reached at its container-host VM's trunk IP.
    "nft-dns/nested-resolver-at-host-vm" =
      inStr "ip saddr 10.200.0.0/24 ip daddr 10.200.0.9 udp dport 53 counter accept comment \"dns-resolver\"" vmForwardDnsNested;
    "nft-dns/no-legacy-network-rule" =
      notInStr "network-vm-dns" vmForwardDnsNative;

    # ---- DNS resolver record + per-client-kind address ------------------
    "dns/instances-resolver-record" =
      T
      (dnsNativeRecord.name
        == "dns"
        && dnsNativeRecord.kind == "container"
        && dnsNativeRecord.id == 3
        && dnsNativeRecord.ip == "10.201.0.3"
        && dnsNativeRecord.hostVm == null)
      "tartarus.instances.dnsResolver record changed";
    "dns/native-resolver-vm-client" =
      T (dnsResolverOf dnsNativeGuests "vm-dev" == "10.201.0.3") "a Linux VM client did not get the resolver container's trs1 IP";
    "dns/nested-resolver-vm-client" =
      T (dnsResolverOf dnsNestedGuests "vm-dev" == "10.200.0.9") "a Linux VM client did not get a nested resolver's container-host VM IP";
    "dns/nested-resolver-nested-client" =
      T (dnsResolverOf dnsNestedGuests "ctn-inner" == "none") "a nested client did not keep its own dnsmasq gateway (null resolver)";
    "dns/vm-resolver-vm-client" =
      T (dnsResolverOf dnsVmResolverGuests "vm-dev" == "10.200.0.3") "a VM resolver was not resolved to its trunk IP";
    "dns/nested-resolver-darwin-vm-client" =
      T (dnsResolverOf dnsNestedDarwinGuests "vm-dev" == "192.168.64.51") "a Darwin VM client did not get a nested resolver's container-host VM vmnet IP";

    # ---- generated environment.d proxy variables ------------------------
    "env/http-proxy" = inStr "HTTP_PROXY=http://10.200.0.1:3128" envLinux;
    "env/https-proxy" = inStr "HTTPS_PROXY=http://10.200.0.1:3128" envLinux;
    "env/all-proxy" = inStr "ALL_PROXY=http://10.200.0.1:3128" envLinux;
    "env/lowercase-http" = inStr "http_proxy=http://10.200.0.1:3128" envLinux;
    "env/lowercase-https" = inStr "https_proxy=http://10.200.0.1:3128" envLinux;
    "env/lowercase-all" = inStr "all_proxy=http://10.200.0.1:3128" envLinux;
    "env/no-proxy" =
      inStr "NO_PROXY=10.200.0.0/24,10.201.0.0/24,10.200.0.1,10.201.0.1,192.168.64.1,localhost,127.0.0.1,.trs" envLinux;
    "env/lowercase-no-proxy" =
      inStr "no_proxy=10.200.0.0/24,10.201.0.0/24,10.200.0.1,10.201.0.1,192.168.64.1,localhost,127.0.0.1,.trs" envLinux;
    "env/guest-hosted-target" = inStr "HTTP_PROXY=http://10.200.0.5:3128" envGuestProxy;
    "env/darwin-host-gateway" = inStr "HTTP_PROXY=http://192.168.64.1:3128" envDarwin;

    # ---- mkGuests output names / ids ------------------------------------
    "mkGuests/nixosConfigurations-names" =
      T (attrNames namesGuests.nixosConfigurations == ["ctn-abox" "ctn-box" "vm-vault" "vm-work"]) "mkGuests nixosConfigurations keys changed";
    "mkGuests/package-names" =
      T (attrNames namesGuests.packages.${evalSystem} == ["vm-vault" "vm-work"]) "mkGuests must expose runnable packages for VMs only";
    "mkGuests/vmIds" = T (namesGuests.vmIds
      == {
        vault = 3;
        work = 101;
      }) "mkGuests vmIds changed (static 3 + auto 101 expected)";

    # ---- generated config.toml: enabled-only ----------------------------
    "config/enabled-guest-present" =
      inStr ''name = "vault"'' configToml;
    "config/disabled-guest-omitted" =
      notInStr ''name = "ghost"'' configToml;

    # ---- generated config.toml: schema 2 + container hosts --------------
    # Schema marker, the VM's `container_host` flag, and the nested
    # container's `host` pointer must all reach config.toml.
    "config/schema-v2" = inStr "schema = 2" containerHostToml;
    # SSH retry knobs are rendered as their own table.
    "config/ssh-retries" = inStr "retries = 5" configToml;
    "config/ssh-retry-delay" = inStr "retry_delay = 2.0" configToml;
    "config/container-host-flag" = inStr "container_host = true" containerHostToml;
    "config/nested-host-pointer" = inStr ''host = "ch"'' containerHostToml;
    # Every VM carries the flag (true or false); native containers do not.
    "config/container-host-flag-false" = inStr "container_host = false" configToml;
    # No VM/container in hostOk declares a `host` pointer, so no guest block
    # emits `host = "..."` (relay `host` lines would be the only other source,
    # and hostOk has none).
    "config/native-guest-no-host-pointer" = notInStr "host = \"" configToml;

    # ---- standalone service modules -------------------------------------
    # Each service must evaluate from a bare config that imports *only* that
    # module (no tartarus host/guest modules), and the legacy
    # `sudo-auth-proxy` NixOS output must behave identically to the
    # explicitly-named `sudo-auth-proxy-pam` alias.
    "standalone/nixos-clipboard-bridge" =
      T
      (nixosDrvOk (mkStandaloneNixos self.nixosModules."clipboard-bridge" {
        tartarus.clipboard-bridge = {
          enable = true;
          server.listeners = [
            {
              type = "unix";
              socket = "/tmp/clipboard-bridge.sock";
              security = {
                transportEncryption = "none";
                clientAuth = "none";
                serverAuth = "none";
              };
            }
          ];
        };
      }))
      "clipboard-bridge NixOS module does not evaluate standalone";
    "standalone/nixos-ssh-agent-proxy" =
      T
      (nixosDrvOk (mkStandaloneNixos self.nixosModules."ssh-agent-proxy" {tartarus.ssh-agent-proxy.enable = true;}))
      "ssh-agent-proxy NixOS module does not evaluate standalone";
    # `unix` transport with certificate resolution must evaluate standalone.
    "standalone/nixos-ssh-agent-proxy-unix" =
      T
      (nixosDrvOk (mkStandaloneNixos self.nixosModules."ssh-agent-proxy" {
        tartarus.ssh-agent-proxy = {
          enable = true;
          server = {
            enable = true;
            listeners = [
              {
                type = "unix";
                socket = "/tmp/ssh-agent-proxy.sock";
                resolution = "certificate";
                security = {
                  transportEncryption = "mtls";
                  clientAuth = "transport";
                  serverAuth = "transport";
                };
                mtls = {
                  enable = true;
                  caFile = "/tmp/ca.crt";
                  certFile = "/tmp/s.crt";
                  keyFile = "/tmp/s.key";
                };
              }
            ];
          };
        };
      }))
      "ssh-agent-proxy unix transport does not evaluate standalone";
    # A `listeners` list with two entries must evaluate standalone.
    "standalone/nixos-ssh-agent-proxy-listeners" =
      T
      (nixosDrvOk (mkStandaloneNixos self.nixosModules."ssh-agent-proxy" {
        tartarus.ssh-agent-proxy = {
          enable = true;
          server = {
            enable = true;
            listeners = [
              {
                type = "unix";
                socket = "/tmp/ssh-agent-proxy.sock";
                resolution = "certificate";
                security = {
                  transportEncryption = "mtls";
                  clientAuth = "transport";
                  serverAuth = "transport";
                };
                mtls = {
                  enable = true;
                  caFile = "/tmp/ca.crt";
                  certFile = "/tmp/s.crt";
                  keyFile = "/tmp/s.key";
                };
              }
              {
                type = "tcp";
                host = "127.0.0.1";
                port = 65000;
                resolution = "tartarus";
              }
            ];
          };
        };
      }))
      "ssh-agent-proxy listeners list does not evaluate standalone";
    # mtls.enable is an alias for transport_encryption = "mtls": an explicit
    # `none` alongside it must be refused by the per-listener assertion.
    "standalone/nixos-ssh-agent-proxy-mtls-conflict" =
      T
      (! (nixosDrvOk (mkStandaloneNixos self.nixosModules."ssh-agent-proxy" {
        tartarus.ssh-agent-proxy = {
          enable = true;
          server = {
            enable = true;
            listeners = [
              {
                type = "vsock";
                mtls.enable = true;
                security.transportEncryption = "none";
              }
            ];
          };
        };
      })))
      "ssh-agent-proxy accepted mtls.enable with transport_encryption = none";
    # `unix` cannot map a CID/IP, so tartarus/mofos resolution must be refused
    # per listener.
    "standalone/nixos-ssh-agent-proxy-unix-bad-resolution" =
      T
      (! (nixosDrvOk (mkStandaloneNixos self.nixosModules."ssh-agent-proxy" {
        tartarus.ssh-agent-proxy = {
          enable = true;
          server = {
            enable = true;
            listeners = [
              {
                type = "unix";
                resolution = "tartarus";
              }
            ];
          };
        };
      })))
      "ssh-agent-proxy accepted tartarus resolution on the unix transport";
    "standalone/nixos-sudo-auth-proxy" =
      T
      (nixosDrvOk (mkStandaloneNixos self.nixosModules."sudo-auth-proxy" {tartarus.sudo-auth-proxy.enable = true;}))
      "sudo-auth-proxy NixOS module does not evaluate standalone";
    "standalone/nixos-sudo-auth-proxy-pam" =
      T
      (nixosDrvOk (mkStandaloneNixos self.nixosModules."sudo-auth-proxy-pam" {tartarus.sudo-auth-proxy.enable = true;}))
      "sudo-auth-proxy-pam NixOS module does not evaluate standalone";

    "standalone/hm-clipboard-bridge" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge = {
          enable = true;
          server.listeners = [
            {
              type = "unix";
              socket = "/tmp/clipboard-bridge.sock";
              security = {
                transportEncryption = "none";
                clientAuth = "none";
                serverAuth = "none";
              };
            }
          ];
        };
      }))
      "clipboard-bridge home-manager module does not evaluate standalone";

    # A three-listener server (vsock plaintext, tcp mTLS via `auto`, unix admin
    # plaintext) must evaluate and satisfy every per-listener assertion.
    "standalone/hm-clipboard-bridge-server" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.server = {
          enable = true;
          listeners = [
            {
              type = "vsock";
              name = "tartarus-vsock";
              cid = 2;
              port = 27795;
              security = {
                transportEncryption = "none";
                clientAuth = "none";
                serverAuth = "none";
              };
            }
            {
              type = "tcp";
              name = "tartarus-tcp";
              host = "127.0.0.1";
              port = 27795;
              mtls = {
                enable = true;
                caFile = "/tmp/ca.crt";
                certFile = "/tmp/server.crt";
                keyFile = "/tmp/server.key";
              };
            }
            {
              type = "unix";
              name = "admin";
              socket = "/tmp/clipboard-bridge-admin.sock";
              admin = true;
              resolution = "none";
              security = {
                transportEncryption = "none";
                clientAuth = "none";
                serverAuth = "none";
              };
            }
          ];
          rule = [
            {
              match.listeners = ["admin"];
              policy = "allow";
            }
          ];
        };
      }))
      "clipboard-bridge home-manager module rejected a three-listener server";

    # `transport_encryption = "none"` must state both auths explicitly; the
    # default `transport` auths make the combination invalid.
    "standalone/hm-clipboard-bridge-implicit-plaintext" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.server = {
          enable = true;
          listeners = [
            {
              type = "vsock";
              security.transportEncryption = "none";
            }
          ];
        };
      })))
      "clipboard-bridge accepted plaintext with implicit transport authentication";

    # Listener names are the `match.listeners` selector, so they must be unique.
    "standalone/hm-clipboard-bridge-duplicate-listener-names" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.server = {
          enable = true;
          listeners = [
            {
              type = "vsock";
              name = "duplicate";
              security = {
                transportEncryption = "none";
                clientAuth = "none";
                serverAuth = "none";
              };
            }
            {
              type = "unix";
              name = "duplicate";
              socket = "/tmp/clipboard-bridge.sock";
              security = {
                transportEncryption = "none";
                clientAuth = "none";
                serverAuth = "none";
              };
            }
          ];
        };
      })))
      "clipboard-bridge accepted duplicate listener names";

    # A unix peer has neither CID nor IP, so tartarus resolution cannot work.
    "standalone/hm-clipboard-bridge-unix-tartarus-resolution" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.server = {
          enable = true;
          listeners = [
            {
              type = "unix";
              socket = "/tmp/clipboard-bridge.sock";
              resolution = "tartarus";
              security = {
                transportEncryption = "none";
                clientAuth = "none";
                serverAuth = "none";
              };
            }
          ];
        };
      })))
      "clipboard-bridge accepted tartarus resolution on the unix transport";

    # An admin mTLS listener must require the admin EKU, so a guest certificate
    # cannot act as an admin.
    "standalone/hm-clipboard-bridge-admin-peer-oid" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.server = {
          enable = true;
          listeners = [
            {
              type = "tcp";
              admin = true;
              host = "127.0.0.1";
              port = 27796;
              security = {
                transportEncryption = "mtls";
                clientAuth = "transport";
                serverAuth = "transport";
              };
              mtls = {
                enable = true;
                peerOid = "1.3.6.1.4.1.99999.3.2";
              };
            }
          ];
        };
      })))
      "clipboard-bridge accepted an admin mTLS listener with a guest peer OID";

    # A TCP client using mTLS plus an `[acl]` server pin must evaluate.
    "standalone/hm-clipboard-bridge-client-mtls-acl" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.client = {
          enable = true;
          transport = "tcp";
          host = "127.0.0.1";
          port = 27795;
          mtls = {
            enable = true;
            caFile = "/tmp/ca.crt";
            certFile = "/tmp/client.crt";
            keyFile = "/tmp/client.key";
          };
          acl = {
            trustedFingerprints = ["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="];
            trustedNames = ["server"];
          };
        };
      }))
      "clipboard-bridge client with mTLS and an ACL does not evaluate";

    # The admin client defaults to the admin EKU, not the guest client EKU, so
    # a Nix-rendered certificate admin passes its own cert verification.
    "standalone/hm-clipboard-bridge-admin-client-oid" =
      T
      (let
        hm = mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
          tartarus.clipboard-bridge.adminClient = {
            enable = true;
            transport = "tcp";
            host = "127.0.0.1";
            port = 27796;
            mtls = {
              enable = true;
              caFile = "/tmp/ca.crt";
              certFile = "/tmp/admin.crt";
              keyFile = "/tmp/admin.key";
            };
          };
        };
        admin = hm.config.tartarus.clipboard-bridge.adminClient;
      in
        hmDrvOk hm
        && admin.mtls.requiredOid == "1.3.6.1.4.1.99999.3.3"
        && admin.mtls.peerOid == "1.3.6.1.4.1.99999.3.1")
      "the admin client did not default to the admin EKU and the server peer OID";

    # An explicit guest OID on an mTLS admin client must be refused: the admin
    # certificate carries only the admin EKU.
    "standalone/hm-clipboard-bridge-admin-client-guest-oid" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.adminClient = {
          enable = true;
          transport = "tcp";
          host = "127.0.0.1";
          port = 27796;
          mtls = {
            enable = true;
            caFile = "/tmp/ca.crt";
            certFile = "/tmp/admin.crt";
            keyFile = "/tmp/admin.key";
            requiredOid = "1.3.6.1.4.1.99999.3.2";
          };
        };
      })))
      "clipboard-bridge accepted an admin client requiring the guest EKU";

    # `resolution = "certificate"` needs mTLS to supply a certificate identity.
    "standalone/hm-clipboard-bridge-certificate-without-mtls" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.server = {
          enable = true;
          listeners = [
            {
              type = "unix";
              name = "admin";
              socket = "/tmp/clipboard-bridge.sock";
              resolution = "certificate";
              security = {
                transportEncryption = "none";
                clientAuth = "none";
                serverAuth = "none";
              };
            }
          ];
        };
      })))
      "clipboard-bridge accepted certificate resolution without mTLS";

    # A unix client without a socket must fail closed rather than dial TCP.
    "standalone/hm-clipboard-bridge-unix-client-without-socket" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.client = {
          enable = true;
          transport = "unix";
          security = {
            transportEncryption = "none";
            clientAuth = "none";
            serverAuth = "none";
          };
        };
      })))
      "clipboard-bridge accepted a unix client without a socket";

    # An explicit `none` plus `mtls.enable = true` is a Python ConfigError; Nix
    # must reject it instead of silently upgrading the explicit value.
    "standalone/hm-clipboard-bridge-server-mtls-none-conflict" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.server = {
          enable = true;
          listeners = [
            {
              type = "vsock";
              mtls.enable = true;
              security.transportEncryption = "none";
            }
          ];
        };
      })))
      "clipboard-bridge accepted a server listener with mtls.enable and explicit none";
    "standalone/hm-clipboard-bridge-client-mtls-none-conflict" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.client = {
          enable = true;
          transport = "vsock";
          mtls.enable = true;
          security = {
            transportEncryption = "none";
            clientAuth = "none";
            serverAuth = "none";
          };
        };
      })))
      "clipboard-bridge accepted a client with mtls.enable and explicit none";

    # Enabling both clients with their proxy services must not collide on a
    # config path, proxy socket or systemd unit name.
    "standalone/hm-clipboard-bridge-client-and-admin-proxies" =
      T
      (let
        hm = mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
          tartarus.clipboard-bridge = {
            client = {
              enable = true;
              transport = "unix";
              socket = "/tmp/clipboard-client.sock";
              security = {
                transportEncryption = "none";
                clientAuth = "none";
                serverAuth = "none";
              };
              proxy.enable = true;
            };
            adminClient = {
              enable = true;
              transport = "unix";
              socket = "/tmp/clipboard-admin.sock";
              security = {
                transportEncryption = "none";
                clientAuth = "none";
                serverAuth = "none";
              };
              proxy.enable = true;
            };
          };
        };
        cfg = hm.config.tartarus.clipboard-bridge;
      in
        hmDrvOk hm
        && cfg.client.proxy.socketPath != cfg.adminClient.proxy.socketPath)
      "enabling the guest client and admin client proxies together does not evaluate";
    "standalone/hm-ssh-agent-proxy" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."ssh-agent-proxy" {tartarus.ssh-agent-proxy.enable = true;}))
      "ssh-agent-proxy home-manager module does not evaluate standalone";

    "standalone/hm-tartarus-ssh" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."tartarus-ssh" {
        tartarus.ssh.client.enable = true;
      }))
      "tartarus-ssh home-manager module does not evaluate standalone";

    # The client fragment is self-contained and pulled in through
    # `programs.ssh.includes`, so enabling one option is enough.
    "tartarus-ssh/config-fragment" = let
      hm = mkStandaloneHm self.homeManagerModules."tartarus-ssh" {
        tartarus.ssh.client = {
          enable = true;
          containerJumps = [
            {
              name = "jelly";
              id = 7;
              via = "ch.trs";
            }
          ];
        };
      };
      fragment = hm.config.home.file.".ssh/config.d/tartarus".text;
    in
      T
      (
        hm.config.programs.ssh.includes
        == ["~/.ssh/config.d/tartarus"]
        && hasInfix "Host jelly" fragment
        && hasInfix "IdentityFile ~/.ssh/tartarus" fragment
        && hasInfix "ProxyJump ch.trs" fragment
      )
      "tartarus-ssh did not generate the separate config fragment/include";

    # The renderer is a public output so consumers can reuse it for their own
    # static SSH host files instead of carrying their own copy.
    "lib/ssh-config" = let
      render = self.lib.sshConfig;
      text = render.mkFile "# test" [
        (render.mkBlock "olympus" {
          user = "root";
          port = 2222;
          forwardAgent = true;
        })
      ];
    in
      T
      (
        hasInfix "Host olympus" text
        && hasInfix "port 2222" text
        && hasInfix "forwardAgent yes" text
      )
      "exposed sshConfig renderer did not render a block";

    "lib/ssh-forward-wrapper" = let
      wrapper = self.lib.sshForwardWrapper.mkForwardWrapper pkgs "test-ssh-forward" {
        hosts = ["example.trs"];
        hostSocket = "%t/test/server.sock";
        remoteSocket = "/run/test/%r@%h.sock";
        envVar = "TEST_SOCK";
      };
    in
      T
      (wrapper.drvPath != "")
      "exposed sshForwardWrapper did not produce a derivation";
    # `settings.agent_sockets` (the merged agent socket list: all entries are
    # forwarded, the first is the `key` default) must type-check and evaluate.
    "standalone/hm-ssh-agent-proxy-agent-sockets" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."ssh-agent-proxy" {
        tartarus.ssh-agent-proxy = {
          enable = true;
          server = {
            enable = true;
            settings.agent_sockets = ["/tmp/agent-a" "/tmp/agent-b"];
            listeners = [
              {
                type = "vsock";
                resolution = "tartarus";
              }
            ];
          };
        };
      }))
      "ssh-agent-proxy agent_sockets does not evaluate standalone";
    # `server.setSshAuthSock` requires a `unix` listener and emits an
    # `environment.d` file pointing SSH_AUTH_SOCK at it; the per-listener
    # `scanAgentSocketDirs`/`resolveSessionSocket` flags are `unix`-only.
    "standalone/hm-ssh-agent-proxy-set-ssh-auth-sock" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."ssh-agent-proxy" {
        tartarus.ssh-agent-proxy = {
          enable = true;
          server = {
            enable = true;
            setSshAuthSock = true;
            settings.agent_sockets = ["/tmp/agent-a"];
            listeners = [
              {
                type = "unix";
                socket = "/tmp/ssh-agent-merged";
                resolution = "none";
                security = {
                  transportEncryption = "none";
                  clientAuth = "none";
                  serverAuth = "none";
                };
                scanAgentSocketDirs = true;
                resolveSessionSocket = true;
              }
            ];
          };
        };
      }))
      "ssh-agent-proxy setSshAuthSock / unix scan flags do not evaluate standalone";
    # Rejecting the unix-only scan flags on a callback listener.
    "standalone/hm-ssh-agent-proxy-scan-flags-vsock" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."ssh-agent-proxy" {
        tartarus.ssh-agent-proxy = {
          enable = true;
          server = {
            enable = true;
            settings.agent_sockets = ["/tmp/agent-a"];
            listeners = [
              {
                type = "vsock";
                scanAgentSocketDirs = true;
              }
            ];
          };
        };
      })))
      "ssh-agent-proxy accepted scanAgentSocketDirs on a vsock listener";
    # The removed `merge` role must no longer be an option.
    "standalone/hm-ssh-agent-proxy-merge-removed" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."ssh-agent-proxy" {
        tartarus.ssh-agent-proxy = {
          enable = true;
          merge.enable = true;
        };
      })))
      "the removed ssh-agent-proxy `merge` option still evaluates";
    # The guest-side local proxy server (merges the local agent with the
    # host-forwarded bridge) must evaluate end to end.
    "guest/ssh-agent-proxy-local-server" =
      T sshAgentGuestServerOk "guest ssh-agent-proxy server config does not evaluate";
    "guest/ssh-agent-proxy-ssh-auth-sock" =
      T sshAgentGuestAuthSockOk "guest ssh-agent-proxy server does not set SSH_AUTH_SOCK";
    "standalone/hm-sudo-auth-proxy" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."sudo-auth-proxy" {tartarus.sudo-auth-proxy.enable = true;}))
      "sudo-auth-proxy home-manager module does not evaluate standalone";
    # A multi-listener `server.listeners` list must evaluate. The `unix`
    # listener disables crypto/auth explicitly (the eval-time assertion requires
    # `client_auth = server_auth = "none"` whenever `transport_encryption` is
    # `none`); the `tcp` listener resolves to mTLS via `auto`.
    "standalone/hm-sudo-auth-proxy-listeners" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."sudo-auth-proxy" {
        tartarus.sudo-auth-proxy.server = {
          enable = true;
          listeners = [
            {
              type = "unix";
              socket = "/tmp/sudo-auth-proxy.sock";
              security = {
                transportEncryption = "none";
                clientAuth = "none";
                serverAuth = "none";
              };
            }
            {
              type = "tcp";
              host = "127.0.0.1";
              port = 65001;
            }
          ];
        };
      }))
      "sudo-auth-proxy home-manager module rejected a multi-listener listeners list";
    "standalone/hm-ssh-agent-proxy-listeners" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."ssh-agent-proxy" {
        tartarus.ssh-agent-proxy.server = {
          enable = true;
          listeners = [
            {
              type = "unix";
              socket = "/tmp/ssh-agent-proxy.sock";
              resolution = "certificate";
              security = {
                transportEncryption = "mtls";
                clientAuth = "transport";
                serverAuth = "transport";
              };
              mtls = {
                enable = true;
                caFile = "/tmp/ca.crt";
                certFile = "/tmp/s.crt";
                keyFile = "/tmp/s.key";
              };
            }
            {
              type = "tcp";
              host = "127.0.0.1";
              port = 65000;
              resolution = "tartarus";
            }
          ];
        };
      }))
      "ssh-agent-proxy home-manager module rejected a multi-listener listeners list";

    # ---- no-CA `pubkey` trust mode -------------------------------------
    # A self-signed certificate whose peer is whitelisted by certificate must
    # evaluate for every service role. `ca_file` is built from the peer certs,
    # so no CA is involved; the effective transport is forced to mTLS.
    "standalone/nixos-sudo-auth-proxy-pubkey-client" =
      T
      (nixosDrvOk (mkStandaloneNixos self.nixosModules."sudo-auth-proxy" {
        tartarus.sudo-auth-proxy = {
          enable = true;
          transport = "tcp";
          pubkey = {
            certFile = "/tmp/client.crt";
            keyFile = "/tmp/client.key";
            trustedPeerCerts = ["/tmp/athena.crt"];
          };
        };
      }))
      "sudo-auth-proxy pubkey client does not evaluate";
    "standalone/hm-sudo-auth-proxy-pubkey-server" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."sudo-auth-proxy" {
        tartarus.sudo-auth-proxy.server = {
          enable = true;
          listeners = [
            {
              type = "unix";
              socket = "/tmp/sudo-auth-proxy.sock";
              resolution = "certificate";
              pubkey = {
                certFile = "/tmp/server.crt";
                keyFile = "/tmp/server.key";
                trustedPeerCerts = ["/tmp/zeus.crt"];
              };
            }
          ];
        };
      }))
      "sudo-auth-proxy pubkey server listener does not evaluate";
    "standalone/hm-ssh-agent-proxy-pubkey-server" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."ssh-agent-proxy" {
        tartarus.ssh-agent-proxy.server = {
          enable = true;
          settings.agent_sockets = ["/tmp/agent"];
          listeners = [
            {
              type = "unix";
              socket = "/tmp/ssh-agent-proxy.sock";
              resolution = "certificate";
              pubkey = {
                certFile = "/tmp/server.crt";
                keyFile = "/tmp/server.key";
                trustedPeerCerts = ["/tmp/zeus.crt"];
              };
            }
          ];
        };
      }))
      "ssh-agent-proxy pubkey server listener does not evaluate";
    "standalone/hm-ssh-agent-proxy-pubkey-bridge" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."ssh-agent-proxy" {
        tartarus.ssh-agent-proxy.bridge = {
          enable = true;
          transport = "tcp";
          host = "127.0.0.1";
          pubkey = {
            certFile = "/tmp/client.crt";
            keyFile = "/tmp/client.key";
            trustedPeerCerts = ["/tmp/athena.crt"];
          };
        };
      }))
      "ssh-agent-proxy pubkey bridge does not evaluate";
    "standalone/hm-clipboard-bridge-pubkey-server" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.server = {
          enable = true;
          listeners = [
            {
              type = "tcp";
              host = "127.0.0.1";
              port = 27795;
              resolution = "certificate";
              pubkey = {
                certFile = "/tmp/server.crt";
                keyFile = "/tmp/server.key";
                trustedPeerCerts = ["/tmp/guest.crt"];
              };
            }
          ];
        };
      }))
      "clipboard-bridge pubkey server listener does not evaluate";
    "standalone/hm-clipboard-bridge-pubkey-client" =
      T
      (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.client = {
          enable = true;
          transport = "tcp";
          host = "127.0.0.1";
          port = 27795;
          pubkey = {
            certFile = "/tmp/client.crt";
            keyFile = "/tmp/client.key";
            trustedPeerCerts = ["/tmp/athena.crt"];
          };
        };
      }))
      "clipboard-bridge pubkey client does not evaluate";
    # The admin client keeps its admin EKU and host peer OID defaults when
    # `pubkey` is set (the fallback comes from the `mtls` role defaults).
    "standalone/hm-clipboard-bridge-pubkey-admin-client" =
      T
      (let
        hm = mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
          tartarus.clipboard-bridge.adminClient = {
            enable = true;
            transport = "tcp";
            host = "127.0.0.1";
            port = 27796;
            pubkey = {
              certFile = "/tmp/admin.crt";
              keyFile = "/tmp/admin.key";
              trustedPeerCerts = ["/tmp/athena.crt"];
            };
          };
        };
        admin = hm.config.tartarus.clipboard-bridge.adminClient;
      in
        hmDrvOk hm
        && admin.pubkey != null
        && admin.mtls.requiredOid == "1.3.6.1.4.1.99999.3.3"
        && admin.mtls.peerOid == "1.3.6.1.4.1.99999.3.1")
      "the pubkey admin client did not fall back to the admin EKU and server peer OID";
    # `pubkey` and `mtls` are mutually exclusive: a self-signed whitelist mode
    # and a CA mode cannot be combined on one listener.
    "standalone/pubkey-and-mtls-are-mutually-exclusive" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."sudo-auth-proxy" {
          tartarus.sudo-auth-proxy.server = {
            enable = true;
            listeners = [
              {
                type = "unix";
                socket = "/tmp/sudo-auth-proxy.sock";
                mtls.enable = true;
                pubkey = {
                  certFile = "/tmp/server.crt";
                  keyFile = "/tmp/server.key";
                  trustedPeerCerts = ["/tmp/zeus.crt"];
                };
              }
            ];
          };
        }))
        && ! (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
          tartarus.clipboard-bridge.client = {
            enable = true;
            transport = "tcp";
            host = "127.0.0.1";
            mtls.enable = true;
            pubkey = {
              certFile = "/tmp/client.crt";
              keyFile = "/tmp/client.key";
              trustedPeerCerts = ["/tmp/athena.crt"];
            };
          };
        })))
      "pubkey was accepted together with mtls";
    # `trustedPeerCerts` is required and must be non-empty: an empty whitelist
    # would trust every peer, and a missing one would leave no trust anchor.
    "standalone/pubkey-requires-peer-certs" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."ssh-agent-proxy" {
          tartarus.ssh-agent-proxy.server = {
            enable = true;
            settings.agent_sockets = ["/tmp/agent"];
            listeners = [
              {
                type = "unix";
                socket = "/tmp/ssh-agent-proxy.sock";
                pubkey = {
                  certFile = "/tmp/server.crt";
                  keyFile = "/tmp/server.key";
                  trustedPeerCerts = [];
                };
              }
            ];
          };
        }))
        && ! (hmDrvOk (mkStandaloneHm self.homeManagerModules."ssh-agent-proxy" {
          tartarus.ssh-agent-proxy.server = {
            enable = true;
            settings.agent_sockets = ["/tmp/agent"];
            listeners = [
              {
                type = "unix";
                socket = "/tmp/ssh-agent-proxy.sock";
                pubkey = {
                  certFile = "/tmp/server.crt";
                  keyFile = "/tmp/server.key";
                };
              }
            ];
          };
        })))
      "pubkey accepted an empty or missing trustedPeerCerts list";
    # An explicit guest OID on a pubkey admin client is refused just like the
    # mtls case: the admin certificate carries only the admin EKU.
    "standalone/hm-clipboard-bridge-pubkey-admin-client-guest-oid" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."clipboard-bridge" {
        tartarus.clipboard-bridge.adminClient = {
          enable = true;
          transport = "tcp";
          host = "127.0.0.1";
          pubkey = {
            certFile = "/tmp/admin.crt";
            keyFile = "/tmp/admin.key";
            trustedPeerCerts = ["/tmp/athena.crt"];
            requiredOid = "1.3.6.1.4.1.99999.3.2";
          };
        };
      })))
      "clipboard-bridge accepted a pubkey admin client requiring the guest EKU";

    # An enabled server with no listeners must fail evaluation (doc §2.4). The
    # server lives in the home-manager modules, so the HM driver is the one that
    # reaches the assertion.
    "server-requires-a-listener" =
      T
      (! (hmDrvOk (mkStandaloneHm self.homeManagerModules."sudo-auth-proxy" {
          tartarus.sudo-auth-proxy.server = {
            enable = true;
            listeners = [];
          };
        }))
        && ! (hmDrvOk (mkStandaloneHm self.homeManagerModules."ssh-agent-proxy" {
          tartarus.ssh-agent-proxy.server = {
            enable = true;
            listeners = [];
          };
        })))
      "an enabled server with an empty listeners list evaluated";

    # Importing a service module must not pull in the host option surface.
    "standalone/no-host-module" =
      T
      (let
        host = mkStandaloneNixos self.nixosModules."clipboard-bridge" {
          tartarus.clipboard-bridge = {
            enable = true;
            server.listeners = [
              {
                type = "unix";
                socket = "/tmp/clipboard-bridge.sock";
                security = {
                  transportEncryption = "none";
                  clientAuth = "none";
                  serverAuth = "none";
                };
              }
            ];
          };
        };
      in
        !(host.config.tartarus ? guests) && !(host.config.tartarus ? proxy))
      "a service-only config pulled in tartarus host options (guests/proxy)";

    # ---- lifecycle hooks: generated hooks.toml --------------------------
    # A separate minimal host: one VM, one container, one disabled VM. The host
    # module writes hooks.toml only through home-manager, so `mkHost`'s
    # home-manager wiring is what makes the rendering observable.
    "hooks/schema-marker" = inStr "schema = 1" hooksToml;
    # Host-wide and per-guest `[[hooks]]` blocks both land in the file, each in
    # the shape the CLI (`src/tartarus/hooks.py`) parses.
    "hooks/host-wide-rendered" = inStr hooksHostBlock hooksToml;
    "hooks/per-guest-rendered" = inStr hooksGuestBlock hooksToml;
    # Disabled guests are excluded by construction (hooks.nix reads the enabled
    # instances, `config.toml` does the same).
    "hooks/disabled-guest-omitted" = notInStr ''guests = ["ghost"]'' hooksToml;
    # Filters written on a host-wide hook are rendered verbatim; the CLI does
    # the glob/negation matching.
    "hooks/host-wide-guests-verbatim" = inStr ''guests = ["*", "!vpn"]'' hooksToml;
    "hooks/host-wide-kinds-verbatim" = inStr ''kinds = ["container"]'' hooksToml;
    # A per-guest hook is forced onto its own guest and kind, whatever the user
    # wrote in the entry (here semantically identical to the forced values).
    "hooks/per-guest-forced-filters" = inStr ''guests = ["notes"]'' hooksToml;
    "hooks/per-guest-forced-kind" = inStr ''kinds = ["vm"]'' hooksToml;
    # Host-wide entries come before per-guest ones for the same event/phase:
    # compare the two block offsets in the rendered string (the only reliable
    # ordering check available without re-implementing the renderer).
    "hooks/host-wide-before-per-guest" =
      T (hooksOffset hooksHostBlock hooksToml < hooksOffset hooksGuestBlock hooksToml)
      "per-guest start.after hook was rendered before the host-wide one";
    # `description = null` omits the line; a set one is rendered.
    "hooks/null-description-omitted" = notInStr "description = null" hooksToml;
    "hooks/description-rendered" = inStr ''description = "Per-guest notes hook"'' hooksToml;
    # `timeout` is an int option rendered as a TOML float.
    "hooks/timeout-is-float" = inStr "timeout = 20.0" hooksToml;
    # A hook-less host still renders the file (header only): the CLI reads it
    # and gets `[]`, which is the normal hook-less case.
    "hooks/no-hooks-header-only" =
      T (hooksNoHooksToml != "" && !hasInfix "[[hooks]]" hooksNoHooksToml)
      "a hook-less host rendered [[hooks]] blocks";
  };

  # Human-inspectable renderings (plain strings, safe for `nix eval --json`).
  rendered = {
    inherit
      squidDefault
      squidLogged
      vmContent
      ctnContent
      natContent
      vmForwardGuest
      ctnForwardGuest
      natGuest
      envLinux
      envGuestProxy
      envDarwin
      configToml
      containerHostToml
      hooksToml
      hooksNoHooksToml
      ;
    vmInput = inputPart "vm" vmContent;
    ctnInput = inputPart "container" ctnContent;
    resolvedListenHost = hostOk.config.tartarus.proxy.resolvedListenAddresses;
    vmForwardProxyCtn = vmForwardProxyCtn;
    natProxyCtn = natProxyCtn;
    vmForwardProxyNested = vmForwardProxyNested;
    vmForwardDnsNative = vmForwardDnsNative;
    ctnForwardDnsNative = ctnForwardDnsNative;
    vmForwardDnsNested = vmForwardDnsNested;
    chDnsProxyNft = chDnsProxyNft;
    chDnsProxyDnsmasq = chDnsProxyDnsmasq;
  };
}
