# The guest engine: turns one `tartarus.guests.<name>` definition into a full
# NixOS system (`lib.nixosSystem`) and, for VMs, a runnable microvm runner.
#
# This is the port of the old `packages/tartarus/flake.nix` `mkVm`/`mkContainer`.
# Everything is derived from the option surface (`nix/host/options.nix`), the
# shared helpers (`nix/lib/*`) and the platform split (`nix/guest/platform.nix`);
# nothing reaches back into nixcfg.
#
# ---------------------------------------------------------------------------
# Deliberate impure env interface (PLAN.md §3.8 / §6)
#
# This function reads the invoking process environment via `builtins.getEnv`
# (hence `--impure`). This is the instance/shares interface: it lets the *same*
# flake attribute (e.g. `vm-vault`) produce a differently-configured build per
# invocation without editing any file. It is not a config source.
#
#   MICROVM_INSTANCE_SUFFIX   suffix for numbered `vm spawn` instances
#   MICROVM_ID_OVERRIDE       forced id/CID for a numbered VM instance
#   MICROVM_EXTRA_SHARES      JSON list of ad-hoc `vm start --mount` shares
#   TARTARUS_HOST_UID         invoking host uid (overrides the host config's
#                             `custom.users.uid`, which every guest kind now
#                             uses for its login user)
#   TARTARUS_MOUNT_ROOT       absolute staging root for this instance
#
# Container instances use CONTAINER_INSTANCE_SUFFIX / CONTAINER_ID_OVERRIDE.
# ---------------------------------------------------------------------------
{
  lib,
  inputs,
  self ? null,
  system,
  hostSystem,
  homeDir ? "/home/user",
  nixVersion,
  config,
  guestPkgs,
  hostPkgs,
}: let
  platformLib = import ./platform.nix {inherit lib;};
  ids = import ../lib/ids.nix {inherit lib;};
  mountsLib = import ../lib/mounts.nix {inherit lib;};

  # ==== impure instance/shares interface (see header) ====
  # The host user's home, for the client pubkey and VM share sources. Taken from
  # the caller's `homeDir` rather than the ambient `$HOME`: a native container is
  # built inside `nixos-rebuild`, which runs as root, so `$HOME` is `/root` and
  # the guest would bake `/root/.ssh/tartarus.pub` (missing) into its
  # authorized_keys. `mkGuests` already resolves `homeDir` from `$HOME` for the
  # standalone/ad-hoc path, so that behaviour is unchanged.
  hostHome = homeDir;

  # The host user's uid, which every guest's login user must share. A VM needs
  # it because virtiofs has no host-side ownership remapping (a guest writes as
  # its own uid or not at all). A container needs it from the other side: its
  # shares are nspawn bind mounts, and an `:idmap` bind reinterprets on-disk
  # ownership through the container's uid map, which never translates a host
  # uid -- at NixOS's default 1000 the guest owns none of the bind-mounted home
  # ("not owned by current user" from git, EACCES from direnv/, chmod, rm).
  #
  # Two sources, in this order:
  #
  #  1. `TARTARUS_HOST_UID`, the runtime instance interface above. The CLI
  #     exports the *actual* invoking uid, and on a Darwin host that is 501 --
  #     not the uid nixcfg declares for its Linux user -- so it has to win, or a
  #     macOS VM would be given a uid virtiofsd cannot write as.
  #  2. The hosting configuration's declared `custom.users.uid` (nixcfg's
  #     `modules/users.nix`, default 1001). That is plain module data of the
  #     `config` handed to this file, so it is *pure*: a pure evaluation
  #     (`nixos-container create --flake` passes no `--impure`, hence
  #     `builtins.getEnv` answers "" for every variable) still resolves the uid
  #     the host really uses instead of falling back to 1000. Read with `or`, so
  #     a consumer or sample config without the option simply yields null.
  declaredHostUid = let
    declared = config.custom.users.uid or null;
  in
    if builtins.isInt declared
    then declared
    else null;

  hostUidRaw = builtins.getEnv "TARTARUS_HOST_UID";
  hostUid =
    if hostUidRaw != ""
    then lib.toInt hostUidRaw
    else declaredHostUid;
  hostGidRaw = builtins.getEnv "TARTARUS_HOST_GID";
  hostGid =
    if hostGidRaw == ""
    then null
    else lib.toInt hostGidRaw;
  # NixOS forbids isNormalUser accounts with uid < 1000 (macOS's first-user uid
  # 501 hits this); isSystemUser is the escape hatch used in base.nix.
  lowHostUid = hostUid != null && hostUid < 1000;

  vmInstanceSuffix = builtins.getEnv "MICROVM_INSTANCE_SUFFIX";
  vmIdOverride = builtins.getEnv "MICROVM_ID_OVERRIDE";
  vmExtraSharesRaw = builtins.getEnv "MICROVM_EXTRA_SHARES";
  mountRootRaw = builtins.getEnv "TARTARUS_MOUNT_ROOT";
  ctnInstanceSuffix = builtins.getEnv "CONTAINER_INSTANCE_SUFFIX";
  ctnIdOverride = builtins.getEnv "CONTAINER_ID_OVERRIDE";

  # proto is normalized to the platform in shares.nix; only the tag/source/
  # mountPoint matter here.
  vmExtraShares =
    if vmExtraSharesRaw == "" || vmExtraSharesRaw == "[]"
    then []
    else
      lib.imap0 (i: s: {
        tag = "extra${toString i}";
        source = s.source;
        mountPoint = s.mountPoint;
      }) (builtins.fromJSON vmExtraSharesRaw);

  # ==== host config (both required to be present; both defaulted for a
  # hand-written sample config) ====
  guests = config.tartarus.guests or {};
  globalProxy = config.tartarus.proxy or {};

  # The host's resolver guest (`tartarus.dns.location`), as the plain record
  # `instances.nix` derives. Absent for a hand-written sample config, which
  # then exposes no resolver address (the guest keeps its gateway default).
  dnsResolverRecord = (config.tartarus.instances or {}).dnsResolver or null;

  # Host-level ceilings backing `vm.mem = "host"` / `vm.vcpu = "host"` (plan
  # §8). Read from the consumer's evaluated host config; a hand-written sample
  # config may omit them, which is fine until a guest actually asks for "host".
  hostMemoryMiB = (config.tartarus or {}).hostMemoryMiB or null;
  hostCores = (config.tartarus or {}).hostCores or null;

  # The proxy host's resolved identity, independent of the client. `nested`
  # marks a container that runs inside a container-host VM (`target.host`),
  # whose host-reachable address is that VM's, not its own `trs1` IP.
  # `hostVmId` is the container-host VM's id.
  proxyTarget = let
    location = globalProxy.location or "host";
  in
    if location == "host" || !(globalProxy.enable or false)
    then null
    else let
      target = guests.${location} or null;
      targetKind =
        if target != null
        then target.kind
        else "vm";
      kindGuests = lib.filterAttrs (_: gg: gg.enable && gg.kind == targetKind) guests;
      targetId = (ids.assignIds kindGuests).${location} or null;
      nested = target != null && (target.host or null) != null;
      hostVmId =
        if !nested
        then null
        else let
          vmGuests = lib.filterAttrs (_: gg: gg.enable && gg.kind == "vm") guests;
        in
          (ids.assignIds vmGuests).${target.host} or null;
    in
      if targetId == null
      then null
      else {inherit targetId targetKind nested hostVmId;};

  # One `mkService` factory per module system. The guest itself is always Linux
  # (`isDarwin = false`); system scope is homeManager = false, home-manager scope
  # is homeManager = true.
  mintService = homeManager:
    inputs.nix-service.lib.mkService {
      inherit lib;
      isDarwin = guestPkgs.stdenv.hostPlatform.isDarwin;
      username = "user";
      inherit homeManager;
    };
  mkServiceSystem = mintService false;
  mkServiceHome = mintService true;

  pkgsUnstable = import inputs.nixpkgs-unstable {
    inherit system;
    config.allowUnfree = true;
  };

  # The resolved guest description handed to every guest module through
  # `specialArgs.tartarusGuest`.
  mkGuest = {
    kind,
    name,
    baseName,
    id,
    cfg,
    # True for a nested container running inside a container-host VM.
    inHostVm ? false,
    # The container-host VM's inner containers, each `{ name, id, cfg }`
    # (supplied by mkGuests). Empty for every other guest, so hand-written
    # sample configs keep working.
    innerContainers ? [],
  }: let
    # Resolve the proxy endpoint *for this client*. `location = "host"` (the
    # default) means the guest-side host gateway. A nested-target client inside
    # the target's own VM keeps its gateway, so it gets null (platform.nix then
    # supplies the inner-bridge host IP). On Darwin a VM target is reached
    # through the host's socat relay, so it also gets null; a nested target is
    # reached at its container-host VM's vmnet NAT address instead.
    proxyHost =
      if proxyTarget == null
      then null
      else if proxyTarget.nested
      then
        (
          if inHostVm
          then null
          else if lib.hasSuffix "-darwin" hostSystem
          then ids.mkVmIPNat proxyTarget.hostVmId
          else ids.mkVmIP proxyTarget.hostVmId
        )
      else if proxyTarget.targetKind == "vm"
      then
        (
          if lib.hasSuffix "-darwin" hostSystem
          then null
          else ids.mkVmIP proxyTarget.targetId
        )
      else ids.mkCtnIP proxyTarget.targetId;

    # The resolver a client of this kind queries. A nested client keeps its own
    # dnsmasq gateway, so it gets null; a nested resolver is reached at its
    # container-host VM's trunk address; otherwise the resolver's own address
    # (a container's `trs1` IP, or a VM's trunk/vmnet IP).
    dnsResolver = let
      target =
        if dnsResolverRecord == null || inHostVm
        then null
        else if dnsResolverRecord.hostVm != null
        then dnsResolverRecord.hostVm
        else dnsResolverRecord;
    in
      if target == null
      then null
      else if target.kind == "vm"
      then
        (
          if lib.hasSuffix "-darwin" hostSystem
          then ids.mkVmIPNat target.id
          else ids.mkVmIP target.id
        )
      else ids.mkCtnIP target.id;

    # What the guest asked for, before the platform resolution below decides
    # whether `vsock` is even reachable.
    requestedSshTransport = (cfg.services or {}).sshAgentProxyTransport or "vsock";

    platform = platformLib.mk {
      inherit hostSystem kind id proxyHost inHostVm dnsResolver;
      disableVsock = (cfg.services or {}).disableVsock or false;
      proxyPort = globalProxy.port or 3128;
    };

    # Normalize to the option-surface shape so the guest modules can rely on it
    # even when `config` is a hand-written sample rather than a fully evaluated
    # `nixosConfigurations.<host>.config`.
    services =
      {
        clipboardBridge = false;
        sshAgentProxy = false;
        sudoAuthProxy = false;
        # The per-guest transport markers (audit A1). Normalized here so a
        # hand-written sample config that predates the option still resolves; a
        # fully evaluated `tartarus.guests.<name>.services` already carries the
        # option default. The ssh marker is derived from the platform: `unix`
        # and `tcp` are honoured when asked for, and the default is the
        # transport this guest can actually reach, never `vsock` where there is
        # no VSOCK device (containers, Darwin, `disableVsock`).
        sudoAuthProxyTransport = "vsock";
        sshAgentProxyTransport =
          if requestedSshTransport == "unix" || requestedSshTransport == "tcp"
          then requestedSshTransport
          else if platform.useVsock
          then "vsock"
          else "tcp";
        gpgAgentProxy = false;
        disableVsock = false;
      }
      // (cfg.services or {});

    vmDefaults = {
      vcpu = 1;
      mem = 768;
      # Memory ballooning is on by default (free page reporting is automatic and
      # safe). Defaults mirror `nix/lib/types.nix`'s vmExtras submodule so a
      # hand-written sample config (which skips the submodule) still resolves.
      balloon = {
        enable = true;
        deflateOnOOM = true;
      };
      persistentHome = {
        enable = false;
        size = 5120;
      };
      nixStoreOverlay = {
        size = 2048;
      };
      # Defaults mirror `nix/lib/types.nix`'s containerHost submodule so a
      # hand-written sample config (which skips the submodule) still resolves.
      containerHost = {
        enable = false;
        stateVolume = {
          size = 10240;
        };
        network = {
          bridge = ids.innerBridge;
          hostIP = ids.innerHostIP;
          subnet = ids.innerSubnet;
        };
        dns = {
          enable = true;
          upstream = null;
        };
      };
    };
    vmCfg = cfg.vm or {};
    chCfg = vmCfg.containerHost or {};
    vm =
      vmDefaults
      // vmCfg
      // {
        balloon = vmDefaults.balloon // (vmCfg.balloon or {});
        persistentHome = vmDefaults.persistentHome // (vmCfg.persistentHome or {});
        nixStoreOverlay = vmDefaults.nixStoreOverlay // (vmCfg.nixStoreOverlay or {});
        containerHost =
          vmDefaults.containerHost
          // chCfg
          // {
            stateVolume = vmDefaults.containerHost.stateVolume // (chCfg.stateVolume or {});
            network = vmDefaults.containerHost.network // (chCfg.network or {});
            dns = vmDefaults.containerHost.dns // (chCfg.dns or {});
          };
      };

    proxyCfg = cfg.proxy or {};
  in {
    inherit
      kind
      name
      baseName
      id
      platform
      hostHome
      hostUid
      hostGid
      lowHostUid
      inHostVm
      dnsResolver
      ;

    isVm = platform.isVm;

    # The *eval host* platform, unlike `platform.isDarwin`, which describes the
    # guest and is false for a nested container even on a Darwin host.
    hostIsDarwin = lib.hasSuffix "-darwin" hostSystem;

    # Absolute host staging root exported to Linux VMs as the `tartarus-mounts`
    # share. Resolved per guest so numbered instances get their own directory.
    mountRoot = mountsLib.resolve {
      envValue = mountRootRaw;
      inherit hostHome name;
    };

    # A VM that hosts nested systemd-nspawn containers. Only such a VM pulls in
    # ./container-host.nix and the inner key-material shares.
    isContainerHost = kind == "vm" && (cfg.vm.containerHost.enable or false);
    # The inner containers, carrying their raw `cfg` so the container-host VM
    # can bind their shares/services into the nested nspawn config (shares.nix,
    # container-host.nix) without re-evaluating each inner guest.
    innerContainers = map (inner: {inherit (inner) name id cfg;}) innerContainers;

    graphical = cfg.graphical or false;
    internet = cfg.internet or true;
    sharedFolder = cfg.sharedFolder or false;
    apps = cfg.apps or [];
    autostart = cfg.autostart or false;
    firewall = cfg.firewall or {};
    systemConfig = cfg.systemConfig or {};
    # Structured, option-declaring content for the guest (host option
    # `tartarus.guests.<name>.guestConfig`). Carried into the guest's module tree
    # by guest/default.nix, which installs its declarations and merges it into
    # `imports`; left raw so the guest body owns the interpretation.
    guestConfig = cfg.guestConfig or {};
    userConfig = cfg.userConfig or {};

    inherit services vm;

    shares = cfg.shares or [];
    extraShares =
      if kind == "vm"
      then vmExtraShares
      else [];
    inherit nixVersion;

    # The guest account is always "user" @ the guest home; `homeDir`/`HOME`
    # above are the *host's* home, used only for share sources and the pubkey.
    user = {
      name = "user";
      home = "/home/user";
    };

    proxy = {
      enable = proxyCfg.enable or false;
      allowHosts = proxyCfg.allowHosts or [];
      host = platform.resolvedProxyHost;
      port = globalProxy.port or 3128;
      log = globalProxy.log or false;
      # True for the single guest named by `tartarus.proxy.location`; that guest
      # runs the Squid server (see guest/proxy.nix). The host evaluation has
      # already resolved the client list and the allowlists, so pass them
      # through verbatim rather than recomputing them here.
      isProxyHost = (globalProxy.enable or false) && (globalProxy.location or "host") == baseName;
      clients = globalProxy.clients or [];
    };
  };

  # Rootless virtiofsd launcher for Linux/QEMU virtiofs shares. Ported verbatim
  # from the old flake: microvm.nix's own virtiofsd-run is only wired by its
  # declarative host module (which tartarus does not use), and hardcodes root,
  # conflicting with tartarus's unprivileged-launch design.
  virtiofsdModule = {
    config,
    lib,
    pkgs,
    ...
  }: let
    virtiofsShares = builtins.filter (s: s.proto == "virtiofs") config.microvm.shares;
    needsVirtiofsd = virtiofsShares != [] && config.microvm.hypervisor == "qemu";
  in {
    microvm.preStart = lib.mkIf needsVirtiofsd (lib.mkAfter ''
      ${lib.concatMapStrings (share: ''
          ${lib.getExe config.microvm.virtiofsd.package} \
            --socket-path=${lib.escapeShellArg share.socket} \
            --shared-dir=${lib.escapeShellArg share.source} \
            --thread-pool-size ${toString config.microvm.virtiofsd.threadPoolSize} \
            ${lib.optionalString share.posixAcl "--posix-acl --xattr"} \
            --cache=${share.cache} \
            ${lib.optionalString (
              config.microvm.virtiofsd.inodeFileHandles
              != null
              && !(lib.any (arg: lib.hasPrefix "--inode-file-handles" arg) share.extraArgs)
            )
            "--inode-file-handles=${config.microvm.virtiofsd.inodeFileHandles}"} \
            --sandbox none \
            ${lib.optionalString share.readOnly "--readonly"} \
            ${lib.concatStringsSep " " config.microvm.virtiofsd.extraArgs} \
            ${lib.concatStringsSep " " share.extraArgs} \
            &
          virtiofsd_pids="''${virtiofsd_pids:-} $!"
        '')
        virtiofsShares}

      all_up=0
      for _ in $(${lib.getExe' pkgs.coreutils "seq"} 1 100); do
        all_up=1
        ${lib.concatMapStrings (share: ''
          [ -S ${lib.escapeShellArg share.socket} ] || all_up=0
        '')
        virtiofsShares}
        if [ "$all_up" = 1 ]; then
          break
        fi
        ${lib.getExe' pkgs.coreutils "sleep"} 0.05
      done
      if [ "$all_up" != 1 ]; then
        echo "tartarus: virtiofsd socket(s) never appeared, aborting" >&2
        kill $virtiofsd_pids 2>/dev/null || true
        exit 1
      fi
    '');
  };

  mkSpecialArgs = guest: {
    inherit inputs self system nixVersion;
    # nixcfg home/system modules expect the hostname specialArg (the host
    # builders always pass it); a guest's is its own name, mirroring
    # `networking.hostName` in guest/network.nix.
    hostname = guest.name;
    tartarusGuest = guest;
    mkServiceSystem = mkServiceSystem;
    # System-scope alias for the guest's own units (mirrors the old builder).
    mkService = mkServiceSystem;
    # home.nix forwards this into the home-manager specialArgs.
    mkServiceHome = mkServiceHome;
    pkgs-unstable = pkgsUnstable;
  };

  # Resolve one resource ceiling (plan §8). `null` means "let microvm.nix's own
  # default apply" and is returned as null so mkVmHardware omits the definition;
  # a positive integer is passed through unchanged; `"host"` is resolved to the
  # matching host option (`tartarus.hostMemoryMiB` / `tartarus.hostCores`).
  #
  # Route chosen: explicit host options, not a runner prelude. microvm.nix's
  # only runtime hook (`microvm.extraArgsScript`) merely *appends* arguments to
  # the hypervisor command, while its runners always emit `--memory`/`--cpus`
  # from `microvm.mem`/`microvm.vcpu`, so a runtime override would mean
  # duplicate hypervisor flags. An explicit, rebuild-time option is unambiguous
  # and keeps a fixed RAM size at boot (which hypervisors require).
  resolveCeiling = {
    guestName,
    field,
    optionName,
    hostValue,
    value,
  }:
    if value == null
    then null
    else if value == "host"
    then
      if hostValue != null
      then hostValue
      else
        throw ''
          tartarus: guest "${guestName}" sets vm.${field} = "host" but
          ${optionName} is not set on this host. Set it to the host's ${
            if field == "mem"
            then "physical RAM in MiB"
            else "CPU count"
          } so the ceiling can be resolved at evaluation time.
        ''
    else value;

  # VM-only microvm.nix hardware wiring: hypervisor, CPU/RAM, the trunk
  # interface and VSOCK CID, all derived from the resolved platform/guest.
  # Shares live in guest/shares.nix, the store overlay in guest/store-overlay.nix.
  mkVmHardware = guest: _: let
    resolvedVcpu = resolveCeiling {
      guestName = guest.baseName;
      field = "vcpu";
      optionName = "tartarus.hostCores";
      hostValue = hostCores;
      value = guest.vm.vcpu;
    };
    resolvedMem = resolveCeiling {
      guestName = guest.baseName;
      field = "mem";
      optionName = "tartarus.hostMemoryMiB";
      hostValue = hostMemoryMiB;
      value = guest.vm.mem;
    };
  in {
    microvm =
      {
        hypervisor = guest.platform.hypervisor;
        kernelParams = ["net.ifnames=0"];
        vsock.cid = guest.platform.vsockCid;
        # QEMU, socat, jq, ... in the generated runner must be host-native
        # (darwin) binaries, not the guest's Linux packages.
        vmHostPackages = hostPkgs;
        interfaces =
          if guest.platform.isDarwin
          then [
            {
              type = "user";
              id = "vfkit-net0";
              mac = ids.mkMac guest.id;
            }
          ]
          else [
            {
              type = "bridge";
              id = guest.platform.bridge;
              bridge = guest.platform.bridge;
              mac = ids.mkMac guest.id;
            }
          ];
      }
      # `mkIf` keeps the attribute names always present (so module merging never
      # forces a "host" resolution) while still falling through to microvm.nix's
      # own default when the value is null.
      // {
        vcpu = lib.mkIf (resolvedVcpu != null) resolvedVcpu;
        mem = lib.mkIf (resolvedMem != null) resolvedMem;
      }
      # virtio-balloon is QEMU-only; vfkit has no balloon device and throws if
      # asked, so only wire it on Linux. Ballooning is on by default, so this
      # guard is what makes Darwin guests a no-op rather than an error.
      // lib.optionalAttrs guest.platform.isLinux {
        balloon = lib.mkIf guest.vm.balloon.enable true;
        deflateOnOOM = lib.mkIf guest.vm.balloon.enable guest.vm.balloon.deflateOnOOM;
      };
  };

  # `innerContainers` is the VM's nested container list (`{ name, id, cfg }`),
  # supplied by mkGuests; empty for a plain VM.
  mkVm = name: cfg: innerContainers: let
    vmName =
      if vmInstanceSuffix == ""
      then name
      else "${name}-${vmInstanceSuffix}";
    vmId =
      if vmIdOverride == ""
      then cfg.id
      else lib.toInt vmIdOverride;
    guest = mkGuest {
      kind = "vm";
      name = vmName;
      baseName = name;
      id = vmId;
      inherit cfg innerContainers;
    };

    # Resolve each inner container through the same guest engine, flagged
    # `inHostVm` so it addresses itself on the VM-local inner bridge. The
    # records are handed to container-host.nix, which declares them as
    # `containers.<name>` inside the VM. `modules`/`specialArgs` are exactly
    # what the top-level `ctn-<name>` configuration gets, so the nested and
    # standalone evaluations stay in lockstep.
    innerRecords =
      map (
        inner: let
          innerGuest = mkGuest {
            kind = "container";
            name = inner.name;
            baseName = inner.name;
            id = inner.id;
            cfg = inner.cfg;
            inHostVm = true;
          };
        in {
          inherit (inner) name id cfg;
          modules = [
            inputs.home-manager.nixosModules.home-manager
            ./default.nix
            # `containers.<name>` re-evaluates nixpkgs with only `localSystem`
            # (no overlays), so without this every nested container would lose
            # the consumer's overlay packages (e.g. `skills-ref`). Pinning the
            # already-overlaid guest pkgs keeps nested and standalone
            # `ctn-<name>` evaluations in lockstep and reuses the VM's pkgs.
            {nixpkgs.pkgs = guestPkgs;}
          ];
          specialArgs = mkSpecialArgs innerGuest;
        }
      )
      innerContainers;
  in
    lib.nixosSystem {
      inherit system;
      pkgs = guestPkgs;
      specialArgs = mkSpecialArgs guest;
      modules =
        [
          inputs.microvm.nixosModules.microvm
          (mkVmHardware guest)
          virtiofsdModule
          inputs.home-manager.nixosModules.home-manager
          ./default.nix
        ]
        ++ lib.optional guest.isContainerHost (import ./container-host.nix {
          innerContainers = innerRecords;
          dnsLocation = (config.tartarus.dns or {}).location or null;
          proxyLocation = (config.tartarus.proxy or {}).location or null;
        });
    };

  # The module set + specialArgs that define a container guest's NixOS system.
  # Kept separate from `mkContainer` so the *host* module can declare the same
  # container as a NixOS `containers.<name>` (which is what writes the
  # `/etc/nixos-containers/<name>.conf` registration) without re-deriving the
  # guest by hand -- see `nix/host/containers.nix`.
  mkContainerAttrs = name: cfg: let
    ctrName =
      if ctnInstanceSuffix == ""
      then name
      else "${name}-${ctnInstanceSuffix}";
    ctrId =
      if ctnIdOverride == ""
      then cfg.id
      else lib.toInt ctnIdOverride;
    guest = mkGuest {
      kind = "container";
      name = ctrName;
      baseName = name;
      id = ctrId;
      inherit cfg;
      # A container with a `host` pointer runs nested inside that
      # container-host VM; it uses the VM-local inner bridge addressing.
      inHostVm = (cfg.host or null) != null;
    };
  in {
    inherit ctrName ctrId;
    modules = [
      inputs.home-manager.nixosModules.home-manager
      ./default.nix
    ];
    specialArgs = mkSpecialArgs guest;
  };

  mkContainer = name: cfg: let
    attrs = mkContainerAttrs name cfg;
  in
    lib.nixosSystem {
      inherit system;
      pkgs = guestPkgs;
      inherit (attrs) modules specialArgs;
    };
in {
  inherit mkVm mkContainer mkContainerAttrs;
}
