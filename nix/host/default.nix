{
  inputs,
  self,
}: {
  config,
  lib,
  pkgs,
  ...
} @ args: let
  inherit
    (lib)
    all
    any
    attrValues
    concatLists
    concatMapStringsSep
    count
    elem
    filter
    filterAttrs
    hasAttr
    hasPrefix
    head
    length
    mapAttrsToList
    mkOption
    types
    unique
    ;

  # `systemd-nspawn` flags the engine derives itself for a container
  # (`--private-users` from `privateUsers`, `--bind`/`--bind-ro` from the CA and
  # share mounts, `--private-network` from `privateNetwork`). `container.extraFlags`
  # is appended verbatim, so any of these would let a guest void its own
  # sandbox; they are rejected instead.
  reservedContainerFlags = [
    "--private-users"
    "--bind="
    "--bind-ro="
    "--bind"
    "--privileged"
    "--capability"
    "--drop-capability"
    "-u"
    "--private-network"
  ];
  # The user namespace a container actually runs with: its own override, or the
  # host-wide default.
  resolvedPrivateUsers = guest:
    if guest.privateUsers == null
    then config.tartarus.containers.privateUsers
    else guest.privateUsers;
  isolatesUserNamespace = value: value != "no" && value != "identity";

  # Platform from the consumer's `system` specialArg, never `pkgs` (forcing
  # `pkgs.stdenv` while reading a tartarus option trips nixpkgs' `_module.args`
  # recursion; see nix/host/firewall.nix).
  isDarwin = lib.hasSuffix "-darwin" (args.system or builtins.currentSystem);
  isLinux = !isDarwin;
  guests = config.tartarus.instances.guests;
  sharePolicy = import ../lib/shares.nix {inherit lib;};
  # The guest engine always places the guest account at /home/user (see
  # nix/guest/build.nix); overlay upper/work paths derive from it.
  guestHome = "/home/user";

  # The tartarus CLI, taken from this flake's own package outputs (built with
  # tartarus's own nixpkgs) so the host module never has to evaluate the
  # consumer's `pkgs` mid-config.
  tartarusPkg = self.packages.${args.system or builtins.currentSystem}.tartarus;

  dupes = ids: unique (filter (id: count (x: x == id) ids > 1) ids);
  fmt = xs: concatMapStringsSep ", " toString xs;

  guestAssertions = concatLists (mapAttrsToList (name: guest: [
      {
        assertion = !(guest.internet && guest.proxy.enable);
        message = "tartarus: guest '${name}' sets both `internet = true` and `proxy.enable = true`; they are mutually exclusive (a proxy-only guest has no direct egress).";
      }
      {
        assertion = !(guest.proxy.enable && !config.tartarus.proxy.enable);
        message = "tartarus: guest '${name}' sets `proxy.enable = true` but the global `tartarus.proxy.enable` is false.";
      }
      {
        assertion = !(isDarwin && guest.firewall.location == "host");
        message = "tartarus: guest '${name}' sets `firewall.location = \"host\"` on Darwin; host firewalling is Linux-only, use \"guest\".";
      }
      {
        assertion = !(guest.vmOnly && guest.kind == "container");
        message = "tartarus: guest '${name}' sets `vmOnly = true` but `kind = \"container\"`; a VM-only guest cannot run as an nspawn container.";
      }
      {
        assertion = guest.privateUsers == null || guest.kind == "container";
        message = "tartarus: guest '${name}' sets `privateUsers` but is not a `kind = \"container\"`; user namespacing (`systemd-nspawn --private-users`) is container-only.";
      }
      {
        assertion =
          guest.kind
          == "container"
          || (
            # Read the guest *definition*: the derived instance record `guest`
            # does not carry the container passthroughs.
            config.tartarus.guests.${name}.container.allowedDevices
            == []
            && config.tartarus.guests.${name}.container.additionalCapabilities == []
            && !config.tartarus.guests.${name}.container.enableTun
            && config.tartarus.guests.${name}.container.extraFlags == []
          );
        message = "tartarus: guest '${name}' sets `container.*` but is not a `kind = \"container\"`; the systemd-nspawn passthroughs are container-only (a VM never sees them).";
      }
      {
        assertion =
          guest.kind
          != "container"
          || all (f: !(any (p: hasPrefix p f) reservedContainerFlags)) config.tartarus.guests.${name}.container.extraFlags;
        message = "tartarus: guest '${name}' passes a reserved flag in `container.extraFlags` (one of ${concatMapStringsSep ", " (p: "`${p}`") reservedContainerFlags}); `extraFlags` may not override flags the engine derives (user namespace, binds, capabilities, private network).";
      }
      {
        assertion =
          guest.kind
          != "container"
          || (
            config.tartarus.guests.${name}.container.allowedDevices
            == []
            && config.tartarus.guests.${name}.container.additionalCapabilities == []
            && !config.tartarus.guests.${name}.container.enableTun
          )
          || isolatesUserNamespace (resolvedPrivateUsers guest);
        message = "tartarus: guest '${name}' requests `container.allowedDevices`/`additionalCapabilities`/`enableTun` but resolves to `privateUsers = \"${toString (resolvedPrivateUsers guest)}\"`; without `\"pick\"` (or a numeric base) the container shares the host user namespace, so granting devices or capabilities would hand them to host-root-equivalent processes.";
      }
      {
        assertion = !(isDarwin && any (s: s.overlay or false) guest.shares);
        message = "tartarus: guest '${name}' has an `overlay = true` share on a Darwin host; overlay shares are Linux-only. vfkit ignores `readOnly` and the macOS store snapshot is root-owned, so overlayfs cannot write through the lower there.";
      }
      {
        assertion = all (s: !(s.overlay or false) || sharePolicy.safeOverlayTag s.tag) guest.shares;
        message = "tartarus: guest '${name}' has an overlay share with an unsafe `tag` (allowed: [A-Za-z0-9._-], not \".\" or \"..\").";
      }
      {
        assertion =
          all
          (s:
            !(s.overlay or false)
            || !(sharePolicy.safeOverlayTag s.tag)
            || !(sharePolicy.overlayMountConflict guestHome s))
          guest.shares;
        message = "tartarus: guest '${name}' has an overlay share whose `mountPoint` is `/`, the guest home root, or a parent of its own lower/upper/work tree; overlayfs cannot reach the writable layer through such a mount.";
      }
    ])
    guests);

  # A guest-hosted proxy must be a reachable egress point: an enabled VM or
  # container with internet. vmnet-shared NAT on Darwin still lets guests reach
  # each other and the host, so guest-hosted proxies are supported on both
  # platforms.
  proxyLocationAssertion = let
    location = config.tartarus.proxy.location;
    namedGuest = guests.${location} or null;
    guestOk =
      namedGuest
      != null
      && namedGuest.enable
      && (namedGuest.kind == "vm" || namedGuest.kind == "container")
      && namedGuest.internet;
  in {
    assertion = location == "host" || guestOk;
    message = "tartarus: `tartarus.proxy.location = \"${location}\"` must be \"host\" or name an enabled `kind = \"vm\"` or `kind = \"container\"` guest with `internet = true`.";
  };

  # The DNS resolver is a guest of any kind (`tartarus.dns.location`). When
  # set it must name an enabled guest; `null` disables the carve-out.
  dnsLocationAssertion = let
    location = config.tartarus.dns.location;
    namedGuest =
      if location == null
      then null
      else guests.${location} or null;
  in {
    assertion = location == null || namedGuest != null;
    message = "tartarus: `tartarus.dns.location = \"${toString location}\"` must name an enabled guest.";
  };

  requiresAssertions = let
    enabledGuestList = filterAttrs (_: g: g.enable) guests;
    missingDeps = guest: filter (d: !(hasAttr d guests)) guest.requires;
    requiresCycle = start: let
      go = seen: n: let
        deps = (guests.${n} or {}).requires or [];
      in
        any (d: elem d seen || (hasAttr d guests && go (seen ++ [d]) d)) deps;
    in
      go [start] start;
  in
    concatLists (mapAttrsToList (name: guest: let
        missing = missingDeps guest;
      in [
        {
          assertion = missing == [];
          message = "tartarus: guest '${name}' has `requires` entries that are not enabled guests: ${toString missing}.";
        }
        {
          assertion = !(requiresCycle name);
          message = "tartarus: guest '${name}' has a dependency cycle in requires.";
        }
      ])
      enabledGuestList);

  mkIdAssertions = kind: let
    enabled = filterAttrs (_: guest: guest.enable && guest.kind == kind) guests;
    staticIds = mapAttrsToList (_: guest: guest.id) (filterAttrs (_: guest: guest.id != null) enabled);
    effectiveIds = attrValues config.tartarus.instances.${kind}.idByName;
  in [
    {
      assertion = all (id: id <= 100) staticIds;
      message = "tartarus: static `${kind}` ids must be in 3-100 (auto-assignment starts at 101); out of range: ${fmt (filter (id: id > 100) staticIds)}.";
    }
    {
      assertion = length staticIds == length (unique staticIds);
      message = "tartarus: duplicate static `${kind}` id(s): ${fmt (dupes staticIds)}. Static ids must be unique within a kind.";
    }
    {
      assertion = length effectiveIds == length (unique effectiveIds);
      message = "tartarus: effective `${kind}` ids collide: ${fmt (dupes effectiveIds)}. Check duplicate static ids.";
    }
  ];

  # ==== container-host pointer assertions ===============================
  # `host = "<vm>"` ties a `kind = "container"` guest to a container-host VM
  # (`kind = "vm"` + `vm.containerHost.enable = true`). Read the plain `guests`
  # map, never `config.tartarus.guests`, to preserve the module-recursion
  # safety documented in nix/host/instances.nix.
  containerHostAssertions = concatLists (mapAttrsToList (name: guest: let
      hostName = guest.host;
      hostGuest =
        if hostName == null
        then null
        else guests.${hostName} or null;
      isNested = guest.kind == "container" && hostName != null;
    in [
      {
        assertion = hostName == null || guest.kind == "container";
        message = "tartarus: guest '${name}' sets `host = \"${toString hostName}\"`; `host` is only valid on `kind = \"container\"` guests.";
      }
      {
        assertion = hostName == null || hostGuest != null;
        message = "tartarus: guest '${name}' sets `host = \"${toString hostName}\"` naming an unknown (or disabled) guest.";
      }
      {
        assertion =
          hostName
          == null
          || hostGuest == null
          || (hostGuest.kind == "vm" && hostGuest.containerHost);
        message = "tartarus: guest '${name}' sets `host = \"${toString hostName}\"`, which is not a `kind = \"vm\"` guest with `vm.containerHost.enable = true`.";
      }
      {
        assertion = !(isDarwin && guest.kind == "container" && hostName == null);
        message = "tartarus: guest '${name}' is a `kind = \"container\"` on Darwin with no `host`; containers need a Linux kernel, so set `host` on the guest, or set the host-wide `tartarus.containers.containerHost` to a `kind = \"vm\"` guest with `vm.containerHost.enable = true`.";
      }
      {
        assertion = !(guest.containerHost && guest.kind == "container");
        message = "tartarus: guest '${name}' sets `vm.containerHost.enable = true` on a `kind = \"container\"` guest; `vm.containerHost` is VM-only.";
      }
    ])
    guests);

  # ==== guest role assertions ===========================================
  # Any declared `role` claims something about what the guest is for, so the
  # guest must be enabled: config.toml lists enabled guests alone, so a disabled
  # guest is invisible to the CLI and its role would silently do nothing.
  #
  # The check reads `config.tartarus.guests` directly, not the plain `guests`
  # map below it, because `guests` holds enabled guests only -- reading it would
  # make a disabled guest with a role unrepresentable and the assertion dead.
  # The template-only rules that follow keep reading the enabled `guests` view,
  # since a disabled guest never starts anyway.
  roleAssertions =
    (concatLists (mapAttrsToList (name: guest: let
        hasRole = guest.role != null;
      in [
        {
          assertion = !hasRole || guest.enable;
          message = "tartarus: guest '${name}': role = \"${toString guest.role}\" requires enable = true; a guest with a role must be enabled, or its role has no effect.";
        }
      ])
      config.tartarus.guests))
    ++ (concatLists (mapAttrsToList (name: guest: let
        isTemplate = guest.role == "template";
      in [
        {
          assertion = !isTemplate || !guest.autostart;
          message = "tartarus: guest '${name}': role = \"template\" cannot set autostart = true; a template is never started.";
        }
        {
          assertion = !isTemplate || guest.requires == [];
          message = "tartarus: guest '${name}': role = \"template\" cannot declare requires; dependencies belong to the guest that starts.";
        }
      ])
      guests));

  # The host-wide `tartarus.containers.containerHost` must name a valid
  # container host, so a typo surfaces as an evaluation error rather than every
  # container silently falling back to native (Linux) or failing the Darwin
  # no-host assertion with a confusing message.
  containerHostDefaultAssertion = let
    hostName = config.tartarus.containers.containerHost;
    hostGuest =
      if hostName == null
      then null
      else guests.${hostName} or null;
  in {
    assertion =
      hostName
      == null
      || (hostGuest != null && hostGuest.kind == "vm" && hostGuest.containerHost);
    message = "tartarus: `tartarus.containers.containerHost = \"${toString hostName}\"` must name an enabled `kind = \"vm\"` guest with `vm.containerHost.enable = true`.";
  };

  # The full tartarus assertion list. Exposed read-only under an internal
  # option so the eval-level test suite can inspect *these* predicates without
  # tripping over unrelated nixpkgs assertions (see tests/suite.nix).
  tartarusAssertions =
    guestAssertions
    ++ [proxyLocationAssertion]
    ++ [dnsLocationAssertion]
    ++ requiresAssertions
    ++ mkIdAssertions "vm"
    ++ mkIdAssertions "container"
    ++ containerHostAssertions
    ++ roleAssertions
    ++ [containerHostDefaultAssertion];
in {
  imports =
    [
      ./options.nix
      ./instances.nix
      ./config.nix
      ./hooks.nix
      (import ./ca.nix {inherit inputs;})
      (import ./firewall.nix {})
      (import ./proxy.nix {inherit inputs;})
      (import ./relay.nix {inherit inputs;})
      (import ./launcher.nix {inherit inputs tartarusPkg;})
      (import ./ssh.nix {inherit inputs;})
      (import ./autostart.nix {inherit inputs tartarusPkg;})
      (import ./services.nix {inherit inputs;})
    ]
    # `nix.linux-builder` is a nix-darwin-only option, so this module must not
    # even be imported on NixOS (a `mkIf false` definition would still require
    # the option to exist).
    ++ lib.optionals isDarwin [./linux-builder.nix]
    # Both of these define NixOS-only options that nix-darwin does not have
    # (native `containers.<name>`, and `security.sudo.extraRules` for their
    # passwordless rule), so they must not even be imported where the option
    # does not exist -- a `mkIf false` definition would still require it.
    ++ lib.optionals isLinux [
      (import ./containers.nix {inherit inputs self;})
      ./container-sudo.nix
      # Host-side `vsock` listeners bind AF_VSOCK CID 2 (VMADDR_CID_HOST),
      # which only works once `vhost_vsock` is loaded; load it up front when an
      # enabled Linux VM asks for a host service over vsock. `boot` is
      # NixOS-only, so this module must not be imported on Darwin. `mkIf` (not
      # an eagerly-built `lib.optional` in `config`) keeps the guest-derived
      # condition lazy: forcing it while the module system resolves module
      # arguments trips the `_module.args` recursion.
      ({
        config,
        lib,
        ...
      }: let
        needsHostVsock = lib.any (
          g:
            g.enable
            && g.kind == "vm"
            && !(g.services.disableVsock or false)
            && (
              ((g.services.sudoAuthProxy or false) && ((g.services.sudoAuthProxyTransport or "vsock") != "unix"))
              || ((g.services.sshAgentProxy or false) && ((g.services.sshAgentProxyTransport or "vsock") != "unix"))
              || (g.services.clipboardBridge or false)
            )
        ) (lib.attrValues config.tartarus.instances.guests);
      in {
        config = lib.mkIf needsHostVsock {
          boot.kernelModules = ["vhost_vsock"];
        };
      })
    ];

  options.tartarus.internalAssertions = mkOption {
    type = types.listOf types.unspecified;
    internal = true;
    readOnly = true;
    default = tartarusAssertions;
    description = "Internal: the tartarus-owned assertions, for the test suite.";
  };

  config = {assertions = tartarusAssertions;};
}
