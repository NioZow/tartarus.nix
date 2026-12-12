# Guest-side option tree for host-supplied structured content.
#
# This module owns `options.tartarus.guest.*` and belongs to the guest's own
# evaluation only: it is imported by guest/default.nix, which every guest system
# imports, and by nothing else. The *host* reaches these options through
# `tartarus.guests.<name>.guestConfig`, a module whose values the host writes as
# plain data (`extraTrsHosts = {...};`) and which is merged into the guest's
# module list.
#
# Why a distinct namespace: a host already declares the unrelated
# `tartarus.guests.<name>` option family, so reusing that prefix inside the
# guest would collide with the host's own options in a nested deployment.
#
# Adding a datum is a two-line change here plus the value on the host; the guest
# body reads it as `config.tartarus.guest.<name>`.
{lib, ...}: {
  options.tartarus.guest = {
    extraTrsHosts = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = {};
      description = ''
        Extra `.trs` records the resolver guest must publish, as
        `name -> IPv4` (e.g. `{ gitea = "10.201.0.16"; }`).

        The zone normally comes from `tartarus.instances`, which is empty inside
        a guest: the guest sees no host-side instance table, so its `.trs` zone
        would otherwise hold no records and every peer name would answer
        NXDOMAIN. A host that runs this resolver therefore hands it its own
        peers here, and the resolver body (nixcfg's
        modules/virtualisation/tartarus/guests/dns.nix) forwards them to
        `custom.services.unbound.extraTrsHosts`.

        Left empty by default: the records are host data, not guest content.
      '';
    };
  };
}
