# Minimal home-manager base for every tartarus guest. It owns only the
# home-manager account essentials, the user's `userConfig`, the graphical
# transport (wprsd from the `wprs` input) and the login-shell environment
# bridge. No personal content lives here.
{
  config,
  lib,
  inputs,
  system,
  nixVersion,
  tartarusGuest,
  mkServiceHome,
  pkgs-unstable,
  self ? null,
  ...
}: let
  inherit
    (lib)
    mkDefault
    mkIf
    mkMerge
    ;
  g = tartarusGuest;
  user = g.user.name;

  # The prompt configuration is written once, in nix/guest/base.nix: its
  # `starshipToml` is parsed into `programs.starship.settings` (the store file
  # STARSHIP_CONFIG falls back to) and published here through
  # `environment.etc."tartarus/starship.toml"`, which exists only as an
  # eval-time carrier so both modules share one text. Reading it back gives
  # every guest -- including those whose userConfig is only rex-base.nix -- a
  # real `~/.config/starship.toml` instead of depending on that fallback.
  starshipToml = config.environment.etc."tartarus/starship.toml".text;
in {
  # The wprs input provides the `services.wprsd` NixOS module; import it always
  # so the option exists, and enable it only for graphical guests.
  imports = [inputs.wprs.nixosModules.default];

  services.wprsd.enable = g.graphical;

  environment.variables = mkIf g.graphical {
    WAYLAND_DISPLAY = "wprs-0";
    QT_QPA_PLATFORM = "wayland";
  };

  home-manager = {
    useGlobalPkgs = true;
    useUserPackages = true;
    backupFileExtension = "bak";

    extraSpecialArgs = {
      inherit inputs system nixVersion pkgs-unstable self;
      mkService = mkServiceHome;
      username = g.user.name;
      hostname = g.name;
      homeDir = g.user.home;
      # Let the user's home-manager imports see the source guest record.
      tartarusGuest = g;
    };

    users.${user} = mkMerge [
      {
        home.stateVersion = mkDefault nixVersion;
        home.username = g.user.name;
        home.homeDirectory = g.user.home;

        # The guest's own home-manager content, applied last so it wins.
        imports = [g.userConfig];

        # Load environment.d into interactive bash sessions. systemd/PAM
        # already apply it to user units; this covers plain ssh logins too.
        home.file.".bashrc".text = mkDefault ''
          shopt -s nullglob
          set -a
          for conf in /etc/environment.d/*.conf ~/.config/environment.d/*.conf; do
            source "$conf"
          done
          set +a
          shopt -u nullglob
        '';
        home.file.".bash_profile".text = mkDefault ''
          [ -f ~/.bashrc ] && . ~/.bashrc
        '';
        # zsh's newuser module checks only $ZDOTDIR/{.zshenv,.zprofile,.zshrc,
        # .zlogin} and runs `zsh-newuser-install` when none exists -- the
        # system-wide /etc/zshrc is not consulted. The real interactive
        # configuration lives there (programs.zsh in base.nix); this file only
        # has to exist. Managed as a store symlink so it cannot drift, and
        # mkDefault so a guest's own home content can replace it.
        home.file.".zshrc".text = mkDefault ''
          # Managed by tartarus (nix/guest/home.nix). Interactive zsh settings
          # are system-wide in /etc/zshrc; this file exists so zsh does not
          # start zsh-newuser-install.
        '';
        # A real prompt config for every guest, including those whose userConfig
        # is only rex-base.nix. Never empty: it is the same value base.nix gives
        # the system-wide fallback, so a guest without a user config no longer
        # runs starship's built-in defaults by accident.
        home.file.".config/starship.toml".text = mkDefault starshipToml;
      }
    ];
  };
}
