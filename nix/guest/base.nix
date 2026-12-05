# Minimal, self-contained guest base shared by every tartarus guest (both
# kinds, both host platforms): state version, the guest user, sshd with a
# CA-signed host key, Nix settings and the macOS case-insensitive-store
# terminfo workaround.
#
# Nothing here depends on nixcfg. Guest *content* (packages, secrets, ...)
# arrives through `tartarusGuest.systemConfig`, composed last by default.nix.
{
  config,
  lib,
  pkgs,
  tartarusGuest,
  mkServiceSystem,
  ...
}: let
  inherit
    (lib)
    dirOf
    filter
    hasPrefix
    mkDefault
    mkIf
    mkMerge
    optional
    optionals
    optionalAttrs
    unique
    ;
  g = tartarusGuest;

  # Primary group of the guest login user (`users.users.user.group`, set below).
  # Named once here because `systemd-tmpfiles` cannot resolve a group that does
  # not exist: the entry would be dropped or leave the directory `root:root`,
  # and the unprivileged user could no longer traverse it.
  loginGroup = "users";

  # A container guest mounts every share as an nspawn bind mount, and nspawn
  # creates a missing bind-mount parent *as root* before the container's init
  # exists -- `/home/user/.config` therefore arrives `root:root` when a share
  # mounts at e.g. `/home/user/.config/nvim`. Home-manager activation runs as
  # the login user, so it cannot mkdir `~/.config/nix` inside it; the bare
  # `home.file.".config/nix/nix.conf"` link in nixcfg's `modules/home.nix` then
  # fails with ENOENT and aborts the whole activation, before `~/.zshrc` is
  # linked. Re-own those parents at boot: tmpfiles `d` fixes the ownership of a
  # directory nspawn already created, and runs after nspawn's mounts but before
  # `home-manager-user.service`. The home root itself is left to the
  # `createHome` tmpfiles rule nixpkgs emits for it. A VM reaches the same
  # problem through systemd's mount-unit parents and fixes it in
  # `shares.nix`/`overlay-shares.nix`, so only containers need this here.
  containerHomeParents =
    unique (filter (d: d != g.user.home && hasPrefix "${g.user.home}/" d)
      (map (s: dirOf s.mountPoint) (g.shares or [])));

  # This Mac's Nix store volume is case-insensitive APFS. ncurses' terminfo
  # tree has directories that differ only by case (a top-level "X" bucket and a
  # separate "x" bucket) -- fine on the case-sensitive Linux builder that
  # compiles it, but Nix silently rewrites the colliding one when the finished
  # build is copied back into this case-insensitive store. Every guest shares
  # that same corrupted /nix/store, so ncurses' by-first-letter lookup can no
  # longer find e.g. xterm-256color. Recompile just the terminal types guests
  # actually use into a small tree with no case-colliding names.
  guestTerminfo = pkgs.runCommand "guest-terminfo" {nativeBuildInputs = [pkgs.ncurses];} ''
    mkdir -p $out/share/terminfo
    {
      for term in ansi dumb linux screen screen-256color tmux tmux-256color vt100 xterm xterm-256color xterm-color; do
        infocmp -x "$term"
        echo
      done
    } > combined.src
    tic -x -o $out/share/terminfo combined.src
  '';

  # Every guest kind authenticates with the same shared client key. Using a
  # single key keeps `tartarus ssh`, the consumer's ssh_config and the guest's
  # baked-in authorized_keys in sync no matter how the guest is reached (direct,
  # VSOCK, or ProxyJump through a container-host VM).
  #
  # `hostHome` is the *declared* host home (nixcfg's `lib/tartarus.nix` derives
  # it from the hosting host's `options.nix`) -- never `$HOME` -- because the
  # path decides whether a login is possible at all.
  pubKeyFile = "${g.hostHome}/.ssh/tartarus.pub";

  # Whether this evaluation may look at the filesystem at all.  Flake evaluation
  # is pure unless `--impure`: `builtins.getEnv` returns "" for every variable,
  # `builtins.pathExists` answers `false` for a file that does exist (what is
  # missing is the permission to look, not the file) and `builtins.readFile`
  # raises a restriction error that `builtins.tryEval` cannot catch.  So the two
  # cases must be told apart before reading anything.  `currentSystem` is
  # *absent* -- not empty -- under pure evaluation, hence `?`; the same probe
  # selects the pure host set in nixcfg's `lib/tartarus.nix`.
  machineKnown = builtins ? currentSystem;

  # `null` when no key can be produced, which the assertion below turns into a
  # build failure: a guest whose `authorized_keys` is empty accepts no login at
  # all, so it must never be built silently.  That is exactly what
  # `nixos-container create --flake <ref>` used to do -- `nixos-container`
  # evaluates the flake without `--impure`, `pathExists` was false for the key
  # sitting in the host user's home, and the guest came out with an empty list.
  pubKey =
    if machineKnown && builtins.pathExists pubKeyFile
    then builtins.readFile pubKeyFile
    else null;

  guestAuthorizedKeys = optionals (pubKey != null) [pubKey];

  # The *reason* for the failure, resolved here so the assertion names the
  # actual cause instead of listing every possibility.
  missingPubKeyReason =
    if !machineKnown
    then ''
      This evaluation is pure, so no path outside the Nix store may be read --
      and ${pubKeyFile} lives in the host user's home. Flake evaluation is pure
      unless it is made impure, so build the guest with --impure
      (`nixos-container create <name> --flake <ref> --impure`, which is what the
      tartarus CLI has to pass for the same reason it passes HOME), or move the
      key into the flake source.
    ''
    else ''
      ${pubKeyFile} does not exist. Create the shared client key first
      (`tartarus ca`, or `ssh-keygen -t ed25519 -f ~/.ssh/tartarus`) -- every
      guest authenticates with it.
    '';

  # The host key reaches both VMs (over a virtiofs share) and nspawn
  # containers (bind-mounted at /etc/tartarus/ssh) owned by the host user, not
  # root. sshd refuses a host key it does not own, so stage a root-owned 0600
  # tmpfs copy and point sshd at it. Also overwrite the matching public key
  # beside it, so a copy generated by sshd-keygen for the same path (when the
  # share is not up yet) cannot linger and mismatch the private key.
  # A MicroVM's host key arrives over a virtiofs share owned by the host
  # user, and sshd refuses a host key it does not own -- stage a root-owned
  # 0600 tmpfs copy for sshd to use. A nspawn container instead reads the key
  # in place at /etc/tartarus/ssh; its container-host VM stages that path
  # root-owned before starting the container (see container-host.nix).
  hostkeyStageScript = pkgs.writeShellScript "microvm-ssh-hostkey-stage" ''
    install -d -m 0700 /run/tartarus
    install -m 0600 /etc/tartarus/ssh/ssh_host_ed25519_key /run/tartarus/ssh_host_ed25519_key
    install -m 0644 /etc/tartarus/ssh/ssh_host_ed25519_key.pub /run/tartarus/ssh_host_ed25519_key.pub
    install -m 0644 /etc/tartarus/ssh/ssh_host_ed25519_key-cert.pub /run/tartarus/ssh_host_ed25519_key-cert.pub
  '';

  hostKeyPath =
    if g.isVm
    then "/run/tartarus/ssh_host_ed25519_key"
    else "/etc/tartarus/ssh/ssh_host_ed25519_key";

  # The guest prompt configuration, in TOML, written once. It cannot be a
  # `readFile` of the host dotfile the `dev` guest uses
  # (nixcfg:modules/virtualisation/tartarus/guests/dev.nix reads
  # `dotfiles/.config/starship.toml`): this flake is fetched from its own
  # repository, so a path outside it is not in the flake source. `dev`
  # therefore keeps its own `home.file` definition, which wins over the
  # `mkDefault` installed by nix/guest/home.nix.
  #
  # TOML rather than a Nix attrset because it is consumed in both directions:
  # `builtins.fromTOML` feeds programs.starship.settings (the STARSHIP_CONFIG
  # fallback) and the raw text becomes `~/.config/starship.toml`. One text,
  # two consumers, no serialiser and no import-from-derivation.
  starshipToml = ''
    # Managed by tartarus (nix/guest/base.nix). The same text is the
    # STARSHIP_CONFIG fallback and the guest user's ~/.config/starship.toml.
    add_newline = false
    format = "$username$hostname$directory$container$nix_shell$python$git_branch\n$character"

    [username]
    style_user = "white"
    style_root = "bold red"
    format = "[$user]($style)"

    [hostname]
    ssh_only = true
    format = "[@$hostname](bold white)"

    [directory]
    style = "bold white"
    format = "[:](dimmed)[$path]($style) "
    truncate_to_repo = false
    read_only = " ro"

    [container]
    disabled = false
    style = "blue"
    format = "\\([$symbol container]($style)\\) "

    [nix_shell]
    disabled = false
    style = "blue"
    format = "\\([$symbol $name]($style)\\) "

    [python]
    style = "yellow bold"
    format = "\\([$symbol $virtualenv]($style)\\) "
    detect_folders = [".venv"]
    detect_files = []
    detect_extensions = []

    [git_branch]
    style = "green"
    format = "\\([$symbol $branch]($style)\\)"

    [character]
    success_symbol = "[\\$](bold white)"
    error_symbol = "[\\$](bold red)"
    vicmd_symbol = "[\\$](bold cyan)"
  '';
in {
  imports =
    [
      # sd-boot/initrd setup that does not apply inside a systemd-nspawn
      # container.
      (mkIf (!g.isVm) {boot.isNspawnContainer = true;})
    ]
    # The scripted initrd is deprecated and removed in NixOS 26.11; the guest
    # must boot the systemd initrd. microvm.nix only defaults that on for
    # qemu/cloud-hypervisor/firecracker/stratovirt, so a vfkit guest (macOS)
    # still gets the scripted one and emits the deprecation warning. Set it
    # explicitly for every VM -- tartarus's own store-overlay/register-nix-
    # closure machinery already assumes a systemd initrd. Normal priority so it
    # overrides microvm's `mkDefault false` without conflicting with its
    # `mkDefault true` on the hypervisors it does cover.
    ++ optional g.isVm {boot.initrd.systemd.enable = true;}
    ++ optional g.isVm (mkServiceSystem {
      name = "microvm-ssh-hostkey-stage";
      description = "Stage MicroVM CA-signed SSH host key with correct permissions";
      command = "${hostkeyStageScript}";
      scope = "system";
      wantedBy = ["sshd.service"];
      # sshd-keygen only skips generating /run/tartarus/ssh_host_ed25519_key
      # if that path is already non-empty when its own condition is checked;
      # with no ordering, systemd may run them concurrently and sshd-keygen
      # can clobber the CA-signed key. Force this service to run last.
      after = ["sshd-keygen.service"];
      extraSystemdUnitConfig.Before = ["sshd.service"];
      extraSystemdServiceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
    });

  config = mkMerge [
    {
      system.stateVersion = mkDefault g.nixVersion;

      environment.variables.TERMINFO_DIRS = ["${guestTerminfo}/share/terminfo"];

      nix = {
        settings.experimental-features = ["nix-command" "flakes"];

        # Never collect garbage inside a guest, for either guest kind:
        #
        # * A VM's Nix DB lives in the writable overlay and only knows the
        #   paths registered at boot. The read-only store it is layered on is
        #   invisible to that DB, so GC treats every host store path as dead
        #   and walks all of /nix/store -- including the million-entry
        #   `.links` pool -- trying to delete it. With an unprivileged
        #   virtiofsd that pins one host O_PATH fd per inode it has looked up
        #   (file handles need CAP_DAC_READ_SEARCH), the daemon exhausts its
        #   fd table; every subsequent open in the guest then fails with
        #   ENFILE ("too many open files in system"), including login shells.
        # * A container shares the host's store *and* DB, so its GC would
        #   delete the host's paths.
        #
        # The host owns the shared store and GCs it itself; a guest must not.
        gc.automatic = lib.mkForce false;
      };

      # Interactive shell for the guest login user. Nothing is mounted into the
      # guest's home, so without this a guest whose `systemConfig` pins
      # `users.users.user.shell = pkgs.zsh` starts zsh with no init file at all.
      # zsh's newuser module (Src/Modules/newuser.c, boot_) only tests
      # $ZDOTDIR/{.zshenv,.zprofile,.zshrc,.zlogin} -- /etc/*rc does NOT count
      # -- so it drops the user into `zsh-newuser-install` with the builtin
      # prompt and no starship. Everything below is system-wide, so `sudo zsh`,
      # root and any account guest content adds get the same shell; the
      # `~/.zshrc` that satisfies the newuser check is home.nix's managed file.
      programs.zsh = {
        enable = true;
        enableCompletion = true;
        # Both are shipped as shell source text by nixpkgs (zsh-syntax-
        # highlighting, zsh-autosuggestions, both in the guest package set);
        # neither adds a runtime dependency to the guest image.
        syntaxHighlighting.enable = true;
        autosuggestions.enable = true;
        # Applied by /etc/zshrc, which the module generates with HISTFILE/
        # SAVEHIST/HISTSIZE set, so history lands in one shared file.
        setOptions = [
          "HIST_IGNORE_ALL_DUPS"
          "HIST_REDUCE_BLANKS"
          "SHARE_HISTORY"
        ];
        # Login shells get the same environment.d bridge home.nix installs for
        # interactive bash, so an ssh login behaves the same whichever shell the
        # account uses. zsh errors on a non-matching glob, hence the `(N)`
        # null_glob qualifier.
        loginShellInit = ''
          for conf in /etc/environment.d/*.conf(N) $HOME/.config/environment.d/*.conf(N); do
            if [ -r "$conf" ]; then
              set -a
              source "$conf"
              set +a
            fi
          done
        '';
        interactiveShellInit = ''
          # Complete the word under the cursor rather than only at its end, and
          # show a selectable menu instead of a bare list on the second TAB.
          setopt COMPLETE_IN_WORD
          zstyle ':completion:*' menu select
        '';
      };

      # starship is the guest prompt for every shell: the module installs the
      # package (`environment.systemPackages`) and fills programs.zsh.promptInit
      # -- interactiveOnly defaults to true -- with
      # `eval "$(starship init zsh)"`, guarded by `TERM != dumb`. No hand-rolled
      # prompt, and no host-side dotfile is involved.
      #
      # `settings` MUST stay non-empty. nixpkgs' starship module always
      # materialises `settings` into a store `starship.toml` and, in
      # promptInit, exports STARSHIP_CONFIG at it whenever the user has no
      # `~/.config/starship.toml` (nixos/modules/programs/starship.nix: the
      # `if [[ ! -f "${STARSHIP_CONFIG:-$HOME/.config/starship.toml}" ]]`
      # guard around `export STARSHIP_CONFIG=${settingsFile}`). With the
      # default `settings = {}` that store file is 0 bytes, so every guest
      # without a user config -- `dns`, whose userConfig is only rex-base.nix,
      # is the case that exposed it -- silently ran starship's built-in
      # defaults while looking configured.
      #
      # `starshipToml` below is the single source of the guest prompt: the
      # fallback is parsed from it, and nix/guest/home.nix installs the same
      # bytes as the login user's `~/.config/starship.toml`. Both
      # `programs.starship.settings` and that file are `mkDefault`, so a guest
      # may still replace either.
      programs.starship = {
        enable = true;
        settings = mkDefault (builtins.fromTOML starshipToml);
      };

      # Eval-time carrier, not a runtime path: home.nix reads
      # `config.environment.etc."tartarus/starship.toml".text` so the fallback
      # and the user file share one text. Nothing in the guest reads /etc here.
      environment.etc."tartarus/starship.toml".text = starshipToml;

      # Pin the guest's primary GID to the invoking host user's on Linux. A
      # rootless virtiofsd calls setegid() with the guest's primary GID on
      # every create/mkdir/mknod; unless that GID is already one it can assume,
      # the call fails with EPERM and every write to a virtiofs share is
      # rejected (the mount still shows `rw`). A Darwin host does not use
      # virtiofsd, and its host GID (20) collides with the guest's `lp`, so
      # leave it alone. Check the *host* platform: a nested container inside a
      # container-host VM is Linux-inner (`platform.isDarwin = false`) even when
      # that VM is built on Darwin, and pinning GID 20 breaks its user config.
      users.groups.users.gid =
        mkIf (!g.platform.isDarwin && !g.hostIsDarwin && g.hostGid != null)
        (lib.mkForce g.hostGid);
      users.users.user =
        {
          createHome = true;
          group = "users";
          description = "${g.name} user";
          home = g.user.home;
          linger = true;
          # A guest pinned below 1000 (macOS's host uid 501, and any guest that
          # matches it) is a system user, whose NixOS-default shell is
          # `pkgs.shadow` -> nologin. Pin an interactive shell so
          # `ssh <guest>` works. Low priority so guest content (systemConfig)
          # can pick e.g. zsh. Only needed for system users: nixpkgs already
          # sets `users.defaultUserShell` for normal users, and defining it here
          # again produces a duplicate `mkDefault` (which trips `nix flake
          # check`, where no host uid is resolvable so `lowHostUid` is false).
          shell = mkIf g.lowHostUid (mkDefault pkgs.bashInteractive);
          extraGroups = ["wheel"];
          openssh.authorizedKeys.keys = guestAuthorizedKeys;
        }
        // (
          if g.hostUid == null
          then {isNormalUser = true;}
          else {
            # See build.nix's hostUid comment: virtiofs has no host-side
            # ownership remapping, so a VM's uid must match the invoking host
            # uid, and a nested container matches the uid of the files virtiofs
            # hands its container-host VM. A plain container has the same
            # requirement from the other side: its shares are nspawn bind
            # mounts, whose `:idmap` form reinterprets on-disk ownership through
            # the container's uid map and never translates a host uid, so at
            # NixOS's default 1000 the guest owns none of the bind-mounted home
            # (git refuses the repo, direnv/chmod/rm fail). Every guest kind
            # therefore takes the host uid. NixOS forbids isNormalUser uid
            # < 1000, hence the isSystemUser escape hatch (macOS's first-user
            # uid 501).
            isNormalUser = !g.lowHostUid;
            isSystemUser = g.lowHostUid;
            uid = g.hostUid;
          }
        );

      services.openssh = {
        enable = true;
        settings =
          {
            PermitRootLogin = "no";
            PasswordAuthentication = false;
          }
          // optionalAttrs (
            (g.services.gpgAgentProxy or false)
            || (g.services.sudoAuthProxy or false)
            || (g.services.sshAgentProxy or false)
          ) {
            # Accept host-forwarded stream-local sockets. GnuPG's socketdir on
            # a systemd guest is $XDG_RUNTIME_DIR/gnupg, sudo-auth-proxy binds
            # under /run/sudo-auth-proxy and ssh-agent-proxy under
            # /run/ssh-agent-proxy; sshd must be allowed to create the forward
            # and to replace a stale socket left by a previous session or a
            # locally auto-launched agent.
            AllowStreamLocalForwarding = "yes";
            StreamLocalBindUnlink = "yes";
          }
          // optionalAttrs ((g.services.sudoAuthProxy or false) || (g.services.sshAgentProxy or false)) {
            # Per-session selectors delivered by the host ssh's `SetEnv`: the
            # sudo selector + recursion guard (doc §4.3, §10.4) and the
            # ssh-agent forwarded-socket selector (plan §2.1).
            AcceptEnv =
              (optional (g.services.sudoAuthProxy or false) "SUDO_AUTH_PROXY_SOCK")
              ++ (optional (g.services.sudoAuthProxy or false) "SUDO_AUTH_PROXY_ACTIVE")
              ++ (optional (g.services.sshAgentProxy or false) "SSH_AGENT_PROXY_SOCK");
          };
        hostKeys = [
          {
            path = hostKeyPath;
            type = "ed25519";
          }
        ];
        extraConfig = "HostCertificate ${hostKeyPath}-cert.pub";
      };

      # Guest bind directory for the sudo-auth-proxy SSH RemoteForward (doc
      # §4.3, §9.2; review log S14). The bind is done by this guest's sshd
      # *as the guest login user*, so the directory must be owned by that user
      # and be `0700` -- a root-owned 0755 (or root-owned 0700) directory makes
      # every `RemoteForward` fail, loudly, because the host sets
      # `ExitOnForwardFailure=yes`. Only created for guests that request the
      # client. The *group* must be a declared one (`loginGroup`, i.e. `users`):
      # `systemd-tmpfiles` cannot resolve a bogus group name.
      systemd.tmpfiles.rules =
        optional (g.services.sudoAuthProxy or false)
        "d /run/sudo-auth-proxy 0700 ${g.user.name} ${loginGroup} -"
        ++ optional (g.services.sshAgentProxy or false)
        "d /run/ssh-agent-proxy 0700 ${g.user.name} ${loginGroup} -";

      # Fail at evaluation time, not at the first `sudo` prompt, if the login
      # group above is not declared: tmpfiles would then drop or mis-own the
      # runtime directory and the unprivileged user could not reach the
      # forwarded socket.
      #
      # The second assertion rejects a guest nobody can log into. It reads the
      # *effective* key list, so keys contributed by guest content
      # (`systemConfig`) count too; only a genuinely empty list fails.
      assertions =
        optional ((g.services.sudoAuthProxy or false) || (g.services.sshAgentProxy or false)) {
          assertion = builtins.hasAttr loginGroup config.users.groups;
          message = ''
            tartarus guest: login group "${loginGroup}" of ${g.user.name} is not
            a declared group (users.groups). /run/sudo-auth-proxy and
            /run/ssh-agent-proxy are owned by that group and every SSH
            RemoteForward needs systemd-tmpfiles to resolve it.
          '';
        }
        ++ optional (config.users.users.${g.user.name}.openssh.authorizedKeys.keys == []) {
          assertion = false;
          message = ''
            tartarus guest '${g.name}': user '${g.user.name}' would have no SSH
            authorized key, so every login to this guest is refused
            ("Permission denied (publickey)"). Refusing to build it.
            ${missingPubKeyReason}
          '';
        };

      # `security.sudo.extraConfig` is appended as the *tail* of the generated
      # `/etc/sudoers` (this nixpkgs emits no `@includedir`; verified in
      # nixos/modules/security/sudo.nix, where `configFile` is the concatenation
      # ending with `extraConfig` and is written to `/etc/sudoers`). Deploying
      # here means a later `/etc/sudoers.d` fragment cannot negate these
      # `env_keep` entries. Without them sudo's default `env_reset` strips the
      # selector and the recursion guard before the `pam_exec` helper runs
      # (doc §4.3, §10.4; review logs C1/B2).
      security.sudo.extraConfig = mkIf (g.services.sudoAuthProxy or false) ''
        Defaults env_keep += "SUDO_AUTH_PROXY_SOCK"
        Defaults env_keep += "SUDO_AUTH_PROXY_ACTIVE"
      '';

      # Ad-hoc guests are for interactive/debugging use -- surface service
      # failures on the serial console. home-manager-user.service also has no
      # inherent ordering against nix-daemon and can win the race on a fresh
      # boot.
      systemd.services.home-manager-user = {
        after = ["nix-daemon.socket"] ++ optional g.isVm "register-nix-closure.service";
        wants = ["nix-daemon.socket"] ++ optional g.isVm "register-nix-closure.service";
        serviceConfig.StandardOutput = "journal+console";
      };
      systemd.services.sshd.serviceConfig.StandardOutput = "journal+console";
    }

    # Containers do not mount shares; the host bind-mounts /etc/tartarus/ssh
    # and /etc/tartarus/x509 directly, so pre-create their mount points. The
    # home-tree bind parents go to the guest user so home-manager activation
    # can still create the directories it links into (`containerHomeParents`).
    (mkIf (!g.isVm) {
      systemd.tmpfiles.rules =
        (map (d: "d ${d} 0755 ${g.user.name} ${loginGroup} -") containerHomeParents)
        ++ [
          "d /etc/tartarus/ssh 0755 root root -"
          "d /etc/tartarus/x509 0755 root root -"
        ];
    })
  ];
}
