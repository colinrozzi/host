# keeper (colinrozzi/keeper): keeps this machine's ntwk apps up, as a plain systemd service beside
# host-theater, not a child of root (ticket t-16db30). It is the unit of keeper's README for NixOS:
# its own user, whose home, /var/lib/keeper, has the list (.config/keeper/keep.toml), the keys and the
# apps' files. The list is the machine's, not this repo's: an empty one, with no apps, is made if
# there's none, and it's never written again.
{ config, lib, pkgs, ... }:
let
  cfg = config.host.keeper;
in
{
  options.host.keeper.package = lib.mkOption { type = lib.types.nullOr lib.types.package; default = null;
    description = "the pinned keeper, with bin/keeper (null: no keeper on this host)"; };

  config = lib.mkIf (cfg.package != null) {
    users.groups.keeper = { };
    users.users.keeper = {
      isSystemUser = true;
      group = "keeper";
      home = "/var/lib/keeper";
      createHome = true;
      # `su - keeper -c 'keeper ls'`, as on the machines install.sh set up
      useDefaultShell = true;
    };
    environment.systemPackages = [ cfg.package ];

    systemd.services.keeper = {
      description = "keeper: keeps this machine's ntwk apps up";
      documentation = [ "https://github.com/colinrozzi/keeper" ];
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      # as keeper, in its own home
      preStart = ''
        list=$HOME/.config/keeper/keep.toml
        if [ ! -e "$list" ]; then
          mkdir -p "$HOME/.config/keeper"
          : > "$list"
        fi
      '';
      serviceConfig = {
        User = "keeper";
        ExecStart = "${cfg.package}/bin/keeper run";
        Restart = "always";
        RestartSec = 5;
        # an app's own programs (an agent runner's tmux) outlive a restart of the keeper
        KillMode = "process";
      };
    };
  };
}
