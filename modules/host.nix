# One Theater process (0295; doc/one-daemon): the root actor, run by `theater spawn` under systemd as
# the host user, and nothing else. theater is the flake's pinned input (flake.lock pins its rev and
# narHash); the root's wasm is built by nix from root/ (ivo, 0294) and installed root-owned with its
# manifest in /etc/host/root. Services' manifests come only from /etc/host/manifests (root's; the
# root actor resolves a name there, never a path from a request).
#
# The control port, 127.0.0.1:7900, is the machine's root of trust: start and stop are code
# execution (lux). Loopback isn't enough, so an nftables output rule on lo lets only root, admin and
# the host user itself reach it (the root actor can't see a peer's uid through Theater's tcp handler,
# ivo), as sup-field-local fences :7792 on server3.
{ config, lib, pkgs, ... }:
let
  cfg = config.host;
in
{
  options.host = {
    theater = lib.mkOption { type = lib.types.package; description = "the pinned theater package"; };
    rootWasm = lib.mkOption { type = lib.types.nullOr lib.types.path; default = null;
      description = "the root actor's wasm (null until root/ exists: the unit is then left out)"; };
    rootManifest = lib.mkOption { type = lib.types.nullOr lib.types.path; default = null;
      description = "root/manifest.toml, its package = \"@ROOT_WASM@\""; };
    controlPort = lib.mkOption { type = lib.types.port; default = 7900; };
  };

  config = lib.mkMerge [
    {
      users.groups.host = { };
      users.users.host = { isSystemUser = true; group = "host"; home = "/var/lib/host"; };
      # services' manifests: root's, read-only to the host user (the root actor reads them)
      environment.etc."host/manifests/.keep".text = "";

      networking.nftables.tables.host-control = {
        family = "inet";
        content = ''
          chain output {
            type filter hook output priority filter; policy accept;
            oifname "lo" tcp dport ${toString cfg.controlPort} meta skuid { 0, ${toString config.users.users.admin.uid}, ${toString config.users.users.host.uid} } accept
            oifname "lo" tcp dport ${toString cfg.controlPort} reject with tcp reset
          }
        '';
      };
      users.users.admin.uid = 1000;
      users.users.host.uid = 900;
    }
    (lib.mkIf (cfg.rootWasm != null) {
      environment.etc."host/root/root.wasm".source = cfg.rootWasm;
      environment.etc."host/root/manifest.toml".text =
        lib.replaceStrings [ "@ROOT_WASM@" ] [ "/etc/host/root/root.wasm" ] (builtins.readFile cfg.rootManifest);

      systemd.services.host-theater = {
        description = "the host's one Theater process: the root actor (0295)";
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" "nftables.service" ];
        wants = [ "network-online.target" ];
        restartTriggers = [ cfg.rootWasm cfg.rootManifest ];
        serviceConfig = {
          ExecStart = "${cfg.theater}/bin/theater spawn /etc/host/root/manifest.toml";
          Restart = "always";
          RestartSec = 2;
          User = "host";
          Group = "host";
          StateDirectory = "host";
          WorkingDirectory = "/var/lib/host";
          # theater's own state (THEATER_HOME, theater-store) under its state dir. It writes no log
          # files: the CLI logs to stdout only (theater-cli main.rs), so to the journal, which
          # base.nix caps
          Environment = [ "HOME=/var/lib/host" "THEATER_HOME=/var/lib/host/theater" ];
          # hardening (lux): it writes only its state dir. Not MemoryDenyWriteExecute: wasmtime
          # compiles to executable memory.
          NoNewPrivileges = true;
          ProtectSystem = "strict";
          ProtectHome = true;
          PrivateTmp = true;
          PrivateDevices = true;
          ReadWritePaths = [ "/var/lib/host" ];
          ProtectKernelTunables = true;
          ProtectKernelModules = true;
          ProtectKernelLogs = true;
          ProtectControlGroups = true;
          ProtectClock = true;
          ProtectHostname = true;
          RestrictSUIDSGID = true;
          RestrictNamespaces = true;
          RestrictRealtime = true;
          LockPersonality = true;
          CapabilityBoundingSet = "";
          AmbientCapabilities = "";
          SystemCallArchitectures = "native";
          RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
          UMask = "0077";
          # its own output goes to the journal, which base.nix caps; a runaway logger is rate-limited
          LogRateLimitIntervalSec = 30;
          LogRateLimitBurst = 10000;
        };
      };
    })
  ];
}
