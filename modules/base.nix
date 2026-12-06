# The host's base (0295, lux 12-05): ssh by key only, a default-deny firewall with 22 open, a
# capped journal, and who may do what.
#
# Who holds root: colin's key, keys/root.pub (ssh-ed25519 ...KueY, colinrozzi@gmail.com). That key
# lives on the desktop under colin's account, where every agent runs as the same uid (the 0213
# limit), so today every desktop agent can get root here, as on server3. The separation is real
# only once colin's root key lives off the desktop (a device of his).
#
# admin: a non-root user that may reach the root actor's control port (host.nix fences it) and read
# the journal, and nothing else. Its key (keys/admin.pub) is colin's desktop key too for now (colin
# 12-05: "make it exist and then make it good"), which adds no exposure; its own key comes later.
{ lib, pkgs, ... }:
let
  keys = f: lib.filter (l: l != "" && !(lib.hasPrefix "#" l)) (lib.splitString "\n" (builtins.readFile f));
in
{
  services.openssh = {
    enable = true;
    openFirewall = true;
    settings = {
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      PermitRootLogin = "prohibit-password";
      X11Forwarding = false;
    };
  };
  users.mutableUsers = false;
  users.users.root.openssh.authorizedKeys.keys = keys ../keys/root.pub;
  users.users.admin = {
    isNormalUser = true;
    extraGroups = [ "systemd-journal" ];
    openssh.authorizedKeys.keys = keys ../keys/admin.pub;
  };

  # default deny; 22 only (openssh opens it). Whatever the root actor exposes later is named here,
  # port by port.
  networking.firewall = {
    enable = true;
    allowedTCPPorts = [ ];
    allowedUDPPorts = [ ];
  };
  networking.nftables.enable = true;

  # a log loop must never fill the disk again (server2's Ubuntu died of one)
  services.journald.settings.Journal = {
    SystemMaxUse = "1G";
    SystemMaxFileSize = "100M";
    RuntimeMaxUse = "100M";
    MaxRetentionSec = "1month";
  };

  nix.settings.experimental-features = [ "nix-command" "flakes" ];
  time.timeZone = "UTC";
  system.stateVersion = "25.11";
}
