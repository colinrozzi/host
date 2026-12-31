# The fleet (t-6f29d2): what every fleet machine is, beside its name. keeper as a systemd service
# (keeper.nix) with an empty list for now, on the shared base (base.nix: sshd by key only, a
# default-deny firewall, a capped journal). No host-theater and no root actor: those are server2's.
#
# Open: 22 (base.nix) and 7950, packs, an app of keeper's: nothing listens there until it's on
# keeper's list.
{ ... }:
{
  networking.firewall.allowedTCPPorts = [ 7950 ];
}
