# The fleet (t-6f29d2): what every fleet machine is, beside its name. keeper as a systemd service
# (keeper.nix) with an empty list for now, on the shared base (base.nix: sshd by key only, a
# default-deny firewall, a capped journal). No host-theater and no root actor: those are server2's.
#
# Open: 22 (base.nix); 7950, packs, and 7805, store-ntwk, apps of keeper's: nothing listens there
# until it's on keeper's list. ntwks sync over plain TCP (Colin, 2027-01-01: "I think our ntwks
# should just operate off tcp connections"); what they carry is signed, and encrypting it is ntwk's
# to do (t-219732).
{ ... }:
{
  networking.firewall.allowedTCPPorts = [ 7950 7805 ];
}
