# server2: a Linode (1 CPU, 1 GB, 25 GB), one machine and one Theater process (0295). Its base
# (ssh, firewall, journal, users) is modules/base.nix, its one service modules/host.nix, and what
# every Linode needs (boot, console, network, disk) modules/linode.nix.
{
  networking.hostName = "server2";

  # a CA certificate for server2.colinrozzi.com (0308, option A), issued and renewed by HTTP-01 on
  # port 80 (colin's OK, 12-07): nothing uses it yet; root, the gate, hosts and root's client move to
  # it in one step after theater 0325. The contact is colin's choice, for now (12-07)
  host.acmeDomain = "server2.colinrozzi.com";
  host.acmeEmail = "colinrozzi@gmail.com";
  # serve it (0325, colin's go 12-08): root and the gate present it; hosts and root's client verify
  # by CA + name and sign over the presented certificate's sha256
  host.acmeServe = true;
}
