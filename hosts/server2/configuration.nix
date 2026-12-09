# server2: a Linode (1 CPU, 1 GB, 25 GB), one machine and one Theater process (0295). Its base
# (ssh, firewall, journal, users) is modules/base.nix, its one service modules/host.nix.
{ modulesPath, ... }:
{
  imports = [ (modulesPath + "/profiles/qemu-guest.nix") ./disko.nix ];
  networking.hostName = "server2";

  # Linode boots GRUB from the disk ("Direct Disk"); its console is ttyS0 at 19200 (Lish)
  boot.loader.grub = {
    enable = true;
    extraConfig = ''
      serial --speed=19200 --unit=0 --word=8 --parity=no --stop=1
      terminal_input serial
      terminal_output serial
    '';
  };
  boot.kernelParams = [ "console=ttyS0,19200n8" ];
  boot.initrd.availableKernelModules = [ "virtio_pci" "virtio_scsi" "ahci" "sd_mod" ];

  # Linode's network: eth0, by DHCP
  networking.usePredictableInterfaceNames = false;
  networking.useDHCP = false;
  networking.interfaces.eth0.useDHCP = true;

  # a CA certificate for server2.colinrozzi.com (0308, option A), issued and renewed by HTTP-01 on
  # port 80 (colin's OK, 12-07): nothing uses it yet; root, the gate, hosts and root's client move to
  # it in one step after theater 0325. The contact is colin's choice, for now (12-07)
  host.acmeDomain = "server2.colinrozzi.com";
  host.acmeEmail = "colinrozzi@gmail.com";
  # serve it (0325, colin's go 12-08): root and the gate present it; hosts and root's client verify
  # by CA + name and sign over the presented certificate's sha256
  host.acmeServe = true;
}
