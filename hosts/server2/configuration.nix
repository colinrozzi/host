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
}
