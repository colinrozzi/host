# A Linode: what its boot, console and network need, the same on every one of them (server2, the
# fleet). Its disk is linode-disk.nix.
{ modulesPath, ... }:
{
  imports = [ (modulesPath + "/profiles/qemu-guest.nix") ./linode-disk.nix ];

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
