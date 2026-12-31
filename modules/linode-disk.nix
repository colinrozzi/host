# A Linode's disk (one virtio disk, /dev/sda, 25 GB on a Nanode): GPT with a BIOS boot partition for
# GRUB, 1 GiB of swap (the machine has 1 GB of RAM), and ext4 for the rest. nixos-anywhere
# partitions it with disko. The Linode's configuration profile must boot "Direct Disk" (GRUB from
# the disk), not Linode's own kernel.
{
  disko.devices.disk.main = {
    type = "disk";
    device = "/dev/sda";
    # disko's script brings its own udevadm, from our nixpkgs, but the udevd it waits for is the
    # installer's, whichever NixOS nixos-anywhere booted. When systemd 262's `udevadm settle` finds
    # no varlink socket, as with the 25.05 installer's udevd (257), it takes udevd for not running
    # and exits 0 without waiting, so mkswap ran before its by-partlabel link was there (t-0f0702;
    # tests/fleet-disk.nix). So: the running system's own udevadm, which goes with its udevd.
    preCreateHook = ''
      udevadm() { /run/current-system/sw/bin/udevadm "$@"; }
    '';
    content = {
      type = "gpt";
      partitions = {
        boot = { size = "1M"; type = "EF02"; };
        swap = { size = "1G"; content = { type = "swap"; }; };
        root = { size = "100%"; content = { type = "filesystem"; format = "ext4"; mountpoint = "/"; }; };
      };
    };
  };
}
