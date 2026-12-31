# A Linode's disk (one virtio disk, /dev/sda, 25 GB on a Nanode): GPT with a BIOS boot partition for
# GRUB, 1 GiB of swap (the machine has 1 GB of RAM), and ext4 for the rest. nixos-anywhere
# partitions it with disko. The Linode's configuration profile must boot "Direct Disk" (GRUB from
# the disk), not Linode's own kernel.
{
  disko.devices.disk.main = {
    type = "disk";
    device = "/dev/sda";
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
