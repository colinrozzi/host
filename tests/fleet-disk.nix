# The Linode disk layout (modules/linode-disk.nix) partitioned from the installer nixos-anywhere
# really boots, not from a VM of our own nixpkgs, as disko's installTest does: its udevd is another
# systemd than the one disko's script is built with (t-0f0702). It boots nixos-anywhere's default
# kexec image in QEMU, copies the disko script in through its nix daemon, as nixos-anywhere does,
# runs it on a blank 25 GB /dev/sda, then again on the disk that leaves, and looks at the result.
{ pkgs, diskoScript }:
let
  # the default of flake.lock's nixos-anywhere; the check below says when that has moved on
  imageUrl = "https://github.com/nix-community/nixos-images/releases/download/nixos-25.05/nixos-kexec-installer-noninteractive-x86_64-linux.tar.gz";
  image = pkgs.fetchurl { url = imageUrl; hash = "sha256-jAjjRZ8orS18+THqYHVBXvkvW1m6XRWhCsYLCT9MHFI="; };
  release = builtins.head (builtins.match ".*/download/([^/]+)/.*" imageUrl);
in
pkgs.runCommand "fleet-disk" {
  nativeBuildInputs = [ pkgs.qemu_kvm pkgs.openssh pkgs.cpio pkgs.nix ];
  requiredSystemFeatures = [ "kvm" ];
  closure = pkgs.closureInfo { rootPaths = [ diskoScript ]; };
} ''
  if ! grep -rqF "nixos-images/releases/download/${release}/" ${pkgs.nixos-anywhere}/bin; then
    echo "nixos-anywhere no longer boots ${release} by default: update imageUrl in tests/fleet-disk.nix" >&2
    grep -rhoE "nixos-images/releases/download/[^/]+/" ${pkgs.nixos-anywhere}/bin >&2 || true
    exit 1
  fi

  # what the image's own `run` adds to its initrd: who may log in, a host key, the network's state
  tar xzf ${image}
  mkdir -p state/ssh
  ssh-keygen -q -t ed25519 -N "" -f id
  cp id.pub state/ssh/authorized_keys
  ssh-keygen -q -t ed25519 -N "" -f state/ssh/ssh_host_ed25519_key
  for f in addrs routes-v4 routes-v6; do echo '[]' > state/$f.json; done
  chmod u+w kexec/initrd
  (cd state && find . | cpio -o -H newc | gzip) >> kexec/initrd
  init=$(sed -n 's/^init="\(.*\)"/\1/p' kexec/run)

  truncate -s 25G disk.img
  # KVM (required above); tcg is for a run by hand with that requirement taken off
  qemu-system-x86_64 -accel kvm -accel tcg -cpu max -smp 1 -m 3072 -display none -no-reboot \
    -serial file:serial.log -kernel kexec/bzImage -initrd kexec/initrd \
    -append "init=$init console=ttyS0,115200 root=fstab loglevel=4" \
    -device virtio-scsi-pci -drive file=disk.img,if=none,id=disk,format=raw,cache=unsafe \
    -device scsi-hd,drive=disk \
    -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 &
  qemu=$!
  trap 'kill $qemu 2>/dev/null || true' EXIT

  installer() {
    ssh -i id -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o LogLevel=ERROR -o ConnectTimeout=5 root@127.0.0.1 "$@"
  }
  until timeout 10 ssh -i id -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@127.0.0.1 true; do
    if [ $SECONDS -gt 300 ] || ! kill -0 $qemu || grep -q "emergency mode" serial.log; then
      echo "the installer didn't come up:" >&2; tail -50 serial.log >&2; exit 1
    fi
    sleep 2
  done
  installer 'echo "installer: $(. /etc/os-release; echo $VERSION), udevd $(udevadm --version)"'

  export NIX_STATE_DIR=$PWD/nix NIX_REMOTE=
  nix-store --load-db < $closure/registration
  nix-store --export $(cat $closure/store-paths) | installer 'nix-store --import >/dev/null'

  for run in "a blank disk" "the disk that left"; do
    echo "disko on $run"
    installer ${diskoScript}
    installer '
      set -eux
      udevadm settle
      test "$(blkid -o value -s TYPE /dev/disk/by-partlabel/disk-main-swap)" = swap
      test "$(blkid -o value -s TYPE /dev/disk/by-partlabel/disk-main-root)" = ext4
      test "$(findmnt -no FSTYPE /mnt)" = ext4
    '
  done
  touch $out
''
