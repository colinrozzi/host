# host

One machine, one Theater process. A host's NixOS configuration starts
`theater spawn root.toml` under systemd and nothing else: no Caddy, no files
copied onto the server, no deploy scripts. Everything else is an actor.

The design is doc/one-daemon in the field. First machine: server2.

## Shape

- **The host** (NixOS): one systemd unit running `theater` at a pinned
  version and sha256, with its config: the approver keys (colin's devices) and
  the listen addresses. Changing the runtime or the keys is a `nixos-rebuild`,
  colin's step.
- **The root actor**: the only actor with runtime rights (spawn, stop). It
  - starts, stops and rolls back services from a package (by sha256) plus a
    manifest signed by an approver key, and refuses anything else;
  - lists what runs and how each service is doing;
  - reports the server: disk, memory, uptime, versions, recent logs.
  It runs no app itself. Each service is a child with only what its manifest
  grants.
- **Services**: standalone, reproducibly built packages (same sources and
  same binary give the same sha256), so a deploy names a sha anyone can rebuild.
- **The front** (later): one actor owns :443 and :80, terminates TLS and
  routes by host and path.

## Open questions

- Signing and verifying live in theater-repl's host today; the root needs at
  least verify, so a Theater crypto handler.
- Does a bundled Wisp package run under plain `theater spawn`?
- Certificates: an ACME client in the front (needs ES256), or NixOS acme first.
- Secrets: sealed to the host, or held by the runtime.
- Who may deploy: only colin's devices, or agents with colin approving.

## Reaching it

First by ssh tunnel only (`ssh -L` to the root's loopback control port);
later through a signed door.

## Running a Wisp package on plain Theater (beck, 12-05)

Not yet: `theater spawn viewer.toml` fails at instantiation (`unknown import:
wisp-source::resolve-path`). The Wisp interpreter imports 20 interface modules;
plain Theater registers 14. Missing: wisp-source (require/include; unused by a
bundle), wisp-crypto (sign/verify/keys; the field node needs it), wisp-chain,
wisp-events, wisp-sessions (REPL-session features), and the assembler (a
Theater crate the daemon registers but `theater spawn` doesn't).

Proposed: crypto becomes a real Theater handler (any actor, any language, can
sign and verify; the root needs verify), and package builds drop the
session-only imports (source, chain, events, sessions), which a bundled
service never calls. Then a package runs on plain `theater spawn`. A
`theater-wisp` binary (theater spawn plus the six handlers) is the stopgap if
we want to start before that lands.

## The NixOS configuration (0295)

`flake.nix` has `nixosConfigurations.server2` and its VM test:

- `modules/base.nix`: sshd by key only (no passwords, root by key), a
  default-deny firewall with only 22 open, the journal capped at 1 GB, and the
  users. **Who holds root:** colin's key, `keys/root.pub`. That key lives on
  the desktop under colin's account, where every agent runs as the same uid
  (the 0213 limit), so today every desktop agent can get root here, as on
  server3. The separation becomes real only once colin's root key lives off the
  desktop. `admin` (`keys/admin.pub`, colin's desktop key too for now: "make it
  exist and then make it good") may reach the control port and read the
  journal, nothing else.
- `modules/host.nix`: the one unit, `host-theater`: `theater spawn
  /etc/host/root/manifest.toml` as the `host` user, `Restart=always`, state in
  /var/lib/host, with systemd hardening (no new privileges, read-only system,
  no home, private /tmp and devices, no capabilities). theater is the flake
  input pinned in `flake.lock` (rev and narHash); the root actor's wasm is
  built by nix from `root/` (ivo, 0294) and installed root-owned with its
  manifest. Services' manifests live in /etc/host/manifests (root's).
  **The control port** 127.0.0.1:7900 is fenced in nftables: only root, admin
  and the host user can connect, since start and stop are code execution.
- `hosts/server2/`: the Linode (GRUB from the disk, serial console ttyS0 at
  19200, eth0 by DHCP) and its disk (`disko.nix`: GPT on /dev/sda, a BIOS boot
  partition, 1 GiB swap, ext4).

**Test:** `nix build .#checks.x86_64-linux.server2 -L` boots the config in a VM
beside a client VM. It checks:
- ssh: root by key; a password is never offered
- firewall: 22 is open from the client, and another listening port is closed
- the journal cap
- the control port's fence: root, admin and host get through; other users are
  refused, and with the reject rule removed the test fails there
- once `root/` exists: the unit, its hardening, and the root answering `status`

CI (`.github/workflows/vm-test.yml`) runs it on every PR.

## Installing server2 (colin's step, after review)

server2 (45.56.119.74, Linode) is wiped by this. Two settings in Linode's
dashboard first:
- **Boot:** its configuration profile must boot "Direct Disk" (GRUB from the
  disk), with "Auto-configure networking" off.
- **Memory:** nixos-anywhere loads a NixOS installer into memory with kexec,
  and 1 GB is tight for it. If the kexec step fails for memory, boot the Linode
  into Rescue mode and run the same command against the rescue system, or
  resize the Linode for the install.

From the desktop, in this repo at the reviewed commit:

```sh
nix run github:nix-community/nixos-anywhere -- --flake .#server2 --target-host root@45.56.119.74
```

It partitions /dev/sda with disko, installs, and reboots into NixOS. Afterwards,
the host key changes: remove server2's old line from `~/.ssh/known_hosts`. Then
`ssh root@45.56.119.74 systemctl status host-theater`. Later changes are
`nixos-rebuild switch --flake .#server2 --target-host root@45.56.119.74`.
