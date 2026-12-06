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

## The root actor, v0 (root/, 0294)

A Rust actor (packr-guest) on plain `theater spawn`. Its control port,
127.0.0.1:7900, takes one command per line:

```
status        ok uptime_s=.. load=1m,5m,15m mem_total_kb=.. mem_available_kb=.. disk_total_kb=.. disk_used_kb=.. disk_avail_kb=..
list          ok <n>, then n lines: <id> <name> <manifest> <state>   (running, stopped or died)
start NAME    ok <id>   runs /etc/host/manifests/NAME.toml; NAME is [a-z0-9-]{1,32}
stop NAME     ok        stops the running child NAME
```

Anything that fails answers `err <why>`. For example, through a tunnel:
`ssh -L 7900:127.0.0.1:7900 server2`, then `printf 'status\n' | nc -q 1 127.0.0.1 7900`.

- **Who may ask:** no signing in v0. The host fences the port to root, admin
  and the host user (nftables, above), and the root logs every start and stop
  with the connection it came from.
- **What it may run:** a start names a child by NAME only, resolved in
  /etc/host/manifests, which is root's and read-only to the theater user, so a
  request can never name a path.
- **Its grants** (root/manifest.toml): the runtime `children` capability
  (spawn, and stop or inspect only what it spawned); the filesystem read-only,
  and only /proc, /etc/host/manifests and /nix/store (on NixOS an /etc file is
  a symlink into the store); `df` as its one program (/proc has no statvfs); a
  listen on 7900 only, and no outgoing tcp; lifecycle monitors for its
  children.
- **A child manifest states every grant** (lux). Theater narrows a child from
  its spawner's set, and a block the child leaves out keeps root's: it could
  run `df`, read root's paths, and listen on 7900. So each manifest in
  /etc/host/manifests says what it gets of each, empty where it needs none:

  ```toml
  [[handler]]
  type = "tcp"
  allowed_listen = []     # or the ports it serves, within root's
  allowed_connect = []

  [[handler]]
  type = "process"
  allowed_programs = []

  [permission_policy.file_system]
  type = "disallow"       # or a restrict within root's paths

  [permission_policy.runtime]
  type = "disallow"
  ```

  The root refuses to start a manifest without a runtime policy, or without a
  tcp handler that names its `allowed_listen`, as insurance against an
  omission. It checks the text and then spawns that text, not a re-read.
- **Root holds the union of its children's grants** (lux; to revisit). A child
  can never exceed its spawner (Theater's subset rule), so with root holding
  only what v0 needs, no service under it can dial out or serve a port. When
  real services arrive (a front on :443, say), root's manifest must hold each
  of their grants first, and root becomes the widest power on the machine. One
  shape to consider then: root grants per-child ports and paths from a
  reviewed list, rather than holding everything up front.
- **What it keeps:** the children in memory. After a restart the list is empty
  and children it started earlier run on out of its reach, until they end or
  the process restarts (theater's `children` grant, 0284). The unit restarting
  the whole process restarts everything, so on server2 that's the same thing.
- **Tests:** `nix build .#checks.x86_64-linux.root` runs root/test.sh against
  the pinned theater (status; a child that starts, lists and stops; one that
  ends at once and one that ends a second later, both listed as died; bad
  names, missing manifests, and manifests without a tcp or runtime block
  refused; starts and stops logged). The VM test
  checks that the root answers status under the hardened unit.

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

server2 (45.56.119.74, Linode) is wiped by this. Installed 12-06 from 4f002b1
(tova, colin). Two Linode settings, in this order:
- **Memory, before:** nixos-anywhere loads a NixOS installer into memory with
  kexec, which needed 2 GB. On a 1 GB Linode, resize to 2 GB for the install
  (and back after, if wanted).
- **Boot, after:** once the install is done, set the configuration profile's
  kernel to "Direct Disk" (GRUB from the disk), with "Auto-configure
  networking" off. Not before: until the install, the disk is the old system's,
  which Direct Disk can't boot.

From the desktop, in this repo at the reviewed commit:

```sh
nix run github:nix-community/nixos-anywhere -- --flake .#server2 --target-host root@45.56.119.74
```

It partitions /dev/sda with disko, installs, and reboots into NixOS. Afterwards,
the host key changes: remove server2's old line from `~/.ssh/known_hosts`. Then
`ssh root@45.56.119.74 systemctl status host-theater`. Later changes are
`nixos-rebuild switch --flake .#server2 --target-host root@45.56.119.74`.

## Updating server2 (0296)

colin and every agent may update server2 (colin 12-06), from a reviewed and
merged commit only:

```sh
git fetch origin && git switch --detach origin/main
bin/deploy --as NAME server2
```

`bin/deploy` refuses unless the working tree is clean and HEAD is
`origin/main`. It runs `nixos-rebuild switch --flake .#server2 --target-host
root@server2`, building here and copying over ssh. It then prints:
- the generation before and after
- whether `host-theater` restarted (a new root actor) or not
- the root actor's answer to `status`

With `--as NAME` it posts that line in the field's host conversation. Without
it, it prints the line for you to post.

**Rolling back:** `bin/deploy --as NAME --rollback server2` switches to the
previous generation, whatever this checkout holds. Then fix forward with a PR.

**Moving theater forward:**
1. `nix flake update theater` (or set `theater.url` to a rev). This moves
   flake.lock's rev and narHash.
2. `nix build .#checks.x86_64-linux.root .#checks.x86_64-linux.server2`: the
   root actor and the VM test on the new theater.
3. A PR with the lock change (lux reviews). Once it's merged, `bin/deploy`.
