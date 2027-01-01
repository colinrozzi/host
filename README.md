# host

One machine, one Theater process. A host's NixOS configuration starts
`theater spawn root.toml` under systemd and nothing else: no Caddy, no files
copied onto the server, no deploy scripts. Everything else is an actor.

The design is doc/one-daemon in the field. First machine: server2.

On server2, [keeper](https://github.com/colinrozzi/keeper) runs beside root now, as a systemd service of
its own (`modules/keeper.nix`).

The fleet (fleet-1, fleet-2, fleet-3) runs keeper and nothing else: [The fleet](#the-fleet-t-6f29d2).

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

Through root's way in (0298): TLS to port 7900 and a key on the allowlist,
with the `root` client. ssh stays as the break-glass while that proves itself.

## The root actor ([colinrozzi/root](https://github.com/colinrozzi/root), 0294, 0297)

The root actor lives in its own repo: its code, tests, control protocol, grants
and the rule for child manifests are in its README. This flake takes it as an
input pinned in flake.lock (`root.url`), installs `packages.root-wasm`'s
root.wasm and its manifest.toml in /etc/host/root, and runs it with
`theater spawn`.

- **Updating it:** move `root.url` to the new commit or tag, `nix flake lock
  --update-input root`, review, merge, `bin/deploy`. The unit restarts only if
  the wasm or the manifest changed.
- **Child manifests** go in /etc/host/manifests, root's and read-only to the
  host user; each states every grant it gets (root's README). Root refuses one
  without a runtime policy or a tcp `allowed_listen`. A child gets every handler
  type root runs, and a type its manifest leaves out keeps root's grant, so each
  manifest states all of them, denied or narrowed (0351): the ten permission
  policies (disallowed unless used; timing left for the timer), udp with no
  socket, rpc with no caller, and podman, loop and terminal, which have no
  policy, denied by a `deny = true` block (theater #294), so a child runs 14.
  Since theater 275b84f (#295, 0353) every policy with a handler is enforced: a
  call a disallowed one covers is refused, "capability not granted". The VM test
  reads each child's running handler set and effective permissions with root's
  `grants NAME` (theater's get-actor-grants).
- **A service's read-only files** (`host.services.NAME.readOnly`, e.g. the
  gate's gate-keys) live root-owned in /etc/host/readonly/NAME and are
  bind-mounted read-only at /var/lib/host/NAME/FILE in host-theater's
  namespace (0345). Root never writes into the host user's tree beyond an
  empty mount point (and, for a NAME like `gate/gate-keys`, its missing
  directories, given to the host user), walked to one checked name at a time:
  a symlinked directory anywhere on the way fails the start. That walk is its
  own unit, host-readonly, run before every start of host-theater: systemd
  makes a bind mount's destination itself, following symlinks, even for a "+"
  ExecStartPre (systemd 262 src/core/namespace.c, exec-invoke.c; 12-10). It
  relies on no host-user process running between host-readonly and
  host-theater's namespace setup: keep host-theater's default KillMode
  (control-group) and run nothing else as User=host but host-tls, a oneshot
  ordered before host-readonly (lux). To
  change one on a running host for a test, write the /etc copy (the same
  inode is bound); a rebuild restarts the unit.
- **Reaching it** (0298): root's one listener, 7900, is TLS only, and every
  connection signs a challenge with a key in `keys/allowlist` and gets only
  that key's rights (root's README). From the desktop:

  ```sh
  client=$(nix build --no-link --print-out-paths .#root-client)/bin/root
  pin=$(ssh root@server2 cat /var/lib/host/tls/cert.pem | $client fingerprint /dev/stdin)
  $client --host server2 --connect 45.56.119.74:7900 --pin $pin \
    --key ~/.config/root/desktop.key --as desktop status
  ```

  The pin comes over ssh, which vouches for it; check it once and keep it.
- **The keys** (`keys/allowlist`, changed only by a reviewed PR; a change
  restarts host-theater): `desktop`, on colin's desktop (`~/.config/root/`,
  0600), with read, start and stop but not admin, since every agent there
  already has root by ssh (tova). colin's admin key comes from off the
  desktop, by his own PR.
- **The certificate** is made on first boot by `host-tls`, as the host user,
  into /var/lib/host/tls (the key 0600, never copied out). To rotate it,
  delete both files and restart host-tls and host-theater; the pin changes.
  With `host.acmeServe` (server2), root serves acme's certificate instead:
  acme's key and fullchain stay in /var/lib/acme/NAME (acme's, group host,
  640) and are bound read-only at /var/lib/host/tls/{key,cert}.pem in
  host-theater's namespace, over mount points host-readonly makes as for a
  read-only file (0346). Outside that namespace the two are empty files. A
  renewal only restarts host-theater (acme's reloadServices), which binds the
  new files: root copies nothing into the host user's tree. To see what root
  serves: `nsenter -m -t $(systemctl show -p MainPID --value host-theater)
  cat /var/lib/host/tls/cert.pem`.
- **The port:** 7900 is open in the firewall for this. On the machine, the
  nftables fence on lo still lets only root, admin and the host user reach it,
  through its own addresses too (the VM test checks that).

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
  built by nix in colinrozzi/root (the `root` input) and installed root-owned with its
  manifest. Services' manifests live in /etc/host/manifests (root's).
  **Root's port** 7900 is TLS with a key challenge (0298), open in the
  firewall; on the machine itself an nftables fence on lo still lets only
  root, admin and the host user connect. `host-tls` makes its certificate on
  first boot.
- `modules/linode.nix`: what every Linode needs (GRUB from the disk, serial
  console ttyS0 at 19200, eth0 by DHCP) and its disk (`linode-disk.nix`: GPT on
  /dev/sda, a BIOS boot partition, 1 GiB swap, ext4).
- `hosts/server2/`: its name, its certificate, its manifests and keys.

**Test:** `nix build .#checks.x86_64-linux.server2 -L` boots the config in a VM
beside a client VM. It checks:
- ssh: root by key; a password is never offered
- firewall: 22 is open from the client, and another listening port is closed
- the journal cap
- the control port's fence: root, admin and host get through; other users are
  refused, and with the reject rule removed the test fails there
- the unit, its hardening, and the TLS key the host user's, 0600
- the way in, from the client over the network with root's client and test
  keys: a read key gets `status` in full and is refused `start`; an operate key
  is refused `list`; an unknown key gets `err denied`; a wrong pin and plain
  TCP get nothing; the log names the key and the refusal
- the lo fence holds through the server's own IPv4 and IPv6 addresses too

CI (`.github/workflows/vm-test.yml`) runs it on every PR, with the fleet's
(`tests/fleet.nix`), and builds the fleet's systems.
What the nixos box has built, Theater above all, comes from cache.colinrozzi.com
(`.github/actions/nix-cache`); without its password, in a pull request from a fork, CI compiles it.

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

## The fleet (t-6f29d2)

Three Linode Nanodes (1 CPU, 1 GB, 25 GB), alike but for their names:

| host | address | region | Linode id |
|---|---|---|---|
| fleet-1 | 172.104.215.200 | us-east | 115393114 |
| fleet-2 | 198.58.105.60 | us-central | 115393116 |
| fleet-3 | 173.255.242.35 | us-west | 115393119 |

Each is `modules/base.nix` (sshd by key only, the firewall, the journal cap),
`modules/linode.nix`, `modules/keeper.nix` (keeper as a systemd service, with an
empty `/var/lib/keeper/.config/keeper/keep.toml`) and `modules/fleet.nix` (7950
open beside 22). `hosts/fleet-N/configuration.nix` is only the name. What all
three get goes in `modules/fleet.nix`. There is no Theater root actor here, so no
`host-theater`, port 7900 or `/etc/host`.

`nix build .#checks.x86_64-linux.fleet -L` boots what they share in a VM beside a
client: ssh by key only, keeper up with an empty list, 22 and 7950 open and
another port not. `nix build .#nixosConfigurations.fleet-1.config.system.build.installTest -L`
partitions a blank disk, installs fleet-1 on it and boots from it.
`nix build .#checks.x86_64-linux.fleet-disk -L` partitions one from the installer
image `nixos-anywhere` boots, whose systemd is not ours. CI runs all three.

### Tools

`nix develop` has `linode-cli`, `dnscontrol` and `nixos-anywhere`, at the versions
flake.lock pins (Colin, 2026-12-31: tools from Nix, not pip).

### Installing one

This wipes the machine. Run it on the box whose key the Linodes have, in this repo at the reviewed commit,
inside `nix develop`, one machine at a time. Three things have to be right:

- **The key.** `keys/root.pub` is the only key that gets root afterwards, and no
  password works, over ssh or on Lish. The first command below stops if the key
  you're using isn't in it. If it isn't, add it to `keys/root.pub` by PR first.
- **Memory.** nixos-anywhere's installer needs 2 GB (as on server2), so the Nanode
  is a `g6-standard-1` for the install. `--allow_auto_disk_resize false` keeps the
  disk at 25 GB: Linode can't shrink one that's partitioned, so without it there
  is no going back to a Nanode.
- **Boot.** The Debian disk only boots with Linode's GRUB, the NixOS one only with
  "Direct Disk". So the install stops before its reboot, the profile is changed,
  and then the machine is rebooted.

Each `( … )` below stops at its first failure and says so; go on only when it ended with its `ok`
line. Don't pipe a step through `tail` or the like outside of them: a pipeline without
`pipefail` reports `tail`'s success, not the install's.

```sh
name=fleet-1 ip=172.104.215.200 id=115393114
key=~/.ssh/id_ed25519                        # the runner's, which gets root there now
export LINODE_CLI_TOKEN=$(cat ~/.config/linode/token)

# 0. the key you're using will still get in afterwards
# 1. up to 2 GB, the disk left as it is
( set -euo pipefail; trap '[ $? = 0 ] || echo "FAILED: stop here" >&2' EXIT
  grep -qF "$(ssh-keygen -y -f "$key" | cut -d' ' -f2)" keys/root.pub || { echo "$key is not in keys/root.pub" >&2; exit 1; }
  linode-cli linodes resize $id --type g6-standard-1 --allow_auto_disk_resize false
  echo "ok: resizing" )

# wait until it's running again, as g6-standard-1
linode-cli linodes view $id --format label,type,status

# 2. install, without the reboot
# 3. only if that worked: boot from the disk from now on, with Linode's network helper off; then
#    reboot into NixOS
( set -euo pipefail; trap '[ $? = 0 ] || echo "FAILED: stop here, see install-$name.log" >&2' EXIT
  nixos-anywhere --flake .#$name --target-host root@$ip -i "$key" --copy-host-keys \
    --phases kexec,disko,install 2>&1 | tee install-$name.log
  config=$(linode-cli linodes configs-list $id --text --no-headers --format id)
  linode-cli linodes config-update $id $config --kernel linode/direct-disk --helpers.network false
  linode-cli linodes reboot $id
  echo "ok: installed, rebooting" )

# 4. look
ssh -i "$key" root@$ip 'hostname && systemctl is-system-running --wait && su - keeper -c "keeper ls"' && echo ok || echo FAILED

# 5. back down to a Nanode (it reboots again), and look again as in 4
linode-cli linodes resize $id --type g6-nanode-1 --allow_auto_disk_resize false && echo ok || echo FAILED
```

`--copy-host-keys` keeps the Debian system's ssh host keys, so `known_hosts` stays
right. If it doesn't come back, Lish shows its console
(`ssh -t <user>@lish-<region>.linode.com $name`), and it can be installed again
from Linode's rescue mode.

`bin/deploy` doesn't know these hosts yet: it checks `host-theater` and asks the
root actor for its status, and they have neither. Until it does, later changes are
`nixos-rebuild switch --flake .#$name --target-host root@$ip`, from a merged commit.

### Why it's so

- **Three new machines, on Linode, instead of converting the old ones** (Colin,
  2026-12-31, on t-6f29d2).
- **Alike but for their names** (decided in building, t-6f29d2): a difference
  between them would have to be found before it could be trusted, and the packs
  quorum wants any of them to stand in for another.
- **server2's Linode parts are shared, not copied** (decided in building,
  t-6f29d2): it's the same hardware, and that boot and disk are proven there.
  server2's own system came out of the move unchanged, to the same store path.
- **keeper's list isn't in the flake yet** (decided in building, t-6f29d2): no app
  is on it. Declaring it here is the ticket's step 1.
- **The disk layout uses the installer's `udevadm`, not disko's** (decided in
  building, t-0f0702): disko's script carries the `udevadm` of our nixpkgs, but
  waits for the udevd of whatever installer nixos-anywhere booted. When 262's
  `udevadm settle` met the 25.05 image's udevd (257), it found no varlink socket,
  took udevd for not running and exited 0 without waiting, so `mkswap` ran before
  its by-partlabel link was there. The running system's own `udevadm` always goes
  with its udevd, so `modules/linode-disk.nix` has the script use that. Not a
  sleep or a retry, which would only make the race rarer. A newer installer image
  (nixos-anywhere 1.14.0 has 26.11's) would hide this until the next such change.
  `installTest` couldn't see it: there both come from our nixpkgs. So
  `checks.fleet-disk` partitions from the image nixos-anywhere really boots.
- **A failed install stops before the boot settings** (decided in building,
  t-0f0702): the first install's failure was hidden by a pipe through `tail`, and
  the next steps point the Linode at the disk and reboot it.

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

## The web node (0348): the front, colin's login and the field viewers

Five more of root's children, each from a reviewed manifest in hosts/server2/manifests and a
package pinned by sha256 (flake.nix), started by root's autostart:

- **front** (colinrozzi/front's front.wasm, front mode): the one actor on :443. TLS with root's
  certificate (acme's Let's Encrypt certificate, bound read-only at root's server_tls paths, 0346),
  routing on server2.colinrozzi.com: `/` to the public viewer, `/login` and `/logout` to the
  login, `/personal` to the private viewer, only with a session the login signed. Its limits
  are the front's (its README): head 10 s, body and first byte 30 s, 16 connections from one
  source, a 1 s connect deadline.
- **front-redirect** (the same package, redirect mode): :80. It answers 308 to https and
  serves nothing else, except ACME's HTTP-01 challenges, which it proxies to lego on
  127.0.0.1:8402 (`host.acmeListenHTTP`), so the certificate renews while the front holds :80.
- **login** (front's login.wasm): loopback 127.0.0.1:8090. It holds the session-signing key
  (`front-session`) and the TOTP secret (`front-totp`) in the key handler, and colin's password
  hash in /var/lib/host/login/hash.
- **viewer-public** and **viewer-private** (colinrozzi/field-view's field-viewer.wasm):
  loopback 127.0.0.1:8095 and 8096. Each reads the field node through a read-only door of the
  node's: the public one (127.0.0.1:7801) serves only the scopes in hosts/server2/public-scopes,
  and the reader (127.0.0.1:7802) every scope but private/. Neither door admits anything, and
  no viewer can connect to the node's own door (7800). So a request without a login reaches
  only the public scopes, even if the public viewer's own filter (the same list, its second
  layer) had a bug.
- **tree-private** (colinrozzi/tree-view's tree-view.wasm, experiment 0350): loopback
  127.0.0.1:8097, routed by the front at `/personal/tree` behind the same login (the longest
  prefix wins, so the rest of `/personal` stays the private viewer's). It serves the tree's page,
  its files and its trust root, and reads no field: the page reads the private viewer's stream on
  the same origin. It connects to nothing and has no filesystem, key or programs. Its trust root
  (`registrars`, `pinned` in hosts/server2/manifests/tree-private.toml) is the field's registrar
  keys and the protected names' current keys; when colin's phone adds or retires a key of a
  protected name, move it there too, or the tree shows that name as "claims".

Ports: 443 is open in the firewall (colin's OK, 12-11), and 80 already was (ACME). Binding them takes host-theater's one capability, `CAP_NET_BIND_SERVICE` (`host.lowPorts`), bounding and ambient, under NoNewPrivileges; an actor still listens only where its manifest allows. Ambient capabilities pass to the programs the process handler runs (today only `df`), so any new `allowed_programs` entry can bind below 1024 too.

Root's autostart order is the host's (`host.rootAutostart`): the web node's children first, field-node last. Two spawns at once (root's, and field-node's own children) hung both inits in the VM test, under theater 82a4106 on one CPU. The login,
the viewers and the node's doors are loopback only.

**colin's steps on server2, once** (as root over ssh):

1. Deploy. The login starts, makes `front-session` in the key directory and writes its
   public half to /var/lib/host/login/session.pub. The front refuses to start until step 2.
2. Copy that line into hosts/server2/front-session.pub, then review, merge and deploy.
3. Write the TOTP secret, base32, to /var/lib/host/keys/front-totp.totp (owner host, 600),
   and add it to your authenticator.
4. Write the password's scrypt line (`(scrypt-hash "...")` in a theater-repl session) to
   /var/lib/host/login/hash (owner host, 600).

To end every session, raise the front's `not-before` arg in front.toml, or delete
front-session.key and repeat steps 1 and 2.

## The deployer (0354): merge to main ships

docs/0354-deployer.md is the design (lux's review, colin's go). In short: a followed repo's CI
publishes each green build of main to its `main-builds` release, and the deployer
(colinrozzi/deployer, a flake input like root) puts it on the child within about a minute, through
root's `deploy NAME SHA256`. Root hashes the bytes itself and starts the child from its manifest
here, so code ships on merge while grants, ports, keys and args still change only by host PR.

- **What it follows:** `host.services.NAME.follow = { repo; asset; store ? "main-builds"; }`, store
  being the repo's standing release of main builds. On server2: viewer-private (field-view, store
  main-builds-2: its first main-builds was made immutable, and that tag can't be reused) and
  tree-private (tree-view). viewer-public waits for its own origin; front, login and
  field-node stay on host PRs (lux 0cd973e5). The module writes the deployer's `follow` lines and its
  `deploy:NAME` rights on root's allowlist from the same list, and refuses a `follow` on the deployer.
- **Its key:** made on its first start; its public half is in /var/lib/host/deployer/root-key.pub.
  Copy that line into hosts/server2/deployer-root.pub by a host PR; until then root has no line for
  it and it deploys nothing.
- **What it does on failure:** a child whose start fails or that dies within 5 min goes back to its
  last good build (or the pin here), and that build is never deployed again; fix forward. It doesn't
  see a loop that never dies, or a death after 5 min.
- **Seeing it:** root's log (`root logs`) has every deploy with its reason; `root list` says which
  bytes each child runs (`package=`).
- **Stopping it:** `root stop NAME` keeps a child stopped (root refuses a deploy on a sha to it);
  removing a `follow` here stops the deployer feeding that child.
- **Updating it:** move its flake input, as root's, by host PR. It never follows itself.
