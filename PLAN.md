# Plan: server2 becomes the new model, then server3 follows

colin, 2026-12-06: server2 runs what we are building (one Theater process, a
root actor, every service a reviewed package). Services move over from server3
one at a time; finally server3 is reinstalled the same way, or retired.

## Steps

1. **Keys on plain Theater.** Theater's key handler (theater #277) and wisp's
   switch to it (wisp #178) land; server2's theater input moves to the commit
   that has it. Packages then sign through the key handler, and a package with
   no `keys` block holds no keys.
2. **A field node on server2.** The field node as a package (field #77's
   package mode), started by root from a reviewed manifest in host: its own
   node key made by the key handler, its store under /var/lib/host, syncing
   with server3 and the desktop as a third peer. An off-site copy of the field.
3. **The network interfaces**, each its own package with one port and narrow
   grants, started by root:
   - **the gate**: other field nodes reach server2's node over TLS with the
     key challenge; only listed peer keys get through (as server3's gate).
   - **the front** (its own repo, colinrozzi/front): HTTPS on :443 (and :80
     redirecting), routing by host and path to services, and colin's login
     before private routes. Certificates from NixOS's security.acme at first.
   - the root's way in on :7900 exists already (admin).
4. **Services move over one by one**, each a reviewed package in host: the
   field viewer first, then the site's services. Each move: install on
   server2, check, point traffic at it, retire it on server3.
5. **server3 follows**: reinstalled from host like server2 (or retired), once
   nothing is left on it.

## Settle early: grants don't pile up in root

Theater's rule is that a child never exceeds its spawner, so today root's
manifest must hold the union of every child's grants, and each new interface
widens root. Instead, root should hand each child exactly the grants in that
child's reviewed manifest, from a list fixed in host, so root's own power does
not grow with every service. Design this before step 3 adds the first public
listener.

## Rules that carry over

- Every child manifest states each capability explicitly (filesystem, tcp,
  process, runtime, keys), with empty values where it needs none.
- A deploy is a reviewed host commit (bin/deploy refuses anything else).
- New public ports open only with colin's approval.

## Conditions each step inherits (lux, 2026-12-06)

1. **Root delegates, it doesn't use (0310).** As Theater's key handler already
   splits using a key from delegating it, root may hand a child what that
   child's manifest lists without being able to use it itself. Child manifests
   come only from host's reviewed list, pinned by hash. The test: root's own
   use of tcp, filesystem and keys does not grow when a service is added.
2. **The front holds no secrets.** Its TLS keys go to the tcp handler's
   server_tls, never into its filesystem grant. Login is a separate small
   service the front asks (today's forward_auth shape), so password hashes and
   session state never sit in the public actor. The front only routes.
3. **Chain readers are admins (colin, 12-06).** A login's password and TOTP
   code land on the actor's chain. colin's rule: anyone who can read chains is
   a runtime admin, who has native access to the keys anyway, so this is
   accepted for now and 0306 stays parked. What follows: chain access on a
   host stays admin-only (no management port or chain stream reachable by
   anything but root's admins), and host's VM test asserts it.
4. **Every public listener follows the port rules:** a deadline on each wait,
   in a per-connection task; connection and line limits; and a silent-client
   test in host's VM test (one connection held open while a good one still
   answers) before the port opens.
5. **Node keys are single-purpose.** server2's node key signs field.seen only;
   it reaches the peers' gate-keys through field-trust (person-approved) and is
   never pinned for anything else. The off-site copy holds no private/ (it
   never leaves a node), so backing up private is its own question.
