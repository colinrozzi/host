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
