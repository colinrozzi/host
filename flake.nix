{
  description = "host: one machine, one Theater process (doc/one-daemon; server2 first, 0295)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    disko = { url = "github:nix-community/disko"; inputs.nixpkgs.follows = "nixpkgs"; };
    # theater at a main rev; flake.lock pins its rev and narHash, so the binary is the one this
    # source builds. It keeps its own nixpkgs, as its CI builds it.
    # main 997b7c1: #288 (a handler's init runs before its actor's init, and lifecycle drains at
    # once, so two inits at once no longer hang each other on one CPU; edb7ad4d) and #290 (cached
    # modules no actor holds are dropped, so an upgrade frees the old code; 06b8bc6502ea), on top of
    # 82a4106: #284 (a timed-out send closes the socket), #285, #286 (peer-cert-sha256, 0325)
    # bc9ebc9 (0350): 997b7c1 plus #292, theater-cli's spawn drains the global chain subscription
    # from the start, so root's init (seven children, the tree's included) can't freeze every actor
    # 573a4bf (0355, for the deployer, 0354): bc9ebc9 plus #291 (docs) and #293, http-client checks
    # allowed_hosts on every redirect hop (and refuses https to http), caps a response body (the
    # grant's max_response_bytes, 10 MiB by default) and ends a request at the grant's timeout (60 s)
    # 275b84f (0366): 573a4bf plus #294, a [[handler]] block may be `deny = true`, which leaves that
    # handler out of an actor and its children (0352: podman, loop, terminal), and #295, every policy
    # with a handler enforced (store, random, timing, message_server too; environment and
    # http_framework refuse a restrict) and get-actor-grants, an actor's running set (0353)
    theater.url = "github:colinrozzi/theater/275b84fa451892b0d07fd9e5bc3acf65befd0fdb";
    # the root actor (colinrozzi/root, 0297), at release v0.5.1 (0348: the web node's grants; 0350: the tree's 127.0.0.1:8097) (the 0307 and 0308 grants: colin, 12-07 21:04, root holds the ports; autostart; client 0.3.0 verifies by CA + name, 0325): pinned in flake.lock (rev and narHash),
    # with its own lock, so the wasm is
    # the one that repo builds and releases (nix build github:colinrozzi/root/<rev>#root-wasm)
    # 0.6.0 (0354): `deploy NAME SHA256|manifest`, the deploy:NAME right, list's package=, and the
    # deployer's grants held (http-client to github.com, 7900, its key, /var/lib/host/deployer)
    # 0.6.1 (0366): 0.6.0 plus `grants NAME` (read), a child's running handlers and effective
    # permissions from theater's get-actor-grants; without main's 0.7.0 (the runner, its own host PR).
    # (lux): root itself denies podman, loop and terminal, so no child can have them
    root.url = "github:colinrozzi/root/v0.6.1";
    # the deployer (colinrozzi/deployer, 0354): ships each green main of a followed repo onto its
    # child through root's deploy; pinned in flake.lock like root, updated only by a host PR
    deployer.url = "github:colinrozzi/deployer/ff8659b83d9ca3ecbb0d3da05f1edfcc1734e2a0";
  };

  outputs = { self, nixpkgs, disko, theater, root, deployer, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      theaterPkg = theater.packages.${system}.theater;
      rootWasm = root.packages.${system}.root-wasm;
      # the client (`root`): bin/deploy's status check, and the VM test's
      rootClient = root.packages.${system}.client;
      deployerWasm = deployer.packages.${system}.deployer-wasm;
      # the field node (0343): colinrozzi/field-node, one package whose entry actor starts the node,
      # its peer and its gate as its children (in place of field's three packages, 0307 and 0308),
      # downloaded by its published sha256 (the release workflow builds it reproducibly; anyone can
      # check with nix build github:colinrozzi/field-node/<tag>). Built on
      # wisp v0.1.88, whose compiled strings carry any bytes (0334); the tests' blob case puts every
      # byte value through it.
      # v0.2.0 (0348): the node's two read-only doors, 127.0.0.1:7801 (the public scopes, from
      # hosts/server2/public-scopes) and 127.0.0.1:7802 (every scope but private/), which the viewers
      # read, never the door on 7800
      # v0.2.1 (0347): rebuilt with wisp v0.1.90, whose composed bridges carry pack #142/#143 (a
      # refused host or link call writes an empty result and touches nothing else)
      # v0.2.2 (0350): a cursor is any event reached by the node's own seen chain, a field.seen signed
      # by its key, whatever its scope (field-node #6), so the seen events written before 0343 moved
      # the store are cursors again; every other id still "unknown cursor", on every door
      fieldNode = pkgs.fetchurl {
        url = "https://github.com/colinrozzi/field-node/releases/download/v0.2.2/field-node.wasm";
        sha256 = "58ce3c52137c74c47b9385c27923858d4bfb21dd75cd8f1e777f78744fc6df8a"; };
      # the front (0348): colinrozzi/front's release v0.1.2, front.wasm (the front on :443 and the
      # redirect on :80) and login.wasm (colin's login), each bundled against its manifest template,
      # by their published sha256s (nix build github:colinrozzi/front/v0.1.2 rebuilds the same bytes).
      # v0.1.1 (0349, 0350): the login's after-login, and /logout only on a same-origin POST, which
      # also clears the site's storage. v0.1.2 (0354, front #9): one strict CSP on every response,
      # a service's own dropped; Set-Cookie and Clear-Site-Data only on routes that name them (the
      # login's, front.toml), so a service that ships on merge can't touch colin's cookies (lux);
      # login.wasm is the same bytes as v0.1.1's
      frontWasm = pkgs.fetchurl {
        url = "https://github.com/colinrozzi/front/releases/download/v0.1.2/front.wasm";
        sha256 = "4c41ee0ba79901a718d7db8b219092998038ee0cbc22a3c2c33b9a1f5ea37cd0"; };
      loginWasm = pkgs.fetchurl {
        url = "https://github.com/colinrozzi/front/releases/download/v0.1.2/login.wasm";
        sha256 = "d6a648f5dd1db209ffc7e46ccc65214c964478ab4e730a285b4649a36837c3d7"; };
      # the field viewer (0348): colinrozzi/field-view's release v0.1.3, run twice (public, private):
      # stream v1, responsive on a big field, the snapshot kept across restarts, pull (STREAM.md 2.6),
      # and (v0.1.3) never wiping or resetting for a cursor the node handed out in this run, so a node
      # that refuses its own cursor stalls and logs instead of looping (12-13: v0.1.1/v0.1.2 pinned a
      # core on server2 until field-node v0.2.2; nix build github:colinrozzi/field-view/v0.1.3#field-viewer)
      fieldViewer = pkgs.fetchurl {
        url = "https://github.com/colinrozzi/field-view/releases/download/v0.1.3/field-viewer.wasm";
        sha256 = "876b4945c395f75f037a7fd9b1cd84c63df2b1632858e2c0a8fb7ab52447968e"; };
      # the tree (experiment 0350): colinrozzi/tree-view's release v0.1.3 (progress while a big field
      # comes in; catching up by pull), by its published sha256 (nix build github:colinrozzi/tree-view/v0.1.3#tree-view)
      treeView = pkgs.fetchurl {
        url = "https://github.com/colinrozzi/tree-view/releases/download/v0.1.3/tree-view.wasm";
        sha256 = "f504312f3aa7e48dd59a7868d7366307eb340342e5fab1cf8563cb2ee288db06"; };
      # keeper (t-16db30): colinrozzi/keeper's release v0.1.2 (an app may be granted http-client), the static binary, by its published
      # sha256; the same release runs on linode and server3
      keeperPkg = let bin = pkgs.fetchurl {
        url = "https://github.com/colinrozzi/keeper/releases/download/v0.1.2/keeper-linux-x86_64";
        sha256 = "de8383f58387be5c405cac611d57167059dd1b39cdfe2ff28e9267e3a9bac5ec"; };
        in pkgs.runCommandLocal "keeper-0.1.2" { meta.mainProgram = "keeper"; } "install -Dm755 ${bin} $out/bin/keeper";
      # the scopes served to anyone: the lines of hosts/server2/public-scopes that aren't comments,
      # which the node's public door reads and the public viewer's arg scopes repeats
      lines = f: builtins.filter (l: l != "" && builtins.substring 0 1 l != "#")
        (pkgs.lib.splitString "\n" (builtins.readFile f));
      publicScopes = pkgs.lib.concatStringsSep "," (lines ./hosts/server2/public-scopes);
      hostModule = { config, ... }: {
        host.theater = theaterPkg;
        host.rootWasm = "${rootWasm}/root.wasm";
        # by content, as a file of its own, so the unit changes only when the manifest does
        host.rootManifest = builtins.path { path = "${root}/manifest.toml"; name = "manifest.toml"; };
        # the keys that may connect, and their rights (0298): reviewed, in this repo
        host.rootAllowlist = ./keys/allowlist;
        # the field node (0343), started by root by name: the entry actor and, through it, the node,
        # the peer and the gate. gate-keys is the peers the gate lets in, reviewed here, read-only to
        # it. Its port 7443 is open (colin's go, 12-08, after server2's Let's Encrypt certificate,
        # 0325): a peer verifies it by CA for server2.colinrozzi.com, and only gate-keys' peers get in.
        host.services.field-node = { package = fieldNode; manifest = ./hosts/server2/manifests/field-node.toml;
          readOnly."gate/gate-keys" = ./hosts/server2/gate-keys; };
        # the public doors' prefix list (0348), read-only to the node, in its part's directory
        host.services.field-node.readOnly."node/public-scopes" = ./hosts/server2/public-scopes;
        # server2's web node (0348): the front on :443 and its redirect on :80, colin's login, and the
        # two viewers, each started by root from its reviewed manifest; the host name is the
        # certificate's, and the session key's public half is reviewed here (front-session.pub)
        host.services.front = { package = frontWasm; manifest = ./hosts/server2/manifests/front.toml;
          substitute = { "@HOST@" = config.host.acmeDomain;
                         "@SESSION_KEY@" = builtins.head (lines ./hosts/server2/front-session.pub); }; };
        host.services.front-redirect = { package = frontWasm; manifest = ./hosts/server2/manifests/front-redirect.toml;
          substitute."@HOST@" = config.host.acmeDomain; };
        host.services.login = { package = loginWasm; manifest = ./hosts/server2/manifests/login.toml;
          substitute."@HOST@" = config.host.acmeDomain; };
        host.services.viewer-public = { package = fieldViewer; manifest = ./hosts/server2/manifests/viewer-public.toml;
          substitute."@SCOPES@" = publicScopes; };
        # followed by the deployer (0354): each green build of field-view's main, within a minute of
        # the merge; its manifest, and so every grant, still only from here
        host.services.viewer-private = { package = fieldViewer; manifest = ./hosts/server2/manifests/viewer-private.toml;
          # field-view's store is main-builds-2: its first was made immutable, whose tag can't be reused
          follow = { repo = "colinrozzi/field-view"; asset = "field-viewer.wasm"; store = "main-builds-2"; }; };
        # the tree (0350) at /personal/tree, behind the login: its page reads the private viewer's
        # stream on the same origin; its trust root is in its manifest
        host.services.tree-private = { package = treeView; manifest = ./hosts/server2/manifests/tree-private.toml;
          follow = { repo = "colinrozzi/tree-view"; asset = "tree-view.wasm"; }; };
        # the deployer (0354, docs/0354-deployer.md): follows the services with `follow` above, and
        # nothing else (viewer-public waits for its own origin; front, login and field-node stay on
        # host PRs; lux 0cd973e5). Its key's public half, once it has made it (its root-key.pub), goes
        # in hosts/server2/deployer-root.pub; until then root has no line for it and refuses it
        host.services.deployer = { package = "${deployerWasm}/deployer.wasm"; manifest = ./hosts/server2/manifests/deployer.toml;
          substitute = { "@HOST@" = config.host.acmeDomain; "@HOST_NAME@" = config.networking.hostName; }; };
        host.deployer.key = if builtins.pathExists ./hosts/server2/deployer-root.pub
          then builtins.head (lines ./hosts/server2/deployer-root.pub) else null;
        # lego answers HTTP-01 on loopback; the front's redirect holds :80 and proxies challenges to it
        host.acmeListenHTTP = "127.0.0.1:8402";
        # the front binds 443 and 80, so host-theater holds CAP_NET_BIND_SERVICE (and nothing more)
        host.lowPorts = true;
        # root's autostart, in this order: the web node's children first and the field node last, so
        # the node's own children (its doors, peer and gate) spawn after root's spawns are done. Two
        # spawns at once hung both inits under theater 82a4106 on one CPU (host #32's VM test, 12-11);
        # theater #288 fixed that (edb7ad4d), so the order is no longer needed for that, only kept
        # for a boot that runs the same way each time. field-peer and field-gate are gone since 0343
        # the deployer last (0354): at its first tick it puts back each followed child's last good
        host.rootAutostart = "login,front,front-redirect,viewer-public,viewer-private,tree-private,field-node,deployer";
        # keeper, beside root: a service of its own (modules/keeper.nix)
        host.keeper.package = keeperPkg;
        # 7443 the gate; 443 the front (colin's OK, 12-11); 80 is open for ACME already (host.nix);
        # 7950 packs, an app of keeper's (t-16db30): nothing listens until it's on keeper's list
        networking.firewall.allowedTCPPorts = [ 7443 443 7950 ];
      };
      # the fleet (t-6f29d2): three machines alike, each a name (hosts/fleet-N) on these modules
      fleetNames = [ "fleet-1" "fleet-2" "fleet-3" ];
      fleetModules = [ ./modules/base.nix ./modules/keeper.nix ./modules/fleet.nix { host.keeper.package = keeperPkg; } ];
      fleet = pkgs.lib.genAttrs fleetNames (name: nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [ disko.nixosModules.disko ./modules/linode.nix ] ++ fleetModules
          ++ [ (./hosts + "/${name}/configuration.nix") ];
      });
    in
    {
      nixosConfigurations = fleet // { server2 = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          disko.nixosModules.disko
          ./modules/linode.nix
          ./modules/base.nix
          ./modules/host.nix
          ./modules/keeper.nix
          hostModule
          ./hosts/server2/configuration.nix
        ];
      }; };

      # what whoever installs and deploys uses, at flake.lock's versions (Colin, 2026-12-31: tools from
      # Nix, nothing installed by hand): `nix develop`
      devShells.${system}.default = pkgs.mkShellNoCC {
        packages = [ pkgs.linode-cli pkgs.dnscontrol pkgs.nixos-anywhere ];
      };

      packages.${system} = { theater = theaterPkg; root = rootWasm; root-client = rootClient;
                             field-node = fieldNode; front = frontWasm; login = loginWasm;
                             field-viewer = fieldViewer; deployer = deployerWasm; keeper = keeperPkg; };

      # the root actor's own test (test.sh under theater) is in colinrozzi/root's CI; here the VM test
      checks.${system} = {
        server2 = import ./tests/server2.nix {
          inherit pkgs rootClient;
          hasRoot = true;
          modules = [ ./modules/base.nix ./modules/host.nix ./modules/keeper.nix hostModule ];
        };
        # what the fleet's machines share, in a VM: all of it but the Linode's disk and boot
        fleet = import ./tests/fleet.nix { inherit pkgs; modules = fleetModules; };
        # their disk, partitioned from the installer nixos-anywhere boots (t-0f0702)
        fleet-disk = import ./tests/fleet-disk.nix {
          inherit pkgs;
          diskoScript = self.nixosConfigurations.fleet-1.config.system.build.diskoScript;
        };
      };
    };
}
