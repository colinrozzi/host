{
  description = "host: one machine, one Theater process (doc/one-daemon; server2 first, 0295)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    disko = { url = "github:nix-community/disko"; inputs.nixpkgs.follows = "nixpkgs"; };
    # theater at a main rev; flake.lock pins its rev and narHash, so the binary is the one this
    # source builds. It keeps its own nixpkgs, as its CI builds it.
    # main 82a4106: #284 (a timed-out send closes the socket), #285, #286 (peer-cert-sha256, 0325)
    theater.url = "github:colinrozzi/theater/82a410697ff0eadd7973e90a47d009e931a4add6";
    # the root actor (colinrozzi/root, 0297), at release v0.4.1 (0348: its PR's branch, root 0.5.0,
    # the web node's grants, until tova tags it) (the 0307 and 0308 grants: colin, 12-07 21:04, root holds the ports; autostart; client 0.3.0 verifies by CA + name, 0325): pinned in flake.lock (rev and narHash),
    # with its own lock, so the wasm is
    # the one that repo builds and releases (nix build github:colinrozzi/root/<rev>#root-wasm)
    root.url = "github:colinrozzi/root/web-node";
    # BEFORE MERGE (0348): these three are the open PRs' branches, so the VM test runs what will be
    # released; once tova tags front v0.1.0, field-view v0.1.0, field-node v0.2.0 and root v0.5.0,
    # they become the release assets by sha256 below (fetchurl, as field-node v0.1.0 was) and root
    # moves to its tag
    front-src.url = "github:colinrozzi/front/release";
    field-view-src.url = "github:colinrozzi/field-view/web-node";
    field-node-src.url = "github:colinrozzi/field-node/public-door";
  };

  outputs = { self, nixpkgs, disko, theater, root, front-src, field-view-src, field-node-src, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      theaterPkg = theater.packages.${system}.theater;
      rootWasm = root.packages.${system}.root-wasm;
      # the client (`root`): bin/deploy's status check, and the VM test's
      rootClient = root.packages.${system}.client;
      # the field node (0343): colinrozzi/field-node, one package whose entry actor starts the node,
      # its peer and its gate as its children (in place of field's three packages, 0307 and 0308),
      # downloaded by its published sha256 (the release workflow builds it reproducibly; anyone can
      # check with nix build github:colinrozzi/field-node/<tag>). Built on
      # wisp v0.1.88, whose compiled strings carry any bytes (0334); the tests' blob case puts every
      # byte value through it.
      # v0.2.0 (0348): the node's two read-only doors, 127.0.0.1:7801 (the public scopes, from
      # hosts/server2/public-scopes) and 127.0.0.1:7802 (every scope but private/), which the viewers
      # read, never the door on 7800
      fieldNode = "${field-node-src.packages.${system}.field-node}/field-node.wasm";
      # the front (0348): colinrozzi/front's front.wasm (the front on :443 and the redirect on :80)
      # and login.wasm (colin's login), each bundled against its manifest template, reproducibly
      front = front-src.packages.${system}.front;
      # the field viewer (0348): colinrozzi/field-view's field-viewer.wasm, run twice (public, private)
      fieldViewer = "${field-view-src.packages.${system}.field-viewer}/field-viewer.wasm";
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
        # migrate moves field's three packages' state into field-node's layout, once
        host.services.field-node = { package = fieldNode; manifest = ./hosts/server2/manifests/field-node.toml;
          readOnly."gate/gate-keys" = ./hosts/server2/gate-keys;
          migrate = ./hosts/server2/field-node-migrate.sh; };
        # the public doors' prefix list (0348), read-only to the node, in its part's directory
        host.services.field-node.readOnly."node/public-scopes" = ./hosts/server2/public-scopes;
        # server2's web node (0348): the front on :443 and its redirect on :80, colin's login, and the
        # two viewers, each started by root from its reviewed manifest; the host name is the
        # certificate's, and the session key's public half is reviewed here (front-session.pub)
        host.services.front = { package = "${front}/front.wasm"; manifest = ./hosts/server2/manifests/front.toml;
          substitute = { "@HOST@" = config.host.acmeDomain;
                         "@SESSION_KEY@" = builtins.head (lines ./hosts/server2/front-session.pub); }; };
        host.services.front-redirect = { package = "${front}/front.wasm"; manifest = ./hosts/server2/manifests/front-redirect.toml;
          substitute."@HOST@" = config.host.acmeDomain; };
        host.services.login = { package = "${front}/login.wasm"; manifest = ./hosts/server2/manifests/login.toml;
          substitute."@HOST@" = config.host.acmeDomain; };
        host.services.viewer-public = { package = fieldViewer; manifest = ./hosts/server2/manifests/viewer-public.toml;
          substitute."@SCOPES@" = publicScopes; };
        host.services.viewer-private = { package = fieldViewer; manifest = ./hosts/server2/manifests/viewer-private.toml; };
        # lego answers HTTP-01 on loopback; the front's redirect holds :80 and proxies challenges to it
        host.acmeListenHTTP = "127.0.0.1:8402";
        # 7443 the gate; 443 the front (colin's OK, 12-11); 80 is open for ACME already (host.nix)
        networking.firewall.allowedTCPPorts = [ 7443 443 ];
      };
    in
    {
      nixosConfigurations.server2 = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          disko.nixosModules.disko
          ./modules/base.nix
          ./modules/host.nix
          hostModule
          ./hosts/server2/configuration.nix
        ];
      };

      packages.${system} = { theater = theaterPkg; root = rootWasm; root-client = rootClient;
                             field-node = field-node-src.packages.${system}.field-node; inherit front;
                             field-viewer = field-view-src.packages.${system}.field-viewer; };

      # the root actor's own test (test.sh under theater) is in colinrozzi/root's CI; here the VM test
      checks.${system}.server2 = import ./tests/server2.nix {
        inherit pkgs rootClient;
        hasRoot = true;
        modules = [ ./modules/base.nix ./modules/host.nix hostModule ];
      };
    };
}
