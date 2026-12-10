{
  description = "host: one machine, one Theater process (doc/one-daemon; server2 first, 0295)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    disko = { url = "github:nix-community/disko"; inputs.nixpkgs.follows = "nixpkgs"; };
    # theater at a main rev; flake.lock pins its rev and narHash, so the binary is the one this
    # source builds. It keeps its own nixpkgs, as its CI builds it.
    # main 82a4106: #284 (a timed-out send closes the socket), #285, #286 (peer-cert-sha256, 0325)
    theater.url = "github:colinrozzi/theater/82a410697ff0eadd7973e90a47d009e931a4add6";
    # the root actor (colinrozzi/root, 0297), at release v0.4.1 (the 0307 and 0308 grants: colin, 12-07 21:04, root holds the ports; autostart; client 0.3.0 verifies by CA + name, 0325): pinned in flake.lock (rev and narHash),
    # with its own lock, so the wasm is
    # the one that repo builds and releases (nix build github:colinrozzi/root/<rev>#root-wasm)
    root.url = "github:colinrozzi/root/v0.4.1";
  };

  outputs = { self, nixpkgs, disko, theater, root, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      theaterPkg = theater.packages.${system}.theater;
      rootWasm = root.packages.${system}.root-wasm;
      # the client (`root`): bin/deploy's status check, and the VM test's
      rootClient = root.packages.${system}.client;
      # the field node (0343): colinrozzi/field-node's release v0.1.0, one package whose entry actor
      # starts the node, its peer and its gate as its children (in place of field's three packages,
      # 0307 and 0308), downloaded by its published sha256 (the release workflow builds it
      # reproducibly; anyone can check with nix build github:colinrozzi/field-node/v0.1.0). Built on
      # wisp v0.1.88, whose compiled strings carry any bytes (0334); the tests' blob case puts every
      # byte value through it.
      fieldNode = pkgs.fetchurl {
        url = "https://github.com/colinrozzi/field-node/releases/download/v0.1.0/field-node.wasm";
        sha256 = "5a955ec566688b2b9210a4540d6d03500cc0761d0a6798f251c9ec0829caa317"; };
      hostModule = {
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
        networking.firewall.allowedTCPPorts = [ 7443 ];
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
                             field-node = fieldNode; };

      # the root actor's own test (test.sh under theater) is in colinrozzi/root's CI; here the VM test
      checks.${system}.server2 = import ./tests/server2.nix {
        inherit pkgs rootClient;
        hasRoot = true;
        modules = [ ./modules/base.nix ./modules/host.nix hostModule ];
      };
    };
}
