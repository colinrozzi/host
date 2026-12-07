{
  description = "host: one machine, one Theater process (doc/one-daemon; server2 first, 0295)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    disko = { url = "github:nix-community/disko"; inputs.nixpkgs.follows = "nixpkgs"; };
    # theater at a main rev; flake.lock pins its rev and narHash, so the binary is the one this
    # source builds. It keeps its own nixpkgs, as its CI builds it.
    theater.url = "github:colinrozzi/theater/8ec7f5365f3f7de2f4d2a4f25a3ce8cb16de8d28";
    # the root actor (colinrozzi/root, 0297), at release v0.3.0 (the 0307 grants, removed by 0310; autostart): pinned in flake.lock (rev and narHash),
    # with its own lock, so the wasm is
    # the one that repo builds and releases (nix build github:colinrozzi/root/<rev>#root-wasm)
    root.url = "github:colinrozzi/root/0a9198733294f65e6e9b84b5e6b1f1a27faf0159";   # root PR 7 (0.4.0: the 0308 exception, autostart field-gate); v0.4.0's tag once merged
    # field-gate.wasm from field's flake at release-0.1 (#103 merged) until v0.1.28's release files
    field.url = "github:colinrozzi/field/602ff9defe64438042c404f81bf1627824c83bdd";
  };

  outputs = { self, nixpkgs, disko, theater, root, field, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      theaterPkg = theater.packages.${system}.theater;
      rootWasm = root.packages.${system}.root-wasm;
      # the client (`root`): bin/deploy's status check, and the VM test's
      rootClient = root.packages.${system}.client;
      # the field node and its peer (0307): the field repo's release files, downloaded by their
      # published sha256s (its release workflow builds them reproducibly; anyone can check with
      # nix build github:colinrozzi/field/v0.1.23#packages)
      fieldRelease = "https://github.com/colinrozzi/field/releases/download/v0.1.23";
      fieldNode = pkgs.fetchurl { url = "${fieldRelease}/field-node.wasm";
        sha256 = "51d01318542ed17aeee2608ad8c472ac39e88922999d011a72de9220c02b6df3"; };
      fieldGate = "${field.packages.${system}.packages}/field-gate.wasm";
      fieldPeer = pkgs.fetchurl { url = "${fieldRelease}/field-peer.wasm";
        sha256 = "8c4ac8869fc114c2e678279c672b03c5c4686e85c569dd80f8521d5901f5eba1"; };
      hostModule = {
        host.theater = theaterPkg;
        host.rootWasm = "${rootWasm}/root.wasm";
        # by content, as a file of its own, so the unit changes only when the manifest does
        host.rootManifest = builtins.path { path = "${root}/manifest.toml"; name = "manifest.toml"; };
        # the keys that may connect, and their rights (0298): reviewed, in this repo
        host.rootAllowlist = ./keys/allowlist;
        # the field node and its peer (0307), started by root by name
        host.services.field-node = { package = fieldNode; manifest = ./hosts/server2/manifests/field-node.toml; };
        host.services.field-peer = { package = fieldPeer; manifest = ./hosts/server2/manifests/field-peer.toml; };
        # the gate (0308): the peers it lets in, reviewed here, read-only to it
        host.services.field-gate = { package = fieldGate; manifest = ./hosts/server2/manifests/field-gate.toml;
          readOnly."gate-keys" = ./hosts/server2/gate-keys; };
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
                             field-node = fieldNode; field-peer = fieldPeer; };

      # the root actor's own test (test.sh under theater) is in colinrozzi/root's CI; here the VM test
      checks.${system}.server2 = import ./tests/server2.nix {
        inherit pkgs rootClient;
        hasRoot = true;
        modules = [ ./modules/base.nix ./modules/host.nix hostModule ];
      };
    };
}
