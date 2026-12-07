{
  description = "host: one machine, one Theater process (doc/one-daemon; server2 first, 0295)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    disko = { url = "github:nix-community/disko"; inputs.nixpkgs.follows = "nixpkgs"; };
    # theater at a main rev; flake.lock pins its rev and narHash, so the binary is the one this
    # source builds. It keeps its own nixpkgs, as its CI builds it.
    theater.url = "github:colinrozzi/theater/8ec7f5365f3f7de2f4d2a4f25a3ce8cb16de8d28";
    # the root actor (colinrozzi/root, 0297), at release v0.2.1: pinned in flake.lock (rev and narHash),
    # with its own lock, so the wasm is
    # the one that repo builds and releases (nix build github:colinrozzi/root/<rev>#root-wasm)
    root.url = "github:colinrozzi/root/1531cbc5c8eacd9e1181ff6cfe33de898048c920";   # root PR 6 (0.3.0: the 0307 exception, autostart); v0.3.0's tag once merged
  };

  outputs = { self, nixpkgs, disko, theater, root, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      theaterPkg = theater.packages.${system}.theater;
      rootWasm = root.packages.${system}.root-wasm;
      # the client (`root`): bin/deploy's status check, and the VM test's
      rootClient = root.packages.${system}.client;
      # the field node and its peer (0307): the field repo's release files, downloaded by their
      # published sha256s (the release workflow builds them reproducibly: anyone can check with
      # nix build github:colinrozzi/field/v0.1.21#packages)
      fieldRelease = "https://github.com/colinrozzi/field/releases/download/v0.1.21";
      fieldNode = pkgs.fetchurl { url = "${fieldRelease}/field-node.wasm";
        sha256 = "e92d064e586528e7606e01f94c9031324b40d40d62f17c9e3200a0a9160545f4"; };
      fieldPeer = pkgs.fetchurl { url = "${fieldRelease}/field-peer.wasm";
        sha256 = "a9da167947d2c26a0f407bf7327aa52a36898098d0d2cf2593fd8e988b182da2"; };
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
