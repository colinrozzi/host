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
    root.url = "github:colinrozzi/root/v0.2.1";
    # the field (0307): its sources at a release tag, pinned in flake.lock; the packages below bundle
    # them, nothing else is taken from it
    field = { url = "github:colinrozzi/field/v0.1.19"; flake = false; };
  };

  outputs = { self, nixpkgs, disko, theater, root, field, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      theaterPkg = theater.packages.${system}.theater;
      rootWasm = root.packages.${system}.root-wasm;
      # the client (`root`): bin/deploy's status check, and the VM test's
      rootClient = root.packages.${system}.client;
      # the bundler (0307): theater-repl v0.1.66's own linux binary (statically linked), by its sha256.
      # `bundle --manifest` builds a package that imports exactly what its manifest grants; the
      # interpreter in it is this binary's, and binaryen's wasm-merge composes the crypto library
      bundler = pkgs.fetchurl {
        url = "https://github.com/colinrozzi/wisp/releases/download/v0.1.66/theater-repl-linux-x86_64";
        # the release's own published sha256 (theater-repl-linux-x86_64.sha256), of the file itself
        sha256 = "6400533b6fa76a26a5568c4154deb359d769cc2a7e1da11ab13035119154ff0b";
      };
      # a field package: NAME's start file and the modules it loads, from the pinned field, bundled
      # against hosts/server2/manifests/NAME.toml -> $out/NAME.wasm
      fieldPackage = name: files: pkgs.runCommand "${name}-wasm" { nativeBuildInputs = [ pkgs.binaryen ]; } ''
        export HOME=$TMPDIR
        cp ${bundler} $TMPDIR/theater-repl; chmod +x $TMPDIR/theater-repl
        mkdir -p src/field $out
        ${pkgs.lib.concatMapStrings (f: "cp ${field}/${f}.wisp src/field/\n") files}
        $TMPDIR/theater-repl bundle --manifest ${./hosts/server2/manifests}/${name}.toml $TMPDIR/${name} src \
          ${pkgs.lib.concatMapStringsSep " " (f: "field/${f}.wisp") files}
        cp $TMPDIR/${name}.wasm $out/${name}.wasm
      '';
      fieldNode = fieldPackage "field-node" [ "node" "server" "store" "subscribe" "door" "forwarder" "paths" "idmodel" "eventmodel" ];
      fieldPeer = fieldPackage "field-peer" [ "peer-package" "peer" "paths" ];
      hostModule = {
        host.theater = theaterPkg;
        host.rootWasm = "${rootWasm}/root.wasm";
        # by content, as a file of its own, so the unit changes only when the manifest does
        host.rootManifest = builtins.path { path = "${root}/manifest.toml"; name = "manifest.toml"; };
        # the keys that may connect, and their rights (0298): reviewed, in this repo
        host.rootAllowlist = ./keys/allowlist;
        # the field node and its peer (0307), started by root by name
        host.services.field-node = { package = "${fieldNode}/field-node.wasm"; manifest = ./hosts/server2/manifests/field-node.toml; };
        host.services.field-peer = { package = "${fieldPeer}/field-peer.wasm"; manifest = ./hosts/server2/manifests/field-peer.toml; };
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
