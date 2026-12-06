{
  description = "host: one machine, one Theater process (doc/one-daemon; server2 first, 0295)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    disko = { url = "github:nix-community/disko"; inputs.nixpkgs.follows = "nixpkgs"; };
    # theater at a main rev; flake.lock pins its rev and narHash, so the binary is the one this
    # source builds. It keeps its own nixpkgs, as its CI builds it.
    theater.url = "github:colinrozzi/theater/fe5e854eb502ec7434bda104e8d6e4db715b036b";
    crane.url = "github:ipetkov/crane";
    rust-overlay = { url = "github:oxalica/rust-overlay"; inputs.nixpkgs.follows = "nixpkgs"; };
  };

  outputs = { self, nixpkgs, disko, theater, crane, rust-overlay, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; overlays = [ rust-overlay.overlays.default ]; };
      theaterPkg = theater.packages.${system}.theater;
      # the root actor (ivo, 0294): root/ is a cargo crate built for wasm32-unknown-unknown, as
      # theater's own actors are; until it exists the host has no unit to run
      hasRoot = builtins.pathExists ./root/Cargo.toml;
      craneLib = (crane.mkLib pkgs).overrideToolchain
        (p: p.rust-bin.stable.latest.default.override { targets = [ "wasm32-unknown-unknown" ]; });
      rootActor = craneLib.buildPackage {
        src = craneLib.cleanCargoSource ./root;
        strictDeps = true;
        doCheck = false;
        CARGO_BUILD_TARGET = "wasm32-unknown-unknown";
        installPhaseCommand = ''
          mkdir -p $out
          cp target/wasm32-unknown-unknown/release/*.wasm $out/root.wasm
        '';
      };
      # root/test.sh's child (root/test-child): stays up, ends at once, or ends a second later
      rootTestChild = craneLib.buildPackage {
        src = craneLib.cleanCargoSource ./root/test-child;
        strictDeps = true;
        doCheck = false;
        CARGO_BUILD_TARGET = "wasm32-unknown-unknown";
        installPhaseCommand = ''
          mkdir -p $out
          cp target/wasm32-unknown-unknown/release/*.wasm $out/child.wasm
        '';
      };
      hostModule = {
        host.theater = theaterPkg;
        host.rootWasm = if hasRoot then "${rootActor}/root.wasm" else null;
        host.rootManifest = if hasRoot then ./root/manifest.toml else null;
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

      packages.${system} = { theater = theaterPkg; } // nixpkgs.lib.optionalAttrs hasRoot { root = rootActor; };

      checks.${system} = {
        server2 = import ./tests/server2.nix {
          inherit pkgs hasRoot;
          modules = [ ./modules/base.nix ./modules/host.nix hostModule ];
        };
      } // nixpkgs.lib.optionalAttrs hasRoot {
        # the root actor under plain `theater spawn` (the pinned theater), driven over its control
        # port: status, start, list, stop, deaths, refusals (0294); no VM, so it's quick
        root = pkgs.runCommand "root-test" { nativeBuildInputs = with pkgs; [ bash coreutils gnused gnugrep ]; } ''
          export HOME=$TMPDIR
          bash ${./root}/test.sh ${theaterPkg}/bin/theater ${rootActor}/root.wasm ${rootTestChild}/child.wasm 7900
          touch $out
        '';
      };
    };
}
