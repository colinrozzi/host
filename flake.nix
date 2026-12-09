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
      # the field node and its peer (0307): the field repo's release files, each from its own release,
      # downloaded by its published sha256 (the release workflow builds them reproducibly; anyone can
      # check with nix build github:colinrozzi/field/<tag>#packages)
      fieldRelease = tag: "https://github.com/colinrozzi/field/releases/download/${tag}";
      # v0.1.31, interpreted: seen events scoped field/seen/<store>, not a path (#106); a forwarder
      # pumps bounded pages and recovers a pump cut short (0313). Back from v0.1.34's compiled store
      # (12-09, 0334: compiled Wisp traps on a non-UTF-8 string, so a binary blob kills the node);
      # compiled goes back on after wisp's fix. v0.1.32-34 changed no wire or store format.
      fieldNode = pkgs.fetchurl { url = "${fieldRelease "v0.1.31"}/field-node.wasm";
        sha256 = "0a36df45a07ab73f56d4ff4a02a77bd3c656562bd42e4be0787fffd66a464a35"; };
      # v0.1.30: resubscribes after a stream closes or is silent 35 s (#105, #107), logs each direction's state,
      # and the peer fixes of v0.1.25-0.1.26 (transport never final, bounded retries and blobs)
      fieldPeer = pkgs.fetchurl { url = "${fieldRelease "v0.1.30"}/field-peer.wasm";
        sha256 = "11974a727df41a7addaa86d6b435412c4dc895b7826384f38f1a8a3ec5c4c5df"; };
      # the gate (0308): its own release, by its published sha256
      fieldGate = pkgs.fetchurl { url = "${fieldRelease "v0.1.32"}/field-gate.wasm";
        sha256 = "001d358120893136a72ee30eb8b8bd57b4550a3450affc6f0df514139b331aa0"; };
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
        # the gate (0308): the peers it lets in, reviewed here, read-only to it. Its port 7443 is
        # open (colin's go, 12-08, after server2's Let's Encrypt certificate, 0325): a peer
        # verifies it by CA for server2.colinrozzi.com, and only gate-keys' peers get in
        host.services.field-gate = { package = fieldGate; manifest = ./hosts/server2/manifests/field-gate.toml;
          readOnly."gate-keys" = ./hosts/server2/gate-keys; };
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
                             field-node = fieldNode; field-peer = fieldPeer; };

      # the root actor's own test (test.sh under theater) is in colinrozzi/root's CI; here the VM test
      checks.${system}.server2 = import ./tests/server2.nix {
        inherit pkgs rootClient;
        hasRoot = true;
        modules = [ ./modules/base.nix ./modules/host.nix hostModule ];
      };
    };
}
