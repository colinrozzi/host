# One Theater process (0295; doc/one-daemon): the root actor, run by `theater spawn` under systemd as
# the host user, and nothing else. theater is the flake's pinned input (flake.lock pins its rev and
# narHash); the root's wasm comes from colinrozzi/root (the `root` input, 0297) and is installed
# root-owned with its manifest and allowlist in /etc/host/root. Services' manifests come only from
# /etc/host/manifests (root's; the root actor resolves a name there, never a path from a request).
#
# The way in (0298): root's one listener, 7900 on every address, is TLS only, and every connection
# signs a challenge with a key on the allowlist (keys/allowlist, reviewed) and gets only that key's
# rights. The certificate and its key are made on first boot by host-tls, as the host user; the key
# never leaves /var/lib/host/tls (0600), and root itself reads only the certificate. 7900 is open in
# the firewall for that (colin approves the public port). The nftables output rule on lo stays as
# defence in depth: on the machine itself, only root, admin and the host user reach 7900 at all,
# through its own public addresses too (that traffic also leaves by lo; the VM test checks it). From
# the network, the challenge is the guard.
{ config, lib, pkgs, ... }:
let
  cfg = config.host;
  # each service's read-only files (host.services.NAME.readOnly, 0345): kept root-owned in
  # /etc/host/readonly/<service>/NAME, outside the host user's tree, and bind-mounted read-only at
  # /var/lib/host/<service>/NAME in host-theater's namespace, so root never writes them through a
  # path the host user controls, and theater can't replace them (a mount point can't be unlinked)
  readOnlyFiles = lib.concatLists (lib.mapAttrsToList (svc: v: lib.mapAttrsToList (f: src:
    { inherit svc f src; dirs = lib.init (lib.splitString "/" f); base = baseNameOf f; }) v.readOnly) cfg.services);
  # everything bound read-only into host-theater over a mount point host-readonly makes: the
  # services' read-only files, and, when root serves the ACME certificate (acmeServe, 0346), acme's
  # own key and fullchain at root's server_tls paths, /var/lib/host/tls/{key,cert}.pem. acme's
  # files stay where acme writes them (/var/lib/acme/<name>, its user's, group host, 640), outside
  # the host user's tree, so root copies nothing into it on a renewal
  serveAcme = cfg.acmeDomain != null && cfg.acmeServe;
  mountedFiles = map (r: r // { from = "/etc/host/readonly/${r.svc}/${r.f}"; }) readOnlyFiles
    ++ lib.optionals serveAcme (map (f: { svc = "tls"; inherit (f) f; dirs = [ ]; base = f.f; from = "/var/lib/acme/${cfg.acmeDomain}/${f.src}"; })
      [ { f = "key.pem"; src = "key.pem"; } { f = "cert.pem"; src = "fullchain.pem"; } ]);
  # the mount points, made by root in host-readonly.service before every start of host-theater: a
  # unit of its own, since systemd makes a bind mount's destination itself, following symlinks and
  # making missing parents as root (systemd 262 src/core/namespace.c follow_symlink, mount_bind),
  # and does it for "+" commands too (exec-invoke.c: bind mounts aren't gated on sandboxing), so an
  # ExecStartPre would run after that. It walks from /var/lib/host to the
  # file's own directory one name at a time (a NAME may have directories in it, e.g. gate/gate-keys):
  # each step is cd -P and a check of pwd -P against the path it must be, so a symlink anywhere on
  # the way is refused and the start fails before anything is made through it. A missing directory
  # is made there (mkdir never follows a symlink) and given to the host user, as its state dir
  # would be. Then whatever is at the base name is unlinked (rm never follows it) and an empty file
  # made with O_EXCL (noclobber), which never follows a symlink either. All relative to the checked
  # directory, so a later swap of the path can't redirect it (lux, 0345).
  readOnlyMountPoints = pkgs.writeShellScript "host-readonly-mount-points" (''
    set -eu -o noclobber
    # step NAME WANT: into NAME (made if missing), which must physically be WANT
    step() {
      if [ ! -e "$1" ] && [ ! -L "$1" ]; then
        ${pkgs.coreutils}/bin/mkdir -m 0700 -- "$1"
        cd -P -- "$1"; [ "$(pwd -P)" = "$2" ] || { echo "refused: $2 is not a real directory" >&2; exit 1; }
        ${pkgs.coreutils}/bin/chown host:host .
      else
        cd -P -- "$1"; [ "$(pwd -P)" = "$2" ] || { echo "refused: $2 is not a real directory" >&2; exit 1; }
      fi
    }
'' + lib.concatMapStrings (r: ''
    cd /var/lib/host
    step ${r.svc} /var/lib/host/${r.svc}
'' + lib.concatImapStrings (i: d: ''
    step ${d} /var/lib/host/${r.svc}/${lib.concatStringsSep "/" (lib.take i r.dirs)}
'') r.dirs + ''
    ${pkgs.coreutils}/bin/rm -f -- ${r.base}
    : > ${r.base}
'') mountedFiles);
  # each service's migrate script (host.services.NAME.migrate), as the host user under the unit's
  # own hardening (never "+": it works in the host user's tree, lux, 0343), with coreutils and
  # findutils on its path
  # the deployer (0354, docs/0354-deployer.md): the services it follows, by host.services.NAME.follow.
  # Their `follow` lines fill its manifest's @FOLLOWS@, and their names are its key's only deploy:
  # rights on root's allowlist, so what it may feed and what root lets it feed are one list
  followed = lib.filterAttrs (n: v: v.follow != null) cfg.services;
  followLines = lib.concatStringsSep "\n" (lib.mapAttrsToList (n: v: "follow ${n} ${v.follow.repo} ${v.follow.asset} ${v.follow.store}") followed);
  deployerLine = "${cfg.deployer.service} ${cfg.deployer.key} read"
    + lib.concatMapStrings (n: " deploy:${n}") (lib.attrNames followed);
  allowlist = if cfg.deployer.key == null || followed == { } then cfg.rootAllowlist
    else pkgs.writeText "allowlist" (builtins.readFile cfg.rootAllowlist + ''

      # the deployer (0354): its key from hosts/<host>/deployer-root.pub, and a deploy: right for each
      # service with host.services.NAME.follow, nothing more (written by modules/host.nix)
      ${deployerLine}
    '');
  migrations = lib.concatLists (lib.mapAttrsToList (svc: v: lib.optional (v.migrate != null)
    "${pkgs.writeShellScript "migrate-${svc}" ''
      PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.findutils ]}
      ${builtins.readFile v.migrate}
    ''}") cfg.services);
in
{
  options.host = {
    theater = lib.mkOption { type = lib.types.package; description = "the pinned theater package"; };
    rootWasm = lib.mkOption { type = lib.types.nullOr lib.types.path; default = null;
      description = "the root actor's wasm (null until root/ exists: the unit is then left out)"; };
    rootManifest = lib.mkOption { type = lib.types.nullOr lib.types.path; default = null;
      description = "root's manifest.toml, its package = \"@ROOT_WASM@\", its host = @HOST_NAME@"; };
    rootAllowlist = lib.mkOption { type = lib.types.nullOr lib.types.path; default = null;
      description = "root's allowlist: NAME PUBKEY RIGHT... per line (colinrozzi/root README)"; };
    controlPort = lib.mkOption { type = lib.types.port; default = 7900; };
    # whether some service listens below 1024 (0348: the front on 443 and 80): host-theater then gets
    # CAP_NET_BIND_SERVICE, its only capability; which actor may listen where is still each manifest's
    lowPorts = lib.mkOption { type = lib.types.bool; default = false; };
    # the children root starts at its own start, in order (root's initial_state autostart=): null
    # keeps the line root's manifest carries. A host names its own services here (0348). Root starts
    # each by name exactly as `start NAME` does, so this grants nothing a manifest doesn't
    rootAutostart = lib.mkOption { type = lib.types.nullOr (lib.types.strMatching "[a-z0-9-]+(,[a-z0-9-]+)*"); default = null; };
    # A CA certificate for this name (0308, option A): issued and renewed by HTTP-01 on port 80
    # (lego's own listener, only while it issues or renews), into /var/lib/acme/<name>, readable by
    # the host group. Nothing uses it yet: root keeps its self-signed certificate until root, the
    # gate, hosts and root's client move to CA + name in one step (after theater 0325; tova).
    acmeDomain = lib.mkOption { type = lib.types.nullOr lib.types.str; default = null; };
    acmeEmail = lib.mkOption { type = lib.types.nullOr lib.types.str; default = null; };
    # where lego's HTTP-01 listener binds while it issues or renews: ":80" by default; once the
    # front holds :80 (0348), a loopback port its redirect proxies /.well-known/acme-challenge/ to
    acmeListenHTTP = lib.mkOption { type = lib.types.str; default = ":80"; };
    # Serve that certificate (the one-step switch after theater 0325, tova): acme's key and fullchain
    # are bound read-only at /var/lib/host/tls/{key,cert}.pem, root's server_tls, in host-theater's
    # namespace (0346; outside it those are empty mount points), which the gate serves too (theater
    # requires a child's to be its spawner's), and each renewal restarts host-theater, which binds
    # the new files, so every service restarts about every 60 days (a known cost until theater can
    # reload a certificate). Off: root's self-signed certificate, as before. Hosts and root's client
    # must verify by CA + name first.
    acmeServe = lib.mkOption { type = lib.types.bool; default = false; };
    # services root starts by name (0307): NAME -> { package = the wasm; manifest = its manifest,
    # package = "@PACKAGE@"; substitute = { "@NAME@" = value; } for its other site values (0348) }. Each wasm goes to /etc/host/packages/NAME.wasm and its manifest, with
    # that path filled in, to /etc/host/manifests/NAME.toml (root resolves a name there only); both
    # root-owned, read-only to the host user. Their state is /var/lib/host/NAME (the host user's).
    services = lib.mkOption {
      type = lib.types.attrsOf (lib.types.submodule { options = {
        package = lib.mkOption { type = lib.types.path; };
        manifest = lib.mkOption { type = lib.types.path; };
        # more of the manifest's @NAMES@ and their values, filled in with @PACKAGE@ (0348: a host
        # name or a key that the VM test gives its own)
        substitute = lib.mkOption { type = lib.types.attrsOf lib.types.str; default = { }; };
        # NAME -> a file the service sees at /var/lib/host/<service>/NAME, root-owned and 0644,
        # bind-mounted read-only from /etc/host/readonly (0345): it reads it and can't change or
        # replace it (its restrict, and the OS)
        readOnly = lib.mkOption { type = lib.types.attrsOf lib.types.path; default = { }; };
        # the deployer feeds it each green build of this repo's main (0354): { repo = "owner/name";
        # asset = "name.wasm"; }. Its manifest still comes only from here; only its bytes change
        follow = lib.mkOption { type = lib.types.nullOr (lib.types.submodule { options = {
          repo = lib.mkOption { type = lib.types.strMatching "[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"; };
          asset = lib.mkOption { type = lib.types.strMatching "[A-Za-z0-9_-][A-Za-z0-9_.-]*\\.wasm"; };
          # the repo's standing release of main builds (its publish workflow's STORE)
          store = lib.mkOption { type = lib.types.strMatching "[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}"; default = "main-builds"; };
        }; }); default = null; };
        # a script run as the host user before theater starts, after the readOnly mount points:
        # moving a service's state between layouts (once; it must do nothing the next time)
        migrate = lib.mkOption { type = lib.types.nullOr lib.types.path; default = null; };
      }; });
      default = { };
    };
    # the deployer (0354): which service it is (its manifest takes @FOLLOWS@), and its key's public
    # half (64 hex, from its root-key.pub), or null until a host PR puts it here: root then has no
    # line for it and refuses it
    deployer = {
      service = lib.mkOption { type = lib.types.str; default = "deployer"; };
      key = lib.mkOption { type = lib.types.nullOr (lib.types.strMatching "[0-9a-f]{64}"); default = null; };
    };
  };

  config = lib.mkMerge [
    {
      # a substitute NAME is @UPPER_CASE@, and never @PACKAGE@, which the module fills in
      assertions = lib.concatLists (lib.mapAttrsToList (svc: v: map (k: {
        assertion = builtins.match "@[A-Z][A-Z0-9_]*@" k != null && k != "@PACKAGE@";
        message = "host.services.${svc}.substitute.\"${k}\": an @UPPER_CASE@ name other than @PACKAGE@";
      }) (lib.attrNames v.substitute)) cfg.services)
      # @FOLLOWS@ is the module's, for the deployer's manifest
      ++ lib.mapAttrsToList (svc: v: { assertion = !(v.substitute ? "@FOLLOWS@");
           message = "host.services.${svc}.substitute.\"@FOLLOWS@\": the module fills it in (the deployer's follow lines)"; }) cfg.services
      # the deployer never feeds itself, and there is one to feed the followed services
      ++ [{ assertion = !(followed ? ${cfg.deployer.service});
            message = "host.services.${cfg.deployer.service}.follow: the deployer never follows itself (0354)"; }
          { assertion = followed == { } || cfg.services ? ${cfg.deployer.service};
            message = "host.services.*.follow needs the deployer, host.services.${cfg.deployer.service}"; }]
      # a readOnly NAME is relative names only, so the mount-point walk has every directory to check
      ++ map (r: {
        assertion = lib.all (c: builtins.match "[A-Za-z0-9_][A-Za-z0-9._-]*" c != null) (lib.splitString "/" r.f)
          && builtins.match "[A-Za-z0-9_][A-Za-z0-9._-]*" r.svc != null;
        message = "host.services.${r.svc}.readOnly.\"${r.f}\": a relative path of plain names (no /, ., .. or empty parts)";
      }) readOnlyFiles
      # the ACME certificate's mount points are /var/lib/host/tls, which a service's state would share
      ++ [{ assertion = !(serveAcme && cfg.services ? tls);
            message = "host.services.tls: /var/lib/host/tls is root's server_tls while host.acmeServe is on"; }];
      users.groups.host = { };
      users.users.host = { isSystemUser = true; group = "host"; home = "/var/lib/host"; };
      # services' manifests: root's, read-only to the host user (the root actor reads them)
      environment.etc = { "host/manifests/.keep".text = ""; }
        // lib.mapAttrs' (name: svc: lib.nameValuePair "host/packages/${name}.wasm" { source = svc.package; }) cfg.services
        // lib.mapAttrs' (name: svc: lib.nameValuePair "host/manifests/${name}.toml" {
             text = let sub = svc.substitute // lib.optionalAttrs (name == cfg.deployer.service) { "@FOLLOWS@" = followLines; };
               in lib.replaceStrings ([ "@PACKAGE@" ] ++ lib.attrNames sub)
                 ([ "/etc/host/packages/${name}.wasm" ] ++ lib.attrValues sub) (builtins.readFile svc.manifest);
           }) cfg.services
        # services' read-only files (0345): copied, root-owned, so a test may write one in place
        // lib.listToAttrs (map (r: lib.nameValuePair "host/readonly/${r.svc}/${r.f}" {
             source = r.src; mode = "0644"; }) readOnlyFiles);

      networking.nftables.tables.host-control = {
        family = "inet";
        content = ''
          chain output {
            type filter hook output priority filter; policy accept;
            oifname "lo" tcp dport ${toString cfg.controlPort} meta skuid { 0, ${toString config.users.users.admin.uid}, ${toString config.users.users.host.uid} } accept
            oifname "lo" tcp dport ${toString cfg.controlPort} reject with tcp reset
          }
        '';
      };
      # root's way in, TLS and a key challenge (0298): open to the network by name
      networking.firewall.allowedTCPPorts = [ cfg.controlPort ];
      users.users.admin.uid = 1000;
      users.users.host.uid = 900;
    }
    (lib.mkIf (cfg.rootWasm != null) {
      environment.etc."host/root/root.wasm".source = cfg.rootWasm;
      environment.etc."host/root/manifest.toml".text = let
        text = lib.replaceStrings
          [ "@ROOT_WASM@" "@HOST_NAME@" ] [ "/etc/host/root/root.wasm" config.networking.hostName ]
          (builtins.readFile cfg.rootManifest);
        # the host's own autostart line, in place of the one root's manifest carries
        lines = lib.splitString "\n" text;
      in if cfg.rootAutostart == null then text else
        assert lib.length (lib.filter (lib.hasPrefix "autostart=") lines) == 1;
        lib.concatStringsSep "\n" (map (l: if lib.hasPrefix "autostart=" l then "autostart=${cfg.rootAutostart}" else l) lines);
      environment.etc."host/root/allowlist".source = allowlist;

      # root's TLS certificate and key, made once, as the host user, in its state dir (the key
      # 0600, never copied anywhere): self-signed, since clients pin the certificate's sha256
      # (`root fingerprint /var/lib/host/tls/cert.pem`). Delete both to rotate them. Serving the
      # ACME certificate, it makes nothing (acme's are bound in), only the state dir host-readonly
      # walks from.
      systemd.services.host-tls = {
        description = "root's TLS certificate, made once (0298)";
        wantedBy = [ "host-theater.service" ];
        before = [ "host-theater.service" ];
        path = [ pkgs.openssl ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          User = "host";
          Group = "host";
          StateDirectory = "host";
          UMask = "0077";
        };
        script = if serveAcme then ":" else ''
          d=/var/lib/host/tls
          if [ ! -s $d/key.pem ] || [ ! -s $d/cert.pem ]; then
            mkdir -p $d
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 36500 \
              -subj "/CN=${config.networking.hostName}" -keyout $d/key.pem.new -out $d/cert.pem.new
            mv $d/key.pem.new $d/key.pem
            mv $d/cert.pem.new $d/cert.pem
          fi
        '';
      };

      # the read-only files' mount points (0345), as root and in no namespace of its own, so nothing
      # but this script touches the host user's tree as root. Not RemainAfterExit: host-theater
      # requires it, so every start of host-theater, its automatic restarts too, runs it again
      # first (its old processes gone, so nothing of the host user's runs in between)
      systemd.services.host-readonly = lib.mkIf (mountedFiles != [ ]) {
        # safe only while no host-user process runs between this and host-theater's namespace
        # setup: keep host-theater's default KillMode (control-group), and nothing else as User=host
        # but host-tls, ordered before this (lux, README)
        description = "mount points for services' read-only files (0345) and the ACME certificate (0346)";
        after = [ "host-tls.service" ];
        before = [ "host-theater.service" ];
        serviceConfig = { Type = "oneshot"; ExecStart = "${readOnlyMountPoints}"; };
      };

      systemd.services.host-theater = {
        description = "the host's one Theater process: the root actor (0295)";
        wantedBy = [ "multi-user.target" ];
        # serving the CA certificate: after acme-NAME, which leaves at least its placeholder (a
        # self-signed certificate, until the first issue) where the binds read it. Not after
        # acme-order-renew-NAME, which orders and renews and restarts host-theater from its post-run
        after = [ "network-online.target" "nftables.service" "host-tls.service" ] ++ lib.optional (mountedFiles != [ ]) "host-readonly.service"
          ++ lib.optional serveAcme "acme-${cfg.acmeDomain}.service";
        wants = [ "network-online.target" ] ++ lib.optional serveAcme "acme-${cfg.acmeDomain}.service";
        requires = [ "host-tls.service" ] ++ lib.optional (mountedFiles != [ ]) "host-readonly.service";
        # what root reads at its start, as installed: the manifest text with the host's autostart line,
        # and the allowlist with the deployer's line (0354), not the files they're made from, so adding
        # the deployer's key or a follow restarts it (host #45 didn't, as the reviewed file was unchanged)
        restartTriggers = [ cfg.rootWasm config.environment.etc."host/root/manifest.toml".text allowlist ]
          ++ map (r: r.src) readOnlyFiles;
        serviceConfig = {
          # the key handler's directory (theater:simple/keys, theater #277; --key-dir, #281): keys the
          # host holds for actors that sign through it, never in any actor's filesystem path (lux).
          # theater refuses it unless it is a real directory, mode 700, owned by the host user.
          ExecStart = "${cfg.theater}/bin/theater spawn --key-dir /var/lib/host/keys /etc/host/root/manifest.toml";
          # each service's migration, as the host user, inside the namespace; and each service's
          # read-only files (host.services.NAME.readOnly, 0345) and the ACME certificate (0346) bound
          # read-only over the mount points host-readonly made
          ExecStartPre = lib.mkIf (migrations != [ ]) migrations;
          BindReadOnlyPaths = map (r: "${r.from}:/var/lib/host/${r.svc}/${r.f}") mountedFiles;
          Restart = "always";
          RestartSec = 2;
          User = "host";
          Group = "host";
          # its own state, the keys, and each service's state dir (/var/lib/host/NAME)
          StateDirectory = [ "host" "host/keys" ] ++ map (n: "host/${n}") (lib.attrNames cfg.services);
          StateDirectoryMode = "0700";
          WorkingDirectory = "/var/lib/host";
          # theater's own state (THEATER_HOME, theater-store) under its state dir. It writes no log
          # files: the CLI logs to stdout only (theater-cli main.rs), so to the journal, which
          # base.nix caps
          Environment = [ "HOME=/var/lib/host" "THEATER_HOME=/var/lib/host/theater" ];
          # hardening (lux): it writes only its state dir. Not MemoryDenyWriteExecute: wasmtime
          # compiles to executable memory.
          NoNewPrivileges = true;
          ProtectSystem = "strict";
          ProtectHome = true;
          PrivateTmp = true;
          PrivateDevices = true;
          ReadWritePaths = [ "/var/lib/host" ];
          ProtectKernelTunables = true;
          ProtectKernelModules = true;
          ProtectKernelLogs = true;
          ProtectControlGroups = true;
          ProtectClock = true;
          ProtectHostname = true;
          RestrictSUIDSGID = true;
          RestrictNamespaces = true;
          RestrictRealtime = true;
          LockPersonality = true;
          # binding a port below 1024 and nothing else (0348: the front's 443 and 80, which root
          # grants only to the front's manifests); none without such a listener
          CapabilityBoundingSet = if cfg.lowPorts then "CAP_NET_BIND_SERVICE" else "";
          AmbientCapabilities = if cfg.lowPorts then "CAP_NET_BIND_SERVICE" else "";
          SystemCallArchitectures = "native";
          RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
          UMask = "0077";
          # every actor's sockets and files share this one process's table; systemd's default soft
          # limit, 1024, ran out on 2026-12-09 (0340: ~330 gate connections the desktop's peer left
          # open, 3 fds each: the gate's client, its upstream, the node's end), and both listeners
          # refused every accept for 7 minutes. Soft and hard both; the gate's caps are field 0342.
          LimitNOFILE = 65536;
          # its own output goes to the journal, which base.nix caps; a runaway logger is rate-limited
          LogRateLimitIntervalSec = 30;
          LogRateLimitBurst = 10000;
        };
      };
    })
    (lib.mkIf (cfg.acmeDomain != null) {
      assertions = [{ assertion = cfg.acmeEmail != null; message = "host.acmeEmail: the ACME account's address"; }];
      security.acme.acceptTerms = true;
      security.acme.certs.${cfg.acmeDomain} = {
        email = cfg.acmeEmail;
        # HTTP-01 by lego's own listener: port 80 answers only while it issues or renews (tova,
        # lux: no DNS token, which could take over the zone)
        listenHTTP = cfg.acmeListenHTTP;
        # readable by host-theater for the later switch; no actor's filesystem reaches it (the VM
        # test's reaches() list)
        group = "host";
        # served (acmeServe): a renewal restarts host-theater, which binds the new files (0346: root
        # copies nothing into the host user's tree), from acme-order-renew-NAME's post-run, --no-block
        reloadServices = lib.mkIf cfg.acmeServe [ "host-theater.service" ];
      };
      # opened for ACME (colin approved it with the domain); since 0348 the front's redirect holds it,
      # and proxies the challenges to lego at acmeListenHTTP
      networking.firewall.allowedTCPPorts = [ 80 ];
    })
  ];
}
