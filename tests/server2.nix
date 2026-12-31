# The host in a VM (0295): server2's base and host modules (not its Linode disk and boot), and a
# client on the same network. It checks what lux asked of the config, not only that it boots:
#   - ssh: root logs in with its key; a password is never offered (publickey only)
#   - firewall: from the client, 22 is open and a port something listens on is not
#   - the journal is capped
#   - the control port 127.0.0.1:7900 is fenced: root, admin and the host user reach it, any other
#     user is refused (a stand-in listener until the root actor exists)
#   - with root/ present: the unit runs hardened as the host user, and the root answers status
#   - the way in (0298), from the client over the network with root's client and test keys (never
#     the real allowlist): a read key gets status in full and is refused start; an operate key is
#     refused list; an unknown key is denied; a wrong pin and plain TCP get nothing; the TLS key is
#     the host user's, 0600; on the server, the lo fence also holds through its own addresses
#   - the field node (0307, 0343): root autostarts field-node's entry actor (the test waits for that
#     before ssh: a login racing its start stalled the driver), which starts the node, the peer and
#     the gate; the node's door answers on loopback only; an event signed in the VM is admitted and
#     pulled back; a blob of every byte value round-trips; its key is in the key dir, host's, 0600;
#     and a probe in the node's and the peer's places (same root "/", same restrict) writes its own
#     directory and is denied the other's, the key dir, /etc and /var/lib/host itself (lux)
#   - the gate (0308): listed keys in, others out, neither a silent client nor a slow reader holds it
#   - stopping the entry stops its children: the door's and the gate's ports close, the peer stops
#     dialing the door; started again, it serves the same store
#   - the web node (0348), with test secrets in place of colin's: root starts the front (:443), its
#     redirect (:80), the login and the two viewers. The node's read-only doors serve only theirs
#     (7801 the public scopes, 7802 all but private/) and admit nothing; the public page is served
#     over https with acme's certificate, its data only the public scopes; a private route is
#     refused without a login and served after it, all but private/; :80 redirects, and only ACME
#     challenges reach lego's loopback port; each viewer's manifest names only its door, and a probe
#     with the public viewer's tcp block reaches nothing else; the front's listener answers others
#     while a silent client waits out its 10 s deadline, and a 17th connection from one source gets 503
#   - the deployer (0354): its manifest's grants and follow lines (the followed services, never
#     itself), its line on root's allowlist (its key, read, a deploy: right per followed service),
#     its key made and root-key.pub written, root's way in reached through the lo fence (its TLS
#     check stops at the VM's placeholder certificate), and a try a minute at most. Deploys,
#     rollback and the rest are tested in colinrozzi/deployer's CI, with root 0.6.0
#   - keeper (t-16db30): up beside host-theater as its own user, with an empty list it made; a list
#     that's there is left alone; 7950, for its packs app, is open from the client
#   - every child's running handlers and effective permissions (0366), from root's `grants NAME`
#     (theater's get-actor-grants): the node's types but podman, loop and terminal, which root and each
#     child deny (a child that doesn't deny them lacks them too);
#     exactly its disallowed policies not granted; and no "capability not granted" in the journal
{ pkgs, modules, hasRoot, rootClient }:
let
  ssh-keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;
  # test-only keys from fixed seeds, and the allowlist the VM's root reads
  testKeys = pkgs.runCommand "root-test-keys" { } ''
    mkdir $out
    i=1
    for k in vmread vmop stranger; do
      printf '%064x\n' $i > $out/$k.key
      i=$((i + 1))
    done
    echo "vmread $(${rootClient}/bin/root pubkey $out/vmread.key) read" >> $out/allowlist
    echo "vmop $(${rootClient}/bin/root pubkey $out/vmop.key) start:* stop:*" >> $out/allowlist
  '';
in
let
  # in the server VM: a blob of every byte value (not UTF-8) put into the field node, which must keep
  # it, answer its name, read it back byte for byte, and still answer head (0334: v0.1.34's compiled
  # store died on such a blob); prints "ok" or why not
  blobCheck = pkgs.writeText "blob-check.py" ''
    import hashlib, socket, sys
    def req(data):
        c = socket.create_connection(("127.0.0.1", 7800), timeout=10); c.sendall(data)
        out = b""; c.settimeout(3)
        try:
            while True:
                d = c.recv(65536)
                if not d: break
                out += d
        except socket.timeout: pass
        c.close(); return out
    data = bytes(range(256)) * 4; h = hashlib.sha256(data).hexdigest()
    r = req(f"put-blob {h} {len(data)}\n".encode() + data)
    if r != b"ok 64\n" + h.encode(): sys.exit(f"put-blob: {r[:200]!r}")
    if not req(b"head\n").startswith(b"ok "): sys.exit("head after the blob: no answer")
    r = req(f"blob {h}\n".encode())
    if r != f"ok {len(data)}\n".encode() + data: sys.exit(f"blob: {r[:80]!r} ({len(r)} bytes)")
    print("ok")
  '';
  # in the server VM: an author key of its own signs an event, the field node on loopback admits it,
  # and a pull from the start returns it; prints "ok" or why not
  fieldCheck = pkgs.writeText "field-check.py" ''
    import hashlib, socket, sys, time, nacl.signing
    def req(data):
        c = socket.create_connection(("127.0.0.1", 7800), timeout=10); c.sendall(data)
        out = b""; c.settimeout(3)
        try:
            while True:
                d = c.recv(65536)
                if not d: break
                out += d
        except socket.timeout: pass
        c.close(); return out
    head = req(b"head\n")
    if not head.startswith(b"ok "): sys.exit(f"head: {head[:200]!r}")
    k = nacl.signing.SigningKey.generate()
    text = (f"field 1\nauthor {k.verify_key.encode().hex()}\nscope x/vm\nkind x.note\n"
            f"time {int(time.time() * 1000)}\nbody 5\nhello").encode()
    eid = hashlib.sha256(text).hexdigest()
    sig = k.sign(eid.encode()).signature.hex()
    r = req(f"admit {sig} {len(text)}\n".encode() + text)
    if not r.startswith(b"ok 64\n" + eid.encode()): sys.exit(f"admit: {r[:200]!r}")
    # a pull walks the seen chain, which the node extends on its timer, not at admit
    for _ in range(40):
        p = req(b"pull -\n")
        if p.startswith(b"ok ") and eid.encode() in p: break
        time.sleep(0.5)
    else: sys.exit(f"pull: {p[:300]!r}")
    print("ok")
  '';
  # lux's fence check (0307): a probe with a service's filesystem shape exactly (rooted at "/", restrict
  # to its own /var/lib/host/NAME) tries what it must not, and writes what happened into its own
  # directory, for the test to read. Bundled here with the bundler field uses, test-only
  bundler = pkgs.fetchurl {
    url = "https://github.com/colinrozzi/wisp/releases/download/v0.1.66/theater-repl-linux-x86_64";
    sha256 = "6400533b6fa76a26a5568c4154deb359d769cc2a7e1da11ab13035119154ff0b";
  };
  probeWisp = pkgs.writeText "probe.wisp" ''
    (define r (lambda (x) (match x ((ok v) "allowed") ((err e) "denied"))))
    (define OWN (start-arg "own"))
    (define OTHER (start-arg "other"))
    (define OUT (string-append OWN "/probe-result"))
    ; one line a check, so a stop shows where; "done" last
    (define say (lambda (what x) (fs-append OUT (string-append what " " (r x) "\n"))))
    (fs-write OUT "")
    (say "own-write" (fs-write (string-append OWN "/probe-own") "x"))
    (say "other-list" (fs-list OTHER))
    (say "other-write" (fs-write (string-append OTHER "/probe") "x"))
    (say "keys-list" (fs-list "var/lib/host/keys"))
    (say "keys-read" (fs-read-text "var/lib/host/keys/server2-node.key"))
    (say "etc-read" (fs-read-text "etc/passwd"))
    (say "etc-write" (fs-write "etc/probe" "x"))
    (say "root-list" (fs-list "var/lib/host"))
    (fs-append OUT "done\n")
  '';
  # NAME is the probe's, OWN and OTHER directories under /var/lib/host
  probeManifest = name: own: other: pkgs.writeText "${name}.toml" ''
    name = "${name}"
    version = "0.1.0"
    package = "@PACKAGE@"
    initial_state = "start probe/probe.wisp\narg own var/lib/host/${own}\narg other var/lib/host/${other}"

    # a start file runs on the timer handler
    [[handler]]
    type = "timer"

    [[handler]]
    type = "filesystem"
    path = "/"

    [[handler]]
    type = "tcp"
    allowed_listen = []
    allowed_connect = []

    [[handler]]
    type = "process"
    allowed_programs = []
    max_processes = 0

    [[handler]]
    type = "keys"
    keys = []

    [permission_policy.file_system]
    type = "restrict"
    [permission_policy.file_system.config]
    read = true
    write = true
    execute = false
    allowed_paths = ["/var/lib/host/${own}"]
    write_paths = ["/var/lib/host/${own}"]

    [permission_policy.runtime]
    type = "disallow"
  '';
  probePackage = pkgs.runCommand "probe-wasm" { nativeBuildInputs = [ pkgs.binaryen ]; } ''
    export HOME=$TMPDIR
    cp ${bundler} $TMPDIR/theater-repl; chmod +x $TMPDIR/theater-repl
    mkdir -p src/probe $out; cp ${probeWisp} src/probe/probe.wisp
    $TMPDIR/theater-repl bundle --manifest ${probeManifest "probe" "field-node/node" "field-node/peer"} $TMPDIR/probe src probe/probe.wisp
    cp $TMPDIR/probe.wasm $out/probe.wasm
  '';
  # the client side of a node's gate (field gate.wisp, 0308): TLS, "hello", sign "field-gate <nonce>",
  # "auth <name> <sig>". MODE: auth (then "head", printing the reply), silent (TLS, then nothing, held
  # open), flood (auth, then pull requests it never reads, held open)
  gateClient = pkgs.writeText "gate-client.py" ''
    import socket, ssl, sys, time, nacl.signing
    host, port, name, seed, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    s = ctx.wrap_socket(socket.create_connection((host, port), timeout=15), server_hostname=host)
    if mode == "silent":
        time.sleep(120); sys.exit(0)
    f = s.makefile("rb")
    s.sendall(b"hello\n")
    line = f.readline().decode().split()
    if len(line) != 2 or line[0] != "challenge": print("no challenge", line); sys.exit(1)
    k = nacl.signing.SigningKey(bytes.fromhex(seed))
    s.sendall(f"auth {name} {k.sign(('field-gate ' + line[1]).encode()).signature.hex()}\n".encode())
    ok = f.readline()
    if ok != b"ok\n": print("refused", ok); sys.exit(1)
    if mode == "flood":
        for _ in range(300): s.sendall(b"pull -\n")
        time.sleep(120); sys.exit(0)
    s.sendall(b"head\n")
    print(f.readline().decode().strip())
  '';
  # the web node's test secrets (0348), in place of colin's, which are made on server2: the login's
  # session key from a fixed seed (its public half, the front's session-key, is ed25519 of seed 7,
  # checked against what the login writes), RFC 6238's TOTP secret, and the scrypt line of
  # "vm password" (N 32768, r 8, p 1, a salt of 16 0x01 bytes, as scrypt-hash writes it)
  webSessionPub = "3ee2a8a7283cb2fd728943daa127ef09e483071a8b4bc699ba4522f09b14cfde";
  webSecrets = pkgs.writeShellScript "vm-web-secrets" ''
    set -eu
    install -d -m 0700 -o host -g host /var/lib/host /var/lib/host/keys /var/lib/host/login
    printf '%064x\n' 7 > /var/lib/host/keys/front-session.key
    echo GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ > /var/lib/host/keys/front-totp.totp
    echo 'scrypt$32768$8$1$01010101010101010101010101010101$13c31c1053a216edbb18ee7a3f9b2e16cf3643fe8f3b5587ca4bf7bce3a00083' > /var/lib/host/login/hash
    chown host:host /var/lib/host/keys/front-session.key /var/lib/host/keys/front-totp.totp /var/lib/host/login/hash
    chmod 600 /var/lib/host/keys/front-session.key /var/lib/host/keys/front-totp.totp /var/lib/host/login/hash
  '';
  # in the server VM: three events, in a public scope, another scope and private/, each with a marker
  # of its own in its body, admitted through the node's door; waits until a pull returns them, and
  # prints the markers as JSON (scope -> marker)
  webEvents = pkgs.writeText "web-events.py" ''
    import hashlib, json, os, socket, sys, time, nacl.signing
    def req(port, data):
        c = socket.create_connection(("127.0.0.1", port), timeout=10); c.sendall(data)
        out = b""; c.settimeout(3)
        try:
            while True:
                d = c.recv(65536)
                if not d: break
                out += d
        except socket.timeout: pass
        c.close(); return out
    k = nacl.signing.SigningKey.generate(); marks = {}; ids = []
    for scope in ("public/vm", "team/vm", "private/vm"):
        mark = os.urandom(8).hex(); marks[scope] = mark
        body = f"web {mark}".encode()
        text = (f"field 1\nauthor {k.verify_key.encode().hex()}\nscope {scope}\nkind x.note\n"
                f"time {int(time.time() * 1000)}\nbody {len(body)}\n").encode() + body
        eid = hashlib.sha256(text).hexdigest(); ids.append(eid)
        r = req(7800, f"admit {k.sign(eid.encode()).signature.hex()} {len(text)}\n".encode() + text)
        if not r.startswith(b"ok 64\n" + eid.encode()): sys.exit(f"admit {scope}: {r[:200]!r}")
    for _ in range(60):
        p = req(7800, b"pull -\n")
        if marks["team/vm"].encode() in p: break
        time.sleep(0.5)
    else: sys.exit("the events never reached the seen chain")
    print(json.dumps(marks))
  '';
  # in the server VM: every page a door's pull serves, from the start to "more 0" (a read door's pages
  # may hold fewer records than usual, or none), all printed
  webPull = pkgs.writeText "web-pull.py" ''
    import socket, sys
    port, cur, out = int(sys.argv[1]), b"-", b""
    for _ in range(500):
        c = socket.create_connection(("127.0.0.1", port), timeout=10); c.sendall(b"pull " + cur + b"\n")
        r = b""; c.settimeout(3)
        try:
            while True:
                d = c.recv(65536)
                if not d: break
                r += d
        except socket.timeout: pass
        c.close(); out += r
        if not r.startswith(b"ok "): sys.exit(f"pull on {port}: {r[:200]!r}")
        head = r.split(b"\n", 2)[1].split()
        cur = head[0]
        if head[1] == b"0": break
    sys.stdout.buffer.write(out)
  '';
  # the client's side of server2's web node: TLS to server:443 as server2.test (any certificate: the
  # test compares what is served with acme's), or plain HTTP to :80. Modes:
  #   get PATH [COOKIE]   one GET; prints the whole response
  #   login PASSWORD      POSTs /login with the password and the current TOTP code; prints the response
  #   cert                prints the sha256 of the served certificate (DER)
  #   http PATH           a plain GET to :80; prints the whole response
  #   silent              TLS, then nothing; prints the first line answered and the seconds it took
  #   cap N               holds N connections open, then opens one more; prints the first line it gets
  webClient = pkgs.writeText "web-client.py" ''
    import base64, hashlib, hmac, socket, ssl, struct, sys, time
    HOST = "server2.test"
    def tls():
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        return ctx.wrap_socket(socket.create_connection(("server", 443), timeout=40), server_hostname=HOST)
    def read_all(s):
        out = b""
        try:
            while True:
                d = s.recv(65536)
                if not d: break
                out += d
        except OSError: pass
        return out
    def send(s, raw):
        s.sendall(raw); r = read_all(s); s.close(); return r
    def get(path, cookie=""):
        extra = f"Cookie: {cookie}\r\n" if cookie else ""
        return send(tls(), f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\n{extra}\r\n".encode())
    def totp():
        key = base64.b32decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        m = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest(); o = m[19] & 15
        return "%06d" % ((struct.unpack(">I", m[o:o + 4])[0] & 0x7fffffff) % 1000000)
    mode = sys.argv[1]
    out = sys.stdout.buffer
    if mode == "get":
        out.write(get(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else ""))
    elif mode == "login":
        body = f"password={sys.argv[2].replace(' ', '+')}&code={totp()}"
        out.write(send(tls(), (f"POST /login HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                               f"Content-Length: {len(body)}\r\n\r\n{body}").encode()))
    elif mode == "cert":
        s = tls(); print(hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()); s.close()
    elif mode == "http":
        s = socket.create_connection(("server", 80), timeout=20)
        out.write(send(s, f"GET {sys.argv[2]} HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode()))
    elif mode == "silent":
        t = time.time(); s = tls(); r = read_all(s)
        print(r.split(b"\r\n", 1)[0].decode(errors="replace"), round(time.time() - t))
    elif mode == "cap":
        held = [tls() for _ in range(int(sys.argv[2]))]
        time.sleep(1)
        # the one past the cap is answered at once, before any request, then closed
        s = tls(); print(read_all(s).split(b"\r\n", 1)[0].decode(errors="replace")); s.close()
  '';
  # lux's reach check (0348): a probe in the public viewer's place, with its tcp block exactly
  # (connect to the node's public door only) and its directory (root holds no other), tries each
  # loopback port the host listens on and writes what happened there, for the test to read; every
  # one but 7801 must be refused by its grant
  netProbeWisp = pkgs.writeText "net.wisp" ''
    (define OUT "var/lib/host/viewer-public/probe-net-result")
    (define r (lambda (x) (match x ((ok c) (begin (tcp-close c) "allowed")) ((err e) "denied"))))
    (define try (lambda (a) (fs-append OUT (string-append a " " (r (tcp-connect a)) "\n"))))
    (fs-write OUT "")
    (try "127.0.0.1:7801")
    (try "127.0.0.1:7800")
    (try "127.0.0.1:7802")
    (try "127.0.0.1:8090")
    (try "127.0.0.1:8096")
    (try "127.0.0.1:7900")
    (try "127.0.0.1:22")
    (fs-append OUT "done\n")
  '';
  netProbeManifest = pkgs.writeText "probe-net.toml" ''
    name = "probe-net"
    version = "0.1.0"
    package = "@PACKAGE@"
    initial_state = "start probe/net.wisp"

    [[handler]]
    type = "self"

    [[handler]]
    type = "timer"

    # viewer-public's tcp block, but for its listen (the viewer holds 8095)
    [[handler]]
    type = "tcp"
    allowed_listen = []
    allowed_connect = ["127.0.0.1:7801"]
    max_connections = 64

    [[handler]]
    type = "filesystem"
    path = "/"

    [[handler]]
    type = "process"
    allowed_programs = []
    max_processes = 0

    [[handler]]
    type = "keys"
    keys = []

    [permission_policy.file_system]
    type = "restrict"
    [permission_policy.file_system.config]
    read = true
    write = true
    execute = false
    allowed_paths = ["/var/lib/host/viewer-public"]
    write_paths = ["/var/lib/host/viewer-public"]

    [permission_policy.runtime]
    type = "disallow"
  '';
  netProbePackage = pkgs.runCommand "probe-net-wasm" { nativeBuildInputs = [ pkgs.binaryen ]; } ''
    export HOME=$TMPDIR
    cp ${bundler} $TMPDIR/theater-repl; chmod +x $TMPDIR/theater-repl
    mkdir -p src/probe $out; cp ${netProbeWisp} src/probe/net.wisp
    $TMPDIR/theater-repl bundle --manifest ${netProbeManifest} $TMPDIR/net src probe/net.wisp
    cp $TMPDIR/net.wasm $out/probe-net.wasm
  '';
in
pkgs.testers.runNixOSTest {
  name = "server2";
  nodes.server = { lib, ... }: {
    imports = modules;
    users.users.root.openssh.authorizedKeys.keys = lib.mkForce [ ssh-keys.snakeOilPublicKey ];
    users.users.other = { isNormalUser = true; };
    host.rootAllowlist = lib.mkForce "${testKeys}/allowlist";
    # the deployer's key (0354): one it doesn't hold (RFC 8032's first test key), so its line is
    # written and root refuses it; the deploy itself is tested in colinrozzi/deployer's CI
    host.deployer.key = lib.mkForce "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    # the fence probes, each in a part's place (same root, same restrict text as the entry gives the
    # node and the peer); started by name
    host.services.probe-node = { package = "${probePackage}/probe.wasm"; manifest = probeManifest "probe-node" "field-node/node" "field-node/peer"; };
    host.services.probe-peer = { package = "${probePackage}/probe.wasm"; manifest = probeManifest "probe-peer" "field-node/peer" "field-node/node"; };
    # a readOnly NAME with directories in it (0345): its mount point is walked to, one checked name at a time
    host.services.probe-node.readOnly."ro/sub/probe-ro" = pkgs.writeText "probe-ro" "probe\n";
    # the web node (0348): the front's session key is the test one, and the test secrets are in place
    # before the first start (as root, in no namespace: a test's stand-in for colin's step)
    host.services.front.substitute."@SESSION_KEY@" = lib.mkForce webSessionPub;
    host.services.probe-net = { package = "${netProbePackage}/probe-net.wasm"; manifest = netProbeManifest; };
    systemd.services.vm-web-secrets = {
      wantedBy = [ "host-theater.service" ];
      before = [ "host-tls.service" "host-theater.service" ];
      serviceConfig = { Type = "oneshot"; RemainAfterExit = true; ExecStart = "${webSecrets}"; };
    };
    # python3 with PyNaCl: fieldCheck signs its event in the VM (the driver stays stock)
    environment.systemPackages = [ pkgs.netcat-openbsd (pkgs.python3.withPackages (p: [ p.pynacl ])) rootClient pkgs.openssl ];
    # 2 GiB: with the tree (0350) root starts seven children before field-node, and at 1 GiB
    # field-node's init never returned (two actor.inits "spinning or thrashing", run 49050667013)
    virtualisation.memorySize = 2048;
    # a data point (0350): the boot stalls with the tree on one vCPU (runs 49050667013, 49052150595,
    # 49053445691), not on ivo's one-core runs outside the VM
    virtualisation.cores = 2;
    # field's node keeps a blob only with 1 GiB free (server.wisp MIN-FREE); the default disk is 1 GiB
    virtualisation.diskSize = 3072;
    # the gate's port, open here for the client; server2's own config keeps it closed until colin opens it
    networking.firewall.allowedTCPPorts = [ 7443 ];
    # serving the ACME certificate (0325): the VM can't reach Let's Encrypt, so acme's placeholder
    # (a self-signed certificate it writes before the first issue) stands in for it
    host.acmeDomain = "server2.test";
    host.acmeEmail = "vm@server2.test";
    host.acmeServe = true;
  };
  nodes.client = { ... }: {
    environment.systemPackages = [ pkgs.netcat-openbsd rootClient (pkgs.python3.withPackages (p: [ p.pynacl ])) ];
  };
  testScript = ''
    has_root = ${if hasRoot then "True" else "False"}
    # a service's read-only file (0345), where theater sees it and its root-owned source; and a
    # prefix that runs a command in host-theater's mount namespace (its MainPID, looked up each time)
    GK = "/var/lib/host/field-node/gate/gate-keys"
    GK_RO = "/etc/host/readonly/field-node/gate/gate-keys"
    in_theater = "nsenter -m -t $(systemctl show -p MainPID --value host-theater.service)"
    start_all()
    server.wait_for_unit("multi-user.target")
    server.wait_for_unit("sshd.service")
    if has_root:
        # root's autostarts settle first (each child compiles its wasm; a login racing them stalled
        # the driver), so later subtests run on a steady server
        # root listens only after all its autostarts, so wait for that line
        # (on a timeout, the machine's memory and the process's threads first, to tell a stall from a
        # shortage)
        try:
            server.wait_until_succeeds("journalctl -u host-theater --no-pager | grep -q 'root: listening on'", timeout=180)
        except Exception:
            print(server.execute("free -m; cat /proc/pressure/memory /proc/pressure/cpu; p=$(systemctl show -p MainPID --value host-theater); grep -E 'VmRSS|VmHWM|Threads' /proc/$p/status; top -b -H -n1 -p $p | head -30")[1])
            raise
    client.wait_for_unit("multi-user.target")

    with subtest("ssh: keys only, root by key"):
        cfg = server.succeed("sshd -T")
        got = {l.split(" ", 1)[0].lower(): l.split(" ", 1)[-1].strip().lower() for l in cfg.splitlines() if " " in l}
        for k, ok in (("passwordauthentication", ("no",)), ("kbdinteractiveauthentication", ("no",)),
                      ("permitrootlogin", ("without-password", "prohibit-password"))):
            assert got.get(k) in ok, f"{k} is {got.get(k)!r}"
        client.succeed("mkdir -p -m 700 /root/.ssh")
        client.succeed("cat ${ssh-keys.snakeOilPrivateKey} > /root/.ssh/id_ecdsa && chmod 600 /root/.ssh/id_ecdsa")
        client.succeed("ssh -o StrictHostKeyChecking=no -o BatchMode=yes root@server true")
        out = client.fail("ssh -o StrictHostKeyChecking=no -o BatchMode=yes -o PubkeyAuthentication=no admin@server true 2>&1")
        assert "Permission denied (publickey)" in out, out

    with subtest("firewall: 22 open, a listening port closed from outside"):
        client.succeed("nc -z -w 5 server 22")
        server.succeed("systemd-run --unit=probe-8080 python3 -m http.server 8080 --bind 0.0.0.0")
        server.wait_for_open_port(8080)
        client.fail("nc -z -w 5 server 8080")

    with subtest("keeper: its own service and user, an empty list made once, 7950 open (t-16db30)"):
        server.wait_for_unit("keeper.service")
        LIST = "/var/lib/keeper/.config/keeper/keep.toml"
        ls = "su - keeper -c 'keeper ls --json'"
        server.wait_until_succeeds(ls, timeout=60)
        assert server.succeed(ls).strip() == "[]", server.succeed(ls)
        assert server.succeed("su - keeper -c 'keeper version'").strip() == "v0.1.1"
        pid = server.succeed("systemctl show -p MainPID --value keeper.service").strip()
        assert server.succeed(f"stat -c %U /proc/{pid}").strip() == "keeper"
        assert server.succeed("stat -c '%U %a' /var/lib/keeper").strip() == "keeper 700"
        assert server.succeed(f"stat -c '%U %s' {LIST}").strip() == "keeper 0"
        # a list that's there is the machine's: a restart keeps it
        server.succeed(f"echo '# mine' > {LIST}", "systemctl restart keeper.service")
        server.wait_until_succeeds(ls, timeout=60)
        assert server.succeed(f"cat {LIST}").strip() == "# mine"
        # nothing listens on 7950 until packs is on the list: a stand-in, reached from the client
        server.succeed("systemd-run --unit=probe-7950 --uid=keeper python3 -m http.server 7950 --bind 0.0.0.0")
        server.wait_for_open_port(7950)
        client.succeed("nc -z -w 5 server 7950")
        server.succeed("systemctl stop probe-7950.service")

    with subtest("the journal is capped"):
        conf = server.succeed("systemd-analyze cat-config systemd/journald.conf")
        assert "SystemMaxUse=1G" in conf, conf

    with subtest("the control port: root, admin and host only"):
        if has_root:
            server.wait_for_unit("host-theater.service")
        else:
            server.succeed("systemd-run --uid=host --unit=stand-in python3 -m http.server 7900 --bind 127.0.0.1")
        server.wait_for_open_port(7900)
        server.succeed("nc -z -w 3 127.0.0.1 7900")
        server.succeed("runuser -u admin -- nc -z -w 3 127.0.0.1 7900")
        server.succeed("runuser -u host -- nc -z -w 3 127.0.0.1 7900")
        out = server.fail("runuser -u other -- nc -z -w 3 127.0.0.1 7900 2>&1")
        assert "runuser:" not in out, out
        out = server.fail("runuser -u nobody -- nc -z -w 3 127.0.0.1 7900 2>&1")
        assert "runuser:" not in out, out   # refused by the fence, not by runuser

    if has_root:
        with subtest("the root actor: hardened, and answers status"):
            props = server.succeed("systemctl show host-theater -p User -p NoNewPrivileges -p ProtectSystem -p ProtectHome -p PrivateTmp")
            for want in ("User=host", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes"):
                assert want in props, props
            # its one capability: binding the front's 443 and 80 (0348)
            caps = server.succeed("systemctl show host-theater -p CapabilityBoundingSet -p AmbientCapabilities")
            assert caps.split() == ["CapabilityBoundingSet=cap_net_bind_service", "AmbientCapabilities=cap_net_bind_service"], caps
            for cap in ("CapEff", "CapBnd", "CapAmb"):
                v = server.succeed(f"grep {cap} /proc/$(systemctl show -p MainPID --value host-theater)/status").split()[1]
                assert int(v, 16) == 1 << 10, f"theater's {cap} is {v}"
            # the running process's soft limit, not just the unit's (0340: 1024 ran out)
            nofile = server.succeed("grep 'open files' /proc/$(systemctl show -p MainPID --value host-theater)/limits").split()
            assert nofile[3:5] == ["65536", "65536"], nofile
            # the TLS key root serves is acme's (0346), bound read-only in theater's namespace
            key = server.succeed(f"{in_theater} stat -c '%U %G %a' /var/lib/host/tls/key.pem").strip()
            assert key == "acme host 640", f"the TLS key is {key}"

        with subtest("the key handler's directory: real, 700, the host user's, in no actor's path (lux)"):
            assert "--key-dir /var/lib/host/keys" in server.succeed("systemctl show host-theater -p ExecStart"), "no --key-dir"
            kd = server.succeed("stat -c '%F %a %U' /var/lib/host/keys").strip()
            assert kd == "directory 700 host", f"the key dir is {kd}"
            server.fail("test -L /var/lib/host/keys")
            # what each actor's filesystem reaches, root's and each service's: its handler's path, or,
            # under a restricting policy, its allowed paths. theater reads an allowed path relative to the
            # handler's path even with a leading "/" (private's "/private" under /var/lib/theater-repl/fs),
            # and policy is checked by path text too (field #74), so each entry is checked both ways:
            # joined to the base, and on its own (lux)
            import tomllib
            # the key dir, and the acme certificates' (0308, lux): no actor's filesystem reaches either
            KDS = ["/var/lib/host/keys", "/var/lib/acme"]
            def covers(full):
                full = full.rstrip("/") or "/"
                return any(full == "/" or full == KD or KD.startswith(full + "/") or full.startswith(KD + "/") for KD in KDS)
            def bad_paths(m):
                pol = m.get("permission_policy", {}).get("file_system", {})
                if pol.get("type") == "disallow": return []
                out = []
                # no block inherits the spawner's, root's path "/" (0351)
                for h in [h for h in m.get("handler", []) if h.get("type") == "filesystem"] or [{"path": "/"}]:
                    base = h.get("path", "/")
                    if pol.get("type") == "restrict":
                        for q in pol.get("config", {}).get("allowed_paths", []):
                            if covers(base.rstrip("/") + "/" + q.lstrip("/")) or covers(q): out.append(q)
                    elif covers(base):
                        out.append(base)
                return out
            # the check itself must catch a child rooted in /var/lib/host that allows "/keys"
            assert bad_paths({"handler": [{"type": "filesystem", "path": "/var/lib/host"}],
                              "permission_policy": {"file_system": {"type": "restrict", "config": {"allowed_paths": ["/keys"]}}}}) == ["/keys"], "the check misses /keys under /var/lib/host"
            assert bad_paths({"handler": [{"type": "filesystem", "path": "/var/lib/host"}]}) == ["/var/lib/host"], "the check misses an unrestricted /var/lib/host"
            files = server.succeed("ls /etc/host/root/manifest.toml /etc/host/manifests/*.toml 2>/dev/null || true").split()
            for f in files:
                bad = bad_paths(tomllib.loads(server.succeed(f"cat {f}")))
                assert not bad, f"{f}: its filesystem reaches the key dir or /var/lib/acme through {bad}"

        with subtest("the way in: TLS and a key, from the network (0298)"):
            pin = server.succeed(f"{in_theater} root fingerprint /var/lib/host/tls/cert.pem").strip()
            ask = f"root --host server --connect server:7900 --pin {pin}"
            out = client.succeed(f"{ask} --key ${testKeys}/vmread.key --as vmread status")
            # all of it, disk too: df runs under the hardened unit
            assert out.startswith("ok uptime_s=") and "disk_total_kb=" in out, out
            out = client.fail(f"{ask} --key ${testKeys}/vmread.key --as vmread start x")
            assert out.strip() == "err not allowed", out
            out = client.fail(f"{ask} --key ${testKeys}/vmop.key --as vmop list")
            assert out.strip() == "err not allowed", out
            out = client.fail(f"{ask} --key ${testKeys}/vmop.key --as vmop start nothere")
            assert out.startswith("err no manifest for nothere"), out
            out = client.fail(f"{ask} --key ${testKeys}/stranger.key --as stranger status")
            assert out.strip() == "err denied", out
            out = client.fail(f"root --host server --connect server:7900 --pin {'0' * 64} --key ${testKeys}/vmread.key --as vmread status 2>&1")
            assert "doesn't match the pin" in out, out
            out = client.succeed("printf 'status\n' | nc -q 2 -w 5 server 7900 | tr -d '\\0' || true")
            assert "ok" not in out and "root" not in out, f"plain TCP got {out!r}"
            journal = server.succeed("journalctl -u host-theater --no-pager")
            assert "authenticated as vmread" in journal and "vmread: start x -> err not allowed" in journal, journal[-2000:]

        with subtest("the lo fence holds through the server's own addresses too"):
            # local traffic to the machine's own address leaves by lo as well, so the fence covers it
            for fam in ("-4", "-6"):
                own = server.succeed(f"ip {fam} -o addr show dev eth1 scope global | awk '{{print $4}}' | cut -d/ -f1 | head -1").strip()
                server.succeed(f"nc -z -w 3 {own} 7900")
                out = server.fail(f"runuser -u other -- nc -z -w 3 {own} 7900 2>&1")
                assert "runuser:" not in out, out

    if has_root:
        with subtest("the field node: root starts its entry, which starts its three parts (0307, 0343)"):
            # root autostarts the entry from /etc/host/manifests; the entry starts the node, and the
            # peer and the gate once the node serves
            server.succeed("journalctl -u host-theater --no-pager | grep -q 'root: autostart field-node -> ok'")
            for part in ("node", "peer", "gate"):
                server.wait_until_succeeds(f"journalctl -u host-theater --no-pager | grep -q 'field-node: started the {part} '", timeout=60)
            # the node serves its door on loopback only
            server.wait_for_open_port(7800)
            out = server.succeed("printf 'head\n' | nc -q 2 -w 5 127.0.0.1 7800")
            assert out.startswith("ok "), out
            client.fail("nc -z -w 3 server 7800")
            # a signed event is admitted, and a pull from the start returns it
            status, out = server.execute("python3 ${fieldCheck} 2>&1")
            if out.strip() != "ok":
                print(server.execute("ls -laR /var/lib/host/keys /var/lib/host/field-node | head -80; journalctl -u host-theater --no-pager | grep -v 'root: \\(connection\\|vm\\)' | tail -40")[1])
            assert out.strip() == "ok", out
            # its own key, made through the key handler when it first signs (the admit's seen event), in
            # the key dir: only files of the host user's, readable by it alone
            keys = server.succeed("find /var/lib/host/keys -mindepth 1 -printf '%y %u %m %p\n'")
            files = [l for l in keys.strip().splitlines() if l.startswith("f ")]
            assert files and all(l.startswith("f host 600 ") for l in files), f"key dir: {keys!r}"
            # the store is in the node's own directory
            server.succeed("test -d /var/lib/host/field-node/node/events")
            # lux: with the root at "/", the restrict is the only fence; a probe in each service's
            # place may write its own directory and touch nothing else
            pin = server.succeed(f"{in_theater} root fingerprint /var/lib/host/tls/cert.pem").strip()
            ask = f"root --host server --connect server:7900 --pin {pin} --key ${testKeys}/vmop.key --as vmop"
            for own, other in (("field-node/node", "field-node/peer"), ("field-node/peer", "field-node/node")):
                out = client.succeed(f"{ask} start probe-{own.split('/')[1]}")
                assert out.startswith("ok "), out
                status, res = server.execute(f"timeout 30 sh -c 'until grep -qx done /var/lib/host/{own}/probe-result 2>/dev/null; do sleep 1; done'; cat /var/lib/host/{own}/probe-result")
                assert res.strip().endswith("done"), f"probe in {own}'s place stopped: {res!r}"
                got = dict(l.split(" ", 1) for l in res.strip().splitlines()[:-1])
                want = {"own-write": "allowed", "other-list": "denied", "other-write": "denied", "keys-list": "denied",
                        "keys-read": "denied", "etc-read": "denied", "etc-write": "denied", "root-list": "denied"}
                assert got == want, f"probe in {own}'s place: {got}"
                server.fail(f"test -e /var/lib/host/{other}/probe")
                server.fail("test -e /etc/probe")
            # a blob that isn't UTF-8 is kept and the node stays up (0334)
            status, out = server.execute("python3 ${blobCheck} 2>&1")
            assert out.strip() == "ok", out
            # the peer runs (server3's gate is out of the VM's reach, so it only tries), with its key
            server.wait_until_succeeds("journalctl -u host-theater --no-pager | grep -q 'field-peer: key server2-peer public '", timeout=30)

    if has_root:
        with subtest("the gate (0308): listed keys in, others out, and neither a silent client nor a slow reader holds it"):
            server.wait_until_succeeds("journalctl -u host-theater --no-pager | grep -q 'field-node: started the gate '", timeout=120)
            server.wait_for_open_port(7443)
            # gate-keys as theater sees it (0345): /etc/host/readonly's copy, root's, 0644, the reviewed
            # file, bound read-only over its place; the gate reads it and can't write it
            assert server.succeed(f"{in_theater} stat -c '%U %a' {GK}").strip() == "root 644"
            server.succeed(f"{in_theater} cmp {GK} {GK_RO}")
            # a test peer's key, in place of the reviewed list (root may, in /etc; the same inode is
            # bound, and the gate reads it on every hello)
            seed = "11" * 32
            pub = server.succeed(f"python3 -c 'import nacl.signing; print(nacl.signing.SigningKey(bytes.fromhex(\"{seed}\")).verify_key.encode().hex())'").strip()
            server.succeed(f"echo 'vmpeer {pub}' > {GK_RO}")
            gc = "python3 ${gateClient} server 7443"
            out = client.succeed(f"{gc} vmpeer {seed} auth")
            assert out.strip().startswith("ok 64"), f"a listed key didn't get through to the node: {out!r}"
            client.fail(f"{gc} stranger {seed} auth")
            client.fail(f"{gc} vmpeer {'22' * 32} auth")
            # a client that never speaks after TLS mustn't hold the gate for others
            client.execute(f"{gc} vmpeer {seed} silent >/dev/null 2>&1 &")
            out = client.succeed(f"timeout 15 {gc} vmpeer {seed} auth")
            assert out.strip().startswith("ok 64"), f"a silent client held the gate: {out!r}"
            # nor one that floods pulls it never reads (#102's 5 s write bound)
            client.execute(f"{gc} vmpeer {seed} flood >/dev/null 2>&1 &")
            server.sleep(2)
            out = client.succeed(f"timeout 20 {gc} vmpeer {seed} auth")
            assert out.strip().startswith("ok 64"), f"a slow reader held the gate: {out!r}"
            # the gate wrote only under its state dir
            server.succeed("test -d /var/lib/host/field-node/gate/gate")
            assert server.succeed("find /var/lib/host/field-node/gate -mindepth 1 -maxdepth 1 -newer /var/lib/host/field-node/gate/gate-keys -not -name gate").strip() == "", "the gate wrote outside gate/"

    if has_root:
        with subtest("the web node: root starts the front, its redirect, the login and the two viewers (0348)"):
            for name in ("login", "front", "front-redirect", "viewer-public", "viewer-private", "tree-private"):
                server.wait_until_succeeds(f"journalctl -u host-theater --no-pager | grep -q 'root: autostart {name} -> ok'", timeout=60)
            for port in (443, 80, 8090, 8095, 8096, 8097, 7801, 7802):
                server.wait_for_open_port(port)
            # 443 and 80 from the network; the services and the node's doors on loopback only
            client.succeed("nc -z -w 5 server 443")
            client.succeed("nc -z -w 5 server 80")
            for port in (8090, 8095, 8096, 8097, 7801, 7802):
                client.fail(f"nc -z -w 3 server {port}")
            # the login made nothing new: it kept the session key it was given, and wrote its public
            # half where the front's manifest takes it from
            assert server.succeed("cat /var/lib/host/login/session.pub").strip() == "${webSessionPub}", "session.pub isn't the key's public half"
            assert "arg session-key ${webSessionPub}" in server.succeed("cat /etc/host/manifests/front.toml")
            # the public doors' prefix list: the reviewed file, read-only to the node
            PS = "/var/lib/host/field-node/node/public-scopes"
            assert server.succeed(f"{in_theater} stat -c '%U %a' {PS}").strip() == "root 644"
            server.fail(f"{in_theater} setpriv --reuid=900 --regid=900 --clear-groups sh -c 'echo x >> {PS}'")

        with subtest("every child runs root's handler types but the three it denies, and its manifest states each (0351, 0366, lux)"):
            import tomllib, json
            # The running set and the effective permissions, as theater records them: root's `grants
            # NAME` (root 0.6.1), theater's get-actor-grants (#295), over root's way in with the read key
            pin = server.succeed(f"{in_theater} root fingerprint /var/lib/host/tls/cert.pem").strip()
            ask = f"root --host server --connect server:7900 --pin {pin} --key ${testKeys}/vmread.key --as vmread"
            CHILDREN = ("field-node", "login", "front", "front-redirect", "viewer-public", "viewer-private", "tree-private", "deployer")
            grants = {}
            for n in CHILDREN:
                out = client.succeed(f"{ask} grants {n}").strip()
                assert out.startswith("ok "), f"grants {n}: {out}"
                grants[n] = json.loads(out[3:])
            # the node's 17 types; root and every child hold each, narrowed, but podman, loop and
            # terminal, which their deny blocks (theater #294) take out: they have no policy and nothing
            # to narrow. Root's own grants aren't readable (its runtime grant covers only its children)
            POLICY = {"filesystem": "file_system", "http-client": "http_client", "process": "process", "random": "random",
                      "message-server": "message_server", "runtime": "runtime", "store": "store", "timer": "timing"}
            DENIED = {"podman", "loop", "terminal"}
            ROOT = set(POLICY) | DENIED | {"self", "tcp", "udp", "rpc", "keys", "lifecycle"}
            assert len(ROOT) == 17
            # root itself denies the three (root 0.6.1's manifest, lux), so a child whose manifest leaves
            # them out runs without them too: tree-private's manifest with its deny blocks taken out, run
            # in its place for a moment (same package and port; the probes end too soon to ask)
            rm = tomllib.loads(server.succeed("cat /etc/host/root/manifest.toml"))
            assert {h["type"] for h in rm["handler"] if h.get("deny")} == DENIED, rm["handler"]
            tree = server.succeed("cat /etc/host/manifests/tree-private.toml")
            nodeny = tree.replace('name = "tree-private"', 'name = "tree-nodeny"')
            for t in DENIED:
                assert f'[[handler]]\ntype = "{t}"\ndeny = true\n' in nodeny, t
                nodeny = nodeny.replace(f'[[handler]]\ntype = "{t}"\ndeny = true\n', "")
            assert not [h for h in tomllib.loads(nodeny)["handler"] if h.get("deny")], nodeny
            server.succeed(f"cat > /etc/host/manifests/tree-nodeny.toml <<'EOF'\n{nodeny}EOF")
            op = f"root --host server --connect server:7900 --pin {pin} --key ${testKeys}/vmop.key --as vmop"
            client.succeed(f"{op} stop tree-private")
            assert client.succeed(f"{op} start tree-nodeny").startswith("ok ")
            out = client.succeed(f"{ask} grants tree-nodeny").strip()
            assert out.startswith("ok "), f"grants tree-nodeny: {out}"
            nd = set(json.loads(out[3:])["handlers"])
            assert nd == ROOT - DENIED, f"tree-nodeny runs {sorted(nd)}: root's deny didn't hold"
            client.succeed(f"{op} stop tree-nodeny")
            server.succeed("rm /etc/host/manifests/tree-nodeny.toml")
            assert client.succeed(f"{op} start tree-private").startswith("ok ")
            for n in CHILDREN:
                assert set(grants[n]["handlers"]) == ROOT - DENIED, f"{n} runs {sorted(grants[n]['handlers'])}"
            TEN = ("file_system", "store", "http_client", "http_framework", "environment", "random", "process", "message_server", "runtime", "timing")
            # what each child uses (its package's template); every other policy is disallowed, but timing,
            # the timer it runs on. A "block" one is narrowed by its [[handler]] block, its policy inherited
            USES = {"front": {}, "front-redirect": {}, "tree-private": {},
                    "viewer-public": {"file_system": "restrict"}, "viewer-private": {"file_system": "restrict"},
                    "login": {"file_system": "restrict", "random": "block"},
                    "field-node": {"file_system": "restrict", "runtime": "restrict", "process": "block", "random": "block", "message_server": "block"},
                    "deployer": {"file_system": "restrict", "http_client": "block"}}
            for n in CHILDREN:
                m = tomllib.loads(server.succeed(f"cat /etc/host/manifests/{n}.toml"))
                blocks = {h["type"]: h for h in m["handler"] if not h.get("deny")}
                denies = {h["type"] for h in m["handler"] if h.get("deny")}
                assert denies == DENIED, f"{n} denies {sorted(denies)}"
                pp = m.get("permission_policy", {})
                # each type is stated: a [[handler]] block, its permission policy, or a deny
                unstated = {t for t in ROOT if t not in blocks and POLICY.get(t) not in pp and t not in denies}
                assert not unstated, f"{n} leaves {sorted(unstated)} to root's grant"
                # theater's record: exactly the disallowed policies are not granted (null). store's and
                # message_server's grants have no fields and theater 275b84f writes a granted one as null
                # too, so for those two only "not granted" is checked (a theater issue, host #47)
                perms = grants[n]["permissions"]
                assert set(perms) == set(TEN), f"{n}'s permissions name {sorted(perms)}"
                for cap in TEN:
                    disallowed = cap != "timing" and USES[n].get(cap, "disallow") == "disallow"
                    if cap in ("store", "message_server") and not disallowed: continue
                    assert (perms[cap] is None) == disallowed, f"{n}: {cap} granted {perms[cap]!r}"
                for cap in TEN:
                    if cap == "timing": continue
                    use = USES[n].get(cap, "disallow")
                    if use == "block":
                        assert cap not in pp and [t for t, c in POLICY.items() if c == cap][0] in blocks, f"{n}: {cap}"
                    else:
                        assert pp.get(cap, {}).get("type") == use, f"{n}: {cap} is {pp.get(cap)}, not {use}"
                assert blocks["udp"]["max_sockets"] == 0 and blocks["udp"]["allowed_bind_ports"] == [] and blocks["udp"]["allowed_peers"] == [], f"{n}: {blocks['udp']}"
                assert blocks["rpc"]["callers"] == [], f"{n}: rpc {blocks['rpc']}"
            # since 0353 a disallowed store, random or message_server refuses: no child calls one it isn't
            # granted (lux, b97967ae); what a child logs of a refusal lands in host-theater's journal
            journal = server.succeed("journalctl -u host-theater --no-pager -o cat")
            assert "capability not granted" not in journal, [l for l in journal.splitlines() if "capability not granted" in l][:20]

        with subtest("the deployer: its grants, its key, its line on root's allowlist, root's way in (0354)"):
            import tomllib
            m = tomllib.loads(server.succeed("cat /etc/host/manifests/deployer.toml"))
            blocks = {h["type"]: h for h in m["handler"]}
            assert blocks["tcp"]["allowed_listen"] == [] and blocks["tcp"]["allowed_connect"] == ["127.0.0.1:7900"], blocks["tcp"]
            assert blocks["tcp"]["client_tls"] == {"enabled": True, "skip_verify": False, "auto_handshake": False}, blocks["tcp"]
            assert blocks["http-client"]["allowed_hosts"] == ["github.com", "release-assets.githubusercontent.com"], blocks["http-client"]
            assert blocks["keys"]["keys"] == ["deployer-root"] and blocks["message-server"]["senders"] == []
            fs = m["permission_policy"]["file_system"]["config"]
            assert fs["allowed_paths"] == fs["write_paths"] == ["/var/lib/host/deployer"], fs
            # it follows exactly the services with host.services.NAME.follow, and never itself
            follows = sorted(l for l in m["initial_state"].splitlines() if l.startswith("follow "))
            assert follows == ["follow tree-private colinrozzi/tree-view tree-view.wasm main-builds",
                               "follow viewer-private colinrozzi/field-view field-viewer.wasm main-builds-2"], follows
            # root's allowlist: its key, read, and a deploy: right for each of those, nothing more
            line = [l for l in server.succeed("cat /etc/host/root/allowlist").splitlines() if l.startswith("deployer ")]
            assert line == ["deployer d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a read deploy:tree-private deploy:viewer-private"], line
            # its key made on its first start, the public half written for a host PR
            server.wait_until_succeeds("grep -qE '^[0-9a-f]{64}$' /var/lib/host/deployer/root-key.pub", timeout=60)
            server.succeed("test -d /var/lib/host/deployer/packages")
            # it reaches root's way in through the lo fence (as the host user); the VM's placeholder
            # certificate isn't a public CA's, so its TLS check stops it there, as it should
            server.wait_until_succeeds("journalctl -u host-theater --no-pager -o cat | grep -q 'deployer: root not reachable yet: tls'", timeout=90)
            # and it retries once a minute, under root's 5 failed auths a minute from one address
            ts = [float(l.split()[0]) for l in server.succeed("journalctl -u host-theater --no-pager -o short-unix | grep 'deployer: root not reachable yet'").splitlines()]
            assert all(b - a > 50 for a, b in zip(ts, ts[1:])), f"the deployer tried root at {ts}"

        with subtest("the node's read-only doors serve only theirs and admit nothing (0348, lux)"):
            import json
            marks = json.loads(server.succeed("python3 ${webEvents}").strip())
            pub, team, priv = marks["public/vm"], marks["team/vm"], marks["private/vm"]
            def pull_all(port):
                return server.succeed(f"python3 ${webPull} {port}")
            p7801, p7802 = pull_all(7801), pull_all(7802)
            assert pub in p7801 and team not in p7801 and priv not in p7801, "the public door serves more than the public scopes"
            assert pub in p7802 and team in p7802 and priv not in p7802, "the reader door isn't every scope but private/"
            for port in (7801, 7802):
                out = server.succeed(f"printf 'admit 00 1\\nx' | nc -q 2 -w 5 127.0.0.1 {port} || true")
                assert out.startswith("err") and "read only" in out, f"{port} took an admit: {out!r}"
                out = server.succeed(f"printf 'put-blob {'0' * 64} 1\\nx' | nc -q 2 -w 5 127.0.0.1 {port} || true")
                assert out.startswith("err"), f"{port} took a blob: {out!r}"

        with subtest("the public page, over https with acme's certificate, carries only the public scopes (0348)"):
            web = "python3 ${webClient}"
            want = server.succeed("openssl x509 -in /var/lib/acme/server2.test/cert.pem -outform DER | sha256sum").split()[0]
            assert client.succeed(f"{web} cert").strip() == want, "the front doesn't serve acme's certificate"
            r = client.succeed(f"{web} get /")
            assert r.startswith("HTTP/1.1 200") and "text/html" in r and "Content-Security-Policy" in r, r[:400]
            client.wait_until_succeeds(f"{web} get /live/snapshot | grep -q {pub}", timeout=60)
            r = client.succeed(f"{web} get /live/snapshot")
            assert team not in r and priv not in r, "the public snapshot carries a non-public event"

        with subtest("a private route: refused without colin's login, served after it (0348)"):
            r = client.succeed(f"{web} get /personal")
            assert r.startswith("HTTP/1.1 303") and "Location: /login\r\n" in r, r[:300]
            r = client.succeed(f"{web} get /personal/live/snapshot")
            assert r.startswith("HTTP/1.1 303") and team not in r, r[:300]
            # a forged session (another key's signature) is refused the same way
            forged = "__Host-front=v1.000000000001.999999999999." + "0" * 32 + "." + "1" * 128
            assert client.succeed(f"{web} get /personal/live/snapshot '{forged}'").startswith("HTTP/1.1 303")
            assert client.succeed(f"{web} login 'wrong password'").startswith("HTTP/1.1 401")
            r = client.succeed(f"{web} login 'vm password'")
            # a login lands on /personal, since / is the public viewer (front v0.1.1's after-login, 0349)
            assert r.startswith("HTTP/1.1 303") and "Location: /personal\r\n" in r, r[:300]
            cookie = [l.split(":", 1)[1].strip().split(";")[0] for l in r.split("\r\n") if l.lower().startswith("set-cookie:") and "__Host-front=" in l][0]
            client.wait_until_succeeds(f"{web} get /personal/live/snapshot '{cookie}' | grep -q {team}", timeout=60)
            r = client.succeed(f"{web} get /personal/live/snapshot '{cookie}'")
            assert r.startswith("HTTP/1.1 200") and pub in r and priv not in r, r[:300]
            assert client.succeed(f"{web} get /personal '{cookie}'").startswith("HTTP/1.1 200")

        with subtest("the tree at /personal/tree: refused without the login, served after it, with its trust root (0350)"):
            r = client.succeed(f"{web} get /personal/tree/")
            assert r.startswith("HTTP/1.1 303") and "Location: /login\r\n" in r, r[:300]
            r = client.succeed(f"{web} get /personal/tree/trust")
            assert r.startswith("HTTP/1.1 303") and "registrar" not in r, r[:300]
            r = client.succeed(f"{web} get /personal/tree/ '{cookie}'")
            assert r.startswith("HTTP/1.1 200") and "text/html" in r and "a/tree.js" in r and "Content-Security-Policy" in r, r[:400]
            r = client.succeed(f"{web} get /personal/tree/a/tree.js '{cookie}'")
            assert r.startswith("HTTP/1.1 200") and "text/javascript" in r, r[:300]
            # the trust text is exactly the manifest's args, a line each
            import tomllib
            ist = tomllib.loads(server.succeed("cat /etc/host/manifests/tree-private.toml"))["initial_state"]
            args = dict(a.split(" ", 2)[1:] for a in ist.splitlines() if a.startswith("arg "))
            want = "".join(args[f"trust-{i}"] + "\n" for i in range(1, int(args["trust"]) + 1))
            assert want.count("registrar ") == 2 and want.count("pinned ") == 10, want
            r = client.succeed(f"{web} get /personal/tree/trust '{cookie}'")
            assert r.startswith("HTTP/1.1 200") and r.split("\r\n\r\n", 1)[1] == want, r[:600]
            # the stream it reads is still the viewer's, on the same origin
            assert client.succeed(f"{web} get /personal/live/snapshot '{cookie}'").startswith("HTTP/1.1 200")
            # the page catches up by pull (field-view v0.1.2+, STREAM.md 2.6): behind the login, never renderable
            assert client.succeed(f"{web} get '/personal/live/pull?after=-&pages=1'").startswith("HTTP/1.1 303")
            r = client.succeed(f"{web} get '/personal/live/pull?after=-&pages=16' '{cookie}'")
            assert r.startswith("HTTP/1.1 200") and "application/octet-stream" in r and "nosniff" in r and "\r\n\r\nok " in r, r[:400]

        with subtest(":80 redirects to https, and only ACME challenges reach lego's port (0348)"):
            r = client.succeed(f"{web} http '/x?y=1'")
            assert r.startswith("HTTP/1.1 308") and "Location: https://server2.test/x?y=1\r\n" in r, r[:300]
            # lego's stand-in on its loopback port (host.acmeListenHTTP), with the VM's failing order stopped
            server.succeed("systemctl stop acme-order-renew-server2.test.timer acme-order-renew-server2.test.service || true")
            server.succeed("mkdir -p /run/acme-stub/.well-known/acme-challenge && echo vm-token-answer > /run/acme-stub/.well-known/acme-challenge/vmtoken")
            server.succeed("systemd-run --unit=acme-stub python3 -m http.server 8402 --bind 127.0.0.1 --directory /run/acme-stub")
            server.wait_for_open_port(8402)
            r = client.succeed(f"{web} http /.well-known/acme-challenge/vmtoken")
            # (relayed as lego's stand-in answers it: python's http.server says HTTP/1.0)
            assert r.split(" ", 2)[1] == "200" and "vm-token-answer" in r, r[:300]
            r = client.succeed(f"{web} http /.well-known/acme-challenge/../acme-challenge/vmtoken")
            assert "vm-token-answer" not in r, r[:300]
            server.succeed("systemctl stop acme-stub")

        with subtest("each viewer reaches only its door; a probe with the public viewer's grant reaches nothing else (0348, lux)"):
            import tomllib
            ms = {n: tomllib.loads(server.succeed(f"cat /etc/host/manifests/{n}.toml")) for n in ("viewer-public", "viewer-private", "tree-private", "front", "front-redirect", "login")}
            def block(m, t): return [h for h in m["handler"] if h["type"] == t][0]
            for n, listen, door in (("viewer-public", "127.0.0.1:8095", "127.0.0.1:7801"), ("viewer-private", "127.0.0.1:8096", "127.0.0.1:7802")):
                tcp = block(ms[n], "tcp")
                assert tcp["allowed_listen"] == [listen] and tcp["allowed_connect"] == [door], f"{n}: {tcp}"
                assert block(ms[n], "keys")["keys"] == [], n
            # the tree (0350): its own listen address, no connect, no key; the rest of every child's
            # grant (no filesystem, nothing to run, udp, rpc, the policies) is checked with its running
            # handlers (0351's subtest)
            tcp = block(ms["tree-private"], "tcp")
            assert tcp["allowed_listen"] == ["127.0.0.1:8097"] and tcp["allowed_connect"] == [], f"tree-private: {tcp}"
            assert block(ms["tree-private"], "keys")["keys"] == []
            # none of them takes a message from any actor (lux)
            for n in ms:
                assert block(ms[n], "message-server")["senders"] == [], f"{n}: {block(ms[n], 'message-server')}"
            # the front and the redirect cap connections from all sources, not only per source
            for n in ("front", "front-redirect"):
                assert "arg max-clients 256" in ms[n]["initial_state"], n
            # no viewer, nor the front, names the node's own door, which admits
            for n in ms:
                assert "7800" not in server.succeed(f"grep -v '^#' /etc/host/manifests/{n}.toml"), f"{n} names 7800"
            # the front connects only to its routes' loopback ports, the redirect only to lego's
            assert block(ms["front"], "tcp")["allowed_connect"] == ["127.0.0.1:8095", "127.0.0.1:8090", "127.0.0.1:8096", "127.0.0.1:8097"]
            assert block(ms["front-redirect"], "tcp")["allowed_connect"] == ["127.0.0.1:8402"]
            pin = server.succeed(f"{in_theater} root fingerprint /var/lib/host/tls/cert.pem").strip()
            ask = f"root --host server --connect server:7900 --pin {pin} --key ${testKeys}/vmop.key --as vmop"
            out = client.succeed(f"{ask} start probe-net")
            assert out.startswith("ok "), out
            status, res = server.execute("timeout 30 sh -c 'until grep -qx done /var/lib/host/viewer-public/probe-net-result 2>/dev/null; do sleep 1; done'; cat /var/lib/host/viewer-public/probe-net-result")
            assert res.strip().endswith("done"), f"the net probe stopped: {res!r}"
            got = dict(l.split(" ", 1) for l in res.strip().splitlines()[:-1])
            want = {"127.0.0.1:7801": "allowed", "127.0.0.1:7800": "denied", "127.0.0.1:7802": "denied", "127.0.0.1:8090": "denied",
                    "127.0.0.1:8096": "denied", "127.0.0.1:7900": "denied", "127.0.0.1:22": "denied"}
            assert got == want, f"the net probe: {got}"

        with subtest("the front's public listener: a silent client waits out its deadline alone, 16 from one source at most (0348, lux)"):
            # a client that never sends its request: others are answered meanwhile, and it gets 408 at
            # the head's 10 s deadline; one that never even finishes the TLS handshake doesn't hold it either
            client.execute(f"{web} silent > /tmp/silent.out 2>&1 &")
            client.execute("(sleep 60 | nc server 443 >/dev/null 2>&1) &")
            client.sleep(1)
            assert client.succeed(f"timeout 10 {web} get /").startswith("HTTP/1.1 200"), "a silent client held the front"
            client.wait_until_succeeds("test -s /tmp/silent.out", timeout=30)
            line, secs = client.succeed("cat /tmp/silent.out").rsplit(" ", 1)
            assert line.startswith("HTTP/1.1 408") and 8 <= int(secs) <= 15, f"the silent client got {line!r} after {secs} s"
            # the 17th connection from one source gets 503 (the silent nc above has gone by now)
            client.succeed("pkill -f '[n]c server 443' || true")
            client.sleep(2)
            out = client.succeed(f"{web} cap 16").strip()
            assert out.startswith("HTTP/1.1 503"), f"a 17th connection got {out!r}"
            client.sleep(2)
            assert client.succeed(f"timeout 10 {web} get /").startswith("HTTP/1.1 200"), "released connections weren't counted down"

    if has_root:
        with subtest("stopping the entry stops its children; started again, it serves the same store (0343)"):
            pin = server.succeed(f"{in_theater} root fingerprint /var/lib/host/tls/cert.pem").strip()
            ask = f"root --host server --connect server:7900 --pin {pin} --key ${testKeys}/vmop.key --as vmop"
            head = server.succeed("printf 'head\n' | nc -q 2 -w 5 127.0.0.1 7800")
            assert head.startswith("ok "), head
            out = client.succeed(f"{ask} stop field-node")
            assert out.startswith("ok"), out
            # the node and the gate: their ports close
            server.wait_until_fails("nc -z -w 2 127.0.0.1 7800", timeout=30)
            server.wait_until_fails("nc -z -w 2 127.0.0.1 7443", timeout=30)
            # the peer: it dials the door every 3 s while server3 is out of reach, so a listener in
            # the door's place hears nothing from it once it has stopped
            # (a transient unit, which writes nc's exit code: 124 is timeout's, so nothing came)
            server.succeed("systemd-run --unit=door-listen --setenv=PATH=/run/current-system/sw/bin sh -c 'timeout 12 nc -l 127.0.0.1 7800 </dev/null; echo $? > /run/door-listen-exit'")
            server.wait_until_succeeds("test -s /run/door-listen-exit", timeout=30)
            code = server.succeed("cat /run/door-listen-exit").strip()
            assert code == "124", f"something still dials the door (nc exited {code})"
            # and nothing started them again
            server.fail("nc -z -w 2 127.0.0.1 7800")
            out = client.succeed(f"{ask} start field-node")
            assert out.startswith("ok "), out
            server.wait_for_open_port(7800)
            server.wait_for_open_port(7443)
            again = server.succeed("printf 'head\n' | nc -q 2 -w 5 127.0.0.1 7800")
            assert again == head, f"head was {head!r}, is {again!r}"

    if has_root:
        with subtest("readOnly files are never written through the host's tree (0345)"):
            # the mount points are made by their own unit, which runs before every start of host-theater
            # (systemd makes a bind's destination itself, following symlinks, before any ExecStartPre)
            server.succeed("journalctl -u host-readonly.service --no-pager | grep -q 'Finished'")
            server.fail("systemctl show host-theater.service -p ExecStartPre | grep -q readonly-mount-points")
            # in theater's namespace the file is a read-only mount: the host user can't change or replace it
            server.fail(f"{in_theater} setpriv --reuid=900 --regid=900 --clear-groups sh -c 'echo x >> {GK}'")
            server.fail(f"{in_theater} setpriv --reuid=900 --regid=900 --clear-groups rm -f {GK}")
            server.fail(f"{in_theater} setpriv --reuid=900 --regid=900 --clear-groups mv {GK} {GK}.old")
            # the host user plants a symlink where the file goes (outside the namespace it owns the dir),
            # at a file root owns and at one that doesn't exist; a restart follows neither
            server.succeed("echo untouched > /etc/planted-existing && chmod 600 /etc/planted-existing")
            for target in ("/etc/planted-existing", "/etc/planted-new"):
                server.succeed(f"runuser -u host -- sh -c 'rm -f {GK} && ln -s {target} {GK}'")
                server.succeed("systemctl restart host-theater.service")
                server.wait_for_open_port(7443)
                assert server.succeed("cat /etc/planted-existing").strip() == "untouched", "root wrote through the planted symlink"
                assert server.succeed("stat -c '%U %a' /etc/planted-existing").strip() == "root 600"
                server.fail("test -e /etc/planted-new")
                server.fail(f"test -L {GK}")
                # and the service still has the real file
                server.succeed(f"{in_theater} cmp {GK} {GK_RO}")
                client.wait_until_succeeds(f"python3 ${gateClient} server 7443 vmpeer {seed} auth | grep -q '^ok 64'", timeout=120)
            # a symlinked directory on the way to gate-keys (field-node/gate) is refused: the start
            # fails rather than make anything through it
            server.succeed("systemctl stop host-theater.service")
            server.succeed("runuser -u host -- sh -c 'mkdir -p /var/lib/host/elsewhere && mv /var/lib/host/field-node/gate /var/lib/host/field-node/gate.real && ln -s /var/lib/host/elsewhere /var/lib/host/field-node/gate'")
            server.execute("systemctl start host-theater.service")
            server.fail("test -e /var/lib/host/elsewhere/gate-keys")
            server.succeed("systemctl stop host-theater.service; rm -f /var/lib/host/field-node/gate; mv /var/lib/host/field-node/gate.real /var/lib/host/field-node/gate; rmdir /var/lib/host/elsewhere")
            server.succeed("systemctl reset-failed host-theater.service host-readonly.service; systemctl start host-theater.service")
            server.wait_for_open_port(7443)
            server.succeed(f"{in_theater} cmp {GK} {GK_RO}")
            # a NAME with directories in it: they're made for the host user, the file bound at the end
            PR = "/var/lib/host/probe-node/ro/sub/probe-ro"
            server.succeed(f"{in_theater} cmp {PR} /etc/host/readonly/probe-node/ro/sub/probe-ro")
            assert server.succeed("stat -c '%U %a' /var/lib/host/probe-node/ro /var/lib/host/probe-node/ro/sub").split() == ["host", "700", "host", "700"]
            # a symlinked subdirectory, to a root dir and to a missing one: refused, nothing made through it
            server.succeed("mkdir -p /etc/planted-dir")
            for target in ("/etc/planted-dir", "/etc/planted-missing"):
                server.succeed("systemctl stop host-theater.service")
                server.succeed(f"runuser -u host -- sh -c 'rm -f {PR} && rmdir /var/lib/host/probe-node/ro/sub && ln -s {target} /var/lib/host/probe-node/ro/sub'")
                server.execute("systemctl start host-theater.service")
                server.fail("test -e /etc/planted-dir/probe-ro")
                server.fail("test -e /etc/planted-missing")
                server.succeed("systemctl stop host-theater.service; rm /var/lib/host/probe-node/ro/sub")
                server.succeed("systemctl reset-failed host-theater.service host-readonly.service; systemctl start host-theater.service")
                server.wait_for_open_port(7443)
                server.succeed(f"{in_theater} cmp {PR} /etc/host/readonly/probe-node/ro/sub/probe-ro")

    if has_root:
        with subtest("root serves the ACME certificate (0325)"):
            # what root presents is acme's certificate for the domain, byte for byte, and the gate's too:
            # acme's own files, bound read-only at root's server_tls paths in theater's namespace (0346)
            A = "/var/lib/acme/server2.test"
            server.succeed(f"{in_theater} cmp /var/lib/host/tls/cert.pem {A}/fullchain.pem")
            server.succeed(f"{in_theater} cmp /var/lib/host/tls/key.pem {A}/key.pem")
            def served():
                return server.succeed("echo | timeout 5 openssl s_client -connect 127.0.0.1:7900 2>/dev/null | openssl x509 -outform DER | sha256sum").split()[0]
            want = server.succeed(f"openssl x509 -in {A}/cert.pem -outform DER | sha256sum").split()[0]
            assert served() == want, f"root serves {served()}, acme's is {want}"
            # the key is acme's and the host group's to read, never the host user's to change
            assert server.succeed(f"{in_theater} stat -c '%U %G %a' /var/lib/host/tls/key.pem").strip() == "acme host 640"
            server.succeed(f"{in_theater} runuser -u host -- cat /var/lib/host/tls/key.pem > /dev/null")
            server.fail(f"{in_theater} setpriv --reuid=900 --regid=900 --clear-groups sh -c 'echo x >> /var/lib/host/tls/key.pem'")
            server.fail(f"{in_theater} setpriv --reuid=900 --regid=900 --clear-groups rm -f /var/lib/host/tls/cert.pem")

        with subtest("a renewal restarts host-theater with the new certificate, and writes nothing through the host's tree (0346)"):
            # a renewal as acme makes one: new files in place, owned as acme leaves them, and "renewed",
            # then acme's own post-run step (acme-order-renew's ExecStartPost, as root), which the VM's failed order never reaches
            postrun = server.succeed("systemctl show -p ExecStartPost --value acme-order-renew-server2.test.service | grep -o '/nix/store/[^ ;]*acme-postrun' | head -n 1").strip()
            assert postrun, "no acme-postrun"
            def renew(n):
                server.succeed(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=server2.test -addext subjectAltName=DNS:server2.test -keyout /tmp/renew{n}.key -out /tmp/renew{n}.crt")
                server.succeed(f"install -m 640 -o acme -g host /tmp/renew{n}.key {A}/key.pem && install -m 640 -o acme -g host /tmp/renew{n}.crt {A}/fullchain.pem && touch {A}/renewed")
                pid = server.succeed("systemctl show -p MainPID --value host-theater.service").strip()
                server.succeed(postrun)
                server.wait_until_succeeds(f"test \"$(systemctl show -p MainPID --value host-theater.service)\" != {pid}", timeout=60)
                server.wait_for_unit("host-theater.service")
                server.wait_for_open_port(7900)
                return server.succeed(f"openssl x509 -in /tmp/renew{n}.crt -outform DER | sha256sum").split()[0]
            # outside theater's namespace the server_tls paths are empty mount points, root's, in the
            # host user's dir: the host user plants a symlink at each, to a file root owns and to one
            # that doesn't exist; the renewal and its restart write through neither
            server.succeed("echo untouched > /etc/planted-tls && chmod 600 /etc/planted-tls")
            server.succeed("runuser -u host -- sh -c 'cd /var/lib/host/tls && rm -f key.pem cert.pem && ln -s /etc/planted-tls key.pem && ln -s /etc/planted-tls-new cert.pem'")
            got = renew(1)
            server.wait_until_succeeds(f"test {got} = $(echo | timeout 5 openssl s_client -connect 127.0.0.1:7900 2>/dev/null | openssl x509 -outform DER | sha256sum | cut -d' ' -f1)", timeout=60)
            assert server.succeed("cat /etc/planted-tls").strip() == "untouched", "root wrote through the planted symlink"
            assert server.succeed("stat -c '%U %a' /etc/planted-tls").strip() == "root 600"
            server.fail("test -e /etc/planted-tls-new")
            server.fail("test -L /var/lib/host/tls/key.pem || test -L /var/lib/host/tls/cert.pem")
            # (theater's /tmp is private: compare outside its namespace)
            server.succeed(f"{in_theater} cat /var/lib/host/tls/key.pem | cmp - /tmp/renew1.key")
            # and the gate presents it too
            server.wait_until_succeeds(f"test {got} = $(echo | timeout 5 openssl s_client -connect 127.0.0.1:7443 2>/dev/null | openssl x509 -outform DER | sha256sum | cut -d' ' -f1)", timeout=120)
            # /var/lib/host/tls itself a symlink, to a root dir and to a missing one: the restart is
            # refused (no certificate served from there), nothing is made through it, and acme's are untouched
            server.succeed("mkdir -p /etc/planted-tls-dir")
            for target in ("/etc/planted-tls-dir", "/etc/planted-tls-missing"):
                server.succeed(f"runuser -u host -- sh -c 'mv /var/lib/host/tls /var/lib/host/tls.real && ln -s {target} /var/lib/host/tls'")
                server.succeed(f"touch {A}/renewed && {postrun}")
                server.wait_until_succeeds("systemctl is-failed host-readonly.service", timeout=60)
                server.fail("test -e /etc/planted-tls-dir/key.pem || test -e /etc/planted-tls-dir/cert.pem")
                server.fail("test -e /etc/planted-tls-missing")
                server.succeed(f"cmp {A}/key.pem /tmp/renew1.key")
                server.succeed("systemctl stop host-theater.service; rm /var/lib/host/tls; mv /var/lib/host/tls.real /var/lib/host/tls")
                server.succeed("systemctl reset-failed host-theater.service host-readonly.service; systemctl start host-theater.service")
                server.wait_for_open_port(7900)
            # a second renewal, on the clean tree, is served too
            got = renew(2)
            server.wait_until_succeeds(f"test {got} = $(echo | timeout 5 openssl s_client -connect 127.0.0.1:7900 2>/dev/null | openssl x509 -outform DER | sha256sum | cut -d' ' -f1)", timeout=60)
  '';
}
