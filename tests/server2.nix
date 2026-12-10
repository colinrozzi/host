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
#   - field's three packages' state (0343) moves into field-node's layout once, and the store and
#     cursors are kept
#   - the gate (0308): listed keys in, others out, neither a silent client nor a slow reader holds it
#   - stopping the entry stops its children: the door's and the gate's ports close, the peer stops
#     dialing the door; started again, it serves the same store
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
in
pkgs.testers.runNixOSTest {
  name = "server2";
  nodes.server = { lib, ... }: {
    imports = modules;
    users.users.root.openssh.authorizedKeys.keys = lib.mkForce [ ssh-keys.snakeOilPublicKey ];
    users.users.other = { isNormalUser = true; };
    host.rootAllowlist = lib.mkForce "${testKeys}/allowlist";
    # the fence probes, each in a part's place (same root, same restrict text as the entry gives the
    # node and the peer); started by name
    host.services.probe-node = { package = "${probePackage}/probe.wasm"; manifest = probeManifest "probe-node" "field-node/node" "field-node/peer"; };
    host.services.probe-peer = { package = "${probePackage}/probe.wasm"; manifest = probeManifest "probe-peer" "field-node/peer" "field-node/node"; };
    # a readOnly NAME with directories in it (0345): its mount point is walked to, one checked name at a time
    host.services.probe-node.readOnly."ro/sub/probe-ro" = pkgs.writeText "probe-ro" "probe\n";
    # python3 with PyNaCl: fieldCheck signs its event in the VM (the driver stays stock)
    environment.systemPackages = [ pkgs.netcat-openbsd (pkgs.python3.withPackages (p: [ p.pynacl ])) rootClient pkgs.openssl ];
    virtualisation.memorySize = 1024;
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
        server.wait_until_succeeds("journalctl -u host-theater --no-pager | grep -q 'root: listening on'", timeout=180)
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
                out = []
                for h in m.get("handler", []):
                    if h.get("type") != "filesystem": continue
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

        with subtest("field's three packages' state moves into field-node's layout, once (0343)"):
            # field's layout, made from this store: the store at the top of field-node/, the peer's
            # cursors in field-peer/peers; then a start. (The gate's state isn't moved: a gate
            # clears it at its start)
            server.succeed("systemctl stop host-theater")
            before = server.succeed("cd /var/lib/host/field-node/node && find events -type f | sort")
            assert before.strip(), "no events to move"
            # as the host user, whose files they are (the migration runs as it too, lux)
            server.succeed(
                "runuser -u host -- sh -c 'cd /var/lib/host && install -d -m 0700 field-peer"
                " && mkdir -p field-node/peer/peers && echo vm > field-node/peer/peers/vm-cursor"
                " && mv field-node/peer/peers field-peer/peers && rm -rf field-node/peer field-node/gate"
                " && mv field-node/node field-node.old && mv field-node.old/* field-node/ && rmdir field-node.old'")
            # the store's name file, node, at the top as in field's layout (store.wisp field-start)
            server.succeed("test -d /var/lib/host/field-node/events && test -f /var/lib/host/field-node/node")
            # this start's journal only: since a second before it
            since = int(server.succeed("date +%s")) - 1
            jsince = f"journalctl -u host-theater --no-pager --since @{since}"
            server.succeed("systemctl start host-theater")
            server.wait_until_succeeds(f"{jsince} | grep -q 'root: listening on'", timeout=180)
            journal = server.succeed(jsince)
            for what in ("store moved to /var/lib/host/field-node/node", "peer cursors moved to /var/lib/host/field-node/peer/peers"):
                assert f"field-node-migrate: field's {what}" in journal, f"no move: {what}"
            after = server.succeed("cd /var/lib/host/field-node/node && find events -type f | sort")
            missing = set(before.split()) - set(after.split())
            assert not missing, f"events lost in the move: {sorted(missing)[:5]}"
            server.succeed("test -s /var/lib/host/field-node/peer/peers/vm-cursor")
            assert server.succeed("cat /var/lib/host/field-node/node/node").strip() == "server2-node"
            server.fail("test -e /var/lib/host/field-node/events || test -e /var/lib/host/field-peer/peers")
            for d in ("node", "peer", "gate"):
                assert server.succeed(f"stat -c '%U %a' /var/lib/host/field-node/{d}").strip() == "host 700", f"field-node/{d}"
            # the node serves the moved store, and admits and pulls again
            server.wait_for_open_port(7800)
            status, out = server.execute("python3 ${fieldCheck} 2>&1")
            assert out.strip() == "ok", out
            # a second start moves nothing
            server.succeed("systemctl restart host-theater")
            server.wait_until_succeeds(f"{jsince} | grep -c 'root: listening on' | grep -qx 2", timeout=180)
            assert server.succeed(f"{jsince} | grep -c 'field-node-migrate:'").strip() == "2", "a second start moved something"
            server.wait_for_open_port(7800)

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
