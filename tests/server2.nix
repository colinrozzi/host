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
#   - the field node and its peer (0307): root autostarts both (the test waits for that before ssh:
#     a login racing their start stalled the driver); the node's door answers on loopback only; an
#     event signed in the VM is admitted and pulled back; its key is in the key dir, host's, 0600;
#     and a probe in each one's place (same root "/", same restrict) writes its own directory and is
#     denied the other's, the key dir, /etc and /var/lib/host itself (lux)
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
  probeManifest = own: other: pkgs.writeText "probe-${own}.toml" ''
    name = "probe-${own}"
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
    $TMPDIR/theater-repl bundle --manifest ${probeManifest "field-node" "field-peer"} $TMPDIR/probe src probe/probe.wisp
    cp $TMPDIR/probe.wasm $out/probe.wasm
  '';
in
pkgs.testers.runNixOSTest {
  name = "server2";
  nodes.server = { lib, ... }: {
    imports = modules;
    users.users.root.openssh.authorizedKeys.keys = lib.mkForce [ ssh-keys.snakeOilPublicKey ];
    users.users.other = { isNormalUser = true; };
    host.rootAllowlist = lib.mkForce "${testKeys}/allowlist";
    # the fence probes, each in a service's place (same root, same restrict text); started by name
    host.services.probe-node = { package = "${probePackage}/probe.wasm"; manifest = probeManifest "field-node" "field-peer"; };
    host.services.probe-peer = { package = "${probePackage}/probe.wasm"; manifest = probeManifest "field-peer" "field-node"; };
    # python3 with PyNaCl: fieldCheck signs its event in the VM (the driver stays stock)
    environment.systemPackages = [ pkgs.netcat-openbsd (pkgs.python3.withPackages (p: [ p.pynacl ])) rootClient ];
    virtualisation.memorySize = 1024;
  };
  nodes.client = { ... }: {
    environment.systemPackages = [ pkgs.netcat-openbsd rootClient ];
  };
  testScript = ''
    has_root = ${if hasRoot then "True" else "False"}
    start_all()
    server.wait_for_unit("multi-user.target")
    server.wait_for_unit("sshd.service")
    if has_root:
        # root's autostarts settle first (each child compiles its wasm), so later subtests run on a
        # steady server
        server.wait_until_succeeds("journalctl -u host-theater --no-pager | grep -q 'autostart field-peer -> '", timeout=120)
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
            key = server.succeed("stat -c '%U %a' /var/lib/host/tls/key.pem").strip()
            assert key == "host 600", f"the TLS key is {key}"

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
            KD = "/var/lib/host/keys"
            def covers(full):
                full = full.rstrip("/") or "/"
                return full == "/" or full == KD or KD.startswith(full + "/") or full.startswith(KD + "/")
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
                assert not bad, f"{f}: its filesystem reaches the key dir through {bad}"

        with subtest("the way in: TLS and a key, from the network (0298)"):
            pin = server.succeed("root fingerprint /var/lib/host/tls/cert.pem").strip()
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
        with subtest("the field node and its peer, started by root (0307)"):
            # root autostarts both from /etc/host/manifests; the node serves its door on loopback only
            server.wait_for_open_port(7800)
            out = server.succeed("printf 'head\n' | nc -q 2 -w 5 127.0.0.1 7800")
            assert out.startswith("ok "), out
            client.fail("nc -z -w 3 server 7800")
            # a signed event is admitted, and a pull from the start returns it
            status, out = server.execute("python3 ${fieldCheck} 2>&1")
            if out.strip() != "ok":
                print(server.execute("ls -laR /var/lib/host/keys /var/lib/host/field-node | head -60; journalctl -u host-theater --no-pager | grep -v 'root: \\(connection\\|vm\\)' | tail -40")[1])
            assert out.strip() == "ok", out
            # its own key, made through the key handler when it first signs (the admit's seen event), in
            # the key dir: only files of the host user's, readable by it alone
            keys = server.succeed("find /var/lib/host/keys -mindepth 1 -printf '%y %u %m %p\n'")
            files = [l for l in keys.strip().splitlines() if l.startswith("f ")]
            assert files and all(l.startswith("f host 600 ") for l in files), f"key dir: {keys!r}"
            # the store is in the node's own directory
            server.succeed("test -d /var/lib/host/field-node/events")
            # lux: with the root at "/", the restrict is the only fence; a probe in each service's
            # place may write its own directory and touch nothing else
            pin = server.succeed("root fingerprint /var/lib/host/tls/cert.pem").strip()
            ask = f"root --host server --connect server:7900 --pin {pin} --key ${testKeys}/vmop.key --as vmop"
            for own, other in (("field-node", "field-peer"), ("field-peer", "field-node")):
                out = client.succeed(f"{ask} start probe-{own.split('-')[1]}")
                assert out.startswith("ok "), out
                status, res = server.execute(f"timeout 30 sh -c 'until grep -qx done /var/lib/host/{own}/probe-result 2>/dev/null; do sleep 1; done'; cat /var/lib/host/{own}/probe-result")
                assert res.strip().endswith("done"), f"probe in {own}'s place stopped: {res!r}"
                got = dict(l.split(" ", 1) for l in res.strip().splitlines()[:-1])
                want = {"own-write": "allowed", "other-list": "denied", "other-write": "denied", "keys-list": "denied",
                        "keys-read": "denied", "etc-read": "denied", "etc-write": "denied", "root-list": "denied"}
                assert got == want, f"probe in {own}'s place: {got}"
                server.fail(f"test -e /var/lib/host/{other}/probe")
                server.fail("test -e /etc/probe")
            # root started the peer too (server3's gate is out of the VM's reach, so it only tries)
            server.succeed("journalctl -u host-theater --no-pager | grep -q 'autostart field-peer -> ok'")
  '';
}
