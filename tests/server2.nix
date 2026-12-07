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
    p = req(b"pull -\n")
    if not (p.startswith(b"ok ") and eid.encode() in p): sys.exit(f"pull: {p[:300]!r}")
    print("ok")
  '';
in
pkgs.testers.runNixOSTest {
  name = "server2";
  nodes.server = { lib, ... }: {
    imports = modules;
    users.users.root.openssh.authorizedKeys.keys = lib.mkForce [ ssh-keys.snakeOilPublicKey ];
    users.users.other = { isNormalUser = true; };
    host.rootAllowlist = lib.mkForce "${testKeys}/allowlist";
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
            out = client.succeed("printf 'status\\n' | nc -q 2 -w 5 server 7900 | tr -d '\\0' || true")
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
            out = server.succeed("printf 'head\\n' | nc -q 2 -w 5 127.0.0.1 7800")
            assert out.startswith("ok "), out
            client.fail("nc -z -w 3 server 7800")
            # its own key, made through the key handler on first start, in the key dir
            keys = server.succeed("find /var/lib/host/keys -type f -printf '%u %m %p\\n'")
            assert keys.strip() and all(l.startswith("host 600 ") for l in keys.strip().splitlines()), keys
            # a signed event is admitted, and a pull from the start returns it
            out = server.succeed("python3 ${fieldCheck}")
            assert out.strip() == "ok", out
            # root started the peer too (server3's gate is out of the VM's reach, so it only tries)
            server.succeed("journalctl -u host-theater --no-pager | grep -q 'autostart field-peer -> ok'")
  '';
}
