# The host in a VM (0295): server2's base and host modules (not its Linode disk and boot), and a
# client on the same network. It checks what lux asked of the config, not only that it boots:
#   - ssh: root logs in with its key; a password is never offered (publickey only)
#   - firewall: from the client, 22 is open and a port something listens on is not
#   - the journal is capped
#   - the control port 127.0.0.1:7900 is fenced: root, admin and the host user reach it, any other
#     user is refused (a stand-in listener until the root actor exists)
#   - with root/ present: the unit runs hardened as the host user, and the root answers status
{ pkgs, modules, hasRoot }:
let
  ssh-keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;
in
pkgs.testers.runNixOSTest {
  name = "server2";
  nodes.server = { lib, ... }: {
    imports = modules;
    users.users.root.openssh.authorizedKeys.keys = lib.mkForce [ ssh-keys.snakeOilPublicKey ];
    users.users.other = { isNormalUser = true; };
    environment.systemPackages = [ pkgs.netcat-openbsd pkgs.python3 ];
    virtualisation.memorySize = 1024;
  };
  nodes.client = { ... }: {
    environment.systemPackages = [ pkgs.netcat-openbsd ];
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
            out = server.succeed("printf 'status\\n' | nc -q 2 -w 5 127.0.0.1 7900")
            # all of it, disk too: df runs under the hardened unit (0294's protocol, root/src/lib.rs)
            assert out.startswith("ok uptime_s=") and "disk_total_kb=" in out, out
  '';
}
