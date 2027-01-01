# A fleet machine in a VM (t-6f29d2): the modules the three share (not their Linode disk and boot),
# and a client on the same network. It checks:
#   - ssh: root logs in with its key; a password is never offered (publickey only)
#   - keeper: up as its own user, v0.1.3, with an empty list it made
#   - the firewall: from the client, 22 and 7950 are open and another port something listens on isn't
{ pkgs, modules }:
let
  ssh-keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;
in
pkgs.testers.runNixOSTest {
  name = "fleet";
  nodes.server = { lib, ... }: {
    imports = modules;
    users.users.root.openssh.authorizedKeys.keys = lib.mkForce [ ssh-keys.snakeOilPublicKey ];
    environment.systemPackages = [ pkgs.python3 ];
  };
  nodes.client = { environment.systemPackages = [ pkgs.netcat-openbsd ]; };
  testScript = ''
    start_all()
    server.wait_for_unit("sshd.service")
    client.wait_for_unit("multi-user.target")

    with subtest("ssh: root by key, never a password"):
        client.succeed("install -Dm600 ${ssh-keys.snakeOilPrivateKey} /root/key")
        ssh = "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
        client.succeed(f"{ssh} -i /root/key -o BatchMode=yes root@server true")
        out = client.fail(f"{ssh} -o PubkeyAuthentication=no -o BatchMode=yes root@server true 2>&1")
        assert "(publickey)" in out, out

    with subtest("keeper: its own service and user, an empty list"):
        server.wait_for_unit("keeper.service")
        ls = "su - keeper -c 'keeper ls --json'"
        server.wait_until_succeeds(ls, timeout=60)
        assert server.succeed(ls).strip() == "[]", server.succeed(ls)
        assert server.succeed("su - keeper -c 'keeper version'").strip() == "v0.1.3"
        pid = server.succeed("systemctl show -p MainPID --value keeper.service").strip()
        assert server.succeed(f"stat -c %U /proc/{pid}").strip() == "keeper"
        assert server.succeed("stat -c '%U %s' /var/lib/keeper/.config/keeper/keep.toml").strip() == "keeper 0"

    with subtest("the firewall: 22 and 7950 open, nothing else"):
        client.succeed("nc -z -w 5 server 22")
        for port in [7950, 8080]:
            server.succeed(f"systemd-run --unit=probe-{port} python3 -m http.server {port} --bind 0.0.0.0")
            server.wait_for_open_port(port)
        client.succeed("nc -z -w 5 server 7950")
        client.fail("nc -z -w 5 server 8080")
  '';
}
