"""Loopback transport boundary; uses the exact image and native CI only."""
import json
import secrets
import shutil
import subprocess


def is_loopback_socket(table, address):
    # Native Linux amd64/arm64 /proc encodes each 32-bit word little-endian.
    # Java's IPv4 bind may use an AF_INET6 socket with ::ffff:127.0.0.1.
    return (table, address) in {
        ('tcp', '0100007F'),
        ('tcp6', '0000000000000000FFFF00000100007F'),
    }


def checks(r, temp, settings, write, token, cfg):
    probe = temp / 'ingress-probe'
    probe.mkdir(mode=0o755)
    shutil.copyfile(r.ROOT / 'tests/fixtures/IngressProbe.java', probe / 'IngressProbe.java')
    subprocess.run(['javac', '--release', '17', str(probe / 'IngressProbe.java')], check=True)
    network = 'ingress-' + secrets.token_hex(6)
    r.command('network', 'create', network)
    original_node = (cfg / 'node.properties').read_text()
    node = cfg / 'node.properties'
    node.chmod(0o640)
    node.write_text(original_node + 'node.bind-ip=127.0.0.1\n')
    node.chmod(0o440)
    values = settings | {
        'http-server.http.enabled': 'true',
        'http-server.https.port': '8444',
        'discovery.uri': 'https://127.0.0.1:8444',
        'http-server.process-forwarded': 'true',
        'http-server.authentication.allow-insecure-over-http': 'false',
    }
    name = None
    try:
        # Default port (absent in config) and explicit custom port both start.
        for port in (8081, 18081):
            write(values if port == 8081 else values | {'http-server.http.port': str(port)})
            name = r.start(extra=['--network', network, '--add-host', 'host.docker.internal:host-gateway',
                                  '-v', f'{cfg}:/etc/trino:ro', '-v', f'{probe}:/probe:ro',
                                  '-e', 'TRINO_UBI_INGRESS=loopback-proxy'], port=8444)
            result = r.command('exec', '-i', name, '/opt/java/bin/java', '-cp', '/probe', 'IngressProbe',
                               'inside', str(port), input=token() + '\n' + token({'aud': 'wrong'}) + '\n', check=False)
            assert result.returncode == 0, result.stderr + r.logs(name)
            print(result.stdout, end='', flush=True)
            # Inspect kernel sockets, not advertised URIs or port mappings.
            seen = set()
            for table in ('tcp', 'tcp6'):
                for line in r.command('exec', name, 'cat', '/proc/net/' + table).stdout.splitlines()[1:]:
                    fields = line.split()
                    address, hexport = fields[1].split(':')
                    if fields[3] == '0A' and int(hexport, 16) in (port, 8444):
                        assert is_loopback_socket(table, address), line
                        seen.add(int(hexport, 16))
            assert seen == {port, 8444}, seen
            ip = json.loads(r.command('inspect', name).stdout)[0]['NetworkSettings']['Networks'][network]['IPAddress']
            result = r.command('run', '--rm', '--read-only', '--cap-drop=ALL',
                               '--security-opt=no-new-privileges', '--network', network,
                               '-v', f'{probe}:/probe:ro', '--entrypoint', '/opt/java/bin/java',
                               r.IMAGE, '-cp', '/probe', 'IngressProbe', 'outside', str(port), ip)
            print(result.stdout, end='', flush=True)
            print(f'PASS ingress: kernel confirms HTTP {port} and internal HTTPS 8444 bind only 127.0.0.1', flush=True)
            r.command('stop', '--time', '30', name)
            r.command('rm', name)
            r.CONTAINERS.remove(name)
            name = None
    finally:
        if name:
            r.command('rm', '-f', name, check=False)
            r.CONTAINERS.remove(name)
        r.command('network', 'rm', network)
        node.chmod(0o640)
        node.write_text(original_node)
        node.chmod(0o440)
