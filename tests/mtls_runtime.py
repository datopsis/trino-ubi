"""Native guarded PKCS12 startup and default-JSSE mTLS qualification.

The test-only Java probe is compiled by the runner, never shipped in the image.
Iceberg/catalog gateway mTLS integration remains separate qualification.
"""
import shutil
import os
import tls_evidence
import secrets
import ssl
import subprocess
import threading
import http.server

from jwt_runtime import openssl


def checks(r, temp):
    material = temp / 'mtls'
    material.mkdir(mode=0o755)
    marker = secrets.token_hex(24)
    password = 'ephemeral ' + marker + '\\"#\tend'
    secret = material / 'password'
    secret.write_text(password)
    ca_key, ca = material / 'ca.key', material / 'ca.pem'
    key, cert = material / 'server.key', material / 'server.pem'
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=dedicated-test-ca', '-keyout', ca_key, '-out', ca)
    openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=host.docker.internal',
            '-keyout', key, '-out', material / 'server.csr')
    extensions = material / 'extensions'
    extensions.write_text('subjectAltName=DNS:host.docker.internal,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
    openssl('x509', '-req', '-in', material / 'server.csr', '-CA', ca, '-CAkey', ca_key,
            '-CAcreateserial', '-days', '1', '-extfile', extensions, '-out', cert)
    openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=isolated-connector',
            '-keyout', material / 'client.key', '-out', material / 'client.csr')
    extensions.write_text('extendedKeyUsage=clientAuth\n')
    openssl('x509', '-req', '-in', material / 'client.csr', '-CA', ca, '-CAkey', ca_key,
            '-CAcreateserial', '-days', '1', '-extfile', extensions, '-out', material / 'client.pem')
    openssl('pkcs12', '-export', '-inkey', material / 'client.key', '-in', material / 'client.pem',
            '-certfile', ca, '-out', material / 'client.p12', '-passout', f'file:{secret}')

    def keytool(*args):
        subprocess.run(['keytool', *map(str, args)], check=True, capture_output=True)

    short = material / 'short-password'
    short.write_text('x')
    openssl('pkcs12', '-export', '-inkey', material / 'client.key', '-in', material / 'client.pem',
            '-certfile', ca, '-out', material / 'short.p12', '-passout', f'file:{short}')
    simple = material / 'simple-password'
    simple.write_text(secrets.token_hex(24))
    for name, kind, start in [('expired.p12', 'PKCS12', '2000/01/01 00:00:00'),
                              ('future.p12', 'PKCS12', '2099/01/01 00:00:00'),
                              ('wrong-type.jks', 'JKS', None)]:
        args = ['-genkeypair', '-alias', 'client', '-dname', 'CN=test', '-keyalg', 'RSA',
                '-keystore', material / name, '-storetype', kind, '-storepass:file', simple,
                '-keypass:file', simple, '-validity', '1']
        if start:
            args += ['-startdate', start]
        keytool(*args)
    keytool('-importcert', '-noprompt', '-alias', 'ca', '-file', ca, '-keystore', material / 'trust.p12',
            '-storetype', 'PKCS12', '-storepass:file', simple)
    (material / 'wrong-password').write_text(secrets.token_hex(24))
    (material / 'empty').touch()
    (material / 'newline').write_text(password + '\n')
    (material / 'cr').write_text(password + '\r')
    (material / 'nul').write_bytes(password.encode() + b'\0extra')
    (material / 'garbage').write_text('not a keystore')
    (material / 'writable.p12').write_bytes((material / 'client.p12').read_bytes())
    (material / 'unreadable').write_text('fixture')
    (material / 'link.p12').symlink_to('client.p12')
    (material / 'directory').mkdir()
    (material / 'trino.pem').write_bytes(key.read_bytes() + cert.read_bytes() + ca.read_bytes())
    context = ssl.create_default_context(cafile=str(ca))
    # A real TLS server requires a client certificate from the dedicated test CA.
    identities = []

    class Gateway(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            identities.append(self.connection.getpeercert()['subject'])
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'verified')

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(('0.0.0.0', 0), Gateway)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.load_verify_locations(cafile=str(ca))
    tls.verify_mode = ssl.CERT_REQUIRED
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    # Use the platform default JSSE context, exactly the system-property contract.
    (material / 'Client.java').write_text('''
import java.net.URI;
public class Client {
    public static void main(String[] args) throws Exception {
        try (var input = URI.create(args[0]).toURL().openStream()) {
            if (!new String(input.readAllBytes()).equals("verified")) throw new AssertionError();
        }
    }
}
'''.lstrip())
    subprocess.run(['javac', '--release', '17', str(material / 'Client.java')], check=True)
    (material / 'probe').write_bytes(b'HTTP/1.0 200 OK\r\nContent-Length: 8\r\n\r\nverified')
    # Keep runner-owned server fixtures separate from UID-10001 client mounts.
    # The OpenSSL probe server runs without sudo and reads no client secret.
    probe_material = material / 'openssl-probe'
    probe_material.mkdir(mode=0o700)
    for source in (cert, key, ca, material / 'probe'):
        shutil.copyfile(source, probe_material / source.name)
        (probe_material / source.name).chmod(0o400)
    for file in material.iterdir():
        if file.is_file() and not file.is_symlink():
            file.chmod(0o400)
            subprocess.run(['sudo', 'chown', '10001:0', str(file)], check=True)
    subprocess.run(['sudo', 'chmod', '600', str(material / 'writable.p12')], check=True)
    subprocess.run(['sudo', 'chmod', '000', str(material / 'unreadable')], check=True)
    (material / 'password-link').symlink_to('password')
    (material / 'group-readable').write_bytes(b'fixture')
    (material / 'group-readable').chmod(0o440)
    subprocess.run(['sudo', 'chown', '10001:0', str(material / 'group-readable')], check=True)

    cfg = r.config_copy(temp / 'client-keystore-config')
    # Preserve the draft's HTTPS-only ingress and explicit internal/JVM trust.
    (cfg / 'config.properties').write_text(
        'coordinator=true\nnode-scheduler.include-coordinator=true\n'
        'http-server.http.enabled=false\nhttp-server.https.enabled=true\nhttp-server.https.port=8443\n'
        'http-server.https.keystore.path=/mtls/trino.pem\n'
        'internal-communication.https.required=true\n'
        'internal-communication.https.keystore.path=/mtls/trino.pem\n'
        'internal-communication.https.truststore.path=/mtls/ca.pem\n'
        f'internal-communication.shared-secret={secrets.token_hex(48)}\n'
        'discovery.uri=https://127.0.0.1:8443\nhttp-server.log.enabled=false\n')
    (cfg / 'node.properties').write_text(
        'node.environment=testing\nnode.id=mtls\nnode.data-dir=/var/lib/trino\n'
        'node.internal-address=127.0.0.1\n')
    (cfg / 'truststore.properties').write_text(
        'path=/mtls/trust.p12\ntype=PKCS12\npassword-file=/mtls/simple-password\n')
    for file in cfg.iterdir():
        if file.is_file():
            subprocess.run(['sudo', 'chgrp', '0', str(file)], check=True)
            file.chmod(0o440)
    profile = cfg / 'client-keystore.properties'

    def start(store='client.p12', pw='password', mount_mode='ro', fields=None):
        values = fields if fields is not None else {
            'path': '/mtls/' + store if store else '',
            'type': 'PKCS12', 'password-file': '/mtls/' + pw if pw else ''}
        profile.chmod(0o640) if profile.exists() else None
        profile.write_text(''.join(f'{k}={v}\n' for k, v in values.items()))
        subprocess.run(['sudo', 'chgrp', '0', str(profile)], check=True)
        profile.chmod(0o440)
        return r.start(insecure=True, port=8443, extra=[
            '--add-host', 'host.docker.internal:host-gateway', '-v', f'{material}:/mtls:{mount_mode}',
            '-v', f'{cfg}:/etc/trino:ro'])

    try:
        name = start()
        base = r.endpoint(name, 8443, secure=True)
        r.ready(name, base, context)
        assert r.query(base, 'SELECT version()', context) == [[r.LOCK['trino']['version']]]
        argv = r.command('exec', name, 'cat', '/proc/1/cmdline').stdout.split('\0')
        argument_file, = [arg[1:] for arg in argv if arg.startswith('@/tmp/trino/client-keystore.')]
        assert r.command('exec', name, 'stat', '-c', '%a:%u', argument_file).stdout.strip() == '400:10001'
        assert r.command('exec', name, 'stat', '-c', '%a:%u', argument_file.rsplit('/', 1)[0]).stdout.strip() == '700:10001'
        # argv/env/ps/log exposure checks run against the actual Trino PID 1.
        for output in (r.command('exec', name, 'cat', '/proc/1/cmdline').stdout,
                       r.command('exec', name, 'cat', '/proc/1/environ').stdout,
                       r.command('top', name, '-eo', 'pid,args').stdout, r.logs(name)):
            assert marker not in output, 'client keystore password exposed'
        trust_args = '/tmp/trino/trust.args'
        # The test truststore has a separate password, also kept off argv.
        r.command('exec', name, 'bash', '-c',
                  "umask 077; { printf '%s\\n' '-Djavax.net.ssl.trustStore=/mtls/trust.p12'; "
                  "printf '%s' '-Djavax.net.ssl.trustStorePassword='; cat /mtls/simple-password; printf '\\n'; } > " + trust_args)
        url = f'https://host.docker.internal:{server.server_port}/'
        tls_args = [arg for arg in argv if arg.startswith(('-Djdk.tls.', '-Djava.security.properties='))]
        assert len(tls_args) == 6, tls_args
        probe = ['exec', name, '/opt/java/bin/java', *tls_args, '@' + trust_args]
        failed = r.command(*probe, '-cp', '/mtls', 'Client', url, check=False)
        assert failed.returncode != 0 and not identities, 'mTLS admitted a client without a certificate'
        r.command(*probe, '@' + argument_file, '-cp', '/mtls', 'Client', url)
        assert 'isolated-connector' in str(identities), identities
        with tls_evidence.jwks_server(probe_material, probe_material / cert.name, probe_material / key.name,
                                      ca=probe_material / ca.name) as outbound:
            probe_url = f'https://host.docker.internal:{outbound.port}/probe'
            r.command(*probe, '@' + argument_file, '-cp', '/mtls', 'Client', probe_url)
        hybrid = os.environ.get('JAVA_VARIANT', 'java25') == 'java27-qualification'
        tls_evidence.assert_evidence(outbound, 'X25519MLKEM768' if hybrid else 'X25519',
                                     'Java-default-JSSE-mTLS-probe')
        with tls_evidence.jwks_server(probe_material, probe_material / cert.name, probe_material / key.name,
                                      ca=probe_material / ca.name, protocol='-tls1_2') as legacy:
            failed = r.command(*probe, '@' + argument_file, '-cp', '/mtls', 'Client',
                               f'https://host.docker.internal:{legacy.port}/probe', check=False)
            assert failed.returncode != 0, 'Java outbound admitted TLS 1.2'
        print('PASS Java outbound TLSv1.2 refused with client certificate configured', flush=True)
        assert marker not in r.logs(name)
        print('PASS client keystore: guarded Trino SQL, private @file, argv/env/ps/log secrecy; default JSSE mTLS verifies dedicated client identity and rejects absent cert', flush=True)
        r.command('stop', '--time', '30', name)
        name = start('short.p12', 'short-password')
        r.ready(name, r.endpoint(name, 8443, secure=True), context)
        r.command('stop', '--time', '30', name)
        print('PASS client keystore: existing PKCS12 with a one-character password', flush=True)
        cases = [
            ('', 'password', 'absolute, regular'), ('client.p12', '', 'absolute, regular'),
            ('absent', 'password', 'absolute, regular'), ('directory', 'password', 'absolute, regular'),
            ('empty', 'password', 'absolute, regular'), ('link.p12', 'password', 'absolute, regular'),
            ('group-readable', 'password', 'owner-only'), ('unreadable', 'password', 'absolute, regular'),
            ('client.p12', 'unreadable', 'absolute, regular'), ('client.p12', 'group-readable', 'owner-only'),
            ('client.p12', 'password-link', 'absolute, regular'), ('client.p12', 'empty', 'absolute, regular'),
            ('client.p12', 'absent', 'absolute, regular'), ('client.p12', 'directory', 'absolute, regular'),
            ('client.p12', 'newline', 'line breaks'), ('client.p12', 'cr', 'line breaks'),
            ('client.p12', 'nul', 'NUL'), ('client.p12', 'wrong-password', 'cannot load PKCS12'),
            ('garbage', 'password', 'cannot load PKCS12'), ('wrong-type.jks', 'simple-password', 'cannot load PKCS12'),
            ('trust.p12', 'simple-password', 'private key entry'),
            ('expired.p12', 'simple-password', 'expired or not-yet-valid'),
            ('future.p12', 'simple-password', 'expired or not-yet-valid'),
        ]
        for store, pw, diagnostic in cases:
            name = start(store, pw)
            r.wait_exit(name, diagnostic)
            assert marker not in r.logs(name)
            print(f'PASS client keystore negative: {store or "missing-store"}/{pw or "missing-password"}', flush=True)
        valid = {'path': '/mtls/client.p12', 'type': 'PKCS12', 'password-file': '/mtls/password'}
        for field in valid:
            r.wait_exit(start(fields={k: v for k, v in valid.items() if k != field}), 'requires only path, type and password-file')
        for field in ('path', 'password-file'):
            r.wait_exit(start(fields=valid | {field: 'relative'}), 'absolute, regular')
        r.wait_exit(start(fields=valid | {'type': 'JKS'}), 'type must be PKCS12')
        r.wait_exit(start(fields=valid | {'options': '-Dunsafe=true'}), 'requires only path, type and password-file')
        r.wait_exit(start('writable.p12', mount_mode='rw'), 'absolute, regular')
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=10)
        assert not worker.is_alive()
