"""Exercise the actual Bash guard in a temporary filesystem, without Java/images."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipIf(os.geteuid() == 0, 'guard tests require an unprivileged test runner')
class GuardTests(unittest.TestCase):
    def test_catalog_parser_preserves_env_values(self):
        source = (ROOT / 'container/entrypoint.sh').read_text()
        parser = source[source.index('read_properties() {'):source.index('read_properties /etc/trino/config.properties')]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'catalog.properties'
            value = 'https://${ENV:HOST}:${ENV:PORT}/v1'
            path.write_text(f'endpoint={value}\n')
            path.chmod(0o440)
            script = ('set -Eeuo pipefail\nfail() { echo "$*" >&2; exit 1; }\n' + parser +
                      'declare -A parsed\nread_properties "$1" parsed "$2"\n'
                      'printf "%s" "${parsed[endpoint]}"\n')
            result = subprocess.run(['bash', '-c', script, 'parser', str(path), 'catalog'],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, value)
            for contents, diagnostic in (
                ('endpoint=${OTHER:HOST}\n', 'unsupported escape or interpolation'),
                ('endpoint=${ENV:HOST\n', 'unsupported escape or interpolation'),
                ('endpoint=one\nendpoint=${ENV:HOST}\n', 'duplicate property'),
                ('endpoint\\u002eprotocols=${ENV:HOST}\n', 'invalid key=value'),
            ):
                with self.subTest(contents=contents):
                    path.chmod(0o640)
                    path.write_text(contents)
                    path.chmod(0o440)
                    result = subprocess.run(['bash', '-c', script, 'parser', str(path), 'catalog'],
                                            capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(diagnostic, result.stderr)

    def test_profiles_and_required_jwt_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            etc = root / 'etc'
            etc.mkdir()
            for name in ('data', 'tmp'):
                (root / name).mkdir()
            for name in ('tls.pem', 'public.pem', 'passwords'):
                (etc / name).write_text('guard fixture, not cryptographic material\n')
                (etc / name).chmod(0o440)
            (etc / 'node.properties').write_text('node.data-dir=/var/lib/trino\nnode.id=test\nnode.environment=test\nnode.internal-address=127.0.0.1\n')
            (etc / 'log.properties').touch()
            (etc / 'password-authenticator.properties').write_text(
                f'password-authenticator.name=file\nfile.password-file={etc}/passwords\n')
            for name in ('node.properties', 'password-authenticator.properties'):
                (etc / name).chmod(0o440)
            script = (ROOT / 'container/entrypoint.sh').read_text()
            script = script.replace('source /usr/local/lib/trino/crypto-profile.sh',
                                    (ROOT / 'container/crypto-profile.sh').read_text())
            (root / 'variant').write_text('java25\n')
            (root / 'java.security').write_text('jdk.tls.disabledAlgorithms=SSLv3, TLSv1, \\\n    TLSv1.1\n')
            script = script.replace('/usr/share/trino-ubi/java-variant', str(root / 'variant'))
            script = script.replace('/opt/java/conf/security/java.security', str(root / 'java.security'))
            keytool = root / 'keytool'
            keytool.write_text('#!/bin/sh\nprintf "%s\\n" TLSv1.3 TLS_AES_256_GCM_SHA384 '
                               'TLS_AES_128_GCM_SHA256 TLS_CHACHA20_POLY1305_SHA256\n')
            keytool.chmod(0o500)
            script = script.replace('/opt/java/bin/keytool', str(keytool))
            # Relocate only filesystem constants and replace Java with a harmless
            # executable. All property parsing and authentication guards run intact.
            script = script.replace('/etc/trino', str(etc)).replace('/var/lib/trino', str(root / 'data'))
            script = script.replace('/tmp/trino', str(root / 'tmp')).replace('/opt/java/bin/java', '/bin/true')
            (etc / 'node.properties').chmod(0o640)
            (etc / 'node.properties').write_text(
                f'node.data-dir={root}/data\nnode.id=test\nnode.environment=test\nnode.internal-address=127.0.0.1\n')
            (etc / 'node.properties').chmod(0o440)
            values = {
                'coordinator': 'true', 'node-scheduler.include-coordinator': 'true',
                'http-server.authentication.type': 'JWT', 'http-server.http.enabled': 'false',
                'http-server.https.enabled': 'true', 'http-server.https.port': '8443',
                'http-server.https.keystore.path': str(etc / 'tls.pem'),
                'internal-communication.https.required': 'true',
                'internal-communication.https.keystore.path': str(etc / 'tls.pem'),
                'internal-communication.https.truststore.path': str(etc / 'public.pem'),
                'internal-communication.shared-secret': 'unit-fixture',
                'discovery.uri': 'https://127.0.0.1:8443',
                'http-server.authentication.jwt.key-file': 'https://issuer.invalid/jwks',
                'http-server.authentication.jwt.required-issuer': 'https://issuer.invalid',
                'http-server.authentication.jwt.required-audience': 'trino',
                'http-server.authentication.jwt.principal-field': 'sub',
            }

            def run(config, insecure='false', crypto='hybrid-pq', config_text=None, ingress='direct'):
                path = etc / 'config.properties'
                if path.exists():
                    path.chmod(0o640)
                path.write_text(config_text if config_text is not None else ''.join(f'{k}={v}\n' for k, v in config.items()))
                path.chmod(0o440)
                environment = {k: v for k, v in os.environ.items()
                               if k not in ('JAVA_TOOL_OPTIONS', 'JDK_JAVA_OPTIONS', '_JAVA_OPTIONS')}
                environment['TRINO_UBI_ALLOW_INSECURE'] = insecure
                environment['TRINO_CRYPTO_PROFILE'] = crypto
                environment['TRINO_UBI_INGRESS'] = ingress
                return subprocess.run(['bash', '-c', script], env=environment, capture_output=True, text=True)

            node_path = etc / 'node.properties'
            original_node = node_path.read_text()

            def write_node(extra):
                node_path.chmod(0o640)
                base_node = original_node
                if 'node.internal-address=' in extra:
                    base_node = ''.join(line + '\n' for line in original_node.splitlines()
                                        if not line.startswith('node.internal-address='))
                node_path.write_text(base_node + extra)
                node_path.chmod(0o440)

            proxy = values | {
                'http-server.http.enabled': 'true', 'http-server.https.port': '8444',
                'discovery.uri': 'https://127.0.0.1:8444',
                'http-server.process-forwarded': 'true',
                'http-server.authentication.allow-insecure-over-http': 'false',
            }
            good_node = 'node.bind-ip=127.0.0.1\nnode.internal-address=127.0.0.1\n'
            write_node(good_node)
            for port in (None, '8081', '18081'):
                config = proxy if port is None else proxy | {'http-server.http.port': port}
                result = run(config, ingress='loopback-proxy')
                self.assertEqual(result.returncode, 0, result.stderr)
            for ingress in ('', 'proxy', 'LOOPBACK-PROXY'):
                result = run(values, ingress=ingress)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('TRINO_UBI_INGRESS', result.stderr)
            result = run(proxy, insecure='true', ingress='loopback-proxy')
            self.assertNotEqual(result.returncode, 0)
            for auth_type in ('', 'PASSWORD', 'JWT,PASSWORD', 'jwt', 'CERTIFICATE'):
                result = run(proxy | {'http-server.authentication.type': auth_type}, ingress='loopback-proxy')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('requires exactly JWT', result.stderr)
            for extra in ('', 'node.bind-ip=0.0.0.0\n', 'node.bind-ip=::\n',
                          'node.bind-ip=localhost\n', 'node.bind-ip=127.0.0.2\n',
                          'node.bind-ip=::1\n', good_node + 'node.ip=0.0.0.0\n'):
                write_node(extra)
                result = run(proxy, ingress='loopback-proxy')
                self.assertNotEqual(result.returncode, 0, extra)
            write_node(good_node)
            for key, value in (
                ('http-server.http.enabled', 'false'), ('http-server.https.enabled', 'false'),
                ('http-server.https.port', '8443'), ('discovery.uri', 'https://other:8444'),
                ('http-server.process-forwarded', 'false'),
                ('http-server.authentication.allow-insecure-over-http', 'true'),
                ('internal-communication.https.required', 'false'),
                ('internal-communication.shared-secret', ''),
                ('node.bind-ip', '0.0.0.0'),
                ('http-server.http.port', '8443'), ('http-server.http.port', '8444'),
                ('http-server.http.port', ''), ('http-server.http.port', '08081'), ('http-server.http.port', '80'),
                ('http-server.http.port', '65536'), ('http-server.http.port', 'localhost'),
            ):
                result = run(proxy | {key: value}, ingress='loopback-proxy')
                self.assertNotEqual(result.returncode, 0, (key, value))
            for key in proxy:
                if key in ('http-server.authentication.allow-insecure-over-http',):
                    continue  # Omitted is the safe upstream/guard default.
                result = run({k: v for k, v in proxy.items() if k != key}, ingress='loopback-proxy')
                self.assertNotEqual(result.returncode, 0, key)
            write_node('')

            for profile in ('PASSWORD', 'JWT'):
                result = run(values | {'http-server.authentication.type': profile})
                self.assertEqual(result.returncode, 0, result.stderr)
            result = run(values | {'http-server.authentication.jwt.key-file': str(etc / 'public.pem')})
            self.assertEqual(result.returncode, 0, result.stderr)
            for key in values:
                if key in ('coordinator', 'node-scheduler.include-coordinator', 'http-server.authentication.type'):
                    continue
                for insecure in ('false', 'true'):
                    with self.subTest(missing=key, insecure=insecure):
                        result = run({k: v for k, v in values.items() if k != key}, insecure)
                        self.assertNotEqual(result.returncode, 0, result.stderr)
                        self.assertIn('trino-entrypoint:', result.stderr)
            for key_source in ('', 'http://issuer.invalid/jwks', 'https://', 'relative.pem',
                               'https://user:pass@issuer.invalid/jwks', 'https://issuer.invalid/#fragment'):
                result = run(values | {'http-server.authentication.jwt.key-file': key_source})
                self.assertNotEqual(result.returncode, 0, key_source)
            for profile in ('JWT,PASSWORD', 'PASSWORD,JWT', 'jwt', 'Jwt', 'password,jwt'):
                result = run(values | {'http-server.authentication.type': profile}, 'true')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('mixed authentication', result.stderr)

            for crypto in ('hybrid-pq', 'classical-compat'):
                for variant in ('java25', 'java27-qualification'):
                    (root / 'variant').write_text(variant + '\n')
                    result = run(values, crypto=crypto)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn('protocols=TLSv1.3', result.stderr)
                    self.assertEqual('groups=X25519MLKEM768,' in result.stderr,
                                     variant == 'java27-qualification' and crypto == 'hybrid-pq')
            (root / 'variant').write_text('java25\n')
            for crypto in ('', 'auto', 'cnsa2', 'HYBRID-PQ', 'hybrid-pq,classical-compat'):
                result = run(values, crypto=crypto)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('unknown or unavailable', result.stderr)
            for key, value in (('jdk.tls.namedGroups', 'weak'),
                               ('http-server.https.included-cipher', 'TLS_RSA_WITH_3DES_EDE_CBC_SHA'),
                               ('jwk.http-client.protocols', 'TLSv1.2')):
                result = run(values | {key: value})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('TLS algorithm overrides', result.stderr)
            native = etc / 'access-control.properties'
            native.write_text('access-control.name=opa\nopa.http-client.https.included-cipher=unknown\n')
            native.chmod(0o440)
            result = run(values)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('TLS algorithm overrides', result.stderr)
            native.unlink()
            catalog = etc / 'catalog' / 'env.properties'
            catalog.parent.mkdir()
            catalog.write_text('connector.name=${ENV:CONNECTOR}\n'
                               'endpoint=https://${ENV:HOST}:${ENV:PORT}/v1\n')
            catalog.chmod(0o440)
            result = run(values)
            self.assertEqual(result.returncode, 0, result.stderr)
            for key in ('client.protocols', 'client.included-cipher', 'jdk.tls.namedGroups', 'client.provider'):
                for value in ('literal', '${ENV:TLS_OVERRIDE}', 'prefix-${ENV:TLS_OVERRIDE}-suffix'):
                    with self.subTest(crypto_key=key, value=value):
                        catalog.chmod(0o640)
                        catalog.write_text(f'connector.name=tpch\n{key}={value}\n')
                        catalog.chmod(0o440)
                        result = run(values)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn('TLS algorithm overrides', result.stderr)
                        if '${ENV:' in value:
                            self.assertIn('cannot use unresolved catalog ENV values', result.stderr)
            catalog.unlink()
            # Every strict reader still rejects ENV references, escapes,
            # continuations, control characters, duplicate and malformed keys.
            for filename in ('config.properties', 'node.properties', 'password-authenticator.properties',
                             'access-control.properties', 'client-keystore.properties'):
                path = etc / filename
                saved = path.read_text() if path.exists() else None
                for contents, diagnostic in (
                    ('test=${ENV:X}\n', 'unsupported escape or interpolation'),
                    ('test=PASS\\u0057ORD\n', 'unsupported escape or interpolation'),
                    ('test=line\\\ncontinued\n', 'unsupported escape or interpolation'),
                    ('test=value\t\n', 'unsupported escape or interpolation'),
                    ('test=one\ntest=two\n', 'duplicate property'),
                    ('test:value\n', 'invalid key=value'),
                ):
                    with self.subTest(strict_file=filename, contents=contents):
                        # Config is rewritten by run(); other files are mounted intact.
                        if filename == 'config.properties':
                            result = run(values, config_text=contents)
                        else:
                            if path.exists():
                                path.chmod(0o640)
                            path.write_text(contents)
                            path.chmod(0o440)
                            result = run(values | {'http-server.authentication.type': 'PASSWORD'})
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(diagnostic, result.stderr)
                if filename != 'config.properties':
                    path.chmod(0o640)
                    if saved is None:
                        path.unlink()
                    else:
                        path.write_text(saved)
                        path.chmod(0o440)
            original = script
            script = script.replace(str(keytool), '/bin/false')
            result = run(values)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('group/provider unavailable', result.stderr)
            script = original
            keytool.chmod(0o700)
            keytool.write_text('#!/bin/sh\nprintf "%s\\n" TLSv1.3 TLS_AES_256_GCM_SHA384\n')
            result = run(values)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('cipher unavailable: TLS_AES_128_GCM_SHA256', result.stderr)
            keytool.write_text('#!/bin/sh\nprintf "%s\\n" TLSv1.3 TLS_AES_256_GCM_SHA384 '
                               'TLS_AES_128_GCM_SHA256 TLS_CHACHA20_POLY1305_SHA256\n')
            keytool.chmod(0o500)

            profile = etc / 'client-keystore.properties'
            for contents, diagnostic in (
                ('', 'secret file'),
                ('type=PKCS12\n', 'requires only path, type and password-file'),
                ('path=/missing\ntype=JKS\npassword-file=/missing\n', 'type must be PKCS12'),
                ('path=relative\ntype=PKCS12\npassword-file=/missing\n', 'requires absolute'),
                ('path=/missing\ntype=PKCS12\npassword-file=/missing\n', 'requires absolute'),
                ('path=/missing\npath=/other\ntype=PKCS12\npassword-file=/missing\n', 'duplicate property'),
                ('path=/missing\ntype=PKCS12\npassword-file=/missing\noptions=-Dunsafe=true\n', 'requires only'),
            ):
                profile.chmod(0o640) if profile.exists() else None
                profile.write_text(contents)
                profile.chmod(0o440)
                for insecure in ('false', 'true'):
                    with self.subTest(contents=contents, insecure=insecure):
                        result = run(values, insecure)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(diagnostic, result.stderr)
            profile.unlink()
            profile.symlink_to(etc / 'absent-profile')
            result = run(values)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('must be a regular file, not a symlink', result.stderr)
