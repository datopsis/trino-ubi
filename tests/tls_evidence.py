"""Bounded ServerHello evidence, without retaining credentials or TLS secrets."""
import contextlib
import os
import socket
import struct
import subprocess
import threading
import time

OPENSSL = os.environ.get('TLS_OPENSSL', 'openssl')
GROUPS = {29: 'X25519', 23: 'secp256r1', 4588: 'X25519MLKEM768'}
CIPHERS = {4865: 'TLS_AES_128_GCM_SHA256', 4866: 'TLS_AES_256_GCM_SHA384',
           4867: 'TLS_CHACHA20_POLY1305_SHA256'}


def server_hello(data):
    """Return selected (not offered) values from a complete TLS 1.3 ServerHello."""
    handshake = bytearray()
    while len(data) >= 5:
        kind, _, size = struct.unpack('!BHH', data[:5])
        if len(data) < size + 5:
            return None
        record, data = data[5:5 + size], data[5 + size:]
        if kind != 22:
            continue
        handshake.extend(record)
        if len(handshake) < 4:
            continue
        length = int.from_bytes(handshake[1:4], 'big')
        if len(handshake) < length + 4:
            continue
        if handshake[0] != 2:
            raise ValueError('expected ServerHello')
        body = handshake[4:4 + length]
        # HelloRetryRequest has a fixed random and is not negotiation evidence.
        if body[2:34].hex() == 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c':
            handshake = handshake[4 + length:]
            continue
        offset = 35 + body[34]
        cipher = int.from_bytes(body[offset:offset + 2], 'big')
        offset += 3
        end = offset + 2 + int.from_bytes(body[offset:offset + 2], 'big')
        offset += 2
        extensions = {}
        while offset < end:
            kind, size = struct.unpack('!HH', body[offset:offset + 4])
            offset += 4
            if kind in extensions or offset + size > end:
                raise ValueError('invalid ServerHello extensions')
            extensions[kind] = body[offset:offset + size]
            offset += size
        if extensions.get(43) != b'\x03\x04' or 51 not in extensions:
            raise ValueError('TLS below 1.3 or missing selected key share')
        group = int.from_bytes(extensions[51][:2], 'big')
        if group not in GROUPS or cipher not in CIPHERS:
            raise ValueError('unknown negotiated group or cipher')
        return {'protocol': 'TLSv1.3', 'group': GROUPS[group], 'cipher': CIPHERS[cipher]}
    return None


class Relay:
    """CI-only transparent relay captures only the bounded initial ServerHello."""
    def __init__(self, host, port, bind='127.0.0.1'):
        self.target = host, port
        self.listener = socket.create_server((bind, 0))
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.stopped = threading.Event()
        self.evidence = []
        self.errors = []
        self.connections = []
        self.workers = []
        self.worker = threading.Thread(target=self.accept)
        self.worker.start()

    def accept(self):
        while not self.stopped.is_set():
            try:
                client, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                server = socket.create_connection(self.target, timeout=5)
            except OSError:
                client.close()
                continue
            server.settimeout(None)
            self.connections.extend((client, server))
            for source, target, capture in ((client, server, False), (server, client, True)):
                worker = threading.Thread(target=self.pump, args=(source, target, capture))
                self.workers.append(worker)
                worker.start()

    def pump(self, source, target, capture):
        pending = bytearray()
        try:
            while chunk := source.recv(16384):
                if capture:
                    pending.extend(chunk)
                    if len(pending) > 65536:
                        raise ValueError('ServerHello evidence exceeds bound')
                    selected = server_hello(pending)
                    if selected:
                        self.evidence.append(selected)
                        capture = False
                        pending.clear()
                target.sendall(chunk)
        except ValueError as error:
            self.errors.append(str(error))
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                target.shutdown(socket.SHUT_WR)

    def close(self):
        self.stopped.set()
        self.listener.close()
        self.worker.join(timeout=5)
        for connection in self.connections:
            with contextlib.suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)
            connection.close()
        for worker in self.workers:
            worker.join(timeout=5)
            assert not worker.is_alive()
        assert not self.worker.is_alive()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def assert_evidence(relay, expected, hop, profile='hybrid-pq'):
    assert not relay.errors, relay.errors
    assert relay.evidence, f'no negotiated ServerHello on {hop}'
    for selected in relay.evidence:
        assert selected['group'] == expected, (hop, selected, expected)
        assert selected['protocol'] == 'TLSv1.3', selected
        print(f'PASS TLS profile={profile} hop={hop} fresh_handshake=true '
              f'protocol={selected["protocol"]} group={selected["group"]} cipher={selected["cipher"]}', flush=True)


@contextlib.contextmanager
def jwks_server(material, cert, key, ca=None, protocol='-tls1_3'):
    """OpenSSL 3.5 serves only a test JWKS, with actual Java-client wire evidence."""
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    authentication = ['-Verify', '1', '-verify_return_error', '-CAfile', str(ca)] if ca else []
    process = subprocess.Popen([OPENSSL, 's_server', '-accept', f'127.0.0.1:{port}',
                                '-cert', str(cert), '-key', str(key), '-HTTP', '-quiet',
                                protocol, '-groups', 'X25519MLKEM768:X25519:P-256', *authentication],
                               cwd=material, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            assert process.poll() is None, 'OpenSSL test server exited'
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise AssertionError('OpenSSL test server readiness timeout')
        with Relay('127.0.0.1', port, bind='0.0.0.0') as relay:
            yield relay
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def inbound(base, ca, hybrid, profile='hybrid-pq'):
    from urllib.parse import urlsplit
    uri = urlsplit(base)
    tests = [('X25519', 'X25519')]
    if hybrid and profile == 'hybrid-pq':
        tests.insert(0, ('X25519MLKEM768', 'X25519MLKEM768'))
    for offered, expected in tests:
        with Relay(uri.hostname, uri.port) as relay:
            result = subprocess.run([OPENSSL, 's_client', '-connect', f'127.0.0.1:{relay.port}',
                                     '-CAfile', str(ca), '-verify_return_error', '-verify_ip', '127.0.0.1',
                                     '-tls1_3', '-groups', offered], input='GET /v1/info HTTP/1.0\r\n\r\n',
                                    text=True, capture_output=True, timeout=15)
            assert result.returncode == 0, result.stderr
        assert_evidence(relay, expected, 'openssl-to-Trino-HTTPS', profile)
    # TLS 1.2 is refused by the actual listener, even if Jetty sets protocols itself.
    result = subprocess.run([OPENSSL, 's_client', '-connect', f'{uri.hostname}:{uri.port}',
                             '-CAfile', str(ca), '-verify_return_error', '-tls1_2'],
                            input='', text=True, capture_output=True, timeout=15)
    assert result.returncode != 0, 'Trino admitted TLS 1.2'
    print(f'PASS TLS profile={profile} hop=openssl-to-Trino-HTTPS TLSv1.2 refused', flush=True)
    if profile == 'classical-compat' or not hybrid:
        result = subprocess.run([OPENSSL, 's_client', '-connect', f'{uri.hostname}:{uri.port}',
                                 '-CAfile', str(ca), '-verify_return_error', '-tls1_3',
                                 '-groups', 'X25519MLKEM768'], input='', text=True,
                                capture_output=True, timeout=15)
        assert result.returncode != 0, 'classical profile admitted ML-KEM'
        print(f'PASS TLS profile={profile} hybrid-only client refused (classical residual on Java 25)', flush=True)
