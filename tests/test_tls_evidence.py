"""Synthetic wire records exercise selected-group evidence, not offered values."""
import struct
import unittest

from tls_evidence import server_hello


def hello(group=4588, protocol=b'\x03\x04', cipher=4866, retry=False):
    def extension(kind, data):
        return struct.pack('!HH', kind, len(data)) + data
    extensions = extension(43, protocol) + extension(51, struct.pack('!HH', group, 1) + b'x')
    random = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c') if retry else b'x' * 32
    body = b'\x03\x03' + random + b'\0' + struct.pack('!HBH', cipher, 0, len(extensions)) + extensions
    handshake = b'\x02' + len(body).to_bytes(3, 'big') + body
    return struct.pack('!BHH', 22, 0x303, len(handshake)) + handshake


class EvidenceTests(unittest.TestCase):
    def test_selected_hybrid_and_classical(self):
        for group, name in ((4588, 'X25519MLKEM768'), (29, 'X25519'), (23, 'secp256r1')):
            self.assertEqual(server_hello(hello(group)),
                             {'protocol': 'TLSv1.3', 'group': name, 'cipher': 'TLS_AES_256_GCM_SHA384'})

    def test_partial_record_and_retry_are_not_negotiation(self):
        record = hello()
        for size in range(len(record)):
            self.assertIsNone(server_hello(record[:size]))
        self.assertIsNone(server_hello(hello(retry=True)))
        self.assertEqual(server_hello(hello(retry=True) + record)['group'], 'X25519MLKEM768')

    def test_unknown_weak_or_lower_protocol_fails(self):
        for kwargs in ({'group': 1}, {'protocol': b'\x03\x03'}, {'cipher': 10}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                server_hello(hello(**kwargs))
