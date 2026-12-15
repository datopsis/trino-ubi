"""Kernel socket evidence must identify only the configured IPv4 loopback."""
import unittest

from ingress_runtime import is_loopback_socket


class SocketEvidenceTests(unittest.TestCase):
    def test_exact_native_and_mapped_ipv4_loopback(self):
        self.assertTrue(is_loopback_socket('tcp', '0100007F'))
        self.assertTrue(is_loopback_socket('tcp6', '0000000000000000FFFF00000100007F'))

    def test_wildcards_other_interfaces_and_mismatched_tables_fail(self):
        for table, address in (
            ('tcp', '00000000'), ('tcp', '0200007F'), ('tcp', '020011AC'),
            ('tcp6', '00000000000000000000000000000000'),
            ('tcp6', '0000000000000000FFFF0000020011AC'),
            ('tcp6', '0000000000000000FFFF00000200007F'),
            ('tcp6', '00000000000000000000000001000000'),
            ('tcp6', '0100007F'), ('tcp', '0000000000000000FFFF00000100007F'),
        ):
            with self.subTest(table=table, address=address):
                self.assertFalse(is_loopback_socket(table, address))
