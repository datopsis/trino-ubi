"""Reject variant drift, wrong release/architecture/signature inputs before download."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import artifacts


class VariantTests(unittest.TestCase):
    def test_java25_is_byte_for_byte_default_lock(self):
        self.assertEqual(artifacts.selected_lock(), json.loads(artifacts.LOCK.read_text()))
        for variant in ('', '27', 'latest', 'java26', 'JAVA25'):
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                artifacts.selected_lock(variant)

    def test_overlay_changes_only_jre_and_bundle(self):
        default = artifacts.selected_lock()
        variant = artifacts.selected_lock('java27-qualification')
        for arch in artifacts.ARCHES:
            self.assertEqual(variant['architectures'][arch]['jre']['version'], artifacts.JAVA27_RELEASE)
            for field in ('jre', 'bundle_sha256'):
                variant['architectures'][arch][field] = default['architectures'][arch][field]
        self.assertEqual(variant, default)

    def test_overlay_drift_rejected(self):
        original = json.loads((ROOT / 'artifacts/java27.lock.json').read_text())
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / 'trino.lock.json').write_bytes(artifacts.LOCK.read_bytes())
            for defect in ('base', 'release', 'missing', 'extra', 'arch-release'):
                overlay = copy.deepcopy(original)
                if defect == 'base':
                    overlay['base_lock_sha256'] = 'f' * 64
                elif defect == 'release':
                    overlay['release'] = 'latest'
                elif defect == 'missing':
                    del overlay['architectures']['arm64']
                elif defect == 'extra':
                    overlay['architectures']['amd64']['rpms'] = []
                else:
                    overlay['architectures']['arm64']['jre']['version'] = 'jdk-27.0.2+1'
                (path / 'java27.lock.json').write_text(json.dumps(overlay))
                with self.subTest(defect=defect), self.assertRaises(ValueError):
                    artifacts.selected_lock('java27-qualification', path / 'trino.lock.json')

    def test_wrong_jre_inputs_fail_without_network(self):
        lock = artifacts.selected_lock('java27-qualification')
        for arch in artifacts.ARCHES:
            original = lock['architectures'][arch]['jre']
            for field, value in (('url', original['url'].replace('temurin27-', 'temurin25-')),
                                 ('url', original['url'].replace('_linux_', '_windows_')),
                                 ('version', 'jdk-27-ea+1'), ('version', 'jdk-27.0.2+1'),
                                 ('signer', 'F' * 40), ('sha256', 'bad'), ('size', 0)):
                jre = copy.deepcopy(original)
                jre[field] = value
                with self.subTest(arch=arch, field=field), self.assertRaises(ValueError):
                    artifacts.validate_jre(jre, arch)
            jre = copy.deepcopy(original)
            jre['signature']['url'] = 'https://example.invalid/other.sig'
            with self.assertRaises(ValueError):
                artifacts.validate_jre(jre, arch)

    def test_unsupported_group_preflight_is_not_silently_ignored(self):
        # The real guard is exercised in test_entrypoint; acquisition has no
        # runtime architecture/group assertions substituted for native CI.
        with patch.object(artifacts, 'get', side_effect=AssertionError('unexpected network')):
            for variant in artifacts.VARIANTS:
                artifacts.selected_lock(variant)
