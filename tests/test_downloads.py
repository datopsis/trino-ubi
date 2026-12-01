"""Mock network failures: no real downloads or backoff waits in unit tests."""
import hashlib
import io
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import downloads


class DownloadTests(unittest.TestCase):
    def test_transient_failures_are_bounded_and_back_off(self):
        url = 'https://example.invalid/artifact'
        errors = [TimeoutError(), ConnectionResetError(), urllib.error.URLError('connection'),
                  *[urllib.error.HTTPError(url, code, '', {}, None) for code in (429, 500, 503, 599)]]
        for error in errors:
            with self.subTest(error=error), patch.object(downloads.urllib.request, 'build_opener') as build, \
                    patch.object(downloads.time, 'sleep') as sleep:
                build.return_value.open.side_effect = [error, error, io.BytesIO(b'ok')]
                self.assertEqual(downloads.get(url), b'ok')
                self.assertEqual([call.args for call in sleep.call_args_list], [(1,), (2,)])
                build.return_value.open.side_effect = error
                with self.assertRaises(type(error)):
                    downloads.get(url)
                self.assertEqual(build.return_value.open.call_count, 6)

    def test_other_http_errors_never_retry(self):
        for code in (400, 401, 403, 404, 408):
            with self.subTest(code=code), patch.object(downloads.urllib.request, 'build_opener') as build, \
                    patch.object(downloads.time, 'sleep') as sleep:
                build.return_value.open.side_effect = urllib.error.HTTPError('https://x', code, '', {}, None)
                with self.assertRaises(urllib.error.HTTPError):
                    downloads.get('https://x')
                sleep.assert_not_called()
                self.assertEqual(build.return_value.open.call_count, 1)

    def test_integrity_is_checked_after_retry_before_use(self):
        expected = {'url': 'https://x', 'size': 2, 'sha256': hashlib.sha256(b'ok').hexdigest()}
        for data, message in [(b'bad', 'size mismatch'), (b'no', 'SHA-256 mismatch'), (b'ok', None)]:
            with self.subTest(data=data), patch.object(downloads.urllib.request, 'build_opener') as build, \
                    patch.object(downloads.time, 'sleep'):
                build.return_value.open.side_effect = [TimeoutError(), io.BytesIO(data)]
                if message:
                    with self.assertRaisesRegex(ValueError, message):
                        downloads.get(expected['url'], expected)
                else:
                    self.assertEqual(downloads.get(expected['url'], expected), data)
                self.assertEqual(build.return_value.open.call_count, 2)

    def test_https_only_including_redirects(self):
        with self.assertRaises(ValueError):
            downloads.get('http://x')
        with self.assertRaises(ValueError):
            downloads.HTTPSRedirect().redirect_request(Mock(), None, 302, '', {}, 'http://x')
