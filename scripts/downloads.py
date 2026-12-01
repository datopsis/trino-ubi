"""HTTPS-only downloads with bounded retries; locked bytes verified before use."""
import hashlib
import http.client
import time
import urllib.error
import urllib.request


class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith('https://'):
            raise ValueError('only HTTPS redirects are allowed')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def verify(data, expected):
    if 'size' in expected and len(data) != expected['size']:
        raise ValueError(f"size mismatch: {expected['url']}")
    if 'sha256' in expected and hashlib.sha256(data).hexdigest() != expected['sha256']:
        raise ValueError(f"SHA-256 mismatch: {expected['url']}")
    return data


def get(url, expected=None, headers=None, with_headers=False):
    if not url.startswith('https://'):
        raise ValueError('only HTTPS acquisition is allowed')
    opener = urllib.request.build_opener(HTTPSRedirect())
    request = urllib.request.Request(url, headers=headers) if headers else url
    for attempt in range(3):
        try:
            with opener.open(request, timeout=120) as response:
                data = verify(response.read(), expected or {'url': url})
                return (data, response.headers) if with_headers else data
        except urllib.error.HTTPError as error:
            if error.code != 429 and not 500 <= error.code <= 599:
                raise
            error.close()
            if attempt == 2:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead):
            if attempt == 2:
                raise
        time.sleep(2 ** attempt)
    raise AssertionError('unreachable')
