#!/usr/bin/env python3
"""CI-only OpenSSL 3.5 CLI from pinned, signed UBI RPMs; no runtime additions."""
import argparse
import json
import shlex
import subprocess
import tempfile
from pathlib import Path

from artifacts import ROOT, download, verify_keys, selected_lock


def acquire(arch):
    verify_keys(selected_lock())
    packages = json.loads((ROOT / 'artifacts/tls-tools.lock.json').read_text())[arch]
    if {p['name'] for p in packages} != {'openssl', 'openssl-libs'} or len(packages) != 2:
        raise ValueError('unexpected TLS tool closure')
    destination = ROOT / '.cache/tls-tools' / arch
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        database = str(Path(temp) / 'rpmdb')
        subprocess.run(['rpm', '--dbpath', database, '--initdb'], check=True)
        subprocess.run(['rpm', '--dbpath', database, '--import', str(ROOT / 'artifacts/keys/redhat.asc')], check=True)
        for item in packages:
            path = download(item)
            result = subprocess.check_output(['rpmkeys', '--dbpath', database, '--checksig', str(path)], text=True)
            if 'signatures OK' not in result or 'NOT OK' in result:
                raise ValueError('TLS tool RPM signature failed')
            nevra = subprocess.check_output(['rpm', '--dbpath', database, '-qp', '--qf',
                                             '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}', str(path)], text=True)
            if nevra != item['nevra']:
                raise ValueError('TLS tool NEVRA mismatch')
            # Exact digest-pinned Red Hat archives; cpio refuses absolute paths.
            with tempfile.TemporaryFile() as archive:
                subprocess.run(['rpm2cpio', str(path)], stdout=archive, check=True)
                archive.seek(0)
                subprocess.run(['cpio', '-idm', '--no-absolute-filenames'], stdin=archive,
                               cwd=destination, check=True, stdout=subprocess.DEVNULL)
    wrapper = destination / 'openssl'
    wrapper.write_text('#!/bin/sh\nexec env OPENSSL_CONF=/dev/null LD_LIBRARY_PATH=' +
                       shlex.quote(str(destination / 'usr/lib64')) + ' ' +
                       shlex.quote(str(destination / 'usr/bin/openssl')) + ' "$@"\n')
    wrapper.chmod(0o755)
    subprocess.run([str(wrapper), 'version', '-a'], check=True)
    return wrapper


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--arch', choices=('amd64', 'arm64'), required=True)
    print(acquire(parser.parse_args().arch))
