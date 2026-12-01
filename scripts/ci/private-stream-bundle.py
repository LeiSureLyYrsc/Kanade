"""Assemble privately distributed portable ZIPs without extracting or running their contents."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, ZipFile


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def assemble(source, binary, exe, target, source_sha256):
    if sha(source) != source_sha256.lower():
        raise ValueError('Portable package hash differs from the reviewed digest')
    digest = sha(binary)
    if target.exists():
        raise ValueError('Refusing to overwrite an existing bundle')
    pending = target.with_suffix('.zip.part')
    try:
        with ZipFile(source) as z, ZipFile(pending, 'x', ZIP_DEFLATED) as out:
            names = set()
            for e in z.infolist():
                parts = e.filename.replace('\\', '/').split('/')
                if e.is_dir():
                    parts = parts[:-1]
                if not parts or any(s in ('', '.', '..') or ':' in s for s in parts):
                    raise ValueError('Unexpected path in source package')
                name = '/'.join(parts).casefold()
                if name in names or parts[-1].casefold() == 'kanade-sidecar.exe':
                    raise ValueError('Duplicate entry or unexpected embedded transport')
                names.add(name)
            # The real parent executable must embed this crypto pin. Presence does
            # not prove enforcement by itself; the reviewed source and same-SHA
            # native tests are a separate release gate.
            executable = z.read(exe)
            if executable[:2] != b'MZ' or digest.encode() not in executable:
                raise ValueError('Parent executable does not contain the approved transport digest')
            for e in z.infolist():
                out.writestr(e, z.read(e))
            out.write(binary, str(PurePosixPath(exe).parent / 'kanade-sidecar.exe'))
        pending.rename(target)
    finally:
        pending.unlink(missing_ok=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('sidecar', 'provenance', 'moonlight', 'sunshine', 'out'):
        p.add_argument('--' + name, type=Path, required=True)
    for name in ('moonlight-sha256', 'sunshine-sha256', 'sidecar-source-sha'):
        p.add_argument('--' + name, required=True)
    a = p.parse_args()
    if os.getenv('GITHUB_ACTIONS') and os.getenv('KANADE_PRIVATE_REPOSITORY') != 'true':
        p.error('Private repository verification is required in CI')
    meta = json.loads(a.provenance.read_text(encoding='utf-8-sig'))
    if (meta.get('sha256', '').lower() != sha(a.sidecar) or meta.get('file') != 'kanade-sidecar.exe'
            or meta.get('source_sha') != a.sidecar_source_sha or meta.get('architecture') != 'windows-amd64'):
        p.error('Transport provenance mismatch')
    a.out.mkdir(parents=True, exist_ok=True)
    products = [('Moonlight', a.moonlight, 'Moonlight.exe', a.moonlight_sha256),
                ('Sunshine', a.sunshine, 'Sunshine/sunshine.exe', a.sunshine_sha256)]
    report = dict(sidecar_source=a.sidecar_source_sha, sidecar_sha256=sha(a.sidecar), packages={})
    for name, src, exe, digest in products:
        dst = a.out / (name + '-Kanade-transport-win64.zip')
        assemble(src, a.sidecar, exe, dst, digest)
        report['packages'][dst.name] = dict(original_sha256=digest, sha256=sha(dst))
    (a.out/'provenance.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
