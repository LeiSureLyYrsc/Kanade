import runpy
from pathlib import Path
from zipfile import ZipFile

import pytest


bundle = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/ci/private-stream-bundle.py'))


@pytest.mark.parametrize('exe', ['Moonlight.exe', 'Sunshine/sunshine.exe'])
def test_transport_packaging_preserves_parent_and_proves_pin(tmp_path, exe):
    sidecar = tmp_path/'kanade-sidecar.exe'
    sidecar.write_bytes(b'fixture-only transport')
    parent = b'MZ' + bundle['sha'](sidecar).encode()
    original = tmp_path/'original.zip'
    final = tmp_path/'bundle.zip'
    with ZipFile(original, 'w') as z:
        z.writestr(exe, parent)
        z.writestr('keep.dat', b'unchanged')
    bundle['assemble'](original, sidecar, exe, final, bundle['sha'](original))
    with ZipFile(final) as z:
        assert z.read(exe) == parent and z.read('keep.dat') == b'unchanged'
        assert z.read((Path(exe).parent/'kanade-sidecar.exe').as_posix()) == sidecar.read_bytes()
    sidecar.write_bytes(b'unapproved')
    with pytest.raises(ValueError, match='approved transport digest'):
        bundle['assemble'](original, sidecar, exe, tmp_path/'mismatch.zip', bundle['sha'](original))
    assert not (tmp_path/'mismatch.zip').exists()
