import json, subprocess, sys
import pytest
from fixtures import MIB, wasp

def run(*args):
    return subprocess.run([sys.executable, '-m', 'beekeeper', *map(str, args)], capture_output=True, text=True, timeout=60)

@pytest.mark.parametrize('size', [1, 6 * MIB])
def test_generated_fixture_has_zero_key_id(size):
    data, _ = wasp(b'a' * size)
    footer = data[-592:]
    assert footer[:4] == b'WASP'
    assert footer[0x3C:0x44] == bytes(8)

def test_cli_help_and_commands(tmp_path):
    h = run('--help')
    assert h.returncode == 0
    assert 'usage: beekeeper' in h.stdout and 'inspect' in h.stdout and 'salvage' in h.stdout
    src = tmp_path / 'input'; src.mkdir()
    original = b'generated test line\n' * 400000
    encoded, _ = wasp(original)
    f = src / 'sample.txt.wasp'; f.write_bytes(encoded)
    i = run('inspect', f)
    assert i.returncode == 0
    assert json.loads(i.stdout)['original_size'] == len(original)
    out = tmp_path / 'output'
    s = run('salvage', f, '--out', out, '--no-raw')
    assert s.returncode == 0
    recovered = (out / 'sample.txt' / 'text.txt').read_bytes()
    assert recovered and recovered in original
    assert f.read_bytes() == encoded

def test_cli_accepts_only_inspect_and_salvage():
    r = run('other', 'sample.txt.wasp')
    assert r.returncode == 2
