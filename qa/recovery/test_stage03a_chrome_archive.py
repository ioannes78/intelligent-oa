"""Synthetic ELF metadata checks; no browser archive or execution."""
import importlib.util
import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('chrome_archive', ROOT / 'scripts/dev/check_stage03a_chrome_archive.py')
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


def elf(name=b'libexample.so.1', *, table_address=0x40180, machine=62, entry_count=3):
    buf = bytearray(512)
    h, ph, dyn = CHECK.ELF_HEADER, CHECK.PH, CHECK.DYN
    h.pack_into(buf, 0, b'\x7fELF\x02\x01\x01', 3, machine, 1, 0, h.size, 0, 0, h.size, ph.size, entry_count, 0, 0, 0)
    loader = b'/lib64/ld-linux-x86-64.so.2\x00'
    ph.pack_into(buf, h.size, 1, 5, 0, 0x40000, 0, len(buf), len(buf), 4096)
    ph.pack_into(buf, h.size + ph.size, 2, 6, 0x120, 0x40120, 0, 4 * dyn.size, 4 * dyn.size, 8)
    ph.pack_into(buf, h.size + ph.size * 2, 3, 4, 0x100, 0x40100, 0, len(loader), len(loader), 1)
    buf[0x100:0x100 + len(loader)] = loader
    strings = b'\x00' + name + b'\x00'
    for i, row in enumerate(((1, 1), (5, table_address), (10, len(strings)), (0, 0))):
        dyn.pack_into(buf, 0x120 + i * dyn.size, *row)
    buf[0x180:0x180 + len(strings)] = strings
    return buf


class ChromeArchiveTest(unittest.TestCase):
    def test_static_direct_dependencies_and_sidecar_names_from_zip(self):
        with TemporaryDirectory() as tmp:
            archive = Path(tmp) / 'chrome.zip'
            with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr(CHECK.ENTRY, elf())
                z.writestr('chrome-linux64/libexample.so.1', b'examples, not code')
                z.writestr('chrome-linux64/subdir/libother.so.1', b'not next to chrome')
            loader, names, bundle = CHECK.inspect(archive)
            self.assertEqual('/lib64/ld-linux-x86-64.so.2', loader)
            self.assertEqual(['libexample.so.1'], names)
            self.assertIn('libexample.so.1', bundle)
            self.assertNotIn('libother.so.1', bundle)
            self.assertEqual(['chrome.zip'], [f.name for f in archive.parent.iterdir()])

    def test_rejects_malformed_headers_mappings_and_paths(self):
        for payload in (b'invalid', elf(machine=183), elf(table_address=0x50000), elf(name=b'../bad.so'), elf(entry_count=129)):
            with self.subTest(payload=bytes(payload)[:12]):
                with self.assertRaises(ValueError):
                    CHECK.parse_elf(io.BytesIO(payload), len(payload))
