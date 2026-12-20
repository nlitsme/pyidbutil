"""Tests for idbtool.do_repair (identity layer rebuild of v950 databases)."""
import contextlib
import hashlib
import io
import struct
import tempfile
from pathlib import Path
import unittest

import idblib
import idbtool

try:
    from compression import zstd  # noqa: F401
except ImportError:
    try:
        from backports import zstd  # noqa: F401
    except ImportError:
        zstd = None

BASE = 0xFF00000000000000
ROOT = BASE + 2
LOADER = BASE + 0x50
OTHER = BASE + 0x99


def key(nid, tag, index=None):
    k = b'.' + struct.pack('>Q', nid) + tag
    if index is None:
        return k
    return k + (struct.pack('>q', index) if index < 0
                else struct.pack('>Q', index))


def name(text):
    return b'N' + text.encode()


def nid_value(nid):
    return struct.pack('<Q', nid)


def write_db(path, records):
    with open(path, 'wb') as out:
        writer = idblib.IDBFile.create(out, fileversion=950, magic='IDA2')
        section = writer.allocatesection(idblib.ID0File, compression=3,
                                         pagesize=512)
        for k, v in sorted(records.items()):
            section.write(k, v)
        section.close()
        writer.close()


def read_records(path):
    with open(path, 'rb') as fh:
        idb = idblib.IDBFile(fh)
        id0 = idb.getsection(idblib.ID0File)
        out = {}
        cur = id0.btree.find('ge', b'')
        while not cur.eof():
            out[cur.getkey()] = cur.getval()
            cur.next()
        idb.close()
        return out


@unittest.skipIf(zstd is None, 'requires compression.zstd/backports.zstd')
class RepairTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.source = self.dir / 'source.i64'
        self.damaged = self.dir / 'damaged.i64'
        self.output = self.dir / 'out.i64'
        write_db(self.source, {
            name('Root Node'): nid_value(ROOT),
            name('$ loader name'): nid_value(LOADER),
            key(ROOT, b'A', -1): nid_value(930),
            key(ROOT, b'S', 1303): b'9.3\x00',
            key(ROOT, b'S', 1302): b'\x11' * 16,
            key(ROOT, b'S', 1349): b'\x22' * 32,
            key(ROOT, b'V'): b'source.bin\x00',
            key(ROOT, b'S', 0x41b994): b'params',
            key(LOADER, b'N'): b'$ loader name\x00',
            key(LOADER, b'S', 0): b'macho\x00',
        })
        write_db(self.damaged, {
            name('$ loader name'): nid_value(LOADER),
            key(ROOT, b'V'): bytes(12),
            key(OTHER, b'S', 0): b'keep me',
        })

    def repair(self, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            idbtool.do_repair(str(self.damaged), str(self.output),
                              str(self.source), **kwargs)
        return read_records(self.output)

    def test_placeholder_name_without_input_file(self):
        recs = self.repair()
        self.assertEqual(recs[key(ROOT, b'V')], b'out\x00')
        self.assertNotIn(key(ROOT, b'S', 1302), recs)
        self.assertNotIn(key(ROOT, b'S', 1349), recs)
        self.assertEqual(recs[name('Root Node')], nid_value(ROOT))
        self.assertEqual(recs[key(ROOT, b'S', 1303)], b'9.5\x00')
        self.assertEqual(recs[key(OTHER, b'S', 0)], b'keep me')
        self.assertEqual(recs[key(LOADER, b'S', 0)], b'macho\x00')

    def test_input_file_restores_path_and_hashes(self):
        binary = self.dir / 'target.bin'
        binary.write_bytes(b'hello world' * 1000)
        recs = self.repair(input_file=str(binary))
        data = binary.read_bytes()
        self.assertEqual(recs[key(ROOT, b'V')],
                         str(binary).encode() + b'\x00')
        self.assertEqual(recs[key(ROOT, b'S', 1302)],
                         hashlib.md5(data).digest())
        self.assertEqual(recs[key(ROOT, b'S', 1349)],
                         hashlib.sha256(data).digest())

    def test_missing_input_file(self):
        with self.assertRaises(ValueError):
            self.repair(input_file=str(self.dir / 'nope.bin'))
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
