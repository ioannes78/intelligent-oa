#!/usr/bin/env python3
"""Inspect the Linux x64 Chrome ELF in a verified archive without extracting or executing it."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import zipfile

ENTRY = 'chrome-linux64/chrome'
MAX_ELF = 512 * 1024 * 1024
ELF_HEADER = struct.Struct('<16sHHIQQQIHHHHHH')
PH = struct.Struct('<IIQQQQQQ')
DYN = struct.Struct('<qQ')
LIB = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}')
LOADER = {'/lib64/ld-linux-x86-64.so.2', '/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'}


def need(ok):
    if not ok:
        raise ValueError('unsupported or malformed Linux x64 ELF')


def read_at(stream, size, offset, length):
    need(0 <= offset <= size and 0 <= length <= size - offset)
    stream.seek(offset)
    data = stream.read(length)
    need(len(data) == length)
    return data


def cstring(table, offset):
    need(0 <= offset < len(table))
    end = table.find(b'\0', offset)
    need(end > offset)
    return table[offset:end].decode('ascii')


def parse_elf(stream, size):
    ident, typ, machine, version, _, phoff, _, _, ehsize, phsize, phnum, *_ = ELF_HEADER.unpack(
        read_at(stream, size, 0, ELF_HEADER.size))
    need(ident.startswith(b'\x7fELF\x02\x01\x01') and machine == 62 and typ in {2, 3} and version == 1
         and ehsize == ELF_HEADER.size and phsize == PH.size and 0 < phnum <= 128)
    entries = list(PH.iter_unpack(read_at(stream, size, phoff, phsize * phnum)))
    dynamic = [row for row in entries if row[0] == 2]
    interp = [row for row in entries if row[0] == 3]
    need(len(dynamic) == len(interp) == 1)
    _, _, at, _, _, span, *_ = dynamic[0]
    need(DYN.size <= span <= 65536 and span % DYN.size == 0)
    _, _, interp_at, _, _, interp_span, *_ = interp[0]
    need(2 <= interp_span <= 256)
    raw = read_at(stream, size, interp_at, interp_span)
    loader = cstring(raw, 0)
    need(loader in LOADER and raw.endswith(b'\0'))
    needed, table_va, table_len = [], None, None
    for kind, val in DYN.iter_unpack(read_at(stream, size, at, span)):
        if kind == 0:
            break
        if kind == 1:
            needed.append(val)
        if kind == 5:
            need(table_va is None)
            table_va = val
        if kind == 10:
            need(table_len is None)
            table_len = val
    else:
        need(False)
    need(table_va is not None and table_len is not None and 0 < table_len <= 16 * 1024 * 1024
         and 0 < len(needed) <= 256)
    mapped = []
    for kind, _, at, va, _, span, *_ in entries:
        if kind == 1 and va <= table_va and table_va - va <= span - table_len:
            mapped.append(at + table_va - va)
    need(len(mapped) == 1)
    strings = read_at(stream, size, mapped[0], table_len)
    names = [cstring(strings, value) for value in needed]
    need(all(LIB.fullmatch(name) for name in names) and len(names) == len(set(names)))
    return loader, sorted(names)


def inspect(archive):
    with zipfile.ZipFile(archive) as z:
        items = [info for info in z.infolist() if info.filename == ENTRY]
        if len(items) != 1 or not 0 < items[0].file_size <= MAX_ELF or items[0].flag_bits & 1:
            raise ValueError('expected one bounded, unencrypted Chrome ELF member')
        bundled = {name.removeprefix('chrome-linux64/') for name in z.namelist()
                   if name.startswith('chrome-linux64/') and '/' not in name.removeprefix('chrome-linux64/')}
        with z.open(items[0]) as stream:
            loader, names = parse_elf(stream, items[0].file_size)
    return loader, names, bundled


def host_inventory():
    command = Path('/usr/sbin/ldconfig')
    if not command.is_file():
        return None
    report = subprocess.run([str(command), '-p'], check=True, capture_output=True, text=True, timeout=5,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    return {name for name in re.findall(r'^\s+(\S+) \([^\n]*x86-64[^\n]*\) => /', report.stdout, re.M)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive', type=Path)
    args = p.parse_args()
    try:
        loader, needed, bundled = inspect(args.archive)
        host = host_inventory()
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, NotImplementedError, subprocess.SubprocessError):
        p.exit(1, 'Static inspection refused or archive not readable.\n')
    print(json.dumps({'scope': 'Static direct ELF dependencies only; loader/transitive libs/dlopen/sandbox not tested',
                      'interpreter': loader, 'host_interpreter_present': Path(loader).is_file(), 'direct_needed': needed,
                      'names_in_archive_next_to_chrome': [n for n in needed if n in bundled],
                      'names_not_in_host_x64_cache_or_next_to_chrome': (None if host is None else
                                                                      [n for n in needed if n not in host | bundled]),
                      'browser_runtime': 'NOT-RUN'}, indent=2))


if __name__ == '__main__':
    main()
