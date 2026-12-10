"""Read-only structural check of a decrypted ATJ2127 AFI and its FWIMAGE.FW.

usage: verify_image.py DECRYPTED_AFI.bin [--hex FILE.HEX]

Checks every checksum that tools/repack_fw.py recomputes:
  AFI post-header word sum @0xffc, every AFI entry word sum,
  FWIMAGE.FW directory sum @0x10, u16 header sum @0x1fe, per-entry word sums,
  entry bounds, and (with --hex) the FWU tail word sum.
Exit status 0 only if every check passes. Writes nothing.
"""
import struct
import sys


def sum32(b):
    return sum(struct.unpack('<%dI' % (len(b) // 4), b[:len(b) // 4 * 4])) & 0xffffffff


def sum16(b):
    return sum(struct.unpack('<%dH' % (len(b) // 2), b)) & 0xffff


def check(label, ok, detail=''):
    print('%-4s %s %s' % ('PASS' if ok else 'FAIL', label, detail))
    return ok


def afi_entries(afi):
    for i in range(126):
        off = 0x20 + i * 32
        if afi[off] == 0:
            continue
        name = afi[off:off + 8].decode('ascii', 'replace').rstrip()
        ext = afi[off + 8:off + 11].decode('ascii', 'replace').rstrip()
        addr, foff, size = struct.unpack_from('<3I', afi, off + 12)
        chk = struct.unpack_from('<I', afi, off + 28)[0]
        yield '%s.%s' % (name, ext), foff, size, chk


def fw_entries(fw):
    for off in range(0x200, 0x2000, 32):
        if fw[off] == 0:
            continue
        name = fw[off:off + 8].decode('ascii', 'replace').rstrip()
        ext = fw[off + 8:off + 11].decode('ascii', 'replace').rstrip()
        blk, size, nbytes, chk = struct.unpack_from('<4I', fw, off + 16)
        yield '%s.%s' % (name, ext), blk << 9, size, chk


def main(afi_path, hex_path):
    afi = open(afi_path, 'rb').read()
    ok = True
    ok &= check('AFI post-header sum @0xffc',
                sum32(afi[:0xffc]) == struct.unpack_from('<I', afi, 0xffc)[0])
    fw = None
    for name, foff, size, chk in afi_entries(afi):
        inside = foff + size <= len(afi)
        ok &= check('AFI entry bounds %s' % name, inside, '0x%x+0x%x' % (foff, size))
        if not inside:
            continue
        data = afi[foff:foff + size]
        ok &= check('AFI entry sum %s' % name, sum32(data) == chk)
        if name.lower() == 'fwimage.fw':
            fw = data
    if fw is None:
        ok &= check('FWIMAGE.FW present', False)
    else:
        ok &= check('FW directory sum @0x10',
                    sum32(fw[0x200:0x2000]) == struct.unpack_from('<I', fw, 0x10)[0])
        ok &= check('FW u16 header sum @0x1fe',
                    sum16(fw[:510]) == struct.unpack_from('<H', fw, 0x1fe)[0])
        for name, doff, size, chk in fw_entries(fw):
            inside = doff + size <= len(fw)
            ok &= check('FW entry %s' % name, inside and sum32(fw[doff:doff + size]) == chk)
    if hex_path:
        hx = open(hex_path, 'rb').read()
        fwu_size = struct.unpack_from('<I', hx, 16)[0]
        ok &= check('FWU tail sum',
                    sum32(hx[:fwu_size]) == struct.unpack_from('<I', hx, fwu_size + 0x10)[0])
    print('RESULT', 'PASS' if ok else 'FAIL')
    return 0 if ok else 1


if __name__ == '__main__':
    args = sys.argv[1:]
    hex_path = None
    if '--hex' in args:
        i = args.index('--hex')
        hex_path = args[i + 1]
        del args[i:i + 2]
    sys.exit(main(args[0], hex_path))
