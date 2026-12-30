import struct, sys
buf = open(sys.argv[1], 'rb').read()
pe = struct.unpack_from('<I', buf, 0x3c)[0]
num = struct.unpack_from('<H', buf, pe + 6)[0]
optsize = struct.unpack_from('<H', buf, pe + 20)[0]
opt = pe + 24
magic = struct.unpack_from('<H', buf, opt)[0]
dd = opt + (112 if magic == 0x20b else 96)
imp_rva, imp_sz = struct.unpack_from('<II', buf, dd + 8)
secs = []
for i in range(num):
    o = pe + 24 + optsize + i * 40
    secs.append((buf[o:o+8].split(b'\0')[0].decode(), struct.unpack_from('<I', buf, o + 8)[0], struct.unpack_from('<I', buf, o + 12)[0], struct.unpack_from('<I', buf, o + 16)[0], struct.unpack_from('<I', buf, o + 20)[0]))
def r2o(rva):
    for _, vsz, va, rsz, raw in secs:
        if va <= rva < va + max(vsz, rsz):
            return raw + (rva - va)
    return rva
p = r2o(imp_rva)
while True:
    oft, _, _, name_rva, _, _, _, _, ft = struct.unpack_from('<IIHHHHIII', buf, p) if False else (struct.unpack_from('<I', buf, p)[0], 0, 0, struct.unpack_from('<I', buf, p + 12)[0], 0, 0, 0, 0, struct.unpack_from('<I', buf, p + 16)[0])
    if oft == 0 and name_rva == 0 and ft == 0:
        break
    dll = buf[r2o(name_rva):].split(b'\0')[0].decode()
    print('DLL:', dll)
    q = r2o(oft or ft)
    syms = []
    while True:
        v = struct.unpack_from('<Q', buf, q)[0]
        if v == 0:
            break
        if v & (1 << 63):
            syms.append('ord%d' % (v & 0xffff))
        else:
            syms.append(buf[r2o(v) + 2:].split(b'\0')[0].decode())
        q += 8
    print('   ', ', '.join(syms))
    p += 20
