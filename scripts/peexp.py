import struct, sys
buf = open(sys.argv[1], 'rb').read()
pe = struct.unpack_from('<I', buf, 0x3c)[0]
num = struct.unpack_from('<H', buf, pe + 6)[0]
optsize = struct.unpack_from('<H', buf, pe + 20)[0]
opt = pe + 24
magic = struct.unpack_from('<H', buf, opt)[0]
dd = opt + (112 if magic == 0x20b else 96)
exp_rva, exp_sz = struct.unpack_from('<II', buf, dd)
secs = []
for i in range(num):
    o = pe + 24 + optsize + i * 40
    secs.append((struct.unpack_from('<I', buf, o + 8)[0], struct.unpack_from('<I', buf, o + 12)[0], struct.unpack_from('<I', buf, o + 16)[0], struct.unpack_from('<I', buf, o + 20)[0]))
def r2o(rva):
    for vsz, va, rsz, raw in secs:
        if va <= rva < va + max(vsz, rsz):
            return raw + (rva - va)
    return rva
e = r2o(exp_rva)
num_names = struct.unpack_from('<I', buf, e + 24)[0]
addr_names = r2o(struct.unpack_from('<I', buf, e + 32)[0])
names = set()
for i in range(num_names):
    nrva = struct.unpack_from('<I', buf, addr_names + i * 4)[0]
    names.add(buf[r2o(nrva):].split(b'\0')[0].decode())
imports = sys.argv[2].split(',')
missing = [s for s in imports if s not in names]
print('ntoskrnl exports:', len(names))
print('MISSING:', missing)
for prefix in ('Interlocked', 'MmGetSystemAddress', 'chkstk', 'MmGet', 'KeInterlocked', 'ExInterlocked'):
    print(prefix + '*:', sorted(n for n in names if n.startswith(prefix)))
