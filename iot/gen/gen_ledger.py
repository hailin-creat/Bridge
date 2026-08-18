#!/usr/bin/env python3
"""Block-granular BRIDGE ledger generator (port of Ledger_generate.py).

For each __bb_verify[_ret] call site in .text:
  off  = call_addr - text_base
  clen = next_call_addr - call_addr - 4   (content = bytes after the 4-byte verify call)
  tag  = XORfold_n( Speck(counter+off) ^ FNV1a64(content_bytes) )

Writes Ledger.txt (entries "tag (off, clen)" joined by '%') and parameter.txt
("Counter: <dec>\\nKey: <32 hex>\\n") next to the ELF.
"""
import sys, re, subprocess, random, argparse
from speck_ref import speck_ks, speck_enc

MASK64 = (1 << 64) - 1
MASK32 = 0xFFFFFFFF


def fnv1a64(b):
    h = 0xcbf29ce484222325
    for x in b:
        h ^= x
        h = (h * 0x100000001b3) & MASK64
    return h


def xorfold(v, n):
    mask = (1 << n) - 1 if n < 64 else MASK64
    r = 0
    x = v
    while x:
        r ^= (x & mask)
        x >>= n
    return r


def readelf_text(path):
    """Return (vma_addr, file_offset, size) of the .text output section."""
    out = subprocess.run(["llvm-readelf", "-S", "-W", path],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        # match only ".text" (not ".text.cfi"/".text.startup"): name then whitespace+PROGBITS
        m = re.search(r"\.text\s+PROGBITS\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)", line)
        if m:
            return int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)
    raise RuntimeError(".text section not found in ELF")


def disasm(path):
    return subprocess.run(["llvm-objdump", "-d", path],
                          capture_output=True, text=True).stdout


ADDR_RE = re.compile(r"^\s*([0-9a-fA-F]+):")
# movs/movw/movt/mov.w r0, #0xNN  (immediate only; register moves lack #0x)
MOV_RE = re.compile(r"mov[\w.]*\s+r0,\s+#0x([0-9a-fA-F]+)")
CALL_RE = re.compile(r"bl\s+(?:0x)?[0-9a-fA-F]+\s+<__bb_verify(?:_ret)?>")


def find_blocks(dis, text_base, text_end):
    """Return [(call_addr, id)] for each __bb_verify[_ret] call in .text, in order."""
    blocks = []
    last_id = None
    for line in dis.splitlines():
        m = ADDR_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if not (text_base <= addr < text_end):
            continue
        if CALL_RE.search(line):
            if last_id is None:
                raise RuntimeError("verify call without preceding mov r0,#id @ %x" % addr)
            blocks.append((addr, last_id))
            last_id = None
            continue
        mv = MOV_RE.search(line)
        if mv:
            last_id = int(mv.group(1), 16)
    return blocks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exe", help="path to linked ELF")
    ap.add_argument("--bit", type=int, default=32, help="tag bit width (default 32)")
    a = ap.parse_args()
    n = a.bit

    text_base, text_off, text_size = readelf_text(a.exe)
    text_end = text_base + text_size
    with open(a.exe, "rb") as f:
        blob = f.read()

    def content(call_addr, clen):
        start = text_off + (call_addr - text_base) + 4
        return blob[start:start + clen]

    blocks = find_blocks(disasm(a.exe), text_base, text_end)
    ids = [i for _, i in blocks]
    if ids != list(range(len(ids))):
        raise RuntimeError("ids not dense 0..N-1: %s..." % ids[:20])

    counter = random.getrandbits(64)
    key = [random.getrandbits(32) for _ in range(4)]
    rk = speck_ks(key)

    hexw = (n + 3) // 4
    entries = []
    for k, (call_addr, _i) in enumerate(blocks):
        nxt = blocks[k + 1][0] if k + 1 < len(blocks) else text_end
        clen = nxt - call_addr - 4
        off = call_addr - text_base
        c = content(call_addr, clen)
        prf = speck_enc(rk, (counter + off) & MASK64)
        tag = xorfold(prf ^ fnv1a64(c), n)
        entries.append("%0*x (%d, %d)" % (hexw, tag, off, clen))

    with open("Ledger.txt", "w") as f:
        f.write("%".join(entries))
    key_hex = "".join("%02x" % ((key[w] >> (8 * b)) & 0xff) for w in range(4) for b in range(4))
    with open("parameter.txt", "w") as f:
        f.write("Counter: %d\n" % counter)
        f.write("Key: %s\n" % key_hex)
    print("ledger: %d blocks, text_base=0x%x, text_size=0x%x, %d-bit tags"
          % (len(blocks), text_base, text_size, n))


if __name__ == "__main__":
    main()
