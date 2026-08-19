#!/usr/bin/env python3
"""Block-granular BRIDGE ledger generator (EMBEDDED, LR-based + Half-SipHash).

The per-block tag is now Half-SipHash (32-bit-native) over (off || content) with a
128-bit key -- one keyed PRF, replacing (Speck position-PRF XOR FNV content XOR
fold). __bb_verify is LR-based (no arg); __bb_verify_ret has a cont arg (-> id2off).

For each block (bb_verify or bb_verify_ret call site):
  off  = call_addr - text_base
  clen = next_call_addr - call_addr - 4   (content = bytes after the 4-byte call)
  tag  = hsiphash_block(off, content, key)   (32-bit)

Then PATCH the binary image into the reserved .ledger section of the ELF.
Image layout (matches runtime struct bridge_image):
  header  : struct.pack("<IIII4I", magic, nblocks, nid, 0, k0..k3)  # 32B
  entries : struct.pack("<IHHI", off, clen, 0, tag) each, sorted by off   # 12B
  id2off  : struct.pack("<I", idx) each, in cont order 0..nid-1          # 4B
"""
import sys, re, subprocess, random, argparse, struct
from hsiphash_ref import block_tag

BRIDGE_MAGIC = 0x42524944


def readelf_section(path, name):
    out = subprocess.run(["llvm-readelf", "-S", "-W", path],
                         capture_output=True, text=True).stdout
    pat = r"\.%s\s+PROGBITS\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)" % name
    for line in out.splitlines():
        m = re.search(pat, line)
        if m:
            return int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)
    raise RuntimeError(".%s section not found in ELF" % name)


def disasm(path):
    return subprocess.run(["llvm-objdump", "-d", path],
                          capture_output=True, text=True).stdout


ADDR_RE = re.compile(r"^\s*([0-9a-fA-F]+):")
MOV_RE = re.compile(r"mov[\w.]*\s+r0,\s+#0x([0-9a-fA-F]+)")
CALL_BBV_RE  = re.compile(r"bl\s+(?:0x)?[0-9a-fA-F]+\s+<__bb_verify>")      # exact
CALL_BBVR_RE = re.compile(r"bl\s+(?:0x)?[0-9a-fA-F]+\s+<__bb_verify_ret>")


def find_blocks(dis, text_base, text_end):
    """Return [(addr, kind, cont)] in address order. kind 'bbv' (cont=None) or
    'bbvr' (cont=int from the preceding mov r0,#cont). __cfi_call ignored."""
    blocks = []
    last_mov = None
    for line in dis.splitlines():
        m = ADDR_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if not (text_base <= addr < text_end):
            continue
        if CALL_BBVR_RE.search(line):
            if last_mov is None:
                raise RuntimeError("__bb_verify_ret without preceding mov r0,#cont @ %x" % addr)
            blocks.append((addr, "bbvr", last_mov))
            last_mov = None
            continue
        if CALL_BBV_RE.search(line):
            blocks.append((addr, "bbv", None))   # no arg
            continue
        mv = MOV_RE.search(line)
        if mv:
            last_mov = int(mv.group(1), 16)
    return blocks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exe", help="path to linked ELF (patched in place)")
    ap.add_argument("--bit", type=int, default=32, help="tag bit width (fixed 32 = hsiphash output)")
    a = ap.parse_args()
    if a.bit != 32:
        raise SystemExit("hsiphash tag width is fixed at 32 (got --bit %d)" % a.bit)

    text_base, text_off, text_size = readelf_section(a.exe, "text")
    text_end = text_base + text_size
    with open(a.exe, "rb") as f:
        blob = bytearray(f.read())

    def content(call_addr, clen):
        start = text_off + (call_addr - text_base) + 4
        return bytes(blob[start:start + clen])

    blocks = find_blocks(disasm(a.exe), text_base, text_end)

    key = [random.getrandbits(32) for _ in range(4)]   # 128-bit hsiphash key

    entries = []            # (off, clen, tag) for ALL blocks (bbv + bbvr)
    bbvr_cont_off = {}      # cont -> off
    for k, (call_addr, kind, cont) in enumerate(blocks):
        nxt = blocks[k + 1][0] if k + 1 < len(blocks) else text_end
        clen = nxt - call_addr - 4
        off = call_addr - text_base
        c = content(call_addr, clen)
        tag = block_tag(off, c, key)
        entries.append((off, clen, tag))
        if kind == "bbvr":
            bbvr_cont_off[cont] = off

    entries.sort(key=lambda e: e[0])
    off_to_idx = {off: i for i, (off, _, _) in enumerate(entries)}

    nid = len(bbvr_cont_off)
    if sorted(bbvr_cont_off.keys()) != list(range(nid)):
        raise RuntimeError("bbvr cont ids not dense 0..%d: %s" % (nid, sorted(bbvr_cont_off.keys())[:20]))
    id2off = [0] * nid
    for cont, off in bbvr_cont_off.items():
        id2off[cont] = off_to_idx[off]

    # image: matches runtime struct bridge_image (entries[BRIDGE_N_MAX] is fixed-size,
    # so id2off lives at the fixed offset 32 + N_MAX*12, NOT right after the entries).
    BRIDGE_N_MAX = 1024
    ENTRIES_OFF = 32
    ID2OFF_OFF = ENTRIES_OFF + BRIDGE_N_MAX * 12          # 32 + 12288 = 12320
    img = bytearray(ID2OFF_OFF + nid * 4)
    struct.pack_into("<IIII4I", img, 0, BRIDGE_MAGIC, len(entries), nid, 0,
                     key[0], key[1], key[2], key[3])
    for i, (off, clen, tag) in enumerate(entries):
        struct.pack_into("<IHHI", img, ENTRIES_OFF + i*12, off, clen, 0, tag)   # 12B
    for cont in range(nid):
        struct.pack_into("<I", img, ID2OFF_OFF + cont*4, id2off[cont])           # 4B

    led_vma, led_off, led_size = readelf_section(a.exe, "ledger")
    if len(img) > led_size:
        raise RuntimeError("ledger image (%d) larger than .ledger section (%d)"
                           % (len(img), led_size))
    blob[led_off:led_off + len(img)] = img
    with open(a.exe, "wb") as f:
        f.write(blob)
    print("patched %d blocks (%d bb_verify_ret), nid=%d into %s .ledger "
          "(0x%x bytes @ file 0x%x, hsiphash-32 tags)"
          % (len(entries), nid, nid, a.exe, len(img), led_off))


if __name__ == "__main__":
    main()
