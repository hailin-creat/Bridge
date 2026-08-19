#!/usr/bin/env python3
"""Block-granular BRIDGE ledger generator (EMBEDDED, LR-based + hash table + split tag).

__bb_verify is LR-based (no arg) — the runtime derives off from its own LR and
hash-looks-up the ledger. No __bb_verify_ret, no __cfi_call, no cont arg, no id2off.
Both block-entry and after-call verify use the same __bb_verify — no last_mov fragility.

For each `bl __bb_verify` call site:
  off  = call_addr - text_base
  clen = next_call_addr - call_addr - 4
  tag  = hsiphash_off(off, key) ^ fnv32(content)

Image layout (matches runtime struct bridge_image):
  header  : struct.pack("<II4I", magic, nblocks, k0..k3)            # 20B
  entries : hash table (BRIDGE_TABLE_SIZE slots, open addressing)    # 12B each
"""
import sys, re, subprocess, random, argparse, struct
from hsiphash_ref import split_tag

BRIDGE_MAGIC = 0x42524944
BRIDGE_TABLE_SIZE = 2048
MASK = BRIDGE_TABLE_SIZE - 1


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
CALL_BBV_RE = re.compile(r"bl\s+(?:0x)?[0-9a-fA-F]+\s+<__bb_verify>")      # exact


def find_blocks(dis, text_base, text_end):
    """Return [addr] — addresses of `bl __bb_verify` call sites in .text."""
    blocks = []
    for line in dis.splitlines():
        m = ADDR_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if not (text_base <= addr < text_end):
            continue
        if CALL_BBV_RE.search(line):
            blocks.append(addr)
    return blocks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exe", help="path to linked ELF (patched in place)")
    ap.add_argument("--bit", type=int, default=32, help="tag bit width (fixed 32)")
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

    key = [random.getrandbits(32) for _ in range(4)]

    # build hash table (open addressing, linear probe)
    table = [None] * BRIDGE_TABLE_SIZE
    off_to_slot = {}
    for k, call_addr in enumerate(blocks):
        nxt = blocks[k + 1] if k + 1 < len(blocks) else text_end
        clen = nxt - call_addr - 4
        off = call_addr - text_base
        c = content(call_addr, clen)
        tag = split_tag(off, c, key)
        slot = (off * 0x9E3779B9) & MASK
        while table[slot] is not None:
            slot = (slot + 1) & MASK
        table[slot] = (off, clen, tag)
        off_to_slot[off] = slot

    nblocks = len(blocks)

    # image: header(20) + hash table(TABLE_SIZE*12)
    HEADER = 24  # magic(4) + nblocks(4) + key[4](16)
    ENTRIES_OFF = HEADER
    IMG_SIZE = ENTRIES_OFF + BRIDGE_TABLE_SIZE * 12
    img = bytearray(IMG_SIZE)
    struct.pack_into("<II4I", img, 0, BRIDGE_MAGIC, nblocks,
                     key[0], key[1], key[2], key[3])
    for slot in range(BRIDGE_TABLE_SIZE):
        if table[slot] is not None:
            off, clen, tag = table[slot]
            struct.pack_into("<IHHI", img, ENTRIES_OFF + slot * 12, off, clen, 0, tag)

    led_vma, led_off, led_size = readelf_section(a.exe, "ledger")
    if len(img) > led_size:
        raise RuntimeError("ledger image (%d) larger than .ledger section (%d)"
                           % (len(img), led_size))
    blob[led_off:led_off + len(img)] = img
    with open(a.exe, "wb") as f:
        f.write(blob)
    print("patched %d blocks into %s .ledger (0x%x bytes @ file 0x%x, hash-O(1), hsiphash-32)"
          % (nblocks, a.exe, len(img), led_off))


if __name__ == "__main__":
    main()
