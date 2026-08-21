#!/usr/bin/env python3
"""Block-granular BRIDGE ledger generator (EMBEDDED, LR-based + hash table, full keyed tag).

All hooks are LR-based (no arg) -- the runtime derives off from its own LR and
hash-looks-up the ledger. Only `bl __bb_verify` sites are ledger entries (block
entries + after-call return targets). __shadow_push / __shadow_pop_verify are NOT
recorded -- they do the backward CFI with a keyed shadow stack, no ledger lookup.

For each `bl __bb_verify` call site:
  off  = call_addr - text_base
  clen = next_site_addr - call_addr - 4
  tag  = hsiphash(off || content, key)        # full keyed PRF (non-split)

Image layout (matches runtime struct bridge_image):
  header  : struct.pack("<II4I", magic, nblocks, k0..k3)            # 24B
  entries : hash table (BRIDGE_TABLE_SIZE slots, open addressing)    # 12B each
"""
import sys, re, subprocess, random, argparse, struct
from hsiphash_ref import block_tag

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
CALL_BBV_RE = re.compile(r"bl(?:[a-z]{2})?\s+(?:0x)?[0-9a-fA-F]+\s+<__bb_verify>")  # bl / conditional bl<c> (IT-block predication)


def find_blocks(dis, text_base, text_end):
    """Return [addr] -- addresses of `bl __bb_verify` sites in .text."""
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
    ap.add_argument("--table", type=int, default=BRIDGE_TABLE_SIZE,
                    help="hash table slots (power of 2; pass -DBRIDGE_TABLE_SIZE to ledger.c to match)")
    ap.add_argument("--key", default=None,
                    help="16-byte ledger PRF key as 32 hex chars (default: random)")
    ap.add_argument("--out", default=None,
                    help="also write the ledger image bytes to this path")
    ap.add_argument("--no-embed-key", action="store_true",
                    help="zero the key field in the image -- the device derives K_rt "
                         "from K_root at acceptance and writes it into the installed "
                         "ledger; tags are still computed under --key, only the key is "
                         "not shipped in cleartext")
    a = ap.parse_args()
    if a.bit != 32:
        raise SystemExit("hsiphash tag width is fixed at 32 (got --bit %d)" % a.bit)
    TBL = a.table
    if TBL & (TBL - 1):
        raise SystemExit("--table must be a power of 2 (got %d)" % TBL)
    MASK = TBL - 1

    text_base, text_off, text_size = readelf_section(a.exe, "text")
    text_end = text_base + text_size
    with open(a.exe, "rb") as f:
        blob = bytearray(f.read())

    def content(call_addr, clen):
        start = text_off + (call_addr - text_base) + 4
        return bytes(blob[start:start + clen])

    blocks = find_blocks(disasm(a.exe), text_base, text_end)

    if a.key:
        if len(a.key) != 32:
            raise SystemExit("--key must be 32 hex chars (16 bytes), got %d" % len(a.key))
        kb = bytes.fromhex(a.key)
        key = list(struct.unpack("<4I", kb))
    else:
        key = [random.getrandbits(32) for _ in range(4)]

    if len(blocks) > TBL:
        raise SystemExit("ERROR: %d blocks exceed table size %d -- rebuild with "
                         "--table and -DBRIDGE_TABLE_SIZE" % (len(blocks), TBL))

    # build hash table (open addressing, linear probe)
    table = [None] * TBL
    off_to_slot = {}
    for k, call_addr in enumerate(blocks):
        nxt = blocks[k + 1] if k + 1 < len(blocks) else text_end
        clen = nxt - call_addr - 4
        off = call_addr - text_base
        c = content(call_addr, clen)
        tag = block_tag(off, c, key)
        slot = (off * 0x9E3779B9) & MASK
        while table[slot] is not None:
            slot = (slot + 1) & MASK
        table[slot] = (off, clen, tag)
        off_to_slot[off] = slot

    nblocks = len(blocks)

    # image: header(24) + hash table(TBL*12)
    HEADER = 24  # magic(4) + nblocks(4) + key[4](16)
    ENTRIES_OFF = HEADER
    IMG_SIZE = ENTRIES_OFF + TBL * 12
    img = bytearray(IMG_SIZE)
    # The key field is zeroed under --no-embed-key: the delivered ledger then carries
    # no cleartext key (the device derives K_rt from K_root at acceptance and writes
    # it into the installed ledger's key field before execution). Tags above are
    # still computed under the real key, so they verify once g_key is restored.
    hdr_key = [0, 0, 0, 0] if a.no_embed_key else key
    struct.pack_into("<II4I", img, 0, BRIDGE_MAGIC, nblocks,
                     hdr_key[0], hdr_key[1], hdr_key[2], hdr_key[3])
    for slot in range(TBL):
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
    if a.out:
        with open(a.out, "wb") as f:
            f.write(img)
        print("ledger image written to %s" % a.out)
    print("patched %d blocks into %s .ledger (0x%x bytes @ file 0x%x, hash-O(1), hsiphash-32 full)"
          % (nblocks, a.exe, len(img), led_off))


if __name__ == "__main__":
    main()
