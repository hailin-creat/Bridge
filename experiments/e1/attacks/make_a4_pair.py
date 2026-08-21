#!/usr/bin/env python3
"""A4 attack pair: (P_mal, L_forge) -- a malicious payload + a self-consistent ledger
forged under a WRONG key (not the device's K_rt). The attacker can produce a
self-consistent (P_mal, L_forge) pair under a key they control, but the device reads
g_key from the NON-SWAPPABLE handoff (K_rt, device-derived) -> recomputes P_mal under
K_rt -> != L_forge's wrong-key tags -> BRIDGE FAULT. Demonstrates the runtime key is
delivery-bound and cannot be replaced by swapping the installed image.

Writes delivery/var/a4_pmal.bin (flat malicious payload) and a4_lforge.bin (forged
keyless ledger). Run: python3 experiments/e1/attacks/make_a4_pair.py [payload_elf]
(default payload_elf = delivery/var/app_payload.elf)."""
import sys, os, re, shutil, subprocess

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
WRONG_KEY = "112233445566778899aabbccddeeff00"   # attacker's key; != device K_rt (random) w.h.p.
GEN = os.path.join(ROOT, "runtime", "gen", "gen_ledger.py")


def text_off(elf):
    out = subprocess.run(["llvm-readelf", "-S", "-W", elf], capture_output=True, text=True).stdout
    for line in out.splitlines():
        m = re.search(r"\.text\s+PROGBITS\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)", line)
        if m:
            return int(m.group(2), 16), int(m.group(3), 16)   # file off, size
    raise RuntimeError(".text section not found in %s" % elf)


def main():
    elf = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "delivery", "var", "app_payload.elf")
    assert os.path.exists(elf), "payload ELF missing: %s -- run bash delivery/payload/build.sh" % elf
    work = os.path.join(ROOT, "delivery", "var", "a4_pmal.elf")
    shutil.copyfile(elf, work)
    toff, tsz = text_off(work)
    flip_at = toff + min(0x40, tsz - 1)           # a byte in .text content (malicious change)
    blob = bytearray(open(work, "rb").read())
    blob[flip_at] ^= 0xFF
    open(work, "wb").write(blob)
    # L_forge: ledger for P_mal under the WRONG key (self-consistent under WRONG_KEY, != K_rt)
    lpath = os.path.join(ROOT, "delivery", "var", "a4_lforge.bin")
    r = subprocess.run([sys.executable, GEN, work, "--key", WRONG_KEY, "--out", lpath,
                        "--no-embed-key", "--table", "256"], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("gen_ledger (L_forge) failed: %s" % r.stderr)
    # P_mal flat binary (to overwrite APP_BASE)
    ppath = os.path.join(ROOT, "delivery", "var", "a4_pmal.bin")
    r = subprocess.run(["llvm-objcopy", "-O", "binary", work, ppath], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("objcopy (P_mal) failed: %s" % r.stderr)
    print("A4 pair written: P_mal=%s L_forge=%s (forged under wrong key %s, flip@0x%x)"
          % (ppath, lpath, WRONG_KEY, flip_at))


if __name__ == "__main__":
    main()
