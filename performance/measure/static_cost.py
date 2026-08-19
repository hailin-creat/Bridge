#!/usr/bin/env python3
"""Static instruction counts for the BRIDGE runtime verify path -- the faithful,
QEMU-independent per-verify cost (on an in-order Cortex-M3, instrs ~= cycles
for non-memory-stall code)."""
import subprocess, sys, re

elf = sys.argv[1] if len(sys.argv) > 1 else "build/app.elf"
out = subprocess.run(["llvm-objdump", "-D", elf], capture_output=True, text=True).stdout
counts = {}
cur = None
for line in out.splitlines():
    m = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
    if m:
        cur = m.group(1)
        counts[cur] = 0
        continue
    if cur and re.match(r"^\s*[0-9a-f]+:\s", line):
        counts[cur] += 1

want = ["__bb_verify", "ledger_bsearch", "verify_entry",
        "fnv1a64", "speck_encrypt", "speck_init", "xorfold", "prf_of",
        "__cfi_call", "__bb_verify_ret"]
print("static instruction counts (%s):" % elf)
for f in want:
    if f in counts:
        print("  %-16s %d instrs" % (f, counts[f]))
per_verify = counts.get("__bb_verify", 0) + counts.get("ledger_bsearch", 0) + counts.get("verify_entry", 0)
print("  -- per __bb_verify (entry + bsearch + verify_entry): %d instrs" % per_verify)
print("  -- per call (__cfi_call + __bb_verify_ret): %d instrs"
      % (counts.get("__cfi_call", 0) + counts.get("__bb_verify_ret", 0)))
print("  -- speck (27-round encrypt): %d instrs/block"
      % counts.get("speck_encrypt", 0))
print("  -- fnv1a64: %d instrs (over clen content bytes)" % counts.get("fnv1a64", 0))
