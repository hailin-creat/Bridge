#!/usr/bin/env python3
"""Static instruction counts for the BRIDGE runtime verify path -- the faithful,
QEMU-independent per-verify cost (on an in-order Cortex-M3, instrs ~= cycles
for non-memory-stall code). Tag is Half-SipHash over (off||content); backward
CFI is the musttail keyed shadow stack (push + naked restore stub)."""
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

want = ["__bb_verify", "hash_lookup", "verify_entry", "hsiphash_block",
        "__shadow_push", "__shadow_restore_i32", "__shadow_restore_void"]
print("static instruction counts (%s):" % elf)
for f in want:
    if f in counts:
        print("  %-24s %d instrs" % (f, counts[f]))
per_verify = counts.get("__bb_verify", 0) + counts.get("hash_lookup", 0) \
           + counts.get("verify_entry", 0) + counts.get("hsiphash_block", 0)
print("  -- per forward verify (__bb_verify + hash_lookup + verify_entry + hsiphash_block): %d static instrs"
      % per_verify)
print("  -- per call/ret backward (__shadow_push + __shadow_restore_i32, each incl. one hsiphash MAC): %d static instrs"
      % (counts.get("__shadow_push", 0) + counts.get("__shadow_restore_i32", 0)))
print("  -- hsiphash_block: %d static instrs (PRF; scales with clen for content, fixed 5 rounds for the shadow MAC)" % counts.get("hsiphash_block", 0))
