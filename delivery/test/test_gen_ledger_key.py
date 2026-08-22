#!/usr/bin/env python3
"""Task 1: gen_ledger.py --key / --out.  Run: python3 delivery/test/test_gen_ledger_key.py"""
import subprocess, sys, os, struct

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

def run_gen(elffile, key=None, out=None):
    cmd = [sys.executable, os.path.join(ROOT, "runtime", "gen", "gen_ledger.py"), elffile]
    if key: cmd += ["--key", key]
    if out: cmd += ["--out", out]
    return subprocess.run(cmd, capture_output=True, text=True).stdout

def test_same_key_deterministic(tmp_path):
    elf = os.path.join(ROOT, "build", "app.elf")
    k = "00112233445566778899aabbccddeeff"
    o1 = os.path.join(tmp_path, "l1.bin"); o2 = os.path.join(tmp_path, "l2.bin")
    run_gen(elf, key=k, out=o1)
    run_gen(elf, key=k, out=o2)
    assert open(o1, "rb").read() == open(o2, "rb").read()

def test_key_field_in_image(tmp_path):
    elf = os.path.join(ROOT, "build", "app.elf")
    k = bytes.fromhex("00112233445566778899aabbccddeeff")
    out = os.path.join(tmp_path, "l.bin")
    run_gen(elf, key="00112233445566778899aabbccddeeff", out=out)
    img = open(out, "rb").read()
    assert img[0:4] == struct.pack("<I", 0x42524944)   # magic
    assert img[8:24] == k                               # key field

def _gen(elffile, key, out, no_embed=False):
    """Run gen_ledger with --key/--out and optional --no-embed-key; return image bytes."""
    cmd = [sys.executable, os.path.join(ROOT, "runtime", "gen", "gen_ledger.py"),
           elffile, "--key", key, "--out", out]
    if no_embed:
        cmd += ["--no-embed-key"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    assert r.returncode == 0, "gen_ledger failed: %s" % r.stderr
    return open(out, "rb").read()

def test_no_embed_key_zeros_keyfield_keeps_tags(tmp_path):
    """--no-embed-key: the delivered ledger carries NO cleartext key (the device
    derives K_rt from K_root at acceptance instead), while the per-block tags are
    still computed under --key (identical to the embedded image)."""
    elf = os.path.join(ROOT, "build", "app.elf")
    k = "00112233445566778899aabbccddeeff"
    kb = bytes.fromhex(k)
    e = _gen(elf, k, os.path.join(tmp_path, "embed.bin"))                  # default: embed key
    x = _gen(elf, k, os.path.join(tmp_path, "keyless.bin"), no_embed=True)  # keyless
    assert e[0:4] == x[0:4] == struct.pack("<I", 0x42524944)   # magic unchanged
    assert e[8:24] == kb,            "embedded image must carry the key"
    assert x[8:24] == b"\x00" * 16,  "keyless image key field must be ZERO (no cleartext key shipped)"
    assert e[24:] == x[24:],         "per-block tags must be identical (still computed under --key)"

def test_diff_key_diff_image(tmp_path):
    elf = os.path.join(ROOT, "build", "app.elf")
    o1 = os.path.join(tmp_path, "a.bin"); o2 = os.path.join(tmp_path, "b.bin")
    run_gen(elf, key="00112233445566778899aabbccddeeff", out=o1)
    run_gen(elf, key="ffeeddccbbaa99887766554433221100", out=o2)
    assert open(o1, "rb").read() != open(o2, "rb").read()

if __name__ == "__main__":
    import tempfile
    tmp_path = tempfile.mkdtemp(prefix="bridge_t1_")
    try:
        # prerequisite: ensure build/app.elf exists
        elf = os.path.join(ROOT, "build", "app.elf")
        assert os.path.exists(elf), "build/app.elf missing -- run bash runtime/scripts/build.sh first"
        tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
        for t in tests:
            t(tmp_path)
            print("ok %s" % t.__name__)
        print("ALL PASS")
    finally:
        import shutil
        shutil.rmtree(tmp_path, ignore_errors=True)
