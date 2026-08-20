"""Per-BB runtime material generator for ARM-instrumented binaries.

The LLVM pass (`bridge_instrument/bridge_pass.cpp`) emits three side-tables:
  .bridge_table     — flat (bb_id, bb_addr) pairs
  .bridge_succ      — flat i32 array: [num_entries, succ_total_size,
                      then per BB: bb_id, succ_count, succ_ids...]
  .bridge_callsite  — flat i32 array: [num_callsites,
                      then per call site: call_site_id, containing_bb_id,
                      call_index_in_bb]

This module parses all three side-tables directly (no fragile disassembly-based
bb_id recovery) and computes per-BB ledger entries with three HMAC tags:
  tag          = Trunc(BLAKE2s(K_rt (hardware), bb_id_be4 || bb_bytes))           — intra-BB integrity
  succ_tag     = Trunc(BLAKE2s(K_rt (hardware), 0xFF || from_bb_id_be4 ||          — forward-edge policy
                                  succ_count_be4 || succ_list_be4_concat))
  callsite_tag = Trunc(BLAKE2s(K_rt (hardware), "cs" || call_site_id_be4 ||         — backward-edge policy
                                  return_offset_be4))

The runtime (bridge_instrument/bridge_runtime.c) recomputes all three HMACs
from live memory at every BB entry, every indirect branch/call, and every
call/ret pair (via the shadow stack). Mismatches abort with detailed messages.

For return_offset computation, the Broker disassembles each containing BB and
finds the call_index-th `bl bridge_call_end` instruction (skipping `bl
bridge_call_begin` and the actual call's `bl`/`blx`). return_offset = bl_offset
+ 4 (ARM bl instruction size). At runtime, bridge_call_end's
__builtin_return_address(0) returns lr = text_base + return_offset, which
verifies the actual current location matches the expected return point.
"""

from __future__ import annotations

import re
import struct
import subprocess
from typing import Dict, List, Tuple

from . import crypto
from .artifacts import CallSiteEntry, LedgerEntry, RuntimeMaterial
from .elf_utils import _run


# Regex matching objdump lines like:
#   10804:   ebff ffff   bl   10808 <bridge_call_end>
# Captures: address, mnemonic + operands.
_BL_RE = re.compile(r"^\s+([0-9a-fA-F]+):\s+[0-9a-fA-F ]+\s+(.*)$")


def _read_section_bytes(elf_path: str, section_name: str) -> Tuple[bytes, int, int]:
    """Return (section_bytes, vaddr, file_offset) for `section_name`."""
    out = _run(["readelf", "-S", "-W", elf_path])
    for line in out.splitlines():
        if section_name not in line or "PROGBITS" not in line:
            continue
        # Parse the 3 hex values after "PROGBITS" (robust against readelf's
        # section number formatting: "[13]" on 32-bit vs "[ 6]" on 64-bit).
        idx = line.index("PROGBITS")
        rest = line[idx + len("PROGBITS"):].split()
        if len(rest) < 3:
            continue
        try:
            addr = int(rest[0], 16)
            offset = int(rest[1], 16)
            size = int(rest[2], 16)
        except (ValueError, IndexError):
            continue
        with open(elf_path, "rb") as f:
            f.seek(offset)
            data = f.read(size)
        return data, addr, offset
    raise RuntimeError(f"section {section_name!r} not found in {elf_path!r}")


def parse_bridge_table(elf_path: str) -> List[Tuple[int, int]]:
    """Parse `.bridge_table` and return [(bb_id, bb_addr), ...] sorted by addr.

    Entry size is architecture-dependent:
      - ARMv7 (32-bit): {i32, i8*} = 4+4 = 8 bytes
      - AArch64 (64-bit): {i32, pad, i8*} = 4+4pad+8 = 16 bytes
    """
    data, vaddr, file_offset = _read_section_bytes(elf_path, ".bridge_table")
    from .arch import detect_arch
    with open(elf_path, "rb") as f:
        arch = detect_arch(f.read(20))
    entries: List[Tuple[int, int]] = []
    if arch == "aarch64":
        for i in range(0, len(data), 16):
            if i + 16 > len(data): break
            bb_id = struct.unpack("<I", data[i:i+4])[0]
            bb_addr = struct.unpack("<Q", data[i+8:i+16])[0]
            entries.append((bb_id, bb_addr))
    else:
        for i in range(0, len(data), 8):
            if i + 8 > len(data): break
            bb_id, bb_addr = struct.unpack("<II", data[i:i+8])
            entries.append((bb_id, bb_addr))
    entries.sort(key=lambda t: t[1])  # sort by address
    return entries


def parse_bridge_succ(elf_path: str) -> Dict[int, List[int]]:
    """Parse `.bridge_succ` and return {bb_id: [succ_bb_id, ...]}.

    Section layout (flat i32 LE, matches bridge_pass.cpp emission):
      u32 num_entries
      u32 succ_total_size     ; total bytes of succ_id data (= 4 * total_edges)
      per BB (in pass-emission order):
        u32 bb_id
        u32 succ_count
        u32[succ_count] succ_ids
    """
    data, _, _ = _read_section_bytes(elf_path, ".bridge_succ")
    if len(data) < 8:
        raise RuntimeError(f".bridge_succ too short ({len(data)} bytes)")
    num_entries, succ_total_size = struct.unpack("<II", data[:8])
    pos = 8
    succ_map: Dict[int, List[int]] = {}
    for _ in range(num_entries):
        if pos + 8 > len(data):
            raise RuntimeError(f".bridge_succ truncated at bb_id {len(succ_map)}")
        bb_id, succ_count = struct.unpack("<II", data[pos:pos+8])
        pos += 8
        succ_ids: List[int] = []
        for _ in range(succ_count):
            if pos + 4 > len(data):
                raise RuntimeError(f".bridge_succ truncated in succ_list of bb_id {bb_id}")
            (sid,) = struct.unpack("<I", data[pos:pos+4])
            succ_ids.append(sid)
            pos += 4
        succ_map[bb_id] = succ_ids
    return succ_map


def parse_bridge_callsite(elf_path: str) -> List[Tuple[int, int, int]]:
    """Parse `.bridge_callsite` and return [(call_site_id, containing_bb_id, call_index_in_bb), ...].

    Section layout (flat i32 LE, matches bridge_pass.cpp emission):
      u32 num_callsites
      per call site (in pass-emission order):
        u32 call_site_id
        u32 containing_bb_id
        u32 call_index_in_bb
    """
    data, _, _ = _read_section_bytes(elf_path, ".bridge_callsite")
    if len(data) < 4:
        raise RuntimeError(f".bridge_callsite too short ({len(data)} bytes)")
    (num_cs,) = struct.unpack("<I", data[:4])
    pos = 4
    out: List[Tuple[int, int, int]] = []
    for _ in range(num_cs):
        if pos + 12 > len(data):
            raise RuntimeError(f".bridge_callsite truncated at call_site {len(out)}")
        cs_id, bb_id, call_idx = struct.unpack("<III", data[pos:pos+12])
        out.append((cs_id, bb_id, call_idx))
        pos += 12
    return out


def _find_bl_bridge_call_end_offsets(elf_path: str) -> List[Tuple[int, int, str]]:
    """Find every `bl`/`blx` instruction in .text whose target is
    bridge_call_end, and return [(bl_addr, target_addr, symbol), ...] in
    address order.

    Used by the Broker to compute return_offset for each call site:
    return_offset = call_offset + 4 (ARM bl/blx instruction size).

    Strategy: prefer cross-objdump disassembly (gives both address and
    decoded mnemonic in one pass); fall back to byte-scanning .text for
    AArch64 `bl`/`blx` instructions whose computed branch target equals
    bridge_call_end's symbol address (looked up via nm/readelf). The
    byte-scan path removes the aarch64-linux-gnu-objdump dependency so
    the ledger can be built on hosts that only have generic ELF tools
    (readelf/nm) but not a cross-disassembler.
    """
    # Try cross-objdump first (matches the original regex-based flow).
    objdump_cmds = ["aarch64-linux-gnu-objdump", "aarch64-linux-gnu-objdump-10"]
    for objdump_cmd in objdump_cmds:
        try:
            out = _run([objdump_cmd, "-d", elf_path])
            results: List[Tuple[int, int, str]] = []
            for line in out.splitlines():
                m = _BL_RE.match(line)
                if not m:
                    continue
                addr_str, rest = m.group(1), m.group(2)
                bl_m = re.match(r"\b(bl|blx)\b\s+([0-9a-fA-F]+)\s+<bridge_call_end>", rest)
                if not bl_m:
                    continue
                bl_addr = int(addr_str, 16)
                target_addr = int(bl_m.group(2), 16)
                results.append((bl_addr, target_addr, "bridge_call_end"))
            if results:
                return results
        except (FileNotFoundError, RuntimeError, subprocess.CalledProcessError):
            continue

    # Fallback: byte-scan .text for bl/blx instructions targeting
    # bridge_call_end's symbol address.
    return _byte_scan_bl_to_symbol(elf_path, "bridge_call_end")


def _byte_scan_bl_to_symbol(elf_path: str, target_symbol: str
                              ) -> List[Tuple[int, int, str]]:
    """Byte-scan .text for AArch64 `bl`/`blx` instructions whose computed
    branch target equals the address of `target_symbol`.

    AArch64 `bl`  encoding: 1001 01 imm26  (opcode bits 31:26 == 0b100101)
    AArch64 `blx` encoding: 1101 0111 xxxx xxxx xxxx xxxx xx00 xxxx is for
      register blx (not used here — bridge_call_end is a direct call).
    For our purposes only `bl` (immediate) matters; bridge_call_end is
    always called via `bl <offset>` from the user program.

    Target address = bl_addr + sign_extend(imm26) * 4.
    """
    text_vaddr, text_size, text_file_offset = _parse_text_section(elf_path)
    # Look up target_symbol's address via nm (works on any ELF arch).
    target_addr = None
    for nm_cmd in ("aarch64-linux-gnu-nm", "nm"):
        try:
            out = _run([nm_cmd, elf_path])
            for line in out.splitlines():
                parts = line.split()
                if len(parts) == 3 and parts[1] in ("T", "t") \
                        and parts[2] == target_symbol:
                    target_addr = int(parts[0], 16)
                    break
        except (FileNotFoundError, RuntimeError, subprocess.CalledProcessError):
            continue
        if target_addr is not None:
            break
    if target_addr is None:
        return []

    with open(elf_path, "rb") as f:
        f.seek(text_file_offset)
        text_bytes = f.read(text_size)

    results: List[Tuple[int, int, str]] = []
    for off in range(0, len(text_bytes) - 3, 4):
        word = int.from_bytes(text_bytes[off:off + 4], "little")
        # bl: top 6 bits == 0b100101 (0x25 >> 0 = 0x94 in the high byte)
        if (word >> 26) == 0b100101:
            imm26 = word & 0x03FFFFFF
            # Sign-extend imm26 to 64-bit, then << 2.
            if imm26 & (1 << 25):
                imm26 -= (1 << 26)
            tgt = (text_vaddr + off) + (imm26 << 2)
            if tgt == target_addr:
                results.append(
                    (text_vaddr + off, target_addr, target_symbol))
    return results


def _parse_text_section(elf_path: str) -> Tuple[int, int, int]:
    """Return (text_vaddr, text_size, text_file_offset) for `.text`."""
    out = _run(["readelf", "-S", "-W", elf_path])
    for line in out.splitlines():
        if ".text" not in line or "PROGBITS" not in line:
            continue
        idx = line.index("PROGBITS")
        rest = line[idx + len("PROGBITS"):].split()
        if len(rest) < 3:
            continue
        try:
            vaddr = int(rest[0], 16)
            file_offset = int(rest[1], 16)
            size = int(rest[2], 16)
            return vaddr, size, file_offset
        except (ValueError, IndexError):
            continue
    raise RuntimeError(".text section not found")


def _compute_succ_tag(K_rt: bytes, bb_id: int, succ_list: List[int],
                      tag_bits: int) -> bytes:
    """succ_tag = Trunc(BLAKE2s(K_rt (hardware), 0xFF || bb_id_be4 || succ_count_be4 || succ_list_be4_concat)).

    Domain-separated from the intra-BB tag (which uses bb_id_be4 || bb_bytes)
    by the leading 0xFF prefix. succ_count is included so a tampered count
    field (which would cause out-of-bounds reads at runtime) is caught.
    """
    msg = bytearray()
    msg.append(0xFF)
    msg += struct.pack(">I", bb_id)
    msg += struct.pack(">I", len(succ_list))
    for succ_id in succ_list:
        msg += struct.pack(">I", succ_id)
    return crypto.truncate_tag(crypto.blake2s_tag(K_rt, bytes(msg)), tag_bits)


def _compute_callsite_tag(K_rt: bytes, call_site_id: int,
                            return_offset: int, tag_bits: int) -> bytes:
    """callsite_tag = Trunc(BLAKE2s(K_rt (hardware), "cs" || call_site_id_be4 || return_offset_be4)).

    The 2-byte ASCII prefix "cs" domain-separates from the intra-BB tag
    (which uses just bb_id_be4 || bb_bytes, no prefix) and from succ_tag
    (which uses 0xFF prefix). call_site_id and return_offset are encoded
    big-endian for cross-platform determinism.
    """
    msg = b"cs" + struct.pack(">I", call_site_id) + struct.pack(">I", return_offset)
    return crypto.truncate_tag(crypto.blake2s_tag(K_rt, msg), tag_bits)


def gen_arm_runtime_material(
    U,
    K_rt: bytes,
    id_i: str,
    tag_bits: int = 16,
) -> RuntimeMaterial:
    """Generate a per-BB RuntimeMaterial for an ARM-instrumented binary."""
    import tempfile
    import os

    with tempfile.NamedTemporaryFile(prefix="bridge-arm-", suffix=".elf") as f:
        f.write(U.A)
        f.flush()
        text_vaddr, text_size, text_file_offset = _parse_text_section(f.name)
        sites = parse_bridge_table(f.name)
        succ_map = parse_bridge_succ(f.name)
        callsite_recs = parse_bridge_callsite(f.name)
        # Find all `bl bridge_call_end` instructions and their offsets in .text.
        bl_call_end_list = _find_bl_bridge_call_end_offsets(f.name)

    # Map each (containing_bb_id, call_index_in_bb) → bl_offset_in_text.
    # The bl_call_end_list is in address order; we need to group them by
    # containing BB and use call_index_in_bb as the index within the BB.
    #
    # Each BB's bl_bridge_call_end instructions are at contiguous addresses
    # (within the BB's address range). Group them by BB.
    bb_id_by_addr: Dict[int, int] = {bb_addr: bb_id for bb_id, bb_addr in sites}
    # Build a sorted list of (bb_addr, bb_id, bb_end_addr) for range lookups.
    sorted_sites_by_addr = sorted(sites, key=lambda t: t[1])  # by address
    text_end = text_vaddr + text_size
    bb_ranges: List[Tuple[int, int, int]] = []  # (bb_start, bb_end, bb_id)
    for i, (bb_id, bb_addr) in enumerate(sorted_sites_by_addr):
        bb_end = sorted_sites_by_addr[i + 1][1] if i + 1 < len(sorted_sites_by_addr) else text_end
        if bb_end > text_end:
            bb_end = text_end
        bb_ranges.append((bb_addr, bb_end, bb_id))

    # Group bl_bridge_call_end offsets by containing BB.
    bl_offsets_by_bb: Dict[int, List[int]] = {}
    for bl_addr, _target, _sym in bl_call_end_list:
        # Find which BB contains this bl address.
        # Linear scan (num BBs is small for IoT programs; could binary-search if needed).
        for bb_start, bb_end, bb_id in bb_ranges:
            if bb_start <= bl_addr < bb_end:
                bl_offsets_by_bb.setdefault(bb_id, []).append(bl_addr - text_vaddr)
                break

    # Compute return_offset for each call_site_id.
    # return_offset = bl_offset_in_text + 4 (ARM bl instruction size).
    callsite_entries: Dict[int, CallSiteEntry] = {}
    for cs_id, containing_bb_id, call_idx in callsite_recs:
        bl_list = bl_offsets_by_bb.get(containing_bb_id, [])
        if call_idx >= len(bl_list):
            raise RuntimeError(
                f"call_site_id={cs_id}: call_index_in_bb={call_idx} but "
                f"BB {containing_bb_id} only has {len(bl_list)} bl_bridge_call_end "
                f"instructions ( Broker/pass mismatch?)"
            )
        bl_offset_in_text = bl_list[call_idx]
        return_offset = bl_offset_in_text + 4  # ARM bl is 4 bytes
        cs_tag = _compute_callsite_tag(K_rt, cs_id, return_offset, tag_bits)
        callsite_entries[cs_id] = CallSiteEntry(
            call_site_id=cs_id,
            return_offset=return_offset,
            callsite_tag=cs_tag,
        )

    # offset→bb_id map from .bridge_table (for the LedgerEntry's succ_list lookup)
    bb_id_by_offset: Dict[int, int] = {
        bb_addr - text_vaddr: bb_id for bb_id, bb_addr in sites
    }

    # Compute (offset, length) per BB. BB start = bb_addr; BB end = next
    # bb_addr (in address-sorted order) or .text end.
    entries: Dict[int, LedgerEntry] = {}
    sorted_sites = sorted(sites, key=lambda t: t[1])  # by address
    for i, (bb_id, bb_addr) in enumerate(sorted_sites):
        if i + 1 < len(sorted_sites):
            bb_end = sorted_sites[i + 1][1]
        else:
            bb_end = text_end
        if bb_end > text_end:
            bb_end = text_end
        offset = bb_addr - text_vaddr
        length = bb_end - bb_addr
        bb_bytes = U.A[text_file_offset + offset : text_file_offset + offset + length]
        msg_bb = struct.pack(">I", bb_id) + bb_bytes
        tag_bb = crypto.truncate_tag(crypto.blake2s_tag(K_rt, msg_bb), tag_bits)
        succ_list = succ_map.get(bb_id, [])
        succ_tag = _compute_succ_tag(K_rt, bb_id, succ_list, tag_bits)
        entries[offset] = LedgerEntry(
            offset=offset, length=length, tag=tag_bb,
            succ_list=tuple(succ_list), succ_tag=succ_tag,
        )

    return RuntimeMaterial(
        id_P=U.S.pid,
        ver=U.S.ver,
        id_i=id_i,
        text_start=text_vaddr,
        text_size=text_size,
        entry=text_vaddr,  # approximation; readelf -h has the exact one
        tag_bits=tag_bits,
        entries=entries,
        bb_id_by_offset=bb_id_by_offset,
        callsites=callsite_entries,
    )


# ---------------------------------------------------------------------------
# Binary ledger serialization (BRED v3 format — what bridge_runtime.c loads)
# ---------------------------------------------------------------------------

LEDGER_MAGIC = b"BRED"
LEDGER_VERSION = 3


def serialize_binary_ledger(L: RuntimeMaterial) -> bytes:
    """Serialize a RuntimeMaterial into the BRED v3 binary format.

    Requires `L.bb_id_by_offset` to be populated (per-BB ledgers).

    Format (all integers little-endian):
      Header (28 bytes):
        magic[4]            = "BRED"
        version: u16         = 3
        tag_bits: u16
        num_entries: u32
        text_offset: u32     ; .text file offset in ELF (== VA for non-PIE)
        text_size: u32
        succ_data_size: u32  ; total bytes in succ_data section
        callsite_count: u32  ; number of call-site entries
      BB Entries (each, 20 + 2*tag_bytes):
        bb_id: u32
        offset: u32          ; offset from text_start
        length: u32
        succ_count: u32
        succ_offset: u32     ; byte offset into succ_data
        tag: <tag_bytes>
        succ_tag: <tag_bytes>
      Succ data (succ_data_size bytes):
        flat u32 LE array of bb_ids; each entry's succ_offset points here.
      Callsite table (callsite_count entries, each 8 + tag_bytes):
        call_site_id: u32
        return_offset: u32
        callsite_tag: <tag_bytes>
    """
    if not L.bb_id_by_offset:
        raise ValueError(
            "RuntimeMaterial has no bb_id_by_offset mapping; "
            "ARM binary ledger serialization requires per-BB mode"
        )
    tag_bytes = (L.tag_bits + 7) // 8

    # Build succ_data section first so we know each entry's succ_offset.
    succ_data = bytearray()
    items_by_bb_id = sorted(L.bb_id_by_offset.items(), key=lambda kv: kv[1])
    succ_offsets: Dict[int, Tuple[int, int]] = {}
    for offset, bb_id in items_by_bb_id:
        entry = L.entries[offset]
        succ_offsets[bb_id] = (len(succ_data), len(entry.succ_list))
        for succ_id in entry.succ_list:
            succ_data += struct.pack("<I", succ_id)

    # Build callsite table (sorted by call_site_id for deterministic output).
    cs_items = sorted(L.callsites.items(), key=lambda kv: kv[0])

    # Header
    out = bytearray()
    out += LEDGER_MAGIC
    out += struct.pack("<HHIIIII",
                       LEDGER_VERSION, L.tag_bits,
                       len(L.bb_id_by_offset),
                       L.text_start, L.text_size,
                       len(succ_data),
                       len(cs_items))

    # BB Entries (fixed-size)
    for offset, bb_id in items_by_bb_id:
        entry = L.entries[offset]
        succ_offset, succ_count = succ_offsets[bb_id]
        out += struct.pack("<IIIII",
                           bb_id, offset, entry.length,
                           succ_count, succ_offset)
        out += entry.tag[:tag_bytes].ljust(tag_bytes, b"\x00")
        out += entry.succ_tag[:tag_bytes].ljust(tag_bytes, b"\x00")

    # Succ data
    out += succ_data

    # Callsite table
    for cs_id, cs in cs_items:
        out += struct.pack("<II", cs_id, cs.return_offset)
        out += cs.callsite_tag[:tag_bytes].ljust(tag_bytes, b"\x00")

    return bytes(out)


def parse_bridge_table_for_program(U) -> Dict[int, int]:
    """Convenience: parse the .bridge_table of U.A and return offset→bb_id."""
    import tempfile
    with tempfile.NamedTemporaryFile(prefix="bridge-arm-", suffix=".elf") as f:
        f.write(U.A)
        f.flush()
        text_vaddr, _, _ = _parse_text_section(f.name)
        sites = parse_bridge_table(f.name)
    return {bb_addr - text_vaddr: bb_id for bb_id, bb_addr in sites}


__all__ = [
    "parse_bridge_table",
    "parse_bridge_succ",
    "parse_bridge_callsite",
    "parse_bridge_table_for_program",
    "gen_arm_runtime_material",
    "serialize_binary_ledger",
    "LEDGER_MAGIC",
    "LEDGER_VERSION",
]
