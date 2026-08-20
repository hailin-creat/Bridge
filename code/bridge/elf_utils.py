"""ELF parsing utilities — no lief dependency.

Wraps `readelf` and `objdump` to extract the entry point, `.text` section
range, and per-instruction (offset, length, bytes) entries that BRIDGE needs
to build runtime-protection ledgers (§4.6) 
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from typing import List


@dataclass
class Instruction:
    """A single disassembled instruction within a protected range."""
    address: int          # absolute virtual address
    offset: int           # offset from text_start
    length: int           # byte length of the instruction
    bytes_: bytes         # raw machine-code bytes
    mnemonic: str = ""    # human-readable mnemonic (informational)


@dataclass
class TextRange:
    start: int            # virtual address of .text start
    size: int             # .text section size in bytes
    entry: int            # program entry point (virtual address)


def _run(cmd, **kw) -> str:
    res = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={"LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/local/bin"},
        **kw,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"command {cmd!r} failed ({res.returncode}): {res.stderr.strip()}"
        )
    return res.stdout


def parse_entry(elf_path: str) -> int:
    """Read the ELF entry point address."""
    out = _run(["readelf", "-h", elf_path])
    m = re.search(r"Entry point address:\s+0x([0-9a-fA-F]+)", out)
    if not m:
        raise RuntimeError("entry point not found in readelf output")
    return int(m.group(1), 16)


def parse_text_section(elf_path: str) -> TextRange:
    """Locate the `.text` section and its size."""
    out = _run(["readelf", "-S", "-W", elf_path])
    # Match: [n] .text PROGBITS addr offset size ...
    # readelf prints the section on two lines when wide output is disabled,
    # so we accept either form.
    line = re.search(
        r"\.text\s+PROGBITS\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)",
        out,
    )
    if not line:
        raise RuntimeError(".text section not found")
    start = int(line.group(1), 16)
    size = int(line.group(2), 16)
    entry = parse_entry(elf_path)
    return TextRange(start=start, size=size, entry=entry)


_INSN_RE = re.compile(
    r"^\s+([0-9a-fA-F]+):\s+([0-9a-fA-F ]+?)\s{2,}(.*)$"
)


def disassemble_text(elf_path: str) -> List[Instruction]:
    """Disassemble `.text` and return per-instruction records.

    Filters to instructions within [text_start, text_start + text_size).
    """
    text = parse_text_section(elf_path)
    out = _run(["objdump", "-d", "--no-show-raw-insn" if False else "-d", elf_path])
    # We actually want raw bytes — plain `objdump -d` prints them.
    out = _run(["objdump", "-d", elf_path])
    insns: List[Instruction] = []
    for line in out.splitlines():
        m = _INSN_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if not (text.start <= addr < text.start + text.size):
            continue
        hex_bytes = m.group(2).strip().split()
        length = len(hex_bytes)
        raw = bytes(int(b, 16) for b in hex_bytes)
        insns.append(
            Instruction(
                address=addr,
                offset=addr - text.start,
                length=length,
                bytes_=raw,
                mnemonic=m.group(3).strip(),
            )
        )
    # Sort just in case objdump ever emits out-of-order (it doesn't).
    insns.sort(key=lambda i: i.address)
    return insns


def write_executable(path: str, data: bytes, mode: int = 0o755) -> None:
    """Write bytes to `path` and mark it executable."""
    with open(path, "wb") as f:
        f.write(data)
    import os
    os.chmod(path, mode)
