"""ELF architecture detection (one-byte e_machine field at fixed offset)."""

from __future__ import annotations

EM_386 = 3
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183
EM_RISCV = 243

_ELF_MAG = b"\x7fELF"


def detect_arch(elf_bytes: bytes) -> str:
    """Return 'arm' | 'x86_64' | 'i386' | 'aarch64' | 'riscv' | 'unknown'."""
    if len(elf_bytes) < 20 or elf_bytes[:4] != _ELF_MAG:
        return "unknown"
    # ELF header layout: e_ident[16] + e_type[2] + e_machine[2] + ...
    # e_machine is at offset 18, 2 bytes, native endianness (ELF data encoding).
    ei_data = elf_bytes[5]  # 1 = LE, 2 = BE
    if ei_data not in (1, 2):
        return "unknown"
    e_machine = int.from_bytes(elf_bytes[18:20], "little" if ei_data == 1 else "big")
    return {
        EM_386: "i386",
        EM_ARM: "arm",
        EM_X86_64: "x86_64",
        EM_AARCH64: "aarch64",
        EM_RISCV: "riscv",
    }.get(e_machine, "unknown")
