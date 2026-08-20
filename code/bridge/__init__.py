"""BRIDGE: Brokered Runtime-Integrated Distribution for Guarded Execution in IoT.

End-to-end prototype implementing the framework in §3–§5 of the paper:
trusted input establishment, device-bound delivery construction, device-side
recovery and unified acceptance, and runtime semantic enforcement.
"""

__all__ = [
    "crypto",
    "artifacts",
    "elf_utils",
    "arch",
    "publisher",
    "broker",
    "device",
    "arm_runtime",
]
