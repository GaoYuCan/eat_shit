"""Shared LLIL SSA evaluation primitives used by both main and resolveconsts."""

import binaryninja as bn
from binaryninja import LowLevelILOperation as LO

STACK_BASE = 0x7fff_0000_0000_0000
STACK_WINDOW = 1 << 30
MASK64 = (1 << 64) - 1


def mask(size: int) -> int:
    return (1 << (size * 8)) - 1 if size > 0 else MASK64


def sx(v: int, size: int) -> int:
    v &= mask(size)
    return v - (1 << (size * 8)) if v >> (size * 8 - 1) else v


def is_stack(addr: int) -> bool:
    return STACK_BASE - STACK_WINDOW <= addr <= STACK_BASE + STACK_WINDOW


def ssa_key(sr) -> tuple:
    name = sr.reg.name if hasattr(sr, "reg") else sr.flag.name
    return (name, sr.version)


BINOPS = {
    LO.LLIL_ADD: lambda a, b: a + b,
    LO.LLIL_SUB: lambda a, b: a - b,
    LO.LLIL_MUL: lambda a, b: a * b,
    LO.LLIL_AND: lambda a, b: a & b,
    LO.LLIL_OR:  lambda a, b: a | b,
    LO.LLIL_XOR: lambda a, b: a ^ b,
    LO.LLIL_LSL: lambda a, b: a << (b & 0x3f),
    LO.LLIL_LSR: lambda a, b: a >> (b & 0x3f),
}

UNOPS_SAMESIZE = {
    LO.LLIL_NEG: lambda v: -v,
    LO.LLIL_NOT: lambda v: ~v,
    LO.LLIL_ZX: lambda v: v,
    LO.LLIL_LOW_PART: lambda v: v,
}

BRANCH_SRC = frozenset({
    LO.LLIL_CMP_E, LO.LLIL_CMP_NE,
    LO.LLIL_CMP_ULT, LO.LLIL_CMP_ULE, LO.LLIL_CMP_UGT, LO.LLIL_CMP_UGE,
    LO.LLIL_CMP_SLT, LO.LLIL_CMP_SLE, LO.LLIL_CMP_SGT, LO.LLIL_CMP_SGE,
    LO.LLIL_FLAG_COND, LO.LLIL_FLAG_GROUP, LO.LLIL_FLAG_SSA, LO.LLIL_FLAG_BIT_SSA,
})


def load_global(bv: bn.BinaryView, addr: int, size: int) -> int:
    """Read `size` bytes from a mapped section at `addr`. Raises ValueError otherwise."""
    if not bv.get_sections_at(addr):
        raise ValueError(f"addr {hex(addr)} not in any section")
    data = bv.read(addr, size)
    if len(data) != size:
        raise ValueError(f"partial read @ {hex(addr)}: got {len(data)}/{size}")
    return int.from_bytes(data, "little")
