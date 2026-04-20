import binaryninja as bn
from binaryninja import LowLevelILOperation as LO

from .errors import EatShitError


STACK_BASE = 0x7FFF_0000_0000_0000
STACK_WINDOW = 1 << 30
MASK64 = (1 << 64) - 1

BINOPS = {
    LO.LLIL_ADD: lambda a, b: a + b,
    LO.LLIL_SUB: lambda a, b: a - b,
    LO.LLIL_MUL: lambda a, b: a * b,
    LO.LLIL_AND: lambda a, b: a & b,
    LO.LLIL_OR: lambda a, b: a | b,
    LO.LLIL_XOR: lambda a, b: a ^ b,
    LO.LLIL_LSL: lambda a, b: a << (b & 0x3F),
    LO.LLIL_LSR: lambda a, b: a >> (b & 0x3F),
}

UNOPS_SAMESIZE = {
    LO.LLIL_NEG: lambda v: -v,
    LO.LLIL_NOT: lambda v: ~v,
    LO.LLIL_ZX: lambda v: v,
    LO.LLIL_LOW_PART: lambda v: v,
}

BRANCH_OPS = frozenset({
    LO.LLIL_CMP_E,
    LO.LLIL_CMP_NE,
    LO.LLIL_CMP_ULT,
    LO.LLIL_CMP_ULE,
    LO.LLIL_CMP_UGT,
    LO.LLIL_CMP_UGE,
    LO.LLIL_CMP_SLT,
    LO.LLIL_CMP_SLE,
    LO.LLIL_CMP_SGT,
    LO.LLIL_CMP_SGE,
    LO.LLIL_FLAG_COND,
    LO.LLIL_FLAG_GROUP,
    LO.LLIL_FLAG_SSA,
    LO.LLIL_FLAG_BIT_SSA,
})

SSA_SET_OPS = (
    LO.LLIL_SET_FLAG_SSA,
    LO.LLIL_SET_REG_SSA,
    LO.LLIL_SET_REG_SSA_PARTIAL,
    LO.LLIL_SET_REG_SPLIT_SSA,
)


def mask(size: int) -> int:
    return (1 << (size * 8)) - 1 if size > 0 else MASK64


def sx(value: int, size: int) -> int:
    value &= mask(size)
    bits = size * 8
    if bits == 0:
        return value
    return value - (1 << bits) if value >> (bits - 1) else value


def is_stack(addr: int) -> bool:
    return STACK_BASE - STACK_WINDOW <= addr <= STACK_BASE + STACK_WINDOW


def ssa_key(source_ref) -> tuple[str, int]:
    if hasattr(source_ref, "reg"):
        return (source_ref.reg.name, source_ref.version)
    if hasattr(source_ref, "flag"):
        return (source_ref.flag.name, source_ref.version)
    raise EatShitError(f"unknown SSA entity {source_ref!r}")


def get_ssa_definition(llil_ssa, source_ref):
    if hasattr(source_ref, "reg"):
        return llil_ssa.get_ssa_reg_definition(source_ref)
    if hasattr(source_ref, "flag"):
        return llil_ssa.get_ssa_flag_definition(source_ref)
    raise EatShitError(f"unknown SSA entity {source_ref!r}")


def load_global(bv: bn.BinaryView, addr: int, size: int) -> int:
    if not bv.get_sections_at(addr):
        raise ValueError(f"address {hex(addr)} is not mapped")
    data = bv.read(addr, size)
    if len(data) != size:
        raise ValueError(f"partial read at {hex(addr)}: got {len(data)}/{size}")
    return int.from_bytes(data, "little")
