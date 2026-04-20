from binaryninja import LowLevelILOperation as LO

from ..core.errors import EatShitError
from ..core.llil import STACK_BASE, is_stack, mask
from .simulator import fold_expr


def collect_stack_init(bv, fn) -> dict[tuple[int, int], int]:
    llil_ssa = fn.llil.ssa_form
    if not llil_ssa.basic_blocks:
        raise EatShitError("LLIL SSA is empty")

    stack_locals: dict[tuple[int, int], int] = {}
    for il in llil_ssa.basic_blocks[0]:
        if il.operation != LO.LLIL_STORE_SSA:
            continue

        try:
            addr = fold_expr(bv, llil_ssa, il.dest, stack_locals)
        except EatShitError as error:
            print(f"    [skip] {hex(il.address)} dest: {error}")
            continue

        if not is_stack(addr):
            continue

        key = (addr - STACK_BASE, il.size)
        try:
            value = fold_expr(bv, llil_ssa, il.src, stack_locals) & mask(il.size)
        except EatShitError as error:
            print(f"    [skip] {hex(il.address)} [STACK_BASE{key[0]:+#x}].{key[1]} src: {error}")
            continue

        prev = stack_locals.get(key)
        if prev is not None and prev != value:
            raise EatShitError(f"stack slot [STACK_BASE{key[0]:+#x}].{key[1]} has conflicting values {hex(prev)} vs {hex(value)}")
        stack_locals[key] = value

    return stack_locals
