from collections import deque

from binaryninja import LowLevelILOperation as LO

from ..core.errors import EatShitError
from ..core.llil import BRANCH_OPS
from .simulator import simulate_slice
from .slice import build_slice


def is_ijmp(instr) -> bool:
    if instr.operation != LO.LLIL_JUMP:
        return False
    return instr.dest.operation not in (LO.LLIL_CONST, LO.LLIL_CONST_PTR)


def find_next_ijmp(llil_ssa, resolved: set[int]):
    queue = deque(llil_ssa.basic_blocks[:1])
    seen = set()

    while queue:
        block = queue.popleft()
        if block.start in seen:
            continue
        seen.add(block.start)

        last = block[-1] if len(block) else None
        if last is not None and is_ijmp(last) and last.address not in resolved:
            return last

        queue.extend(edge.target for edge in block.outgoing_edges)

    return None


def solve_ijmp(bv, fn, jump_il, stack_locals: dict[tuple[int, int], int]):
    slice_result = build_slice(fn.llil.ssa_form, jump_il.dest)
    cmp_def = _find_cmp_definition(slice_result.entries, jump_il.address)
    t0 = simulate_slice(bv, slice_result, jump_il.dest, stack_locals, 0)
    t1 = simulate_slice(bv, slice_result, jump_il.dest, stack_locals, 1)
    if t0 == t1:
        raise EatShitError(f"indirect jump at {hex(jump_il.address)} has identical targets {hex(t0)}")
    return t0, t1, cmp_def


def restore_ijmp_targets(bv, fn, stack_locals: dict[tuple[int, int], int]) -> dict[str, dict]:
    resolved = set()
    targets: dict[str, dict] = {}

    while True:
        jump_il = find_next_ijmp(fn.llil.ssa_form, resolved)
        if jump_il is None:
            return targets

        t0, t1, cmp_def = solve_ijmp(bv, fn, jump_il, stack_locals)
        fn.set_user_indirect_branches(jump_il.address, [(fn.arch, target) for target in (t0, t1)])
        bv.update_analysis_and_wait()

        targets[str(jump_il.address)] = {
            "cmp_addr": cmp_def.address,
            "t0": t0,
            "t1": t1,
        }
        resolved.add(jump_il.address)
        message = f"[#{len(resolved)}] {hex(jump_il.address)} -> T0={hex(t0)} T1={hex(t1)}"
        message += f" cmp@{hex(cmp_def.address)} op={cmp_def.operation.name} (blocks={len(fn.basic_blocks)})"
        print(message)


def _find_cmp_definition(entries, jump_addr: int):
    cmp_def = None

    for entry in entries:
        definition = entry.definition
        if definition.operation in (LO.LLIL_REG_PHI, LO.LLIL_FLAG_PHI):
            continue
        src = getattr(definition, "src", None)
        if src is None or src.operation not in BRANCH_OPS:
            continue
        if cmp_def is None:
            cmp_def = definition
            continue
        if cmp_def.expr_index != definition.expr_index:
            raise EatShitError(f"multiple branch definitions found while solving jump at {hex(jump_addr)}")

    if cmp_def is None:
        raise EatShitError(f"no branch definition found while solving jump at {hex(jump_addr)}")
    return cmp_def
