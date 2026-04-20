import json

import binaryninja as bn
from binaryninja import LowLevelILOperation as LO

from ..analysis.simulator import ConstResolver
from ..core.errors import SkipEval
from ..core.llil import MASK64
from ..core.metadata import load_stack_init


ACTIVITY_NAME = "extension.eat_shit.constantFold"
MAX_ROUNDS = 8
_ACTIVITY_CONFIG = json.dumps({
    "name": ACTIVITY_NAME,
    "title": "Fold Constant Pointers",
    "description": "Fold SSA expressions that evaluate to section pointers.",
    "eligibility": {"auto": {"default": True}},
})


def activity_configuration() -> str:
    return _ACTIVITY_CONFIG


def activity_action():
    return _action


def _action(ctx) -> None:
    llil = ctx.llil
    if llil is None or llil.ssa_form is None:
        return

    stack_locals = load_stack_init(ctx.view, ctx.function.start)
    if stack_locals is None:
        return

    total = 0
    rounds = 0
    for rounds in range(1, MAX_ROUNDS + 1):
        applied = _run_pass(ctx.view, llil.ssa_form, stack_locals)
        total += applied
        if applied == 0:
            break

    if total:
        print(f"[constantFold] {ctx.function.name}: {total} fold(s) over {rounds} round(s)", flush=True)


def _run_pass(bv, ssa, stack_locals: dict[tuple[int, int], int]) -> int:
    resolver = ConstResolver(bv, ssa, stack_locals)
    sites: list[tuple[int, int, int]] = []
    seen = set()

    def visit(il) -> None:
        if il.expr_index in seen:
            return
        seen.add(il.expr_index)

        if il.operation == LO.LLIL_CONST_PTR:
            return

        try:
            value = resolver.eval(il)
        except SkipEval:
            value = None

        if value is not None and bv.get_sections_at(value & MASK64):
            sites.append((il.expr_index, il.size if il.size > 0 else 8, value & MASK64))
            return

        for operand in il.operands:
            if isinstance(operand, bn.LowLevelILInstruction):
                visit(operand)

    for block in ssa.basic_blocks:
        for il in block:
            visit(il)

    applied = 0
    for expr_idx, size, value in sites:
        try:
            ssa.replace_expr(expr_idx, ssa.const_pointer(size, value))
            applied += 1
        except Exception as error:
            print(f"[constantFold] replace_expr({expr_idx}, const_ptr({size}, {hex(value)})) failed: {error}", flush=True)
    return applied
