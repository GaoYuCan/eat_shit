import json

from binaryninja import LowLevelILOperation as LO

from ..core.llil import SSA_SET_OPS, mask, sx
from ..core.metadata import load_function_key


ACTIVITY_NAME = "extension.eat_shit.funcKey"
_ACTIVITY_CONFIG = json.dumps({
    "name": ACTIVITY_NAME,
    "title": "Patch Function Key",
    "description": "Replace entry-block loads from the first argument key pointer with constants.",
    "eligibility": {"auto": {"default": True}},
})


def activity_configuration() -> str:
    return _ACTIVITY_CONFIG


def activity_action():
    return _action


def _action(ctx) -> None:
    key_val = load_function_key(ctx.view, ctx.function.start)
    if key_val is None:
        return

    llil = ctx.llil
    if llil is None or llil.ssa_form is None or not llil.ssa_form.basic_blocks:
        return

    ssa = llil.ssa_form
    patched = 0
    for il in ssa.basic_blocks[0]:
        if il.operation not in SSA_SET_OPS:
            continue
        src = getattr(il, "src", None)
        if src is None:
            continue
        const = _const_from_key_load(src, key_val)
        if const is None:
            continue
        ssa.replace_expr(src.expr_index, ssa.const(src.size, const))
        patched += 1

    if patched:
        print(f"[funcKey] {ctx.function.name}: patched {patched} key load(s)", flush=True)


def _const_from_key_load(expr, key_val: int) -> int | None:
    op = expr.operation
    if op == LO.LLIL_LOAD_SSA and _is_arg1_key_load(expr):
        return key_val & mask(expr.size)
    if op in (LO.LLIL_ZX, LO.LLIL_LOW_PART):
        inner = _const_from_key_load(expr.src, key_val)
        return None if inner is None else inner & mask(expr.size)
    if op == LO.LLIL_SX:
        inner = _const_from_key_load(expr.src, key_val)
        return None if inner is None else sx(inner, expr.src.size) & mask(expr.size)
    return None


def _is_arg1_key_load(expr) -> bool:
    return _is_arg1_ptr(expr.src)


def _is_arg1_ptr(expr) -> bool:
    if expr.operation == LO.LLIL_REG_SSA:
        return getattr(expr.src.reg, "name", None) == "rcx" and expr.src.version == 0
    if expr.operation == LO.LLIL_ADD:
        left_const = _const_operand(expr.left)
        right_const = _const_operand(expr.right)
        if left_const == 0:
            return _is_arg1_ptr(expr.right)
        if right_const == 0:
            return _is_arg1_ptr(expr.left)
    return False


def _const_operand(expr) -> int | None:
    if expr.operation not in (LO.LLIL_CONST, LO.LLIL_CONST_PTR):
        return None
    return int(expr.constant)
