import json

import binaryninja as bn
from binaryninja import LowLevelILOperation as LO

from ..core.llil import BRANCH_OPS, SSA_SET_OPS
from ..core.metadata import load_ijmp_targets


ACTIVITY_NAME = "extension.eat_shit.ijmpPatch"
_ACTIVITY_CONFIG = json.dumps({
    "name": ACTIVITY_NAME,
    "title": "Patch Indirect Jumps",
    "description": "Replace resolved indirect jumps with if-goto at LLIL SSA.",
    "eligibility": {"auto": {"default": True}},
})


def activity_configuration() -> str:
    return _ACTIVITY_CONFIG


def activity_action():
    return _action


def _action(ctx) -> None:
    targets = load_ijmp_targets(ctx.view)
    if not targets:
        return

    llil = ctx.llil
    if llil is None or llil.ssa_form is None:
        return

    ssa = llil.ssa_form
    jumps = []
    for block in list(ssa.basic_blocks):
        if len(block) == 0:
            continue
        last = block[-1]
        if last.operation not in (LO.LLIL_JUMP, LO.LLIL_JUMP_TO):
            continue
        target = targets.get(str(last.address))
        if target is not None:
            jumps.append((last, target))
    if not jumps:
        return

    cmp_lut = _build_cmp_lut(ssa)
    ok = fail = 0
    for jump_il, target in jumps:
        try:
            _patch_jump(ssa, ctx.function.arch, jump_il, target, cmp_lut)
            ok += 1
        except Exception as error:
            fail += 1
            print(f"[ijmpPatch] {ctx.function.name} @ {hex(jump_il.address)} ERR: {error}", flush=True)

    print(f"[ijmpPatch] {ctx.function.name}: patched {ok} / failed {fail} (of {len(jumps)})", flush=True)


def _build_cmp_lut(ssa) -> dict[int, list]:
    lut: dict[int, list] = {}
    for block in ssa.basic_blocks:
        for il in block:
            if il.operation not in SSA_SET_OPS:
                continue
            src = getattr(il, "src", None)
            if src is None or src.operation not in BRANCH_OPS:
                continue
            lut.setdefault(il.address, []).append(il)
    return lut


def _patch_jump(ssa, arch, jump_il, target, cmp_lut) -> None:
    cmp_addr = int(target["cmp_addr"])
    defs = cmp_lut.get(cmp_addr)
    if not defs:
        raise RuntimeError(f"no branch definition at {hex(cmp_addr)} for jump {hex(jump_il.address)}")
    if len(defs) > 1:
        raise RuntimeError(f"multiple branch definitions at {hex(cmp_addr)} for jump {hex(jump_il.address)}")

    t1_addr = int(target["t1"])
    t0_addr = int(target["t0"])
    t1_idx = ssa.get_instruction_start(t1_addr, arch)
    t0_idx = ssa.get_instruction_start(t0_addr, arch)
    if t1_idx is None:
        raise RuntimeError(f"no SSA instruction for t1 {hex(t1_addr)}")
    if t0_idx is None:
        raise RuntimeError(f"no SSA instruction for t0 {hex(t0_addr)}")

    cond_expr = ssa.copy_expr(defs[0].src)
    new_expr = ssa.if_expr(cond_expr, _make_label(t1_idx), _make_label(t0_idx))
    ssa.replace_expr(jump_il.expr_index, new_expr)


def _make_label(il_idx: int):
    label = bn.LowLevelILLabel()
    label.operand = il_idx
    return label
