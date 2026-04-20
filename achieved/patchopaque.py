"""Binary Ninja workflow activity: patch opaque indirect jumps at LLIL SSA.

Reads ``{jump_addr: {cmp_addr, t0, t1}}`` table from BinaryView metadata key
``antiobf.opaqueJumps`` (populated by :mod:`main`). For each listed indirect
jump, replaces it on ``ctx.llil.ssa_form`` with
``if (<cmp_ssa_expr>) goto T1 else goto T0``. MLIL / HLIL are re-derived.

Label wiring: BN's ``add_label_for_address`` yields post-lift labels with
uninitialized ``operand`` (default 7 — a raw counter, not an IL index), and
``get_instruction_start`` takes ``(addr, arch=None)`` not ``(arch, addr)``.
We resolve the target IL index ourselves and set ``label.operand`` directly.

This module only exposes the activity itself (``ACTIVITY_NAME``,
``activity_configuration()``, ``activity_action()``). The driver (``main``)
is responsible for cloning the base workflow, registering the activity and
inserting it into the pipeline.
"""

import json
import binaryninja as bn
from binaryninja import LowLevelILOperation as LO

from ssautil import BRANCH_SRC as CMP_OPS

OPAQUE_JUMPS_KEY = "antiobf.opaqueJumps"
ACTIVITY_NAME = "extension.patchOpaque"

_SSA_SET_OPS = (
    LO.LLIL_SET_FLAG_SSA,
    LO.LLIL_SET_REG_SSA,
    LO.LLIL_SET_REG_SSA_PARTIAL,
    LO.LLIL_SET_REG_SPLIT_SSA,
)

_ACTIVITY_CONFIG = json.dumps({
    "name": ACTIVITY_NAME,
    "title": "Patch Opaque Jumps",
    "description": "Replace resolved indirect jumps with if-goto at LLIL SSA",
    "eligibility": {"auto": {"default": True}},
})


def _load_opaque_jumps(bv):
    try:
        return bv.query_metadata(OPAQUE_JUMPS_KEY)
    except KeyError:
        return None


def _build_cmp_lut(ssa):
    """addr -> list of LLIL_SET_*_SSA whose src is a CMP-like op.
    Address-keyed so SSA renumbering between solver run and patch pass
    doesn't break the lookup."""
    lut: dict[int, list] = {}
    for b in ssa.basic_blocks:
        for il in b:
            if il.operation not in _SSA_SET_OPS:
                continue
            src = getattr(il, "src", None)
            if src is None or not hasattr(src, "operation") or src.operation not in CMP_OPS:
                continue
            lut.setdefault(il.address, []).append(il)
    return lut


def _make_label(il_idx: int) -> "bn.LowLevelILLabel":
    """Build a LowLevelILLabel with ``operand`` pointing at an existing IL
    instruction index. Bypasses ``add_label_for_address`` which doesn't wire
    the operand correctly post-lift."""
    lbl = bn.LowLevelILLabel()
    lbl.operand = il_idx
    return lbl


def _patch_one(ssa, arch, jmp_ssa, entry, cmp_lut):
    cmp_addr = int(entry["cmp_addr"])
    defs = cmp_lut.get(cmp_addr)
    if not defs:
        raise RuntimeError(f"patchOpaque: no CMP def at {hex(cmp_addr)} for jump at {hex(jmp_ssa.address)}")
    if len(defs) > 1:
        raise RuntimeError(f"patchOpaque: {len(defs)} CMP defs at {hex(cmp_addr)} for jump at {hex(jmp_ssa.address)}; ambiguous")
    t1_addr = int(entry["t1"])
    t0_addr = int(entry["t0"])
    t1_idx = ssa.get_instruction_start(t1_addr, arch)
    t0_idx = ssa.get_instruction_start(t0_addr, arch)
    if t1_idx is None:
        raise RuntimeError(f"patchOpaque: no SSA instr at t1 {hex(t1_addr)} (jump @ {hex(jmp_ssa.address)})")
    if t0_idx is None:
        raise RuntimeError(f"patchOpaque: no SSA instr at t0 {hex(t0_addr)} (jump @ {hex(jmp_ssa.address)})")
    cond_expr = ssa.copy_expr(defs[0].src)
    new_expr = ssa.if_expr(cond_expr, _make_label(t1_idx), _make_label(t0_idx))
    ssa.replace_expr(jmp_ssa.expr_index, new_expr)


def _action(ctx):
    bv = ctx.view
    opaque_jumps = _load_opaque_jumps(bv)
    if not opaque_jumps:
        return
    llil = ctx.llil
    if llil is None:
        return
    ssa = llil.ssa_form
    if ssa is None:
        return
    fn = ctx.function
    arch = fn.arch

    jumps = []
    for b in list(ssa.basic_blocks):
        if len(b) == 0:
            continue
        last = b[-1]
        if last.operation not in (LO.LLIL_JUMP, LO.LLIL_JUMP_TO):
            continue
        entry = opaque_jumps.get(str(last.address))
        if entry is None:
            continue
        jumps.append((last, entry))
    if not jumps:
        return

    cmp_lut = _build_cmp_lut(ssa)
    ok = fail = 0
    for last, entry in jumps:
        try:
            _patch_one(ssa, arch, last, entry, cmp_lut)
            ok += 1
        except Exception as e:
            fail += 1
            print(f"[patchOpaque] {fn.name} @ {hex(last.address)}  ERR: {e}", flush=True)
    print(f"[patchOpaque] {fn.name}: patched {ok} / failed {fail} (of {len(jumps)})", flush=True)


def activity_configuration() -> str:
    return _ACTIVITY_CONFIG


def activity_action():
    return _action
