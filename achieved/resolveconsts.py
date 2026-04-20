"""Binary Ninja workflow activity: per-function constant-fold of K-decrypt patterns.

For each function **already processed by main.restore_cfg**, walks LLIL SSA
top-down. At every sub-expression, tries to constant-fold it via backward SSA
evaluation (chasing SSA def chains, global memory reads, entry-block stack
stores). If the result is a pointer into a binary section, swaps the node
with a ``CONST_PTR``. Iterates to fixed-point (up to ``MAX_ROUNDS`` rounds)
so double-layer IAT decrypt ``((LOAD(L1) + disp) + disp2)`` unwinds in
successive rounds.

"K" is not a fixed magic — it varies per function and per use site. We never
match on K's value; we match on the **shape** (an expression that fully
evaluates to a section pointer). Cookie seeds come entirely from the
per-function entry-cookie map persisted by ``main`` into bv metadata key
``antiobf.entryCookies``; its presence also gates this activity: if the
current function isn't in the map, we return immediately.

Registration is orchestrated by :mod:`main` — both activities live in
the single ``antiobf.patchOpaque`` workflow.
"""

import json

import binaryninja as bn
from binaryninja import LowLevelILOperation as LO

from ssautil import (
    STACK_BASE, MASK64, BINOPS, UNOPS_SAMESIZE,
    mask, sx, is_stack, ssa_key, load_global,
)

ACTIVITY_NAME = "extension.resolveConsts"
ENTRY_COOKIES_KEY = "antiobf.entryCookies"
MAX_ROUNDS = 8

_SENTINEL = object()


class SkipEval(Exception):
    pass


_ACTIVITY_CONFIG = json.dumps({
    "name": ACTIVITY_NAME,
    "title": "Resolve Const Decrypts",
    "description": "Fold SSA exprs that evaluate to section pointers (K-decrypt / IAT thunks).",
    "eligibility": {"auto": {"default": True}},
})


class ConstEval:
    """SSA-aware constant evaluator. eval(expr) returns an int or raises SkipEval.

    Seeded with ``rsp#0 = STACK_BASE``. Stack loads look up ``cookies`` (the
    entry-block cookie map persisted by ``main.collect_entry_cookies``
    via bv metadata).
    """

    def __init__(self, bv: bn.BinaryView, ssa, cookies: dict[tuple[int, int], int]):
        self.bv = bv
        self.ssa = ssa
        self.cookies = cookies
        self.reg_cache: dict[tuple, object] = {("rsp", 0): STACK_BASE}
        self.inprog: set = set()

    def eval(self, il) -> int:
        op = il.operation
        if op in (LO.LLIL_CONST, LO.LLIL_CONST_PTR, LO.LLIL_EXTERN_PTR):
            return il.constant & MASK64
        if op == LO.LLIL_REG_SSA:
            return self._eval_reg(il.src)
        if op == LO.LLIL_REG_SSA_PARTIAL:
            return self._eval_reg(il.full_reg) & mask(il.size)
        if op == LO.LLIL_LOAD_SSA:
            return self._load(self.eval(il.src), il.size)
        if op == LO.LLIL_SX:
            return sx(self.eval(il.src), il.src.size) & mask(il.size)
        if op in UNOPS_SAMESIZE:
            return UNOPS_SAMESIZE[op](self.eval(il.src)) & mask(il.size)
        if op in BINOPS:
            return BINOPS[op](self.eval(il.left), self.eval(il.right)) & mask(il.size)
        if op == LO.LLIL_ASR:
            a, b = self.eval(il.left), self.eval(il.right)
            shift = b & (il.size * 8 - 1) if il.size else 0
            return (sx(a, il.size) >> shift) & mask(il.size)
        raise SkipEval(f"unsupported {op.name} @ {hex(il.address)}")

    def _eval_reg(self, sr) -> int:
        key = ssa_key(sr)
        cached = self.reg_cache.get(key, _SENTINEL)
        if cached is not _SENTINEL:
            if isinstance(cached, SkipEval):
                raise cached
            return cached
        if key in self.inprog:
            raise SkipEval(f"cyclic SSA {key}")
        self.inprog.add(key)
        try:
            v = self._compute_reg(sr, key)
        except SkipEval as e:
            self.reg_cache[key] = e
            raise
        finally:
            self.inprog.discard(key)
        self.reg_cache[key] = v
        return v

    def _compute_reg(self, sr, key) -> int:
        defn = self.ssa.get_ssa_reg_definition(sr)
        if defn is None:
            raise SkipEval(f"undefined SSA reg {key}")
        op = defn.operation
        if op == LO.LLIL_SET_REG_SSA:
            return self.eval(defn.src) & mask(defn.size)
        if op == LO.LLIL_SET_REG_SSA_PARTIAL:
            if defn.size != 4:
                raise SkipEval(f"partial write size={defn.size} @ {hex(defn.address)}")
            return self.eval(defn.src) & 0xFFFFFFFF
        if op == LO.LLIL_REG_PHI:
            vals = {self._eval_reg(s) for s in defn.src}
            if len(vals) != 1:
                raise SkipEval(f"phi {key} values disagree: {[hex(v) for v in vals]}")
            return next(iter(vals))
        raise SkipEval(f"reg def {op.name} @ {hex(defn.address)}")

    def _load(self, addr: int, size: int) -> int:
        if is_stack(addr):
            v = self.cookies.get((addr - STACK_BASE, size))
            if v is None:
                raise SkipEval(f"stack [STACK_BASE{addr-STACK_BASE:+#x}].{size} unknown")
            return v
        try:
            return load_global(self.bv, addr, size)
        except ValueError as e:
            raise SkipEval(str(e))


def _run_pass(bv, ssa, cookies) -> int:
    """One top-down DFS + rewrite pass. Returns number of folds applied."""
    ev = ConstEval(bv, ssa, cookies)
    sites: list[tuple[int, int, int]] = []
    seen: set[int] = set()

    def visit(il):
        if il.expr_index in seen:
            return
        seen.add(il.expr_index)
        if il.operation == LO.LLIL_CONST_PTR:
            return
        try:
            val = ev.eval(il)
        except SkipEval:
            val = None
        if val is not None and bv.get_sections_at(val & MASK64):
            sites.append((il.expr_index, il.size if il.size > 0 else 8, val & MASK64))
            return
        for operand in il.operands:
            if isinstance(operand, bn.LowLevelILInstruction):
                visit(operand)

    for bb in ssa.basic_blocks:
        for il in bb:
            visit(il)

    applied = 0
    for expr_idx, size, val in sites:
        try:
            ssa.replace_expr(expr_idx, ssa.const_pointer(size, val))
            applied += 1
        except Exception as e:
            print(f"[resolveConsts] replace_expr({expr_idx}, const_ptr({size}, {hex(val)})) failed: {e}", flush=True)
    return applied


def _load_entry_cookies(bv, fn_start: int) -> dict[tuple[int, int], int] | None:
    """Look up the ``{(offset, size): value}`` cookie map that ``main``
    persisted for this function. Returns ``None`` if the function hasn't
    been processed (no entry for ``fn_start`` in the metadata dict), which
    is the gate that keeps this activity from running on every function."""
    try:
        raw = bv.query_metadata(ENTRY_COOKIES_KEY)
    except KeyError:
        return None
    entry = raw.get(hex(fn_start))
    if entry is None:
        return None
    out: dict[tuple[int, int], int] = {}
    for k, v in entry.items():
        off_s, sz_s = k.split(":")
        out[(int(off_s), int(sz_s))] = int(v) & MASK64
    return out


def _action(ctx):
    bv = ctx.view
    llil = ctx.llil
    ssa = llil.ssa_form if llil is not None else None
    if ssa is None:
        return
    fn = ctx.function
    cookies = _load_entry_cookies(bv, fn.start)
    if cookies is None:
        return

    total = r = 0
    for r in range(1, MAX_ROUNDS + 1):
        n = _run_pass(bv, ssa, cookies)
        total += n
        if n == 0:
            break
    if total:
        print(f"[resolveConsts] {fn.name}: {total} fold(s) over {r} round(s)", flush=True)


def activity_configuration() -> str:
    return _ACTIVITY_CONFIG


def activity_action():
    return _action
