from itertools import count

from binaryninja import LowLevelILOperation as LO

from ..core.errors import EatShitError, SkipEval
from ..core.llil import BRANCH_OPS, BINOPS, MASK64, STACK_BASE, UNOPS_SAMESIZE, get_ssa_definition, is_stack, load_global, mask, ssa_key, sx


def fold_expr(bv, llil_ssa, expr, stack_locals: dict[tuple[int, int], int]) -> int:
    from .slice import build_slice

    slice_result = build_slice(llil_ssa, expr)
    return simulate_slice(bv, slice_result, expr, stack_locals, 0)


def simulate_slice(bv, slice_result, final_il, stack_locals: dict[tuple[int, int], int], branch: int) -> int:
    env: dict[tuple, int] = {("rsp", 0): STACK_BASE}
    env_seq: dict[tuple, int] = {("rsp", 0): 0}
    next_seq = count(1)

    def bind(key, value) -> None:
        env[key] = value
        env_seq[key] = next(next_seq)

    for entry in slice_result.entries:
        if entry.reach == "true" and branch == 0:
            continue
        if entry.reach == "false" and branch == 1:
            continue

        key = ssa_key(entry.source_ref)
        definition = entry.definition
        if definition.operation in (LO.LLIL_REG_PHI, LO.LLIL_FLAG_PHI):
            present = [(env_seq[ssa_key(src)], ssa_key(src)) for src in definition.src if ssa_key(src) in env]
            if not present:
                raise EatShitError(f"phi {key} has no bound input at {hex(definition.address)}")
            _, chosen = max(present)
            bind(key, env[chosen])
            continue

        src = getattr(definition, "src", None)
        if src is None:
            raise EatShitError(f"definition for {key} has no source at {hex(definition.address)}")
        if src.operation in BRANCH_OPS:
            bind(key, branch)
            continue
        bind(key, eval_expr(bv, src, env, stack_locals))

    return eval_expr(bv, final_il, env, stack_locals)


def eval_expr(bv, il, env: dict[tuple, int], stack_locals: dict[tuple[int, int], int]) -> int:
    op = il.operation
    if op in (LO.LLIL_CONST, LO.LLIL_CONST_PTR, LO.LLIL_EXTERN_PTR):
        return il.constant & MASK64
    if op == LO.LLIL_REG_SSA:
        return _read_env(env, il.src)
    if op == LO.LLIL_REG_SSA_PARTIAL:
        return _read_env(env, il.full_reg) & mask(il.size)
    if op in (LO.LLIL_FLAG_SSA, LO.LLIL_FLAG_BIT_SSA):
        return _read_env(env, il.src)
    if op == LO.LLIL_LOAD_SSA:
        return _load_value(bv, eval_expr(bv, il.src, env, stack_locals), il.size, stack_locals)
    if op in BINOPS:
        return BINOPS[op](eval_expr(bv, il.left, env, stack_locals), eval_expr(bv, il.right, env, stack_locals)) & mask(il.size)
    if op == LO.LLIL_ASR:
        left = eval_expr(bv, il.left, env, stack_locals)
        right = eval_expr(bv, il.right, env, stack_locals)
        shift = right & (il.size * 8 - 1) if il.size else 0
        return (sx(left, il.size) >> shift) & mask(il.size)
    if op in UNOPS_SAMESIZE:
        return UNOPS_SAMESIZE[op](eval_expr(bv, il.src, env, stack_locals)) & mask(il.size)
    if op == LO.LLIL_SX:
        return sx(eval_expr(bv, il.src, env, stack_locals), il.src.size) & mask(il.size)
    if op in BRANCH_OPS:
        raise EatShitError(f"slice is missing branch source {op.name} at {hex(il.address)}")
    raise EatShitError(f"unsupported op {op.name} at {hex(il.address)}")


class ConstResolver:
    def __init__(self, bv, llil_ssa, stack_locals: dict[tuple[int, int], int]):
        self.bv = bv
        self.llil_ssa = llil_ssa
        self.stack_locals = stack_locals
        self.cache: dict[tuple, object] = {("rsp", 0): STACK_BASE}
        self.in_progress = set()

    def eval(self, il) -> int:
        op = il.operation
        if op in (LO.LLIL_CONST, LO.LLIL_CONST_PTR, LO.LLIL_EXTERN_PTR):
            return il.constant & MASK64
        if op == LO.LLIL_REG_SSA:
            return self._eval_ref(il.src)
        if op == LO.LLIL_REG_SSA_PARTIAL:
            return self._eval_ref(il.full_reg) & mask(il.size)
        if op in (LO.LLIL_FLAG_SSA, LO.LLIL_FLAG_BIT_SSA):
            return self._eval_ref(il.src)
        if op == LO.LLIL_LOAD_SSA:
            return self._load(self.eval(il.src), il.size)
        if op == LO.LLIL_SX:
            return sx(self.eval(il.src), il.src.size) & mask(il.size)
        if op in UNOPS_SAMESIZE:
            return UNOPS_SAMESIZE[op](self.eval(il.src)) & mask(il.size)
        if op in BINOPS:
            return BINOPS[op](self.eval(il.left), self.eval(il.right)) & mask(il.size)
        if op == LO.LLIL_ASR:
            left = self.eval(il.left)
            right = self.eval(il.right)
            shift = right & (il.size * 8 - 1) if il.size else 0
            return (sx(left, il.size) >> shift) & mask(il.size)
        raise SkipEval(f"unsupported op {op.name} at {hex(il.address)}")

    def _eval_ref(self, source_ref) -> int:
        key = ssa_key(source_ref)
        cached = self.cache.get(key)
        if cached is not None:
            if isinstance(cached, SkipEval):
                raise cached
            return cached
        if key in self.in_progress:
            raise SkipEval(f"cyclic SSA dependency at {key}")

        self.in_progress.add(key)
        try:
            value = self._compute_ref(source_ref, key)
        except SkipEval as error:
            self.cache[key] = error
            raise
        finally:
            self.in_progress.discard(key)

        self.cache[key] = value
        return value

    def _compute_ref(self, source_ref, key: tuple[str, int]) -> int:
        definition = get_ssa_definition(self.llil_ssa, source_ref)
        if definition is None:
            raise SkipEval(f"undefined SSA value {key}")

        op = definition.operation
        if op in (LO.LLIL_SET_REG_SSA, LO.LLIL_SET_FLAG_SSA):
            size = getattr(definition, "size", 1)
            return self.eval(definition.src) & mask(size)
        if op == LO.LLIL_SET_REG_SSA_PARTIAL:
            if definition.size != 4:
                raise SkipEval(f"unsupported partial write size {definition.size} at {hex(definition.address)}")
            return self.eval(definition.src) & 0xFFFFFFFF
        if op in (LO.LLIL_REG_PHI, LO.LLIL_FLAG_PHI):
            values = {self._eval_ref(src) for src in definition.src}
            if len(values) != 1:
                raise SkipEval(f"phi {key} has inconsistent inputs")
            return next(iter(values))

        raise SkipEval(f"unsupported SSA definition {op.name} at {hex(definition.address)}")

    def _load(self, addr: int, size: int) -> int:
        return _load_value(self.bv, addr, size, self.stack_locals, skip_eval=True)


def _read_env(env: dict[tuple, int], source_ref) -> int:
    key = ssa_key(source_ref)
    if key not in env:
        raise EatShitError(f"unresolved SSA value {key}")
    return env[key]


def _load_value(
    bv,
    addr: int,
    size: int,
    stack_locals: dict[tuple[int, int], int],
    skip_eval: bool = False,
) -> int:
    if is_stack(addr):
        value = stack_locals.get((addr - STACK_BASE, size))
        if value is None:
            error = f"stack slot [STACK_BASE{addr - STACK_BASE:+#x}].{size} is unknown"
            if skip_eval:
                raise SkipEval(error)
            raise EatShitError(error)
        return value

    try:
        return load_global(bv, addr, size)
    except ValueError as error:
        if skip_eval:
            raise SkipEval(str(error))
        raise EatShitError(str(error))
