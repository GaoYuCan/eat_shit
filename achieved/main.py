import time
from collections import deque
from itertools import count
from pathlib import Path
import binaryninja as bn
from binaryninja import LowLevelILOperation as LO

import patchopaque
import resolveconsts
from patchopaque import OPAQUE_JUMPS_KEY
from resolveconsts import ENTRY_COOKIES_KEY
from ssautil import (
    STACK_BASE, BINOPS, UNOPS_SAMESIZE, BRANCH_SRC,
    mask, sx, is_stack, ssa_key,
)

BINARY_PATH = Path(__file__).parent / "binaries" / "server.exe"
BNDB_PATH = BINARY_PATH.with_suffix(BINARY_PATH.suffix + ".bndb")
HLIL_DUMP_PATH = BINARY_PATH.with_suffix(BINARY_PATH.suffix + ".main.hlil")

WORKFLOW_NAME = "antiobf.patchOpaque"
_ACTIVITY_MODULES = (patchopaque, resolveconsts)


def register_workflow() -> None:
    """Clone core.function.baseAnalysis, register our activities and insert
    them right before MLIL generation. Idempotent."""
    if bn.Workflow(WORKFLOW_NAME).registered:
        return
    wf = bn.Workflow("core.function.baseAnalysis").clone(WORKFLOW_NAME)
    for mod in _ACTIVITY_MODULES:
        wf.register_activity(bn.Activity(
            configuration=mod.activity_configuration(),
            action=mod.activity_action(),
        ))
    wf.insert(
        "core.function.generateMediumLevelIL",
        [mod.ACTIVITY_NAME for mod in _ACTIVITY_MODULES],
    )
    wf.register()


class AntiObfError(Exception):
    pass


def load_view(binary: Path, bndb: Path, workflow: str | None = None) -> bn.BinaryView:
    path = bndb if bndb.exists() else binary
    print(f"[*] Loading: {path}" + (f"  workflow={workflow}" if workflow else ""))
    opts = {"analysis.workflows.functionWorkflow": workflow} if workflow else {}
    bv = bn.load(str(path), update_analysis=False, options=opts)
    bv.update_analysis_and_wait()
    if path is binary:
        print(f"[*] Saving bndb: {bndb}")
        bv.create_database(str(bndb))
    return bv


def _regs_in(il) -> list:
    """SSA reg/flag references in expression `il` (not crossing SSA def boundaries)."""
    out, stack, seen = [], [il], set()
    while stack:
        node = stack.pop()
        if node.expr_index in seen:
            continue
        seen.add(node.expr_index)
        op = node.operation
        if op == LO.LLIL_REG_SSA:
            out.append(node.src)
        elif op == LO.LLIL_REG_SSA_PARTIAL:
            out.append(node.full_reg)
        elif op in (LO.LLIL_FLAG_SSA, LO.LLIL_FLAG_BIT_SSA):
            out.append(node.src)
        else:
            for c in node.operands:
                if isinstance(c, bn.LowLevelILInstruction):
                    stack.append(c)
    return out


def _trace_if_for_phi(phi_il):
    """Walk each phi incoming edge back through LLIL_GOTO chains to a common LLIL_IF.

    Returns (if_il, cond_blocks) where cond_blocks maps block.start -> 'true'|'false'
    for every intermediate block walked (not including the IF block or the phi's own
    block). Fail-loud on: multi-pred on the way, terminator that is neither IF nor
    GOTO, different LLIL_IFs across incomings, predecessor side mismatch, or any
    block labeled with both sides.
    """
    phi_block = phi_il.il_basic_block
    governing_if = None
    cond_blocks: dict[int, str] = {}
    for edge in phi_block.incoming_edges:
        visited_on_path: list = []
        child_block = phi_block
        cur = edge.source
        while True:
            last = cur[-1] if len(cur) else None
            if last is None:
                raise AntiObfError(f"empty block while tracing phi at {hex(phi_il.address)}")
            if last.operation == LO.LLIL_IF:
                t_idx = int(last.true)
                f_idx = int(last.false)
                if child_block.start == t_idx:
                    side = "true"
                elif child_block.start == f_idx:
                    side = "false"
                else:
                    raise AntiObfError(f"phi incoming block {child_block.start} doesn't match LLIL_IF sides (t={t_idx}, f={f_idx}) at {hex(last.address)}")
                if governing_if is None:
                    governing_if = last
                elif governing_if.expr_index != last.expr_index:
                    raise AntiObfError(f"phi incomings diverge to different LLIL_IFs at {hex(phi_il.address)}")
                for b in visited_on_path:
                    prev = cond_blocks.get(b.start)
                    if prev is not None and prev != side:
                        raise AntiObfError(f"block start={b.start} labeled both true and false while tracing phi at {hex(phi_il.address)}")
                    cond_blocks[b.start] = side
                break
            if last.operation != LO.LLIL_GOTO:
                raise AntiObfError(f"unexpected terminator {last.operation.name} at {hex(last.address)} while tracing phi at {hex(phi_il.address)}")
            if len(cur.incoming_edges) != 1:
                raise AntiObfError(f"merge in GOTO chain at block start={cur.start} (preds={len(cur.incoming_edges)}) while tracing phi at {hex(phi_il.address)}")
            visited_on_path.append(cur)
            child_block = cur
            cur = cur.incoming_edges[0].source
    return governing_if, cond_blocks


class SsaEvaluator:
    """Backward-slice + forward-simulate with real CFG-aware execution.

    `_slice` DFS from the jump dest. When it hits a phi, it traces the phi's incoming
    edges back through LLIL_GOTO chains to a common LLIL_IF, pulls the IF's condition
    SSA deps into the slice (so the governing CMP def is included), and records each
    intermediate block's true/false side into `cond_blocks`. Each slice entry gets a
    reach label: `true` / `false` / `always`.

    `_simulate(branch)` walks the slice in DFS post-order, skipping entries whose
    reach conflicts with the branch. env is SSA-keyed (reg.name/flag.name + version),
    phi picks the src with max env_seq (the most recently bound one), which under the
    BN convention of phi.src[0]=fallthrough / src[1]=then equals the value on the
    actual CFG path for the chosen branch.
    """

    def __init__(self, bv: bn.BinaryView, fn: bn.Function, cookies: dict[tuple[int, int], int]):
        self.bv = bv
        self.llil = fn.llil.ssa_form
        self.cookies = cookies

    def _def_of(self, sr):
        if hasattr(sr, "reg"):
            return self.llil.get_ssa_reg_definition(sr)
        if hasattr(sr, "flag"):
            return self.llil.get_ssa_flag_definition(sr)
        raise AntiObfError(f"unknown SSA entity {sr!r}")

    def eval_jump_dest(self, jump_il):
        insns = self._slice(jump_il.dest)
        cmp_def = None
        for sr, defn, _reach in insns:
            if defn.operation in (LO.LLIL_REG_PHI, LO.LLIL_FLAG_PHI):
                continue
            src = getattr(defn, "src", None)
            if src is None or not isinstance(src, bn.LowLevelILInstruction) or src.operation not in BRANCH_SRC:
                continue
            if cmp_def is None:
                cmp_def = defn
            elif cmp_def.expr_index != defn.expr_index:
                raise AntiObfError(f"multiple distinct CMP defs in slice at {hex(jump_il.address)}: {cmp_def} vs {defn}")
        if cmp_def is None:
            raise AntiObfError(f"no CMP def found in slice at {hex(jump_il.address)}")
        t0 = self._simulate(insns, jump_il.dest, 0)
        t1 = self._simulate(insns, jump_il.dest, 1)
        if t0 == t1:
            raise AntiObfError(f"T0 == T1 == {hex(t0)} at {hex(jump_il.address)}; CMP does not disambiguate dest")
        return t0, t1, cmp_def

    def fold(self, il) -> int:
        """Single-run slice+simulate. Entry-block stores have no phi/cmp, branch is moot."""
        return self._simulate(self._slice(il), il, 0)

    def _slice(self, il) -> list:
        out: list = []
        visited, inprog = set(), set()
        cond_blocks: dict[int, str] = {}

        def go(sr):
            key = ssa_key(sr)
            if key in visited:
                return
            if key in inprog:
                raise AntiObfError(f"cyclic SSA at {key}")
            inprog.add(key)
            defn = self._def_of(sr)
            if defn is not None:
                if defn.operation in (LO.LLIL_REG_PHI, LO.LLIL_FLAG_PHI):
                    if_il, more_cond = _trace_if_for_phi(defn)
                    for bk, side in more_cond.items():
                        prev = cond_blocks.get(bk)
                        if prev is not None and prev != side:
                            raise AntiObfError(f"block start={bk} dual-labeled at phi {hex(defn.address)}: {prev} vs {side}")
                        cond_blocks[bk] = side
                    for sr2 in _regs_in(if_il.condition):
                        go(sr2)
                    for s in defn.src:
                        go(s)
                else:
                    src = getattr(defn, "src", None)
                    if src is not None and src.operation not in BRANCH_SRC:
                        for s in _regs_in(src):
                            go(s)
                out.append((sr, defn))
            inprog.discard(key)
            visited.add(key)

        for sr in _regs_in(il):
            go(sr)

        labeled = []
        for sr, defn in out:
            blk = defn.il_basic_block
            reach = cond_blocks.get(blk.start, "always") if blk is not None else "always"
            labeled.append((sr, defn, reach))
        return labeled

    def _simulate(self, insns, final_il, branch: int) -> int:
        env: dict[tuple, int] = {("rsp", 0): STACK_BASE}
        env_seq: dict[tuple, int] = {("rsp", 0): 0}
        seq = count(1)

        def bind(k, v):
            env[k] = v
            env_seq[k] = next(seq)

        for sr, defn, reach in insns:
            if reach == "true" and branch == 0:
                continue
            if reach == "false" and branch == 1:
                continue
            key = ssa_key(sr)
            if defn.operation in (LO.LLIL_REG_PHI, LO.LLIL_FLAG_PHI):
                present = [(env_seq[ssa_key(s)], ssa_key(s)) for s in defn.src if ssa_key(s) in env]
                if not present:
                    raise AntiObfError(f"phi {key} @ {hex(defn.address)} has no bound src in env; slice/reach broken (srcs={[ssa_key(s) for s in defn.src]})")
                _, chosen = max(present)
                bind(key, env[chosen])
                continue
            src = getattr(defn, "src", None)
            if src is None:
                raise AntiObfError(f"def of {key} @ {hex(defn.address)} has no src: {defn}")
            if src.operation in BRANCH_SRC:
                bind(key, branch)
            else:
                bind(key, self._ev(src, env))
        return self._ev(final_il, env)

    def _ev(self, il, env: dict) -> int:
        op = il.operation
        if op in (LO.LLIL_CONST, LO.LLIL_CONST_PTR, LO.LLIL_EXTERN_PTR):
            return il.constant & 0xffffffffffffffff
        if op == LO.LLIL_REG_SSA:
            return self._get(il.src, env)
        if op == LO.LLIL_REG_SSA_PARTIAL:
            return self._get(il.full_reg, env) & mask(il.size)
        if op in (LO.LLIL_FLAG_SSA, LO.LLIL_FLAG_BIT_SSA):
            return self._get(il.src, env)
        if op == LO.LLIL_LOAD_SSA:
            return self._load(self._ev(il.src, env), il.size)
        if op in BINOPS:
            return BINOPS[op](self._ev(il.left, env), self._ev(il.right, env)) & mask(il.size)
        if op == LO.LLIL_ASR:
            a, b = self._ev(il.left, env), self._ev(il.right, env)
            return (sx(a, il.size) >> (b & (il.size * 8 - 1))) & mask(il.size)
        if op in UNOPS_SAMESIZE:
            return UNOPS_SAMESIZE[op](self._ev(il.src, env)) & mask(il.size)
        if op == LO.LLIL_SX:
            return sx(self._ev(il.src, env), il.src.size) & mask(il.size)
        if op in BRANCH_SRC:
            raise AntiObfError(f"{op.name} @ {hex(il.address)} hit _ev; slice boundary missing")
        raise AntiObfError(f"unsupported {op.name} @ {hex(il.address)}")

    def _get(self, sr, env: dict) -> int:
        key = ssa_key(sr)
        if key in env:
            return env[key]
        raise AntiObfError(f"SSA {key} unresolved")

    def _load(self, addr: int, size: int) -> int:
        if is_stack(addr):
            v = self.cookies.get((addr - STACK_BASE, size))
            if v is None:
                raise AntiObfError(f"stack [STACK_BASE{addr-STACK_BASE:+#x}].{size} not in entry cookie map")
            return v
        data = self.bv.read(addr, size)
        if len(data) != size:
            raise AntiObfError(f"bv.read({hex(addr)}, {size}) got {len(data)} bytes")
        return int.from_bytes(data, "little")


def collect_entry_cookies(bv: bn.BinaryView, fn: bn.Function) -> dict[tuple[int, int], int]:
    """Scan the entry basic block for constant ``[rsp+off] = imm`` writes.

    Returned map ``{(offset, size): value}`` is the per-function cookie seed
    used by both ``SsaEvaluator`` (CFG restoration, via stack loads during
    slice-forward simulation) and ``resolveconsts.ConstEval`` (const-fold K
    decrypts). Persisted by the driver into bv metadata so it survives the
    workflow hop."""
    llil = fn.llil.ssa_form
    if not llil.basic_blocks:
        raise AntiObfError("llil.ssa_form empty")
    cookies: dict[tuple[int, int], int] = {}
    ev = SsaEvaluator(bv, fn, cookies)
    for il in llil.basic_blocks[0]:
        if il.operation != LO.LLIL_STORE_SSA:
            continue
        try:
            addr = ev.fold(il.dest)
        except AntiObfError as e:
            print(f"    [skip] @ {hex(il.address)} dest: {e}")
            continue
        if not is_stack(addr):
            continue
        offset, size = addr - STACK_BASE, il.size
        try:
            v = ev.fold(il.src)
        except AntiObfError as e:
            print(f"    [skip] @ {hex(il.address)} [STACK_BASE{offset:+#x}].{size} src: {e}")
            continue
        k = (offset, size)
        if k in cookies and cookies[k] != v:
            raise AntiObfError(f"stack [STACK_BASE{offset:+#x}].{size} conflict {hex(cookies[k])} vs {hex(v)}")
        cookies[k] = v
    return cookies


def _next_ijmp(llil_ssa, resolved: set[int]):
    q = deque(llil_ssa.basic_blocks[:1])
    seen: set[int] = set()
    while q:
        b = q.popleft()
        if b.start in seen:
            continue
        seen.add(b.start)
        last = b[-1] if len(b) else None
        if (last is not None and last.operation == LO.LLIL_JUMP
                and last.dest.operation not in (LO.LLIL_CONST, LO.LLIL_CONST_PTR)
                and last.address not in resolved):
            return last
        q.extend(e.target for e in b.outgoing_edges)
    return None


def restore_cfg(bv: bn.BinaryView, fn: bn.Function, cookies: dict[tuple[int, int], int]) -> dict:
    resolved: set[int] = set()
    opaque_jumps: dict[str, dict] = {}
    while True:
        last = _next_ijmp(fn.llil.ssa_form, resolved)
        if last is None:
            break
        t0, t1, cmp_def = SsaEvaluator(bv, fn, cookies).eval_jump_dest(last)
        fn.set_user_indirect_branches(last.address, [(fn.arch, t) for t in (t0, t1)])
        bv.update_analysis_and_wait()
        opaque_jumps[str(last.address)] = {
            "cmp_addr": cmp_def.address,
            "t0": t0,
            "t1": t1,
        }
        resolved.add(last.address)
        print(f"[#{len(resolved)}] {hex(last.address)} -> T0={hex(t0)} T1={hex(t1)}  cmp@{hex(cmp_def.address)} op={cmp_def.operation.name}  (blocks={len(fn.basic_blocks)})")
    return opaque_jumps


def dump_hlil(fn: bn.Function, path: Path) -> None:
    hlil = fn.hlil
    if hlil is None or hlil.root is None:
        print(f"[!] {fn.name}: no HLIL root, skip dump")
        return
    header = f"// {fn.name} @ {hex(fn.start)}  hlil_blocks={len(hlil.basic_blocks)}  mlil_blocks={len(fn.mlil.basic_blocks)}  llil_blocks={len(fn.basic_blocks)}\n"
    body = str(hlil.root)
    path.write_text(header + body + "\n")
    nlines = body.count("\n") + 1
    print(f"[+] HLIL dumped: {path}  ({nlines} lines)")


def main() -> None:
    if not BINARY_PATH.exists():
        raise FileNotFoundError(BINARY_PATH)
    register_workflow()
    t0 = time.perf_counter()
    bv = load_view(BINARY_PATH, BNDB_PATH, workflow=WORKFLOW_NAME)
    print(f"[+] Loaded in {time.perf_counter() - t0:.2f}s  arch={bv.arch}")
    try:
        funcs = bv.get_functions_by_name("main")
        if not funcs:
            raise AntiObfError("'main' not found")
        fn = funcs[0]
        print(f"[*] main @ {hex(fn.start)}  blocks={len(fn.basic_blocks)}")
        cookies = collect_entry_cookies(bv, fn)
        print(f"[*] entry cookies: {len(cookies)} slot(s)")
        for (off, sz), v in sorted(cookies.items()):
            print(f"    [STACK_BASE{off:+#x}].{sz} = {hex(v)}")
        opaque_jumps = restore_cfg(bv, fn, cookies)
        print(f"[+] resolved {len(opaque_jumps)} indirect jump(s); blocks={len(fn.basic_blocks)}", flush=True)
        bv.store_metadata(OPAQUE_JUMPS_KEY, opaque_jumps)
        try:
            cookies_map = dict(bv.query_metadata(ENTRY_COOKIES_KEY))
        except KeyError:
            cookies_map = {}
        cookies_map[hex(fn.start)] = {f"{off}:{sz}": int(v) for (off, sz), v in cookies.items()}
        bv.store_metadata(ENTRY_COOKIES_KEY, cookies_map)
        fn.reanalyze()
        bv.update_analysis_and_wait()
        print(f"[+] post-patch blocks={len(fn.basic_blocks)}  mlil={len(fn.mlil.basic_blocks)}  hlil={len(fn.hlil.basic_blocks)}", flush=True)
        dump_hlil(fn, HLIL_DUMP_PATH)
    finally:
        print(f"[*] Saving bndb: {BNDB_PATH}")
        bv.create_database(str(BNDB_PATH))
        bv.file.close()


if __name__ == "__main__":
    main()
