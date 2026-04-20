from dataclasses import dataclass

import binaryninja as bn
from binaryninja import LowLevelILOperation as LO

from ..core.errors import EatShitError
from ..core.llil import BRANCH_OPS, get_ssa_definition, ssa_key


@dataclass(slots=True)
class SliceEntry:
    source_ref: object
    definition: object
    reach: str


@dataclass(slots=True)
class SliceResult:
    entries: list[SliceEntry]
    block_reach: dict[int, str]


def regs_in_expr(il) -> list:
    out = []
    stack = [il]
    seen = set()

    while stack:
        node = stack.pop()
        if node.expr_index in seen:
            continue
        seen.add(node.expr_index)

        if node.operation == LO.LLIL_REG_SSA:
            out.append(node.src)
            continue
        if node.operation == LO.LLIL_REG_SSA_PARTIAL:
            out.append(node.full_reg)
            continue
        if node.operation in (LO.LLIL_FLAG_SSA, LO.LLIL_FLAG_BIT_SSA):
            out.append(node.src)
            continue

        for operand in node.operands:
            if isinstance(operand, bn.LowLevelILInstruction):
                stack.append(operand)

    return out


def build_slice(llil_ssa, expr, stop_ops=frozenset(BRANCH_OPS)) -> SliceResult:
    entries: list[tuple[object, object]] = []
    block_reach: dict[int, str] = {}
    visited = set()
    in_progress = set()

    def walk(source_ref) -> None:
        key = ssa_key(source_ref)
        if key in visited:
            return
        if key in in_progress:
            raise EatShitError(f"cyclic SSA dependency at {key}")

        in_progress.add(key)
        definition = get_ssa_definition(llil_ssa, source_ref)
        if definition is not None:
            if definition.operation in (LO.LLIL_REG_PHI, LO.LLIL_FLAG_PHI):
                branch_if, reach_map = _trace_phi_branch(definition)
                _merge_block_reach(block_reach, reach_map, definition.address)
                for dep in regs_in_expr(branch_if.condition):
                    walk(dep)
                for incoming in definition.src:
                    walk(incoming)
            else:
                src = getattr(definition, "src", None)
                if isinstance(src, bn.LowLevelILInstruction) and src.operation not in stop_ops:
                    for dep in regs_in_expr(src):
                        walk(dep)
            entries.append((source_ref, definition))

        in_progress.discard(key)
        visited.add(key)

    for source_ref in regs_in_expr(expr):
        walk(source_ref)

    return SliceResult(
        entries=[
            SliceEntry(
                source_ref=source_ref,
                definition=definition,
                reach=block_reach.get(definition.il_basic_block.start, "always")
                if definition.il_basic_block is not None else "always",
            )
            for source_ref, definition in entries
        ],
        block_reach=block_reach,
    )


def _trace_phi_branch(phi_il):
    phi_block = phi_il.il_basic_block
    branch_if = None
    block_reach: dict[int, str] = {}

    for edge in phi_block.incoming_edges:
        child_block = phi_block
        current = edge.source
        walked = []

        while True:
            last = current[-1] if len(current) else None
            if last is None:
                raise EatShitError(f"empty block while tracing phi at {hex(phi_il.address)}")

            if last.operation == LO.LLIL_IF:
                true_idx = int(last.true)
                false_idx = int(last.false)
                if child_block.start == true_idx:
                    side = "true"
                elif child_block.start == false_idx:
                    side = "false"
                else:
                    raise EatShitError(f"phi incoming block {child_block.start} does not match IF at {hex(last.address)}")

                if branch_if is None:
                    branch_if = last
                elif branch_if.expr_index != last.expr_index:
                    raise EatShitError(f"phi inputs reach different IF nodes at {hex(phi_il.address)}")

                for block in walked:
                    prev = block_reach.get(block.start)
                    if prev is not None and prev != side:
                        raise EatShitError(f"block {block.start} reaches both sides while tracing phi")
                    block_reach[block.start] = side
                break

            if last.operation != LO.LLIL_GOTO:
                raise EatShitError(f"unexpected terminator {last.operation.name} at {hex(last.address)} while tracing phi")
            if len(current.incoming_edges) != 1:
                raise EatShitError(f"merge in goto chain at block {current.start} while tracing phi")

            walked.append(current)
            child_block = current
            current = current.incoming_edges[0].source

    return branch_if, block_reach


def _merge_block_reach(dst: dict[int, str], src: dict[int, str], address: int) -> None:
    for block_start, side in src.items():
        prev = dst.get(block_start)
        if prev is not None and prev != side:
            raise EatShitError(f"block {block_start} has conflicting reach labels near {hex(address)}")
        dst[block_start] = side
