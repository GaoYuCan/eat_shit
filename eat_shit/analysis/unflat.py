from dataclasses import dataclass

import binaryninja as bn
from binaryninja import MediumLevelILOperation as MO

from ..core.errors import EatShitError


COMPARE_OPS = {
    MO.MLIL_CMP_E,
    MO.MLIL_CMP_NE,
    MO.MLIL_CMP_SGE,
    MO.MLIL_CMP_SGT,
    MO.MLIL_CMP_SLE,
    MO.MLIL_CMP_SLT,
    MO.MLIL_CMP_UGE,
    MO.MLIL_CMP_UGT,
    MO.MLIL_CMP_ULE,
    MO.MLIL_CMP_ULT,
}
STATE_WRITE_OPS = {MO.MLIL_SET_VAR, MO.MLIL_SET_VAR_FIELD}


@dataclass(slots=True, frozen=True)
class StateSlot:
    offset: int
    size: int


@dataclass(slots=True, frozen=True)
class StateExpr:
    bits: int
    ops: tuple[tuple[str, int], ...] = ()


@dataclass(slots=True, frozen=True)
class DispatcherNode:
    block_start: int
    instr_index: int
    op: MO
    state_expr: StateExpr
    const: int
    true_target: int
    false_target: int


@dataclass(slots=True, frozen=True)
class StateWrite:
    instr_index: int
    value: int


@dataclass(slots=True, frozen=True)
class ExitInfo:
    kind: str
    state: int | None = None
    write_instr: int | None = None
    next_states: tuple[int, ...] = ()
    goto_instr: int | None = None
    if_instr: int | None = None
    skip_instrs: frozenset[int] = frozenset()


@dataclass(slots=True)
class CaseInfo:
    state: int
    head_start: int
    category: str
    next_states: tuple[int, ...]
    goto_instr: int | None = None
    if_instr: int | None = None
    skip_instrs: tuple[int, ...] = ()


@dataclass(slots=True)
class UnflatPlan:
    state_slot: StateSlot
    state_bits: int
    initial_state: int
    entry_goto_instr: int
    dispatcher_blocks: set[int]
    cases: dict[int, CaseInfo]


def analyze_unflat(mlil, state_slot: tuple[int, int] | StateSlot) -> UnflatPlan:
    slot = _coerce_state_slot(state_slot)
    block_map = {block.start: block for block in mlil.basic_blocks}
    defs = _build_defs(mlil)
    state_bits = _detect_state_bits(mlil, slot)
    nodes = _collect_dispatcher_nodes(block_map, defs, slot, state_bits)
    if not nodes:
        raise EatShitError(f"failed to find dispatcher candidates for {_format_state_slot(slot)}")

    prologue, dispatcher_root = _collect_prologue(block_map, mlil.basic_blocks[0].start, nodes)
    dispatcher_blocks = _collect_dispatcher_blocks(block_map, nodes, dispatcher_root)
    dispatcher_nodes = {start: nodes[start] for start in dispatcher_blocks}
    entry_env = _run_prologue(prologue, {}, defs, slot, state_bits)
    initial_state = entry_env.get(_slot_env_key(slot))
    if initial_state is None:
        raise EatShitError(f"failed to resolve initial state for {_format_state_slot(slot)}")
    initial_state = _normalize_state(initial_state, state_bits)

    state_values = _collect_state_values(dispatcher_nodes.values())
    state_values.add(initial_state)
    state_to_head, dispatcher_blocks = _collect_case_heads(block_map, dispatcher_nodes, dispatcher_root, state_values)
    if initial_state not in state_to_head:
        raise EatShitError(f"initial state {hex(initial_state)} is not in dispatcher cases")

    case_heads = frozenset(state_to_head.values())
    cases: dict[int, CaseInfo] = {}
    for state, head_start in sorted(state_to_head.items()):
        cases[state] = _analyze_case(
            block_map=block_map,
            dispatcher_blocks=dispatcher_blocks,
            case_heads=case_heads,
            state_slot=slot,
            state_bits=state_bits,
            defs=defs,
            entry_env=entry_env,
            state=state,
            head_start=head_start,
        )

    entry_last = prologue[-1][-1]
    if entry_last.operation != MO.MLIL_GOTO:
        raise EatShitError("prologue does not end with goto")

    return UnflatPlan(
        state_slot=slot,
        state_bits=state_bits,
        initial_state=initial_state,
        entry_goto_instr=entry_last.instr_index,
        dispatcher_blocks=dispatcher_blocks,
        cases=cases,
    )


def apply_unflat(ctx, plan: UnflatPlan) -> int:
    old_mlil = ctx.mlil
    low_level_il = ctx.llil.non_ssa_form if getattr(ctx.llil, "non_ssa_form", None) is not None else ctx.llil
    new_mlil = bn.MediumLevelILFunction(ctx.function.arch, low_level_il=low_level_il)
    new_mlil.prepare_to_copy_function(old_mlil)

    labels = {state: _require_label(new_mlil, case.head_start) for state, case in plan.cases.items()}
    goto_patches, if_patches, skipped_instrs = _build_patch_table(plan)
    applied = 0

    for block in old_mlil.basic_blocks:
        new_mlil.prepare_to_copy_block(block)
        for instr in block:
            if instr.instr_index in skipped_instrs:
                applied += 1
                continue

            loc = bn.ILSourceLocation.from_instruction(instr)
            if instr.instr_index in goto_patches:
                expr = new_mlil.goto(labels[goto_patches[instr.instr_index]], loc)
                new_mlil.append(expr, loc)
                applied += 1
                continue

            if instr.instr_index in if_patches:
                true_state, false_state = if_patches[instr.instr_index]
                cond = instr.condition.copy_to(new_mlil)
                expr = new_mlil.if_expr(cond, labels[true_state], labels[false_state], loc)
                new_mlil.append(expr, loc)
                applied += 1
                continue

            expr = instr.copy_to(new_mlil)
            new_mlil.append(expr, loc)

    new_mlil.finalize()
    new_mlil.generate_ssa_form()
    ctx.set_mlil_function(new_mlil)
    return applied


def _build_defs(mlil) -> dict[str, object]:
    defs: dict[str, object] = {}
    for block in mlil.basic_blocks:
        for instr in block:
            if instr.operation not in STATE_WRITE_OPS:
                continue
            name = _var_name(instr.dest)
            if name is None or name in defs:
                continue
            defs[name] = instr
    return defs


def _detect_state_bits(mlil, state_slot: StateSlot) -> int:
    for var in getattr(mlil, "vars", ()):
        if not _matches_state_slot(var, state_slot):
            continue
        width = _var_width(var)
        if width is not None:
            return width * 8

    for block in mlil.basic_blocks:
        for instr in block:
            if instr.operation not in STATE_WRITE_OPS or not _matches_state_slot(instr.dest, state_slot):
                continue
            width = _var_width(instr.dest)
            if width is not None:
                return width * 8
            if instr.size > 0:
                return instr.size * 8
    return state_slot.size * 8 if state_slot.size > 0 else 32


def _collect_dispatcher_nodes(
    block_map,
    defs: dict[str, object],
    state_slot: StateSlot,
    state_bits: int,
) -> dict[int, DispatcherNode]:
    nodes: dict[int, DispatcherNode] = {}
    for start, block in block_map.items():
        if len(block) == 0:
            continue
        last = block[-1]
        if last.operation != MO.MLIL_IF:
            continue
        predicate = _normalize_predicate(last.condition, defs, state_slot, state_bits)
        if predicate is None:
            continue
        expr, op, const = predicate
        nodes[start] = DispatcherNode(
            block_start=start,
            instr_index=last.instr_index,
            op=op,
            state_expr=expr,
            const=const,
            true_target=int(last.true),
            false_target=int(last.false),
        )
    return nodes


def _collect_prologue(block_map, entry_start: int, nodes: dict[int, DispatcherNode]) -> tuple[list[object], int]:
    path: list[object] = []
    current = entry_start
    seen = set()

    while current not in nodes:
        if current in seen or current not in block_map:
            raise EatShitError("failed to reach dispatcher from entry")
        seen.add(current)
        block = block_map[current]
        path.append(block)
        last = block[-1]
        if last.operation != MO.MLIL_GOTO:
            raise EatShitError("prologue is not a linear goto chain")
        current = _follow_goto_chain(block_map, int(last.dest))

    if not path:
        raise EatShitError("entry reaches dispatcher without prologue")
    return path, current


def _collect_dispatcher_blocks(block_map, nodes: dict[int, DispatcherNode], root_start: int) -> set[int]:
    dispatcher_blocks: set[int] = set()
    stack = [root_start]

    while stack:
        start = stack.pop()
        if start in dispatcher_blocks:
            continue
        dispatcher_blocks.add(start)
        node = nodes[start]
        block = block_map[start]
        for target in (node.true_target, node.false_target):
            resolved = _follow_goto_chain(block_map, target)
            if resolved not in nodes or resolved == start:
                continue
            if not _block_dominates(block, block_map[resolved]):
                continue
            stack.append(resolved)

    return dispatcher_blocks


def _run_prologue(
    blocks: list[object],
    env: dict[str, int],
    defs: dict[str, object],
    state_slot: StateSlot,
    state_bits: int,
) -> dict[str, int]:
    out = dict(env)
    last_write: StateWrite | None = None
    for block in blocks:
        out, last_write = _run_block(block, out, defs, state_slot, state_bits, last_write)
    return out


def _collect_state_values(nodes) -> set[int]:
    values = {node.const for node in nodes if node.op in (MO.MLIL_CMP_E, MO.MLIL_CMP_NE)}
    if not values:
        raise EatShitError("dispatcher does not expose concrete state values")
    return values


def _collect_case_heads(
    block_map,
    nodes: dict[int, DispatcherNode],
    root_start: int,
    state_values: set[int],
) -> tuple[dict[int, int], set[int]]:
    state_to_head: dict[int, int] = {}
    visited: set[int] = set()
    stack = [(root_start, frozenset(state_values))]
    seen: set[tuple[int, frozenset[int]]] = set()

    while stack:
        start, states = stack.pop()
        if not states:
            continue
        key = (start, states)
        if key in seen:
            continue
        seen.add(key)
        visited.add(start)

        node = nodes[start]
        for taken, target in ((True, node.true_target), (False, node.false_target)):
            branch_states = frozenset(state for state in states if _predicate_matches(node, state, taken))
            if not branch_states:
                continue

            resolved = _follow_goto_chain(block_map, target)
            if resolved in nodes:
                if resolved == start:
                    raise EatShitError(f"dispatcher branch at block {start} loops to itself")
                stack.append((resolved, branch_states))
                continue
            if len(branch_states) != 1:
                raise EatShitError(f"dispatcher branch at block {start} matches {len(branch_states)} states")

            state = next(iter(branch_states))
            head = resolved
            if state in state_to_head and state_to_head[state] != head:
                raise EatShitError(f"state {hex(state)} maps to multiple case heads")
            state_to_head[state] = head

    heads = list(state_to_head.values())
    if len(heads) != len(set(heads)):
        raise EatShitError("multiple states share the same case head")
    return state_to_head, visited


def _analyze_case(
    block_map,
    dispatcher_blocks: set[int],
    case_heads: frozenset[int],
    state_slot: StateSlot,
    state_bits: int,
    defs: dict[str, object],
    entry_env: dict[str, int],
    state: int,
    head_start: int,
) -> CaseInfo:
    exit_info = _resolve_case(
        block_map=block_map,
        dispatcher_blocks=dispatcher_blocks,
        case_heads=case_heads,
        origin=head_start,
        state_slot=state_slot,
        state_bits=state_bits,
        defs=defs,
        start=head_start,
        env=dict(entry_env),
        last_write=None,
        seen=set(),
    )

    if exit_info.kind == "state":
        if exit_info.goto_instr is None:
            raise EatShitError(f"linear case {hex(state)} has no goto patch site")
        return CaseInfo(
            state=state,
            head_start=head_start,
            category="linear_case",
            next_states=(exit_info.state,),
            goto_instr=exit_info.goto_instr,
            skip_instrs=tuple(sorted(exit_info.skip_instrs)),
        )

    if exit_info.kind == "branch":
        if exit_info.if_instr is None or len(exit_info.next_states) != 2:
            raise EatShitError(f"branch case {hex(state)} is incomplete")
        return CaseInfo(
            state=state,
            head_start=head_start,
            category="branch_case",
            next_states=exit_info.next_states,
            if_instr=exit_info.if_instr,
            skip_instrs=tuple(sorted(exit_info.skip_instrs)),
        )

    if exit_info.kind == "return":
        return CaseInfo(state=state, head_start=head_start, category="return_case", next_states=())

    raise EatShitError(f"unsupported exit type {exit_info.kind} for case {hex(state)}")


def _resolve_case(
    block_map,
    dispatcher_blocks: set[int],
    case_heads: frozenset[int],
    origin: int,
    state_slot: StateSlot,
    state_bits: int,
    defs: dict[str, object],
    start: int,
    env: dict[str, int],
    last_write: StateWrite | None,
    seen: set[int],
) -> ExitInfo:
    start = _follow_goto_chain(block_map, start)
    if start in seen:
        raise EatShitError(f"loop detected while resolving case at block {start}")
    if start in dispatcher_blocks:
        if last_write is None:
            raise EatShitError(f"no state write before dispatcher jump at block {start}")
        return ExitInfo(
            kind="state",
            state=last_write.value,
            write_instr=last_write.instr_index,
            skip_instrs=frozenset({last_write.instr_index}),
        )
    if start not in block_map:
        raise EatShitError(f"case path leaves CFG at block {start}")
    if start != origin and start in case_heads:
        raise EatShitError(f"case path reaches another case head at block {start}")

    block = block_map[start]
    env, current_write = _run_block(block, env, defs, state_slot, state_bits, last_write)
    last = block[-1]

    if last.operation == MO.MLIL_RET:
        return ExitInfo(kind="return")

    if last.operation == MO.MLIL_GOTO:
        child = _resolve_case(
            block_map=block_map,
            dispatcher_blocks=dispatcher_blocks,
            case_heads=case_heads,
            origin=origin,
            state_slot=state_slot,
            state_bits=state_bits,
            defs=defs,
            start=int(last.dest),
            env=env,
            last_write=current_write,
            seen=seen | {start},
        )
        if child.kind == "state" and current_write is not None and current_write.instr_index == child.write_instr:
            return ExitInfo(
                kind="state",
                state=child.state,
                write_instr=child.write_instr,
                goto_instr=last.instr_index,
                skip_instrs=child.skip_instrs,
            )
        return child

    if last.operation != MO.MLIL_IF:
        raise EatShitError(f"unsupported case terminator {last.operation.name} at block {start}")

    true_exit = _resolve_case(
        block_map=block_map,
        dispatcher_blocks=dispatcher_blocks,
        case_heads=case_heads,
        origin=origin,
        state_slot=state_slot,
        state_bits=state_bits,
        defs=defs,
        start=int(last.true),
        env=dict(env),
        last_write=current_write,
        seen=seen | {start},
    )
    false_exit = _resolve_case(
        block_map=block_map,
        dispatcher_blocks=dispatcher_blocks,
        case_heads=case_heads,
        origin=origin,
        state_slot=state_slot,
        state_bits=state_bits,
        defs=defs,
        start=int(last.false),
        env=dict(env),
        last_write=current_write,
        seen=seen | {start},
    )

    if true_exit.kind == "return" and false_exit.kind == "return":
        return ExitInfo(kind="return")
    if true_exit.kind != "state" or false_exit.kind != "state":
        raise EatShitError(f"mixed exits are not supported at block {start}")
    return ExitInfo(
        kind="branch",
        next_states=(true_exit.state, false_exit.state),
        if_instr=last.instr_index,
        skip_instrs=true_exit.skip_instrs | false_exit.skip_instrs,
    )


def _run_block(
    block,
    env: dict[str, int],
    defs: dict[str, object],
    state_slot: StateSlot,
    state_bits: int,
    last_write: StateWrite | None,
) -> tuple[dict[str, int], StateWrite | None]:
    out = dict(env)
    current_write = last_write

    for instr in block[:-1]:
        if instr.operation not in STATE_WRITE_OPS:
            continue
        value = _eval_expr(instr.src, out, defs, state_slot, state_bits, set())
        if value is None:
            continue
        if _matches_state_slot(instr.dest, state_slot):
            value = _normalize_state(value, state_bits)
            current_write = StateWrite(instr_index=instr.instr_index, value=value)
            out[_slot_env_key(state_slot)] = value
        name = _var_name(instr.dest)
        if name is not None:
            out[name] = value

    return out, current_write


def _normalize_predicate(
    expr,
    defs: dict[str, object],
    state_slot: StateSlot,
    state_bits: int,
) -> tuple[StateExpr, MO, int] | None:
    if expr.operation == MO.MLIL_VAR:
        def_instr = defs.get(_var_name(expr.src))
        if def_instr is None:
            return None
        return _normalize_predicate(def_instr.src, defs, state_slot, state_bits)

    if expr.operation not in COMPARE_OPS:
        return None

    left = _normalize_state_expr(expr.left, defs, state_slot, state_bits, set())
    right = _normalize_state_expr(expr.right, defs, state_slot, state_bits, set())
    if left is not None and right is None:
        const = _const_value(expr.right)
        return None if const is None else (left, expr.operation, const)
    return None


def _normalize_state_expr(
    expr,
    defs: dict[str, object],
    state_slot: StateSlot,
    state_bits: int,
    seen: set[int],
) -> StateExpr | None:
    expr_index = getattr(expr, "expr_index", None)
    if expr_index is not None and expr_index in seen:
        return None
    if expr_index is not None:
        seen = set(seen)
        seen.add(expr_index)

    op = expr.operation
    if op in (MO.MLIL_VAR, MO.MLIL_VAR_FIELD):
        if _matches_state_slot(expr.src, state_slot):
            return StateExpr(bits=state_bits)
        name = _var_name(expr.src)
        def_instr = defs.get(name)
        if def_instr is None:
            return None
        return _normalize_state_expr(def_instr.src, defs, state_slot, state_bits, seen)
    if op in (MO.MLIL_ZX, MO.MLIL_SX, MO.MLIL_LOW_PART):
        return _normalize_state_expr(expr.src, defs, state_slot, state_bits, seen)
    if op == MO.MLIL_VAR_PHI:
        sources = tuple(source for source in expr.src if _matches_state_slot(source, state_slot))
        if sources and len(sources) == len(expr.src):
            return StateExpr(bits=state_bits)
        if len(expr.src) != 1:
            return None
        name = _var_name(expr.src[0])
        def_instr = defs.get(name)
        if def_instr is None:
            return None
        return _normalize_state_expr(def_instr.src, defs, state_slot, state_bits, seen)
    if op in (MO.MLIL_ADD, MO.MLIL_SUB, MO.MLIL_XOR):
        left = _normalize_state_expr(expr.left, defs, state_slot, state_bits, seen)
        right = _normalize_state_expr(expr.right, defs, state_slot, state_bits, seen)
        left_const = _const_value(expr.left)
        right_const = _const_value(expr.right)
        if left is not None and right_const is not None:
            return StateExpr(bits=left.bits, ops=left.ops + ((_op_name(op), right_const),))
        if right is not None and left_const is not None and op == MO.MLIL_XOR:
            return StateExpr(bits=right.bits, ops=right.ops + (("xor", left_const),))
    return None


def _predicate_matches(node: DispatcherNode, state: int, taken: bool) -> bool:
    left = _eval_state_expr(node.state_expr, state)
    right = _normalize_state(node.const, node.state_expr.bits)
    if node.op == MO.MLIL_CMP_E:
        matched = left == right
    elif node.op == MO.MLIL_CMP_NE:
        matched = left != right
    elif node.op == MO.MLIL_CMP_SLT:
        matched = _to_signed(left, node.state_expr.bits) < _to_signed(right, node.state_expr.bits)
    elif node.op == MO.MLIL_CMP_SLE:
        matched = _to_signed(left, node.state_expr.bits) <= _to_signed(right, node.state_expr.bits)
    elif node.op == MO.MLIL_CMP_SGT:
        matched = _to_signed(left, node.state_expr.bits) > _to_signed(right, node.state_expr.bits)
    elif node.op == MO.MLIL_CMP_SGE:
        matched = _to_signed(left, node.state_expr.bits) >= _to_signed(right, node.state_expr.bits)
    elif node.op == MO.MLIL_CMP_ULT:
        matched = left < right
    elif node.op == MO.MLIL_CMP_ULE:
        matched = left <= right
    elif node.op == MO.MLIL_CMP_UGT:
        matched = left > right
    elif node.op == MO.MLIL_CMP_UGE:
        matched = left >= right
    else:
        raise EatShitError(f"unsupported dispatcher compare {node.op.name}")
    return matched if taken else not matched


def _eval_state_expr(expr: StateExpr, state: int) -> int:
    value = _normalize_state(state, expr.bits)
    for name, const in expr.ops:
        if name == "add":
            value = _normalize_state(value + const, expr.bits)
        elif name == "sub":
            value = _normalize_state(value - const, expr.bits)
        elif name == "xor":
            value = _normalize_state(value ^ const, expr.bits)
        else:
            raise EatShitError(f"unsupported state transform {name}")
    return value


def _eval_expr(
    expr,
    env: dict[str, int],
    defs: dict[str, object],
    state_slot: StateSlot,
    state_bits: int,
    seen: set[int],
) -> int | None:
    expr_index = getattr(expr, "expr_index", None)
    if expr_index is not None and expr_index in seen:
        return None
    if expr_index is not None:
        seen = set(seen)
        seen.add(expr_index)

    op = expr.operation
    if op in (MO.MLIL_CONST, MO.MLIL_CONST_PTR):
        return int(expr.constant)
    if op in (MO.MLIL_VAR, MO.MLIL_VAR_FIELD):
        if _matches_state_slot(expr.src, state_slot):
            return env.get(_slot_env_key(state_slot))
        name = _var_name(expr.src)
        if name is None:
            return None
        if name in env:
            return env[name]
        def_instr = defs.get(name)
        if def_instr is None:
            return None
        return _eval_expr(def_instr.src, env, defs, state_slot, state_bits, seen)
    if op in (MO.MLIL_ZX, MO.MLIL_SX, MO.MLIL_LOW_PART):
        return _eval_expr(expr.src, env, defs, state_slot, state_bits, seen)
    if op == MO.MLIL_ADD:
        left = _eval_expr(expr.left, env, defs, state_slot, state_bits, seen)
        right = _eval_expr(expr.right, env, defs, state_slot, state_bits, seen)
        return None if left is None or right is None else left + right
    if op == MO.MLIL_SUB:
        left = _eval_expr(expr.left, env, defs, state_slot, state_bits, seen)
        right = _eval_expr(expr.right, env, defs, state_slot, state_bits, seen)
        return None if left is None or right is None else left - right
    if op == MO.MLIL_XOR:
        left = _eval_expr(expr.left, env, defs, state_slot, state_bits, seen)
        right = _eval_expr(expr.right, env, defs, state_slot, state_bits, seen)
        return None if left is None or right is None else left ^ right
    return None


def _build_patch_table(plan: UnflatPlan) -> tuple[dict[int, int], dict[int, tuple[int, int]], set[int]]:
    goto_patches = {plan.entry_goto_instr: plan.initial_state}
    if_patches: dict[int, tuple[int, int]] = {}
    skipped_instrs: set[int] = set()

    for case in plan.cases.values():
        skipped_instrs.update(case.skip_instrs)
        if case.category == "linear_case":
            next_state = case.next_states[0]
            existing = goto_patches.get(case.goto_instr)
            if existing is not None and existing != next_state:
                raise EatShitError(f"goto patch at {case.goto_instr} resolves to multiple states")
            goto_patches[case.goto_instr] = next_state
            continue
        if case.category == "branch_case":
            existing = if_patches.get(case.if_instr)
            if existing is not None and existing != case.next_states:
                raise EatShitError(f"if patch at {case.if_instr} resolves to multiple targets")
            if_patches[case.if_instr] = case.next_states

    return goto_patches, if_patches, skipped_instrs


def _op_name(op: MO) -> str:
    if op == MO.MLIL_ADD:
        return "add"
    if op == MO.MLIL_SUB:
        return "sub"
    if op == MO.MLIL_XOR:
        return "xor"
    raise EatShitError(f"unsupported arithmetic op {op.name}")


def _const_value(expr) -> int | None:
    if expr.operation not in (MO.MLIL_CONST, MO.MLIL_CONST_PTR):
        return None
    return int(expr.constant)


def _block_dominates(source, target) -> bool:
    return source.start == target.start or any(block.start == source.start for block in target.strict_dominators)


def _follow_goto_chain(block_map, start: int) -> int:
    seen = set()
    current = start

    while current in block_map and current not in seen:
        seen.add(current)
        block = block_map[current]
        if len(block) != 1 or block[-1].operation != MO.MLIL_GOTO:
            return current
        current = int(block[-1].dest)

    return current


def _require_label(mlil, instr_index: int):
    label = mlil.get_label_for_source_instruction(instr_index)
    if label is None:
        raise EatShitError(f"failed to get label for instruction {instr_index}")
    return label


def _normalize_state(value: int, bits: int) -> int:
    return value & ((1 << bits) - 1)


def _to_signed(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    mask = (1 << bits) - 1
    value &= mask
    return value - (1 << bits) if value & sign else value


def _coerce_state_slot(state_slot: tuple[int, int] | StateSlot) -> StateSlot:
    if isinstance(state_slot, StateSlot):
        return state_slot
    offset, size = state_slot
    return StateSlot(offset=int(offset), size=int(size))


def _slot_env_key(slot: StateSlot) -> str:
    return f"__state_slot__:{slot.offset}:{slot.size}"


def _format_state_slot(slot: StateSlot) -> str:
    return f"[STACK_BASE{slot.offset:+#x}].{slot.size}"


def _matches_state_slot(var, state_slot: StateSlot) -> bool:
    root = _unwrap_var(var)
    if root is None or getattr(root, "storage", None) != state_slot.offset:
        return False
    width = _var_width(root)
    return width is None or width == state_slot.size


def _unwrap_var(var):
    if var is None:
        return None
    if hasattr(var, "var"):
        return _unwrap_var(var.var)
    if hasattr(var, "src") and not hasattr(var, "storage"):
        return _unwrap_var(var.src)
    return var


def _var_width(var) -> int | None:
    root = _unwrap_var(var)
    if root is None:
        return None
    var_type = getattr(root, "type", None)
    width = getattr(var_type, "width", None)
    return None if width is None else int(width)


def _var_name(var) -> str | None:
    root = _unwrap_var(var)
    return None if root is None else getattr(root, "name", None)
