import time
from pathlib import Path

from .analysis.ijmp_solver import restore_ijmp_targets
from .analysis.stack_init import collect_stack_init
from .core.errors import EatShitError
from .core.metadata import store_ijmp_targets, store_stack_init, store_unflat_state_slot
from .core.view import dump_hlil, load_view
from .workflow.registry import WORKFLOW_NAME, register_workflow


BINARY_PATH = Path(__file__).resolve().parent.parent / "binaries" / "server.exe"
BNDB_PATH = BINARY_PATH.with_suffix(BINARY_PATH.suffix + ".bndb")
HLIL_DUMP_PATH = BINARY_PATH.with_suffix(BINARY_PATH.suffix + ".main.hlil")
UNFLAT_STATE_SLOTS = {
    0x140001000: (-0x2F4, 4),
}


def handle_obfuscated_func(bv, func):
    print(f"[*] {func.name} @ {hex(func.start)}  blocks={len(func.basic_blocks)}")

    stack_locals = collect_stack_init(bv, func)
    print(f"[*] stack init: {len(stack_locals)} slot(s)")
    for (offset, size), value in sorted(stack_locals.items()):
        print(f"    [STACK_BASE{offset:+#x}].{size} = {hex(value)}")

    ijmp_targets = restore_ijmp_targets(bv, func, stack_locals)
    print(f"[+] resolved {len(ijmp_targets)} indirect jump(s); blocks={len(func.basic_blocks)}", flush=True)

    store_ijmp_targets(bv, ijmp_targets)
    store_stack_init(bv, func.start, stack_locals)
    state_slot = UNFLAT_STATE_SLOTS.get(func.start)
    if state_slot is not None:
        store_unflat_state_slot(bv, func.start, state_slot)

    func.reanalyze()
    bv.update_analysis_and_wait()
    fresh = next(candidate for candidate in bv.get_functions_by_name(func.name) if candidate.start == func.start)
    mlil_blocks = len(fresh.mlil.basic_blocks) if fresh.mlil is not None else 0
    hlil_blocks = len(fresh.hlil.basic_blocks) if fresh.hlil is not None else 0
    status = f"[+] post-patch blocks={len(fresh.basic_blocks)} mlil={mlil_blocks} hlil={hlil_blocks}"
    print(status, flush=True)
    return fresh


def main() -> None:
    if not BINARY_PATH.exists():
        raise FileNotFoundError(BINARY_PATH)

    register_workflow()
    started = time.perf_counter()
    bv = load_view(BINARY_PATH, BNDB_PATH, workflow=WORKFLOW_NAME)
    print(f"[+] Loaded in {time.perf_counter() - started:.2f}s  arch={bv.arch}")

    try:
        funcs = bv.get_functions_by_name("main")
        if not funcs:
            raise EatShitError("function 'main' not found")
        func = funcs[0]
        fresh = handle_obfuscated_func(bv, func)
        dump_hlil(fresh, HLIL_DUMP_PATH)
    finally:
        print(f"[*] Saving bndb: {BNDB_PATH}")
        bv.create_database(str(BNDB_PATH))
        bv.file.close()
