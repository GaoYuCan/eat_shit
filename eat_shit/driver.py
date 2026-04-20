import time
from pathlib import Path

from .analysis.ijmp_solver import restore_ijmp_targets
from .analysis.stack_init import collect_stack_init
from .core.errors import EatShitError
from .core.metadata import load_function_key, store_function_key, store_ijmp_targets, store_stack_init, store_unflat_state_slot
from .core.view import dump_hlil, load_view
from .workflow.registry import WORKFLOW_NAME, register_workflow


BINARY_PATH = Path(__file__).resolve().parent.parent / "binaries" / "server.exe"
BNDB_PATH = BINARY_PATH.with_suffix(BINARY_PATH.suffix + ".bndb")
FUNCTION_RUN_CONFIGS = (
    {
        "name": "main",
        "unflat_state_slot": (-0x2F4, 4),
        "dump_path": BINARY_PATH.with_suffix(BINARY_PATH.suffix + ".main.hlil"),
    },
    {
        "start": 0x140005C70,
        "key_val": 0x2E0F1794,
        "unflat_state_slot": (-0x5C, 4),
        "dump_path": BINARY_PATH.with_suffix(BINARY_PATH.suffix + ".sub_140005c70.hlil"),
    },
)


def handle_obfuscated_func(bv, func):
    if load_function_key(bv, func.start) is not None:
        func = _refresh_function(bv, func)

    print(f"[*] {func.name} @ {hex(func.start)}  blocks={len(func.basic_blocks)}")

    stack_locals = collect_stack_init(bv, func)
    print(f"[*] stack init: {len(stack_locals)} slot(s)")
    for (offset, size), value in sorted(stack_locals.items()):
        print(f"    [STACK_BASE{offset:+#x}].{size} = {hex(value)}")

    ijmp_targets = restore_ijmp_targets(bv, func, stack_locals)
    print(f"[+] resolved {len(ijmp_targets)} indirect jump(s); blocks={len(func.basic_blocks)}", flush=True)

    store_ijmp_targets(bv, ijmp_targets)
    store_stack_init(bv, func.start, stack_locals)

    fresh = _refresh_function(bv, func)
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
        for config in FUNCTION_RUN_CONFIGS:
            func = _find_target_function(bv, config)
            _apply_function_config(bv, func, config)
            fresh = handle_obfuscated_func(bv, func)
            dump_hlil(fresh, config["dump_path"])
    finally:
        print(f"[*] Saving bndb: {BNDB_PATH}")
        bv.create_database(str(BNDB_PATH))
        bv.file.close()


def _find_target_function(bv, config: dict):
    start = config.get("start")
    if start is not None:
        funcs = [func for func in bv.functions if func.start == start]
        if not funcs:
            raise EatShitError(f"function {hex(start)} not found")
        return funcs[0]

    name = config.get("name")
    if name is None:
        raise EatShitError("function config has no name or start")
    funcs = bv.get_functions_by_name(name)
    if not funcs:
        raise EatShitError(f"function '{name}' not found")
    return funcs[0]


def _apply_function_config(bv, func, config: dict) -> None:
    if "key_val" in config:
        store_function_key(bv, func.start, config["key_val"])
    if "unflat_state_slot" in config:
        store_unflat_state_slot(bv, func.start, config["unflat_state_slot"])


def _refresh_function(bv, func):
    func.reanalyze()
    bv.update_analysis_and_wait()
    return next(candidate for candidate in bv.functions if candidate.start == func.start)
