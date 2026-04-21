import binaryninja as bn
from binaryninja import Settings, SettingsScope

from .driver import handle_obfuscated_func
from .core.metadata import load_function_key, store_function_key, store_unflat_state_slot
from .workflow.registry import WORKFLOW_NAME, register_workflow


_REGISTERED = False
_RUN_TASKS = set()
DEFAULT_WORKFLOW_NAME = "core.function.baseAnalysis"


def register_plugin() -> None:
    global _REGISTERED
    if _REGISTERED:
        return

    register_workflow()
    bn.PluginCommand.register_for_address(
        "eat_shit\\Toggle Workflow",
        "Switch the current view between the default workflow and eat_shit.workflow.",
        _toggle_workflow,
    )
    bn.PluginCommand.register_for_function(
        "eat_shit\\Set Function Key",
        "Set the constant key value loaded from the first argument pointer.",
        _set_function_key,
    )
    bn.PluginCommand.register_for_function(
        "eat_shit\\Set Unflat State Slot",
        "Set the stack slot used by unflat for the current function.",
        _set_unflat_state_slot,
    )
    bn.PluginCommand.register_for_function(
        "eat_shit\\Run On Function",
        "Recover indirect jumps, fold constant pointers, and run unflat when configured.",
        _run_on_function,
    )
    _REGISTERED = True


def _run_on_function(bv, func) -> None:
    current = _current_workflow(bv)
    if current != WORKFLOW_NAME:
        print(f"[eat_shit] {func.name}: workflow is {current!r}, switch to {WORKFLOW_NAME!r} first", flush=True)
        return
    task = _RunOnFunctionTask(bv, func.start)
    _RUN_TASKS.add(task)
    task.start()


def _set_function_key(bv, func) -> None:
    current = load_function_key(bv, func.start)
    prompt = "Key value (empty to clear)"
    if current is not None:
        prompt = f"Key value (empty to clear, current={hex(current)})"
    text = bn.interaction.get_text_line_input(prompt, "Set Function Key")
    if text is None:
        return
    if isinstance(text, bytes):
        text = text.decode()
    raw = text.strip()
    if not raw:
        store_function_key(bv, func.start, None)
        print(f"[eat_shit] {func.name}: function key cleared", flush=True)
        _refresh_function_async(bv, func)
        return
    try:
        key_val = int(raw, 0)
    except ValueError:
        print(f"[eat_shit] {func.name}: invalid key value '{raw}'", flush=True)
        return
    store_function_key(bv, func.start, key_val)
    print(f"[eat_shit] {func.name}: function key set to {hex(key_val)}", flush=True)
    _refresh_function_async(bv, func)


def _set_unflat_state_slot(bv, func) -> None:
    text = bn.interaction.get_text_line_input("State slot: (-0x2f4, 4)", "Set Unflat State Slot")
    if text is None:
        return
    if isinstance(text, bytes):
        text = text.decode()
    spec = text.strip()
    if not spec:
        print(f"[eat_shit] {func.name}: state slot is empty", flush=True)
        return

    try:
        slot = _parse_state_slot(spec)
    except ValueError as error:
        print(f"[eat_shit] {func.name}: {error}", flush=True)
        return

    if not _has_stack_slot(func, slot):
        print(f"[eat_shit] {func.name}: stack slot {_format_state_slot(slot)} not found", flush=True)
        return

    store_unflat_state_slot(bv, func.start, slot)
    print(f"[eat_shit] {func.name}: unflat state slot set to {_format_state_slot(slot)}", flush=True)


def _parse_state_slot(text: str) -> tuple[int, int]:
    raw = text.strip()
    if raw.startswith("(") and raw.endswith(")"):
        raw = raw[1:-1]
    parts = [part.strip() for part in raw.split(",")]
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError("state slot must look like (-0x2f4, 4)")
    offset = int(parts[0], 0)
    size = int(parts[1], 0)
    if size <= 0:
        raise ValueError("state slot size must be positive")
    return offset, size


def _has_stack_slot(func, slot: tuple[int, int]) -> bool:
    offset, size = slot
    for var in getattr(func, "stack_layout", ()):
        if getattr(var, "storage", None) != offset:
            continue
        var_type = getattr(var, "type", None)
        if var_type is not None and getattr(var_type, "width", None) == size:
            return True
    return False


def _format_state_slot(slot: tuple[int, int]) -> str:
    offset, size = slot
    return f"({offset:+#x}, {size})"


def _refresh_function_async(bv, func) -> None:
    func.reanalyze()
    bv.update_analysis()


def _toggle_workflow(bv, _addr) -> None:
    current = _current_workflow(bv)
    target = DEFAULT_WORKFLOW_NAME if current == WORKFLOW_NAME else WORKFLOW_NAME
    _set_workflow(bv, target)
    print(f"[eat_shit] workflow switched to {target}", flush=True)


def _current_workflow(bv) -> str:
    current = Settings().get_string("analysis.workflows.functionWorkflow", bv)
    return current or DEFAULT_WORKFLOW_NAME


def _set_workflow(bv, workflow_name: str) -> None:
    settings = Settings()
    ok = settings.set_string(
        "analysis.workflows.functionWorkflow",
        workflow_name,
        bv,
        SettingsScope.SettingsResourceScope,
    )
    if not ok:
        raise RuntimeError(f"failed to set function workflow to {workflow_name}")
    bv.update_analysis()


class _RunOnFunctionTask(bn.BackgroundTaskThread):
    def __init__(self, bv, fn_start: int):
        self.bv = bv
        self.fn_start = fn_start
        super().__init__(f"eat_shit: {hex(fn_start)}", True)

    def run(self) -> None:
        try:
            self.progress = f"eat_shit: waiting for analysis {hex(self.fn_start)}"
            self.bv.update_analysis_and_wait()
            func = _find_function_by_start(self.bv, self.fn_start)
            self.progress = f"eat_shit: running {func.name}"
            handle_obfuscated_func(self.bv, func)
        except Exception as error:
            print(f"[eat_shit] {hex(self.fn_start)}: {error}", flush=True)
        finally:
            _RUN_TASKS.discard(self)


def _find_function_by_start(bv, fn_start: int):
    for func in bv.functions:
        if func.start == fn_start:
            return func
    raise RuntimeError(f"function {hex(fn_start)} not found")
