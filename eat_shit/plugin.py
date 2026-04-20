import binaryninja as bn

from .driver import handle_obfuscated_func
from .workflow.registry import register_workflow


_REGISTERED = False


def register_plugin() -> None:
    global _REGISTERED
    if _REGISTERED:
        return

    register_workflow()
    bn.PluginCommand.register_for_function(
        "eat_shit\\Run On Function",
        "Recover indirect jumps and fold constant pointers.",
        _run_on_function,
    )
    _REGISTERED = True


def _run_on_function(bv, func) -> None:
    try:
        handle_obfuscated_func(bv, func)
    except Exception as error:
        print(f"[eat_shit] {func.name}: {error}", flush=True)
