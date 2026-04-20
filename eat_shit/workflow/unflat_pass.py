import json

from ..analysis.unflat import analyze_unflat, apply_unflat
from ..core.metadata import load_unflat_state


ACTIVITY_NAME = "extension.eat_shit.unflat"
_ACTIVITY_CONFIG = json.dumps({
    "name": ACTIVITY_NAME,
    "title": "Unflatten CFG",
    "description": "Recover direct case edges from state-machine flattening.",
    "eligibility": {"auto": {"default": True}},
})


def activity_configuration() -> str:
    return _ACTIVITY_CONFIG


def activity_action():
    return _action


def _action(ctx) -> None:
    state_slot = load_unflat_state(ctx.view, ctx.function.start)
    if state_slot is None:
        return

    mlil = ctx.mlil
    if mlil is None:
        return

    try:
        plan = analyze_unflat(mlil, state_slot)
    except Exception as error:
        print(f"[unflat] {ctx.function.name}: skip ({error})", flush=True)
        return

    try:
        applied = apply_unflat(ctx, plan)
    except Exception as error:
        print(f"[unflat] {ctx.function.name}: patch failed ({error})", flush=True)
        return

    linear = sum(1 for case in plan.cases.values() if case.category == "linear_case")
    branch = sum(1 for case in plan.cases.values() if case.category == "branch_case")
    returns = sum(1 for case in plan.cases.values() if case.category == "return_case")
    print(
        f"[unflat] {ctx.function.name}: state={_format_state_slot(plan.state_slot)} init={hex(plan.initial_state)} "
        f"dispatcher={len(plan.dispatcher_blocks)} cases={len(plan.cases)} "
        f"linear={linear} branch={branch} return={returns} patches={applied}",
        flush=True,
    )


def _format_state_slot(slot) -> str:
    return f"({slot.offset:+#x}, {slot.size})"
