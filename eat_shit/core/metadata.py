IJMP_TARGETS_KEY = "eat_shit.ijmpTargets"
STACK_INIT_KEY = "eat_shit.stackInit"


def load_ijmp_targets(bv) -> dict | None:
    try:
        raw = bv.query_metadata(IJMP_TARGETS_KEY)
    except KeyError:
        return None
    return dict(raw)


def store_ijmp_targets(bv, targets: dict[str, dict]) -> None:
    raw = load_ijmp_targets(bv) or {}
    raw.update(targets)
    bv.store_metadata(IJMP_TARGETS_KEY, raw)


def load_stack_init(bv, fn_start: int) -> dict[tuple[int, int], int] | None:
    try:
        raw = bv.query_metadata(STACK_INIT_KEY)
    except KeyError:
        return None
    entry = raw.get(hex(fn_start))
    if entry is None:
        return None
    return {tuple(map(int, key.split(":"))): int(value) for key, value in entry.items()}


def store_stack_init(bv, fn_start: int, stack_locals: dict[tuple[int, int], int]) -> None:
    try:
        raw = dict(bv.query_metadata(STACK_INIT_KEY))
    except KeyError:
        raw = {}
    raw[hex(fn_start)] = {f"{offset}:{size}": int(value) for (offset, size), value in stack_locals.items()}
    bv.store_metadata(STACK_INIT_KEY, raw)
