IJMP_TARGETS_KEY = "eat_shit.ijmpTargets"
STACK_INIT_KEY = "eat_shit.stackInit"
UNFLAT_STATE_KEY = "eat_shit.unflatState"
FUNCTION_KEY_KEY = "eat_shit.functionKey"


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


def load_unflat_state(bv, fn_start: int) -> tuple[int, int] | None:
    try:
        raw = bv.query_metadata(UNFLAT_STATE_KEY)
    except KeyError:
        return None
    entry = raw.get(hex(fn_start))
    if entry is None:
        return None
    offset = entry.get("offset")
    size = entry.get("size")
    if offset is None or size is None:
        return None
    return _to_signed_offset(offset), int(size)


def store_unflat_state_slot(bv, fn_start: int, slot: tuple[int, int]) -> None:
    offset, size = slot
    try:
        raw = dict(bv.query_metadata(UNFLAT_STATE_KEY))
    except KeyError:
        raw = {}
    entry = dict(raw.get(hex(fn_start), {}))
    entry["offset"] = str(int(offset))
    entry["size"] = int(size)
    raw[hex(fn_start)] = entry
    bv.store_metadata(UNFLAT_STATE_KEY, raw)


def load_function_key(bv, fn_start: int) -> int | None:
    try:
        raw = bv.query_metadata(FUNCTION_KEY_KEY)
    except KeyError:
        return None
    value = raw.get(hex(fn_start))
    return None if value is None else int(value)


def store_function_key(bv, fn_start: int, key_val: int | None) -> None:
    try:
        raw = dict(bv.query_metadata(FUNCTION_KEY_KEY))
    except KeyError:
        raw = {}
    if key_val is None:
        raw.pop(hex(fn_start), None)
    else:
        raw[hex(fn_start)] = int(key_val)
    bv.store_metadata(FUNCTION_KEY_KEY, raw)


def _to_signed_offset(value) -> int:
    if isinstance(value, str):
        return int(value, 0)
    value = int(value)
    return value - (1 << 64) if value >= (1 << 63) else value
