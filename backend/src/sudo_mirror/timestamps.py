from datetime import datetime, timezone
import math
import time


def timestamp(value: float | None = None) -> float:
    result = time.time() if value is None else value
    if not math.isfinite(result) or result < 0:
        raise ValueError("Timestamp must be a finite nonnegative Unix time")
    return result


def utc(value: float | None) -> str | None:
    if value is None:
        return None
    return (
        datetime.fromtimestamp(value, timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )
