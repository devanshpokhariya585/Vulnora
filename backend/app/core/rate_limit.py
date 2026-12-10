import time
from collections import defaultdict
from fastapi import HTTPException, status

# In-memory sliding-window rate limiter with bounded key pruning
_request_log: dict[str, list[float]] = defaultdict(list)
MAX_TRACKED_KEYS = 10000


def check_rate_limit(key: str, limit: int = 30, window_seconds: int = 60):
    now = time.time()
    if len(_request_log) > MAX_TRACKED_KEYS:
        stale_keys = [
            k for k, ts_list in _request_log.items()
            if not ts_list or (now - ts_list[-1]) >= window_seconds
        ]
        for k in stale_keys:
            del _request_log[k]

    timestamps = [t for t in _request_log[key] if now - t < window_seconds]
    if len(timestamps) >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please wait before trying again.",
        )
    timestamps.append(now)
    _request_log[key] = timestamps
