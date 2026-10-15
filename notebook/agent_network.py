"""Private NEXO agent transport diagnostics.

Never log request bodies, Authorization headers, device secrets, or the
full URL of an authenticated request. This module only formats exceptions.
"""
from urllib.error import HTTPError, URLError


def failure_detail(exc: Exception, phase: str) -> str:
    """Describe what failed without leaking request credentials."""
    name = phase if phase in ("heartbeat", "jobs", "maintenance") else "channel"
    if isinstance(exc, HTTPError):
        return f"{name}: HTTP {exc.code}"
    if isinstance(exc, URLError):
        reason = exc.reason
        if isinstance(reason, TimeoutError):
            return f"{name}: TCP timeout ({type(reason).__name__})"
        if isinstance(reason, OSError):
            number = getattr(reason, "winerror", None) or getattr(reason, "errno", None)
            category = type(reason).__name__
            return f"{name}: {category}" + (f" (error {number})" if number else "")
        # String reasons have no stable errno. Restrict length and control chars.
        label = " ".join(str(reason).split())[:100]
        return f"{name}: URLError ({label or 'unknown reason'})"
    if isinstance(exc, TimeoutError):
        return f"{name}: timeout"
    if isinstance(exc, OSError):
        number = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
        return f"{name}: {type(exc).__name__}" + (f" (error {number})" if number else "")
    return f"{name}: {type(exc).__name__}"


def retry_seconds(consecutive_failures: int) -> int:
    """Short exponential backoff capped at one minute."""
    if not isinstance(consecutive_failures, int) or consecutive_failures < 1:
        return 3
    return min(60, 3 * (2 ** min(consecutive_failures, 5)))
