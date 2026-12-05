"""Latency anomaly detection with a robust baseline.

A fixed "alert above 2 seconds" rule is wrong for almost every site. Here each monitor learns its own
normal from the median and the median absolute deviation of its recent successful checks, which a
few outliers cannot drag around the way a mean would.
"""
from statistics import median

MIN_SAMPLES = 20
STREAK_NEEDED = 3


def baseline(latencies: list[float]) -> tuple[float, float] | None:
    if len(latencies) < MIN_SAMPLES:
        return None
    mid = median(latencies)
    mad = median(abs(x - mid) for x in latencies)
    return mid, mad


def is_anomalous(value: float, latencies: list[float]) -> bool:
    """True when value is far outside this monitor's own normal, and also clearly slower in absolute terms."""
    base = baseline(latencies)
    if base is None:
        return False
    mid, mad = base
    spread = max(mad * 1.4826, mid * 0.05, 1.0)       # floor so a very steady site does not trigger on noise
    z = (value - mid) / spread
    return z >= 6 and value >= mid * 2 and value - mid >= 100
