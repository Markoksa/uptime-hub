"""Server-rendered SVG charts, so the dashboard needs no JavaScript or chart library."""


def latency_chart(points: list[tuple[float, bool, float | None]], width: int = 720, height: int = 140) -> str:
    """points: (timestamp, ok, latency_ms) oldest first. Failed checks are red marks on the baseline."""
    if len(points) < 2:
        return '<p class="muted">Not enough data yet.</p>'
    latencies = [p[2] for p in points if p[1] and p[2] is not None]
    top = max(latencies) if latencies else 1.0
    top = max(top, 1.0) * 1.1
    pad = 6
    step = (width - 2 * pad) / (len(points) - 1)

    def y(value: float) -> float:
        return height - pad - (value / top) * (height - 2 * pad)

    line, marks = [], []
    for i, (_, ok, latency) in enumerate(points):
        x = pad + i * step
        if ok and latency is not None:
            line.append(f"{x:.1f},{y(latency):.1f}")
        else:
            marks.append(f'<rect x="{x - 2:.1f}" y="{pad}" width="4" height="{height - 2 * pad}" fill="#e5484d" opacity="0.55"/>')
    path = f'<polyline fill="none" stroke="currentColor" stroke-width="2" points="{" ".join(line)}"/>' if line else ""
    return (
        f'<svg viewBox="0 0 {width} {height}" class="chart" role="img" aria-label="Response time chart">'
        f'<text x="{pad}" y="12" font-size="11" fill="#889">{top / 1.1:.0f} ms</text>'
        f'{"".join(marks)}{path}</svg>'
    )


def uptime_bars(days: list[tuple[str, float | None]]) -> str:
    """days: (label, uptime percent or None when no data), oldest first."""
    cells = []
    for label, pct in days:
        if pct is None:
            color, text = "#cdd2dc", "no data"
        elif pct >= 99.9:
            color, text = "#7cc41a", f"{pct:.2f}%"
        elif pct >= 98:
            color, text = "#f5a623", f"{pct:.2f}%"
        else:
            color, text = "#e5484d", f"{pct:.2f}%"
        cells.append(f'<span class="bar" style="background:{color}" title="{label}: {text}"></span>')
    return f'<div class="bars">{"".join(cells)}</div>'
