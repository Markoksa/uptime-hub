"""Noise-aware page comparison.

Pages change constantly in ways nobody cares about: timestamps, CSRF tokens, view counters, ads.
Instead of hashing the raw body, the page is reduced to visible text, volatile tokens are masked
(numbers are only masked when they are counters like "12,345 views", so a price change still counts),
and two versions are compared by how much of their word 4-grams differ. A monitor alerts only
when that difference passes its own threshold.
"""
import re
from html.parser import HTMLParser

SKIP = {"script", "style", "noscript", "svg", "head", "template", "iframe"}
BLOCK = {"p", "div", "li", "tr", "br", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "td", "th", "ul", "ol", "table", "header", "footer", "nav", "main"}

_COUNTED = r"(views?|visitors?|visits?|users?|online|members?|likes?|comments?|downloads?|shares?|readers?|followers?|subscribers?|reviews?)"
COUNTER = r"\b\d[\d,.]*\s+" + _COUNTED + r"\b"
COUNTER_LABEL = r"\b" + _COUNTED + r"\s*[:=]\s*\d[\d,.]*"

VOLATILE = [
    (re.compile(r"\b\d{4}-\d{2}-\d{2}([t ]\d{2}:\d{2}(:\d{2})?(\.\d+)?z?)?\b", re.I), "<date>"),
    (re.compile(r"\b\d{1,2}:\d{2}(:\d{2})?\s?(am|pm)?\b", re.I), "<time>"),
    (re.compile(r"\b\d+\s+(second|minute|hour|day|week|month|year)s?\s+ago\b", re.I), "<ago>"),
    (re.compile(r"\b(mon|tue|wed|thu|fri|sat|sun)[a-z]*,?\s+\d{1,2}\s+[a-z]{3,9}\s+\d{4}\b", re.I), "<date>"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<id>"),
    (re.compile(r"\b[0-9a-f]{16,}\b", re.I), "<id>"),
    (re.compile(r"\b(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{20,}\b"), "<token>"),
    (re.compile(r"(©|\(c\)|copyright)\s*\d{4}(\s*[-–]\s*\d{4})?", re.I), r"\1 <year>"),
    (re.compile(COUNTER, re.I), r"<count> \1"),
    (re.compile(COUNTER_LABEL, re.I), r"\1: <count>"),
]


class _Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skip_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in SKIP:
            self.skip_depth += 1
        elif tag in BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in SKIP:
            self.skip_depth = max(0, self.skip_depth - 1)
        elif tag in BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skip_depth:
            self.parts.append(data)


def normalize(html: str) -> str:
    """Visible text, one block per line, volatile tokens masked."""
    parser = _Text()
    parser.feed(html)
    parser.close()
    lines = []
    for raw in "".join(parser.parts).split("\n"):
        line = " ".join(raw.split())
        for pattern, mask in VOLATILE:
            line = pattern.sub(mask, line)
        if line:
            lines.append(line)
    return "\n".join(lines)[:100_000]


def _shingles(text: str, size: int = 4) -> set[tuple[str, ...]]:
    words = text.split()
    if len(words) <= size:
        return {tuple(words)} if words else set()
    return {tuple(words[i:i + size]) for i in range(len(words) - size + 1)}


def change_ratio(old: str, new: str) -> float:
    """0.0 for identical text, 1.0 for nothing in common."""
    a, b = _shingles(old), _shingles(new)
    if not a and not b:
        return 0.0
    return 1 - len(a & b) / len(a | b)


def describe_change(old: str, new: str, limit: int = 3) -> str:
    old_lines, new_lines = set(old.split("\n")), set(new.split("\n"))
    added = [l for l in new.split("\n") if l not in old_lines][:limit]
    removed = [l for l in old.split("\n") if l not in new_lines][:limit]
    out = [f"+ {l[:120]}" for l in added] + [f"- {l[:120]}" for l in removed]
    return "\n".join(out)
