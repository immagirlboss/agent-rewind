"""Render the committed benchmark samples without a plotting dependency."""

import json
from pathlib import Path

folder = Path(__file__).parent
data = [
    json.loads((folder / f"{name}.json").read_text())
    for name in ("copy", "file", "tree")
]
svg = [
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 282" font-family="system-ui,sans-serif" fill="#f1f5f9"><rect width="960" height="282" rx="16" fill="#0c1729"/>'
]


def label(x, y, value, size=16, color="#eff6ff"):
    svg.append(
        f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}">{value}</text>'
    )


label(30, 38, "Snapshot cost   /   1,000 files · 30 updates", 22)
label(220, 82, "Median latency (ms)", 16, "#acc4da")
label(600, 82, "Database size (MB)", 16, "#acc4da")
for x, values in [
    (220, [d["ms"]["snapshot"]["50"] for d in data]),
    (600, [d["db_bytes"] / 1e6 for d in data]),
]:
    for i, (v, c) in enumerate(zip(values, ["#9cb0cb", "#63b6ff", "#45ddbb"])):
        y = 115 + i * 47
        if x == 220:
            label(30, y + 5, ["Full copies", "File CAS", "Chunked Merkle"][i])
        width = 245 * v / max(values)
        svg.append(
            f'<rect x="{x}" y="{y - 10}" width="{width}" height="18" rx="2" fill="{c}"/>'
        )
        label(x + 257, y + 5, round(v, 3 if x == 220 else 2), 16, c)
label(
    30,
    258,
    "10 MB logical workspace   ·   1% changed per round   ·   50% duplicate inputs   ·   SQLite WAL",
    15,
    "#acc4da",
)
(folder / "comparison.svg").write_text("\n".join(svg + ["</svg>"]) + "\n")
