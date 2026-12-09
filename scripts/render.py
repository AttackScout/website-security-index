"""Draws chart.svg from data/history.csv and refreshes the table in README.md."""
from __future__ import annotations

import csv
import re

SERIES = [
    ("hsts", "HSTS", "#2563eb"),
    ("tls13", "TLS 1.3", "#059669"),
    ("dmarc_reject", "DMARC p=reject", "#d97706"),
    ("csp", "CSP", "#7c3aed"),
    ("security_txt", "security.txt", "#dc2626"),
]
LABELS = {
    "dmarc_any": "DMARC record published",
    "dmarc_reject": "DMARC policy p=reject",
    "spf": "SPF record published",
    "https": "Home page answers over HTTPS",
    "hsts": "HSTS header (of HTTPS sites)",
    "csp": "Content-Security-Policy (of HTTPS sites)",
    "tls13": "TLS 1.3 negotiated (of HTTPS sites)",
    "security_txt": "security.txt served (of HTTPS sites)",
}


def svg(rows, width=760, height=320):
    left, right, top, bottom = 48, 150, 20, 36
    pw, ph = width - left - right, height - top - bottom
    n = len(rows)
    x = (lambda i: left + (pw * i / (n - 1) if n > 1 else pw / 2))
    y = (lambda v: top + ph * (1 - v / 100))
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" font-family="Helvetica, Arial, sans-serif" font-size="12">',
           f'<rect width="{width}" height="{height}" fill="#ffffff"/>']
    for v in range(0, 101, 25):
        out.append(f'<line x1="{left}" x2="{left + pw}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="#e5e7eb"/>')
        out.append(f'<text x="{left - 8}" y="{y(v) + 4:.1f}" text-anchor="end" fill="#6b7280">{v}%</text>')
    if rows:
        out.append(f'<text x="{left}" y="{height - 12}" fill="#6b7280">{rows[0]["date"]}</text>')
        out.append(f'<text x="{left + pw}" y="{height - 12}" text-anchor="end" fill="#6b7280">{rows[-1]["date"]}</text>')
    for key, label, color in SERIES:
        pts = [(x(i), y(float(r[key]))) for i, r in enumerate(rows)]
        if not pts:
            continue
        if len(pts) > 1:
            out.append('<polyline fill="none" stroke="{}" stroke-width="2.5" points="{}"/>'.format(color, " ".join(f"{a:.1f},{b:.1f}" for a, b in pts)))
        else:
            out.append(f'<circle cx="{pts[0][0]:.1f}" cy="{pts[0][1]:.1f}" r="4" fill="{color}"/>')
        last = float(rows[-1][key])
        out.append(f'<text x="{left + pw + 10}" y="{pts[-1][1] + 4:.1f}" fill="{color}">{label} {last:.1f}%</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def table(row):
    lines = ["| Measure | Share |", "|---|---|"]
    for key, label in LABELS.items():
        lines.append(f"| {label} | {float(row[key]):.1f}% |")
    lines.append("")
    lines.append(f"Last run: {row['date']}, {row['domains']} domains, {row['https_answering']} answering over HTTPS.")
    return "\n".join(lines)


def main():
    rows = list(csv.DictReader(open("data/history.csv", encoding="utf-8")))
    with open("chart.svg", "w", encoding="utf-8") as f:
        f.write(svg(rows))
    readme = open("README.md", encoding="utf-8").read()
    if rows:
        readme = re.sub(r"<!-- latest:start -->.*<!-- latest:end -->",
                        "<!-- latest:start -->\n" + table(rows[-1]) + "\n<!-- latest:end -->", readme, flags=re.S)
    with open("README.md", "w", encoding="utf-8") as f:
        f.write(readme)


if __name__ == "__main__":
    main()
