#!/usr/bin/env python3
"""Rebuild docs/index.html and the charts in docs from the saved results, without running the scanners.

Run it after a change to blindspots/page.html, or to the code that the page contains.
"""

import json
import tempfile
from pathlib import Path

from blindspots import measure, report

ROOT = Path(__file__).resolve().parent.parent


def main():
    saved = json.loads((ROOT / "results" / "results.json").read_text())
    with tempfile.TemporaryDirectory() as folder:
        files = measure.build(Path(folder))
        page = report.page(saved["rows"], saved["versions"], files, ROOT / "examples")
    (ROOT / "docs" / "index.html").write_text(page)
    (ROOT / "docs" / "chart.svg").write_text(report.chart(ROOT / "examples"))
    (ROOT / "docs" / "chart-dark.svg").write_text(report.chart(ROOT / "examples", report.DARK))


if __name__ == "__main__":
    main()
