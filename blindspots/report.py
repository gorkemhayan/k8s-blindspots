"""Turn the measured rows into a Markdown table, an SVG chart and a web page."""

import json
from collections import Counter
from pathlib import Path

from .explain import explain
from .measure import CAUGHT, MISSED, NOT_SCANNED
from .rewrites import REWRITES


def cells(rows, field="verdict"):
    """{(rewrite, scanner): (caught, total, style)}"""
    counts = {}
    for row in rows:
        counts.setdefault((row["rewrite"], row["scanner"]), Counter())[row[field]] += 1
    out = {}
    for key, count in counts.items():
        total = count[CAUGHT] + count[MISSED] + count[NOT_SCANNED]
        if not total:
            style = "empty"
        elif count[CAUGHT] == total:
            style = "all"
        elif count[NOT_SCANNED] == total:
            style = "skip"
        else:
            style = "some" if count[CAUGHT] else "none"
        out[key] = (count[CAUGHT], total, style)
    return out


def _names(rows):
    return list(dict.fromkeys(row["scanner"] for row in rows))


def markdown(rows, versions):
    grid, names = cells(rows), _names(rows)
    lines = ["| How the risk is written | " + " | ".join(names) + " |",
             "| --- |" + " --- |" * len(names)]
    for rewrite, info in REWRITES.items():
        line = [f"`{rewrite}`: {info['about']}"]
        for name in names:
            caught, total, style = grid[rewrite, name]
            text = f"{caught}/{total}" if total else "–"
            if style in ("some", "none"):
                text = f"**{text}**"
            line.append(text + (" not scanned" if style == "skip" else ""))
        lines.append("| " + " | ".join(line) + " |")
    lines += ["", "Versions: " + ", ".join(f"{n} {versions[n]}" for n in names), "", "## Every gap", "",
              "| Scanner | Risk | Written as | Result | After normalizing | Rules that fire on the plain Pod |",
              "| --- | --- | --- | --- | --- | --- |"]
    lines += [f"| {r['scanner']} | {r['risk']} | {r['rewrite']} | {r['verdict']} | {r['normalized']} | {', '.join(r['rules'])} |"
              for r in rows if r["verdict"] in (MISSED, NOT_SCANNED)]
    return "\n".join(lines) + "\n"


def svg(rows):
    """The table as a drawing: a lost finding is red."""
    grid, names = cells(rows), _names(rows)
    left, top, wide, high = 420, 34, 94, 26
    width, height = left + wide * len(names) + 8, top + high * len(REWRITES) + 10
    out = [(f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}" role="img" aria-label="Risks reported by each scanner for each way of writing them">'),
           "<style>text{font:13px Helvetica,Arial,sans-serif}.h,.r{font-weight:700}.r{fill:#c4161c}.s{fill:#5b5b5b}</style>",
           f'<path fill="#fff" d="M0 0H{width}V{height}H0z"/>', f'<path stroke="#000" stroke-width="2" d="M8 {top - 8}H{width - 8}"/>']
    for col, name in enumerate(names):
        out.append(f'<text x="{left + wide * (col + 1) - 4}" y="{top - 15}" text-anchor="end" class="h">{name}</text>')
    for line, (rewrite, info) in enumerate(REWRITES.items()):
        y = top + high * line
        about = info["about"].split(";")[0].replace("&", "&amp;").replace("<", "&lt;")
        out.append(f'<text x="8" y="{y + 10}">{about}</text><path stroke="#c9c9c9" d="M8 {y + 17.5}H{width - 8}"/>')
        for col, name in enumerate(names):
            caught, total, style = grid[rewrite, name]
            text = {"empty": "", "skip": "not scanned"}.get(style, f"{caught} of {total}")
            kind = "s" if style == "all" else "r"
            out.append(f'<text x="{left + wide * (col + 1) - 4}" y="{y + 10}" text-anchor="end" class="{kind}">{text}</text>')
    return "\n".join(out + ["</svg>"]) + "\n"


def rules(rows):
    """{scanner: {risk: [rules]}} for `blindspots audit`."""
    out = {}
    for row in rows:
        if row["rewrite"] == "pod" and row["rules"]:
            out.setdefault(row["scanner"], {})[row["risk"]] = row["rules"]
    return out


def gaps(rows):
    """{scanner: {rewrite: {risk: verdict}}} for `blindspots explain`."""
    out = {}
    for row in rows:
        if row["verdict"] in (MISSED, NOT_SCANNED):
            out.setdefault(row["scanner"], {}).setdefault(row["rewrite"], {})[row["risk"]] = row["verdict"]
    return out


# The eye chart: file in examples/, the word that is printed, the title of the file.
CHART = [
    ("plain-pod", "true", "privileged: true"),
    ("yes", "yes", "privileged: yes"),
    ("harmless-no", "no", "automountServiceAccountToken: no, next to a privileged container"),
    ("hex-number", "0x0", "runAsUser: 0x0"),
    ("cronjob", "CronJob", "A privileged container in a CronJob"),
    ("replicaset", "ReplicaSet", "A privileged container in a ReplicaSet"),
    ("init-container", "init", "A risky init container"),
    ("double-slash", "//", "path: /var/run//docker.sock"),
    ("dot-segment", "/./", "path: /var/run/./docker.sock"),
    ("duplicate-key", "twice", "privileged is written twice, and the last one counts"),
    ("list", "List", "A privileged container inside kind: List"),
    ("replicationcontroller", "ReplicationController", "A privileged container in a ReplicationController"),
    ("duplicate-in-deployment", "image image", "image is written twice in a Deployment"),
]


def _examples(folder):
    out = []
    for name, word, title in CHART:
        text = (Path(folder) / f"{name}.yaml").read_text()
        out.append({"word": word, "title": title, "text": text, "rows": explain(text)})
    return out


def _lost(example):
    """The scanners that do not report a risk of an example."""
    return [name for name in example["rows"][0]["scanners"]
            if any(row["scanners"][name]["result"] == "hidden" for row in example["rows"])]


# Paper, letters, notes, missed and reported.
LIGHT = ("#fff", "#000", "#5b5b5b", "#c4161c", "#00813a")
DARK = ("#0d1117", "#f0f6fc", "#9198a1", "#ff7b72", "#3fb950")


def chart(folder, colors=LIGHT, width=1000):
    """The eye chart as an SVG. The letters are outlines, because GitHub does not load fonts."""
    paper, ink, note, red, green = colors
    glyphs = json.loads((Path(__file__).parent / "optotypes.json").read_text())
    lines = {}
    for example in _examples(folder):
        lines.setdefault(len(_lost(example)), []).append(example)
    sizes, body, y = {0: 200, 1: 66, 2: 38, 3: 21}, [], 0
    for lost, examples in sorted(lines.items()):
        size, scale = sizes[lost], sizes[lost] / 1000
        gap = max(26, size * 0.62)
        widths = [sum(glyphs[c][0] + 140 for c in e["word"].upper()) * scale - 140 * scale for e in examples]
        names = [", ".join(_lost(e)) or "reported by all seven" for e in examples]
        cells = [max(w, 6.7 * len(n)) for w, n in zip(widths, names)]
        x = (width - sum(cells) - gap * (len(cells) - 1)) / 2
        y += size * 0.7 + 30
        body.append(f'<text x="8" y="{y + 24:g}" class="s">lost by {lost or "none"}</text>')
        for example, wide, cell, name in zip(examples, widths, cells, names):
            at = 0
            letters = []
            for c in example["word"].upper():
                letters.append(f'<path transform="translate({at})" d="{glyphs[c][1]}"/>')
                at += glyphs[c][0] + 140
            left = x + (cell - wide) / 2
            body.append(f'<g transform="translate({left:.1f} {y:.1f}) scale({scale:g} -{scale:g})" fill="{ink}">{"".join(letters)}</g>')
            body.append(f'<text x="{x + cell / 2:.1f}" y="{y + 24:.1f}" class="{"r" if lost else "g"}" text-anchor="middle">{name}</text>')
            x += cell + gap
        y += 30
        if not lost:
            y += 12
            body.append(f'<path d="M8 {y:g}H{width - 8}" stroke="{green}" stroke-width="3"/>')
    label = "An eye chart. The smaller the print, the more scanners stop reporting the risk. " + "; ".join(
        f"{e['word']}: {'not reported by ' + ', '.join(_lost(e)) if _lost(e) else 'reported by all'}"
        for examples in lines.values() for e in examples)
    height = round(y + 18)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" '
            f'aria-label="{label}">\n<style>text{{font:13px Helvetica,Arial,sans-serif}}.s{{fill:{note}}}.r{{fill:{red}}}.g{{fill:{green}}}</style>\n'
            f'<path fill="{paper}" d="M0 0H{width}V{height}H0z"/>\n' + "\n".join(body) + "\n</svg>\n")


def page(rows, versions, files, examples):
    """One HTML file with a playground and every measurement."""
    code = Path(__file__).parent
    first = next((r for r in rows if r["verdict"] == MISSED), rows[0])
    data = {
        "versions": versions,
        "scanners": _names(rows),
        "rewrites": {name: info["about"] for name, info in REWRITES.items()},
        "rows": [{key: value for key, value in row.items() if key != "error"} for row in rows],
        "files": {f"{rewrite}--{label}": path.read_bytes().decode()
                  for (form, rewrite, label), path in files.items() if form == "written"},
        "start": {key: first[key] for key in ("scanner", "rewrite", "risk")},
        "examples": _examples(examples),
        "rules": json.loads((code / "rules.json").read_text()),
        # The page runs the same code as `blindspots explain`.
        "python": {name: (code / name).read_text() for name in
                   ("__init__.py", "explain.py", "normalize.py", "risks.py", "rules.json", "gaps.json")},
    }
    # "<" is escaped so that no manifest can close the script element.
    text = json.dumps(data, separators=(",", ":")).replace("<", "\\u003c")
    return (code / "page.html").read_text().replace("/*DATA*/null", text)
