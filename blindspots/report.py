"""Turn the measured rows into a Markdown table, an SVG chart and a web page."""

import json
from collections import Counter
from pathlib import Path

from .explain import explain
from .measure import CAUGHT, MISSED, NOT_SCANNED
from .rewrites import REWRITES

# label, light background, light text, dark background, dark text
STYLES = {
    "all": ("all caught", "#d7eee6", "#0b4a38", "#12392e", "#a5e0cb"),
    "some": ("some missed", "#fbe3b5", "#5c3a00", "#4d3508", "#f6d48c"),
    "none": ("all missed", "#c2362f", "#ffffff", "#c2362f", "#ffffff"),
    "skip": ("not scanned", "#4a4f5c", "#ffffff", "#6a7080", "#ffffff"),
    "empty": ("no matching rule", "#eceef1", "#59606b", "#22262d", "#9aa2ae"),
}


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
    grid, names = cells(rows), _names(rows)
    left, top, wide, high = 176, 84, 92, 27
    width, height = left + wide * len(names) + 16, top + high * len(REWRITES) + 50
    css = ["text{font:13px -apple-system,'Segoe UI',Helvetica,Arial,sans-serif}",
           ".t{font-size:16px;font-weight:600}.h{font-weight:600}.i{fill:#1f2328}.s{fill:#59636e}"]
    dark = [".i{fill:#f0f6fc}.s{fill:#9198a1}"]
    for key, (_, bg, fg, dark_bg, dark_fg) in STYLES.items():
        css.append(f".b-{key}{{fill:{bg}}}.f-{key}{{fill:{fg}}}")
        dark.append(f".b-{key}{{fill:{dark_bg}}}.f-{key}{{fill:{dark_fg}}}")
    css.append("@media(prefers-color-scheme:dark){" + "".join(dark) + "}")
    out = [(f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
           f'viewBox="0 0 {width} {height}" role="img" aria-label="Risks caught by each scanner for each way of writing them">'),
           f"<style>{''.join(css)}</style>",
           '<text x="8" y="24" class="t i">Same risk, written differently: does the scanner still see it?</text>',
           '<text x="8" y="44" class="s">risks caught / risks the scanner catches in a plain Pod</text>']
    for col, name in enumerate(names):
        out.append(f'<text x="{left + wide * col + wide / 2 - 2:g}" y="{top - 10}" text-anchor="middle" class="h i">{name}</text>')
    for line, rewrite in enumerate(REWRITES):
        y = top + high * line
        out.append(f'<text x="{left - 12}" y="{y + 17}" text-anchor="end" class="i">{rewrite}</text>')
        for col, name in enumerate(names):
            caught, total, style = grid[rewrite, name]
            x = left + wide * col
            out.append(f'<rect x="{x}" y="{y}" width="{wide - 4}" height="{high - 4}" rx="4" class="b-{style}"/>')
            out.append(f'<text x="{x + wide / 2 - 2:g}" y="{y + 16}" text-anchor="middle" class="f-{style}">'
                       f'{f"{caught}/{total}" if total else "–"}</text>')
    x, y = 8, height - 30
    for key, (label, *_) in STYLES.items():
        out.append(f'<rect x="{x}" y="{y}" width="14" height="14" rx="3" class="b-{key}"/>'
                   f'<text x="{x + 20}" y="{y + 12}" class="s">{label}</text>')
        x += 44 + 7 * len(label)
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


EXAMPLES = {
    "Plain Pod": "plain-pod",
    "yes instead of true": "yes",
    "CronJob": "cronjob",
    "One harmless no": "harmless-no",
    "kind: List": "list",
    "Init container": "init-container",
    "Double slash": "double-slash",
    "ReplicationController": "replicationcontroller",
}


# The line that differs from the plain Pod, for the animation in the README.
SCENES = [
    ("plain-pod", "privileged: true"),
    ("yes", "privileged: yes"),
    ("cronjob", "kind: CronJob"),
    ("list", "kind: List"),
    ("harmless-no", "automountServiceAccountToken: no"),
]


def animation(examples, seconds=2.6):
    """An SVG in which the eye of a scanner closes when it misses the risk."""
    scenes = []
    for name, line in SCENES:
        text = (Path(examples) / f"{name}.yaml").read_text()
        if line not in text:
            raise ValueError(f"{name}.yaml does not contain {line!r}")
        (row,) = explain(text)
        scenes.append((line, {scanner: answer["result"] == "hidden" for scanner, answer in row["scanners"].items()}))
    count, names = len(scenes), list(scenes[0][1])

    def steps(name, shown):
        """Keyframes that switch an element on in the scenes where `shown` is true."""
        frames = "".join(
            f"{100 * at / count:g}%,{100 * (at + 1) / count - 0.01:g}%{{opacity:{int(on)}}}" for at, on in enumerate(shown)
        )
        return f"@keyframes {name}{{{frames}}}.{name}{{opacity:{int(shown[1])};animation:{name} {seconds * count:g}s step-end infinite}}"

    css = [
        "text{font:600 15px -apple-system,'Segoe UI',Helvetica,Arial,sans-serif;text-anchor:middle}",
        ".i{fill:#1f2328}.m{fill:#d3232a}.w{fill:#fff;stroke:#1f2328;stroke-width:4}.g{fill:#0b7a4b}.p{fill:#fde7e6}",
        ".l{fill:none;stroke:#d3232a;stroke-width:5;stroke-linecap:round}",
        ".c{font:600 30px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}",
        ("@media(prefers-color-scheme:dark){.i{fill:#f0f6fc}.m{fill:#ff6b66}.w{fill:#e9eeec;stroke:#e9eeec}.g{fill:#1f9d68}"
        ".p{fill:#46191b}.l{stroke:#ff6b66}}"),
    ]
    body = []
    for at, (line, _) in enumerate(scenes):
        css.append(steps(f"s{at}", [at == other for other in range(count)]))
        body.append(f'<text x="430" y="52" class="c i s{at}">{line}</text>')
    for at, name in enumerate(names):
        blind = [hidden[name] for _, hidden in scenes]
        css += [steps(f"b{at}", blind), steps(f"o{at}", [not b for b in blind])]
        body.append(
            f'<g transform="translate({14 + 119 * at} 92)">'
            f'<g class="b{at}"><rect width="112" height="126" rx="14" class="p"/>'
            '<g transform="translate(9 12) scale(.785)"><path class="l" d="M8 32Q60 66 112 32M24 46l-7 9M46 53l-3 11M74 53l3 11M96 46l7 9"/></g>'
            '<text x="56" y="112" class="m">misses it</text></g>'
            f'<g class="o{at}"><g transform="translate(9 12) scale(.785)"><path class="w" d="M6 34Q60-22 114 34Q60 90 6 34Z"/>'
            '<circle class="g" cx="60" cy="34" r="20"/><circle cx="60" cy="34" r="9" fill="#101214"/>'
            '<circle cx="67" cy="27" r="4.5" fill="#fff"/></g></g>'
            f'<text x="56" y="90" class="i">{name}</text></g>'
        )
    css.append("@media(prefers-reduced-motion:reduce){*{animation:none!important}}")
    label = "Seven eyes, one for each scanner. An eye closes when the scanner misses a privileged container: " + "; ".join(
        f"{line}: {', '.join(n for n in names if hidden[n]) or 'none'}" for line, hidden in scenes
    )
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="860" height="232" viewBox="0 0 860 232" role="img" '
        f'aria-label="{label}">\n<style>{"".join(css)}</style>\n' + "\n".join(body) + "\n</svg>\n"
    )


def page(rows, versions, files, examples):
    """One HTML file with a playground and every measurement."""
    code = Path(__file__).parent
    texts = {title: (Path(examples) / f"{name}.yaml").read_text() for title, name in EXAMPLES.items()}
    first = next((r for r in rows if r["verdict"] == MISSED), rows[0])
    data = {
        "versions": versions,
        "scanners": _names(rows),
        "rewrites": {name: info["about"] for name, info in REWRITES.items()},
        "rows": [{key: value for key, value in row.items() if key != "error"} for row in rows],
        "files": {f"{rewrite}--{label}": path.read_bytes().decode()
                  for (form, rewrite, label), path in files.items() if form == "written"},
        "start": {key: first[key] for key in ("scanner", "rewrite", "risk")},
        "examples": [{"title": title, "text": text, "rows": explain(text)} for title, text in texts.items()],
        # The page runs the same code as `blindspots explain`.
        "python": {name: (code / name).read_text() for name in
                   ("__init__.py", "explain.py", "normalize.py", "risks.py", "rules.json", "gaps.json")},
    }
    # "<" is escaped so that no manifest can close the script element.
    text = json.dumps(data, separators=(",", ":")).replace("<", "\\u003c")
    return (code / "page.html").read_text().replace("/*DATA*/null", text)
