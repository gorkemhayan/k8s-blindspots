"""Turn the measured rows into a Markdown table and an SVG chart."""

from collections import Counter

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


def cells(rows):
    """{(rewrite, scanner): (caught, total, style)}"""
    counts = {}
    for row in rows:
        counts.setdefault((row["rewrite"], row["scanner"]), Counter())[row["verdict"]] += 1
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
              "| Scanner | Risk | Written as | Result | Rules that fire on the plain Pod |",
              "| --- | --- | --- | --- | --- |"]
    lines += [f"| {r['scanner']} | {r['risk']} | {r['rewrite']} | {r['verdict']} | {', '.join(r['rules'])} |"
              for r in rows if r["verdict"] in (MISSED, NOT_SCANNED)]
    return "\n".join(lines) + "\n"


def svg(rows):
    grid, names = cells(rows), _names(rows)
    left, top, wide, high = 190, 84, 106, 27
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
