"""Find the risks in your own manifests that a scanner does not report."""

import functools
import json
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .explain import explain
from .normalize import ManifestError, dump, load, pod_template, scan_view, split
from .risks import RISKS
from .scanners import Report

REPORTED = "reported"
HIDDEN = "hidden"  # silent on the file as written, reported in the normalized form
UNREAD = "unread"  # the scanner cannot read the file as written, but reports the normalized form
SILENT = "silent"  # not reported in any form, for example because the scanner exempts the workload
FAILED = "failed"  # the scanner cannot read the normalized form either
NO_RULE = "no rule"

RULES = Path(__file__).with_name("rules.json")


def known_rules():
    """{scanner: {risk: [rules]}}, as measured on a plain Pod."""
    return json.loads(RULES.read_text())


def measured_versions():
    return json.loads(RULES.with_name("versions.json").read_text())


def risks_in(obj):
    """The risks that an object really carries."""
    found = pod_template(obj)
    return [risk.name for risk in RISKS if found and risk.present(found[1])]


STDIN = Path("-")


@functools.cache
def _stdin():
    return sys.stdin.buffer.read()


def contents(path):
    """(text, suffix) of a manifest, or of standard input for the path -."""
    text = (_stdin() if path == STDIN else path.read_bytes()).decode()
    suffix = path.suffix if path != STDIN else ".json" if text.lstrip().startswith("{") else ".yaml"
    return text, suffix


def manifests(paths):
    for path in map(Path, paths):
        if path.is_dir():
            yield from sorted(p for p in path.rglob("*") if p.suffix in (".yaml", ".yml", ".json") and p.is_file())
        else:
            yield path


def audit(paths, name, scan, jobs=4):
    """Return (rows, number of files with a Pod, files that could not be read).

    Every object is scanned alone. In a shared file, a finding for one object
    would hide that the scanner missed the same risk in another one.
    """
    rules, todo, seen, unreadable = known_rules()[name], [], 0, []
    for path in manifests(paths):
        try:
            whole, suffix = contents(path)
            pieces, lines = split(whole), iter(explain(whole, suffix))
            pods = [(obj, text) for obj, text in pieces if pod_template(obj)]
            seen += bool(pods)
            # `explain` walks the same objects and risks in the same order.
            todo += [(path, suffix, whole, obj, text, [(risk, next(lines)["line"]) for risk in risks])
                     for obj, text in pods if (risks := risks_in(obj))]
        except (ManifestError, UnicodeDecodeError, AttributeError, TypeError) as error:
            unreadable.append((path, str(error).splitlines()[0]))
    with ThreadPoolExecutor(jobs) as pool:
        rows = [row for part in pool.map(lambda item: _check(*item, rules, scan), todo) for row in part]
    return rows, seen, unreadable


def _same(text, obj):
    try:
        return load(text) == [obj]
    except ManifestError:
        return False


def _ask(scan, path):
    """An answer in an unknown format must not pass for a clean one."""
    try:
        return scan(str(path))
    except (KeyError, TypeError, AttributeError, IndexError) as error:
        return Report(error=f"unexpected output: {error!r}")


def _check(path, suffix, whole, obj, text, places, rules, scan):
    risks = [risk for risk, _ in places]
    known = [risk for risk in risks if rules.get(risk)]
    with tempfile.TemporaryDirectory() as folder:
        written, plain = Path(folder) / f"written{suffix}", Path(folder) / "normalized.yaml"
        # An alias can point outside the object. Then only the whole file has the same meaning.
        written.write_bytes((text if _same(text, obj) else whole).encode())
        first = _ask(scan, written) if known else Report()
        silent = [risk for risk in known if not set(rules[risk]) & first.rules]
        plain.write_text(dump([scan_view(obj)]))
        second = _ask(scan, plain) if silent else Report()

    def result(risk):
        if risk not in known:
            return NO_RULE
        if risk not in silent:
            return REPORTED
        if set(rules[risk]) & second.rules:
            return UNREAD if first.error else HIDDEN
        return FAILED if second.error else SILENT

    about = obj.get("metadata") or {}
    name = f"{obj['kind']}/{about.get('name', 'unnamed')}"
    return [
        {"file": str(path), "line": line, "object": name, "namespace": about.get("namespace"), "risk": risk, "result": result(risk), "error": first.error or second.error}
        for risk, line in places
    ]
