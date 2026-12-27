"""Test any scanner or policy, such as your own Rego rules, with the same risks in every form."""

import json
import re
from collections import defaultdict

from . import measure
from .rewrites import REWRITES
from .risks import RISKS
from .scanners import Report, _run

GAPS = (measure.MISSED, measure.NOT_SCANNED)


def _cause(run):
    """The line that says what went wrong. A Go program that crashes says it first, a Python program last."""
    lines = (run.stderr.strip() or run.stdout.strip()).splitlines()
    return next((line for line in lines if line.startswith("panic:")), lines[-1] if lines else f"exit code {run.returncode}")


# Without --rules, every word of the output counts. A word can only show a risk if it appears for the
# risky file and not for its harmless twin, so the usual words around the findings do not matter.
WORD = r"[A-Za-z][\w.-]*"


def scanner(command, rules=None):
    """A scanner made of a command line, where {} is the file, and a pattern that finds rule names in its output."""

    def scan(path):
        run = _run([part.replace("{}", path) for part in command])
        text = re.sub(r"\x1b\[[\d;]*m", "", run.stdout + run.stderr)
        # The name of the file says which risk it holds, so it must not count as a finding.
        text = text.replace(path, "")
        found = {match.group(match.lastindex or 0) for match in re.finditer(rules or WORD, text)}
        # Policy tools also exit with an error code when they do find something.
        # Checkov logs a traceback when it is offline, and still prints its findings.
        crashed = "panic:" in run.stderr or not run.stdout.strip()
        failed = run.returncode != 0 and (crashed or not found)
        return Report(found, _cause(run) if failed else "")

    return scan


def test(folder, command, rules=None, jobs=4, skip=()):
    """The verdicts on the risks that the policy finds in a plain Pod."""
    rows = measure.measure(measure.build(folder), {"policy": scanner(command, rules)}, jobs)
    known = (measure.CAUGHT, *GAPS)
    return [row for row in rows if row["verdict"] in known and row["rewrite"] not in skip]


def text(rows):
    """A line for each form that hides a risk."""
    risks = list(dict.fromkeys(row["risk"] for row in rows))
    yield f"In a plain Pod, the policy reports {len(risks)} of the {len(RISKS)} risks: {', '.join(risks)}."
    for verdict, title in ((measure.MISSED, "It does not report them in these forms:"),
                           (measure.NOT_SCANNED, "It fails on these forms:")):
        forms = defaultdict(list)
        for row in rows:
            if row["verdict"] == verdict:
                forms[row["rewrite"]].append(row)
        if forms:
            yield f"\n{title}"
        for form, lost in forms.items():
            # Some forms do not exist for every risk.
            possible = sum(row["rewrite"] == form for row in rows)
            which = "" if len(lost) == possible == len(risks) else f" ({', '.join(row['risk'] for row in lost)})"
            error = f"\n      {lost[0]['error']}" if verdict == measure.NOT_SCANNED else ""
            yield f"  {form:23} {REWRITES[form]['about'].split(';')[0]}{which}{error}"


def baseline(rows):
    """What the policy reports today, as text for a file that is kept in the repository."""
    reported = defaultdict(list)
    for row in rows:
        if row["verdict"] == measure.CAUGHT:
            reported[row["risk"]].append(row["rewrite"])
    return json.dumps(reported, indent=1) + "\n"


def regressions(rows, text):
    """[(risk, form)] that the policy reported when the baseline was written, but not now."""
    now = {(row["risk"], row["rewrite"]) for row in rows if row["verdict"] == measure.CAUGHT}
    return [(risk, form) for risk, forms in json.loads(text).items() for form in forms if (risk, form) not in now]
