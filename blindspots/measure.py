"""Compare what the scanners say with what the API server says."""

import copy
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .normalize import normalize
from .rewrites import REWRITES
from .risks import RISKS

CAUGHT = "caught"
MISSED = "missed"  # the file was scanned and the rule stayed silent
NOT_SCANNED = "not scanned"  # the scanner could not read the file or its kind
SAME_ALERT = "same alert"  # every rule also fires on the hardened twin, so it proves nothing
NO_RULE = "no rule"  # the scanner does not find this risk in a plain Pod either

SECURITY_FIELDS = (
    "containers", "initContainers", "volumes", "securityContext",
    "hostNetwork", "hostPID", "hostIPC", "automountServiceAccountToken",
)


def build(folder):
    """Write every risky manifest, its hardened twin, and the normalized form of both."""
    folder = Path(folder)
    files = {}
    for form in ("written", "normalized"):
        (folder / form).mkdir(parents=True, exist_ok=True)
    for rewrite, info in REWRITES.items():
        for risk in [None, *RISKS]:
            label = risk.name if risk else "hardened"
            text = info["make"](risk, "demo")
            if text is None:
                continue
            path = folder / "written" / f"{rewrite}--{label}.{'json' if rewrite == 'json' else 'yaml'}"
            path.write_bytes(text.encode())
            files["written", rewrite, label] = path
            path = folder / "normalized" / f"{rewrite}--{label}.yaml"
            path.write_text(normalize(text))
            files["normalized", rewrite, label] = path
    return files


def security_view(spec):
    """The part of a Pod that decides about its risks, with clean host paths."""
    view = copy.deepcopy({field: spec[field] for field in SECURITY_FIELDS if field in spec})
    for volume in view.get("volumes", []):
        if "hostPath" in volume:
            volume["hostPath"]["path"] = volume["hostPath"]["path"].replace("/./", "/").replace("//", "/")
    return view


def confirm(files, judge):
    """Return every disagreement between the test files and the API server."""
    problems, plain = [], {}
    for (form, rewrite, label), path in files.items():
        where = f"{form}/{path.name}"
        specs, error = judge.read(path)
        if error or not specs:
            problems.append(f"{where}: {error or 'no Pod found'}")
            continue
        found = {risk.name for risk in RISKS if any(risk.present(spec) for spec in specs)}
        if found != {label} - {"hardened"}:
            problems.append(f"{where}: the API server sees {', '.join(sorted(found)) or 'no risk'}")
        view = [security_view(spec) for spec in specs]
        plain.setdefault(label, view)
        if REWRITES[rewrite]["exact"] and view != plain[label]:
            problems.append(f"{where}: the API server returns another Pod than for the plain file")
    return problems


def verdict(risky, twin, rules):
    """`rules` are the ones that a plain Pod with this risk makes fire."""
    if not rules:
        return NO_RULE
    telling = rules - twin.rules
    if not telling:
        return SAME_ALERT
    if telling & risky.rules:
        # Without a scanned twin nothing shows that the rule means the risk.
        return NOT_SCANNED if twin.error else CAUGHT
    return NOT_SCANNED if risky.error else MISSED


def short(error):
    """The last line of an error, without the folders of this computer."""
    lines = error.strip().splitlines()
    return re.sub(r"[^\s\"']*/(?=[^/\s\"']+\.(yaml|json))", "", lines[-1])[:200] if lines else ""


def measure(files, scanners, jobs=4):
    """scanners: {name: callable(path) -> Report}"""
    # Many normalized files are identical, and each text is scanned once.
    texts = {}
    for path in files.values():
        texts.setdefault((path.suffix, path.read_bytes()), path)
    work = [(name, key) for name in scanners for key in texts]
    with ThreadPoolExecutor(jobs) as pool:
        reports = dict(zip(work, pool.map(lambda w: scanners[w[0]](str(texts[w[1]])), work), strict=True))

    def report(name, *key):
        path = files[key]
        return reports[name, (path.suffix, path.read_bytes())]

    def fired(name, risk):
        return report(name, "written", "pod", risk).rules - report(name, "written", "pod", "hardened").rules

    rows = []
    for name in scanners:
        for form, rewrite, label in files:
            if form == "normalized" or label == "hardened":
                continue
            plain = fired(name, label)
            if label == "privileged":
                # The API server refuses privileged next to allowPrivilegeEscalation: false, so this
                # file lacks that field. Rules about the missing field do not show the risk.
                plain = plain - fired(name, "privilege-escalation")
            row = {"scanner": name, "risk": label, "rewrite": rewrite, "rules": sorted(plain)}
            for form_, field in (("written", "verdict"), ("normalized", "normalized")):
                risky, twin = report(name, form_, rewrite, label), report(name, form_, rewrite, "hardened")
                row[field] = verdict(risky, twin, plain)
            errors = [report(name, "written", rewrite, which).error for which in (label, "hardened")]
            row["error"] = short(errors[0] or errors[1])
            rows.append(row)
    return rows
