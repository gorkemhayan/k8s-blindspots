"""Compare what the scanners say with what the API server says."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .rewrites import REWRITES
from .risks import RISKS

CAUGHT = "caught"
MISSED = "missed"  # the file was scanned and the rule stayed silent
NOT_SCANNED = "not scanned"  # the scanner could not read the file or its kind
SAME_ALERT = "same alert"  # every rule also fires on the hardened twin, so it proves nothing
NO_RULE = "no rule"  # the scanner does not find this risk in a plain Pod either


def build(folder):
    """Write every risky manifest and its hardened twin."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    files = {}
    for rewrite, info in REWRITES.items():
        for risk in [None, *RISKS]:
            label = risk.name if risk else "hardened"
            text = info["make"](risk, f"{rewrite}-{label}")
            if text is None:
                continue
            path = folder / f"{rewrite}--{label}.{'json' if rewrite == 'json' else 'yaml'}"
            path.write_bytes(text.encode())
            files[rewrite, label] = path
    return files


def confirm(files, judge):
    """Every risky file must carry its risk and every hardened twin none."""
    problems = []
    for (rewrite, label), path in files.items():
        specs, error = judge.read(path)
        if error or not specs:
            problems.append(f"{path.name}: {error or 'no Pod found'}")
            continue
        for risk in RISKS:
            found = any(risk.present(spec) for spec in specs)
            if risk.name == label and not found:
                problems.append(f"{path.name}: the API server does not see {label}")
            if label == "hardened" and found:
                problems.append(f"{path.name}: hardened twin carries {risk.name}")
    return problems


def verdict(risky, twin, rules):
    """`rules` are the ones that a plain Pod with this risk makes fire."""
    if not rules:
        return NO_RULE
    telling = rules - twin.rules
    if not telling:
        return SAME_ALERT
    if telling & risky.rules:
        return CAUGHT
    return NOT_SCANNED if risky.error else MISSED


def measure(files, scanners, jobs=4):
    """scanners: {name: callable(path) -> Report}"""
    work = [(name, key) for name in scanners for key in files]
    with ThreadPoolExecutor(jobs) as pool:
        done = pool.map(lambda w: scanners[w[0]](str(files[w[1]])), work)
        reports = dict(zip(work, done))
    rows = []
    for name in scanners:
        for (rewrite, label) in files:
            if label == "hardened":
                continue
            plain = reports[name, ("pod", label)].rules - reports[name, ("pod", "hardened")].rules
            risky, twin = reports[name, (rewrite, label)], reports[name, (rewrite, "hardened")]
            rows.append({
                "scanner": name, "risk": label, "rewrite": rewrite,
                "verdict": verdict(risky, twin, plain),
                "rules": sorted(plain), "error": risky.error,
            })
    return rows
