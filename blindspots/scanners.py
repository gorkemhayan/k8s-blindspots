"""One small adapter per scanner: run it on one file, return the rules that fired."""

import json
import subprocess
from dataclasses import dataclass, field


@dataclass
class Report:
    rules: set = field(default_factory=set)
    error: str = ""


def _run(args):
    return subprocess.run(args, capture_output=True, text=True, timeout=180, check=False)


def _json(run):
    try:
        return json.loads(run.stdout), ""
    except ValueError:
        return None, (run.stderr or run.stdout).strip()[-400:] or f"exit {run.returncode}, no output"


def trivy(binary, path):
    data, error = _json(_run([binary, "config", "--quiet", "--skip-check-update",
                              "--skip-version-check", "--format", "json", path]))
    if error:
        return Report(error=error)
    results = data.get("Results") or []
    if not results:
        return Report(error="file was not recognised")
    return Report({m["ID"] for r in results for m in r.get("Misconfigurations") or []})


def checkov(binary, path):
    data, error = _json(_run([binary, "-f", path, "--framework", "kubernetes", "-o", "json",
                              "--quiet", "--compact", "--skip-download"]))
    if error:
        return Report(error=error)
    if "results" not in data:
        return Report(error="file was not recognised")
    if data["summary"]["parsing_errors"]:
        return Report(error="parsing error")
    return Report({c["check_id"] for c in data["results"]["failed_checks"]})


def kube_linter(binary, path):
    data, error = _json(_run([binary, "lint", "--add-all-built-in", "--format", "json", path]))
    if error:
        return Report(error=error)
    return Report({r["Check"] for r in data["Reports"] or []})


def kube_score(binary, path):
    data, error = _json(_run([binary, "score", path, "-o", "json"]))
    if error:
        return Report(error=error)
    if not data:
        return Report(error="file was not recognised")
    # Grades: 1 critical, 5 warning, 7 almost ok, 10 ok.
    return Report({c["check"]["id"] for obj in data for c in obj["checks"] or []
                   if not c["skipped"] and c["grade"] < 7})


def kubesec(binary, path):
    data, error = _json(_run([binary, "scan", path]))
    if error:
        return Report(error=error)
    rules, notes = set(), []
    for obj in data:
        if not obj["valid"] or "not supported" in obj["message"]:
            notes.append(obj["message"])
        rules |= {r["id"] for r in obj["scoring"].get("critical") or []}
    return Report(rules, "; ".join(notes) if not rules else "")


SCANNERS = {"trivy": trivy, "checkov": checkov, "kube-linter": kube_linter,
            "kube-score": kube_score, "kubesec": kubesec}
