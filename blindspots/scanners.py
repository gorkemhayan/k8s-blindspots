"""One small adapter per scanner: run it on one file, return the rules that fired."""

import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field

from .normalize import API_VERSIONS


@dataclass
class Report:
    rules: set = field(default_factory=set)
    error: str = ""


TIMEOUT = 180


def _run(args):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", f"no answer after {TIMEOUT} seconds")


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
        # A ConfigMap next to the Pod is "not supported" too, but that is fine.
        kind = obj["object"].split("/")[0]
        if (kind in API_VERSIONS or kind == "List") and (not obj["valid"] or "not supported" in obj["message"]):
            notes.append(obj["message"])
        rules |= {r["id"] for r in obj["scoring"].get("critical") or []}
    return Report(rules, "; ".join(notes) if not rules else "")


def polaris(binary, path):
    data, error = _json(_run([binary, "audit", "--audit-path", path, "--format", "json"]))
    if error:
        return Report(error=error)
    rules, found = set(), False
    for result in data["Results"] or []:
        pod = result.get("PodResult")
        groups = [result["Results"]]
        if pod:
            found = True
            groups += [pod["Results"], *(c["Results"] for c in pod["ContainerResults"] or [])]
        rules |= {rule for group in groups for rule, check in (group or {}).items() if not check["Success"]}
    return Report(rules, "" if found else "no Pod was recognised")


def kubescape(binary, path):
    args = [binary, "scan", "framework", "allcontrols", path, "--format", "json", "--keep-local"]
    if os.environ.get("KUBESCAPE_POLICIES"):
        args += ["--use-artifacts-from", os.environ["KUBESCAPE_POLICIES"]]
    with tempfile.TemporaryDirectory() as folder:
        output = os.path.join(folder, "out.json")
        run = _run([*args, "--output", output])
        if not os.path.exists(output):
            return Report(error=run.stderr.strip()[-400:] or f"exit {run.returncode}, no output")
        with open(output) as file:
            data = json.load(file)
    results = data.get("results") or []
    rules = {c["controlID"] for r in results for c in r["controls"] if c["status"]["status"] == "failed"}
    return Report(rules, "" if results else "file was not recognised")


SCANNERS = {
    "trivy": trivy,
    "checkov": checkov,
    "kubescape": kubescape,
    "kube-linter": kube_linter,
    "polaris": polaris,
    "kube-score": kube_score,
    "kubesec": kubesec,
}
