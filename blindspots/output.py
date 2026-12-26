"""Print findings as text, as GitHub annotations or as SARIF."""

import json
from pathlib import Path

FORMATS = ("text", "github", "sarif")
LINK = "https://github.com/gorkemhayan/k8s-blindspots"


def _location(path):
    """The path as GitHub knows it: relative to the folder of the run, with forward slashes."""
    path = Path(path)
    if path.is_absolute() and path.is_relative_to(Path.cwd()):
        path = path.relative_to(Path.cwd())
    return path.as_posix()


def _escape(text, value=False):
    # https://github.com/actions/toolkit/blob/main/packages/core/src/command.ts
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if value else text


def text(findings):
    for f in findings:
        if str(f["file"]) == "-":
            # The lines of a pipe are gone, so the name has to be enough to find the object.
            yield f"{f['namespace'] + '/' if f.get('namespace') else ''}{f['object']}: {f['risk']}"
        else:
            yield f"{f['file']}:{f['line']}: {f['risk']} in {f['object']}"
        yield from (f"    {note}" for note in f["notes"])


def github(findings):
    for f in findings:
        message = _escape(f"{f['risk']} in {f['object']}\n" + "\n".join(f["notes"]))
        yield (f"::warning file={_escape(_location(f['file']), True)},line={f['line']},"
               f"title=Hidden from a scanner::{message}")


def sarif(findings, version):
    results = [
        {
            "ruleId": f["risk"],
            "level": "warning",
            "message": {"text": f"{f['risk']} in {f['object']}. " + ". ".join(f["notes"]) + "."},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": _location(f["file"])}, "region": {"startLine": f["line"]},
            }}],
        }
        for f in findings
    ]
    rules = [
        {"id": risk, "shortDescription": {"text": f"{risk}, hidden from a scanner"}, "helpUri": LINK}
        for risk in sorted({f["risk"] for f in findings})
    ]
    driver = {"name": "k8s-blindspots", "informationUri": LINK, "version": version, "rules": rules}
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }, indent=1)
