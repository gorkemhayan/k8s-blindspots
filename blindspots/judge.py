"""Ask a real Kubernetes API server what a manifest means.

kubectl parses the file and the server validates it with --dry-run=server, so
nothing is created and no container runs.
"""

import json
import subprocess


class Judge:
    def __init__(self, kubectl):
        self.kubectl = list(kubectl)

    def read(self, path):
        """Return (pod specs, error). Exactly one of them is empty."""
        run = subprocess.run(
            self.kubectl + ["create", "--dry-run=server", "-o", "json", "-f", str(path)],
            capture_output=True, text=True, timeout=60, check=False,
        )
        if run.returncode:
            return [], run.stderr.strip()
        return pod_specs(run.stdout), ""


def pod_specs(text):
    decoder, objects, at = json.JSONDecoder(), [], 0
    while at < len(text):
        if text[at].isspace():
            at += 1
            continue
        obj, at = decoder.raw_decode(text, at)
        objects += obj["items"] if obj["kind"].endswith("List") else [obj]
    specs = []
    for obj in objects:
        spec = obj.get("spec")
        if not spec:
            continue
        if obj["kind"] == "CronJob":
            spec = spec["jobTemplate"]["spec"]
        specs.append(spec["template"]["spec"] if "template" in spec else spec)
    return specs
