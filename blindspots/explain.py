"""Say which scanners would miss a risk in a manifest, without running them.

The answer comes from the measured results: every risk is described by the forms
from rewrites.py that it is written in, and gaps.json says who misses which form.
"""

import copy
import json
import re
from pathlib import Path

from .normalize import _clean_path, pod_template, read
from .risks import RISKS, SOCKET

FOLDER = Path(__file__).parent
TRUE = "true"

# How to find the line of a risk: the key, and a test for the text of its value.
KEYS = {
    "privileged": ("privileged", TRUE),
    "privilege-escalation": ("allowPrivilegeEscalation", TRUE),
    "root-user": ("runAsUser", r"0[xXbBoO0_]*"),
    "cap-sys-admin": ("add", "SYS_ADMIN"),
    "seccomp-unconfined": ("type", "Unconfined"),
    "host-port": ("hostPort", r".*[1-9a-fA-F].*"),
    "docker-socket": ("path", None),
    "host-network": ("hostNetwork", TRUE),
    "host-pid": ("hostPID", TRUE),
    "host-ipc": ("hostIPC", TRUE),
}

KIND = "This kind of object is not checked"
INIT = "The rule skips init containers"
REPEATED = "A key appears twice, and the file is skipped"
PATH = "The path is compared letter by letter"
REASONS = {
    "replicaset": KIND,
    "replicationcontroller": KIND,
    "job": KIND,
    "cronjob": KIND,
    "list": "A file with kind: List is not read",
    "json": "A .json file is not read",
    "init-container": INIT,
    "native-sidecar": INIT,
    "yes-boolean": "The word is taken for text, but kubectl reads it as true",
    "yes-in-deployment": "A yes or no in a workload makes the scanner skip it",
    "duplicate-in-deployment": REPEATED,
    "hex-number": "A hexadecimal number makes the scanner skip the file",
    "duplicate-key": REPEATED,
    "double-slash": PATH,
    "dot-segment": PATH,
}


def _load(name):
    return json.loads((FOLDER / name).read_text())


def _walk(node, seen=None):
    """Every (key node, value node) below a YAML node; an alias is visited once."""
    seen = set() if seen is None else seen
    if id(node) in seen or not isinstance(node.value, list):
        return
    seen.add(id(node))
    for child in node.value:
        if isinstance(child, tuple):
            yield child
            yield from _walk(child[1], seen)
        else:
            yield from _walk(child, seen)


def _is_true(node):
    return node.tag.endswith(":bool") and node.value.lower() in ("y", "yes", "on", "true")


def _places(node, risk):
    """The scalar nodes that carry the risk."""
    wanted, pattern = KEYS[risk]
    for key, value in _walk(node):
        if key.value != wanted:
            continue
        for scalar in value.value if isinstance(value.value, list) else [value]:
            if not isinstance(getattr(scalar, "value", None), str):
                continue
            if risk == "docker-socket":
                hit = _clean_path(scalar.value) == SOCKET
            elif pattern == TRUE:
                hit = _is_true(scalar)
            else:
                hit = re.fullmatch(pattern, scalar.value)
            if hit:
                yield scalar


def _file_forms(nodes):
    """Forms that make a scanner give up on the whole file."""
    forms = set()
    for node in nodes:
        for _, value in _walk(node):
            scalars = value.value if value.id == "sequence" else [value]
            if any(s.id == "scalar" and s.tag.endswith(":int") and re.match("[-+]?0[xX]", s.value) for s in scalars):
                forms.add("hex-number")
        mappings = [node] + [value for _, value in _walk(node)]
        mappings += [item for value in mappings if value.id == "sequence" for item in value.value]
        for mapping in mappings:
            if mapping.id == "mapping":
                keys = [key.value for key, _ in mapping.value]
                if len(keys) != len(set(keys)):
                    forms.add("duplicate-key")
    return forms


def _may_be_root(spec):
    """Does an ordinary container leave open that it runs as root?"""
    pod = spec.get("securityContext") or {}
    for container in spec.get("containers") or []:
        own = {**pod, **(container.get("securityContext") or {})}
        if not own.get("runAsNonRoot") and not own.get("runAsUser"):
            return True
    return False


def _risk_forms(risk, spec, places):
    """Forms that hide this one risk."""
    forms = set()
    only_main = {**copy.deepcopy(spec), "initContainers": []}
    # Rules about root also fire when an ordinary container does not name a user.
    if not risk.present(only_main) and not (risk.name == "root-user" and _may_be_root(only_main)):
        forms.add("init-container")
    if KEYS[risk.name][1] == TRUE and places and all(p.value.lower() != "true" for p in places):
        forms.add("yes-boolean")
    if risk.name == "docker-socket" and places and all(p.value != SOCKET for p in places):
        forms.add("double-slash" if any("//" in p.value for p in places) else "dot-segment")
    return forms


def explain(text, suffix=".yaml"):
    """[{object, risk, line, text, scanners: {name: {result, reason}}}] for every risk in a manifest."""
    rules, gaps, rows = _load("rules.json"), _load("gaps.json"), []
    objects = read(text)
    whole = _file_forms([node for _, node, _ in objects])
    if suffix == ".json":
        whole.add("json")
    for obj, node, parent in objects:
        found = pod_template(obj)
        if not found:
            continue
        outer = whole | {obj["kind"].lower()} | ({"list"} if parent else set())
        if obj["kind"] != "Pod":
            if "duplicate-key" in whole:
                outer.add("duplicate-in-deployment")
            if any(v.id == "scalar" and v.tag.endswith(":bool") and v.value.lower() not in ("true", "false")
                   for _, v in _walk(node)):
                outer.add("yes-in-deployment")
        for risk in RISKS:
            if not risk.present(found[1]):
                continue
            places = list(_places(node, risk.name))
            forms = _risk_forms(risk, found[1], places)
            scanners = {}
            for scanner, known in rules.items():
                if risk.name not in known:
                    scanners[scanner] = {"result": "no rule"}
                    continue
                table = gaps.get(scanner, {})
                # A scanner that cannot read a form misses every risk in it.
                blind = [f for f in sorted(outer) if "not scanned" in table.get(f, {}).values()]
                # A yes elsewhere in the object says nothing about a rule that reads this value.
                own = (outer | forms) - {"yes-in-deployment"}
                blind += [f for f in sorted(own) if risk.name in table.get(f, {}) and f not in blind]
                scanners[scanner] = {"result": "hidden", "reason": REASONS[blind[0]]} if blind else {"result": "seen"}
            line = places[0].start_mark.line + 1 if places else node.start_mark.line + 1
            rows.append({
                "object": f"{obj['kind']}/{(obj.get('metadata') or {}).get('name', 'unnamed')}",
                "namespace": (obj.get("metadata") or {}).get("namespace"),
                "risk": risk.name, "line": line, "scanners": scanners,
            })
    return rows
