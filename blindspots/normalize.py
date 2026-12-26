"""Rewrite manifests into the one form that scanners read best.

The output is a view for scanners. It is not meant to be deployed:
workloads become plain Pods and init containers become containers.
"""

import copy
import json
import posixpath
import re

import yaml

ORIGIN = "blindspots/origin"
# A few aliases of aliases can stand for billions of values. No real manifest comes near this limit.
MAX_VALUES = 1_000_000

# Kubernetes refuses these kinds in any older API version, such as extensions/v1beta1.
API_VERSIONS = {
    "Pod": "v1",
    "ReplicationController": "v1",
    "Deployment": "apps/v1",
    "ReplicaSet": "apps/v1",
    "StatefulSet": "apps/v1",
    "DaemonSet": "apps/v1",
    "Job": "batch/v1",
    "CronJob": "batch/v1",
}


class ManifestError(ValueError):
    pass


class _KubectlLoader(yaml.SafeLoader):
    """Reads plain values as kubectl does: YAML 1.1 booleans, no dates."""


_KubectlLoader.yaml_implicit_resolvers = {}
for _tag, _pattern, _first in (
    ("bool", r"y|Y|yes|Yes|YES|on|On|ON|n|N|no|No|NO|off|Off|OFF|true|True|TRUE|false|False|FALSE", "yYnNtTfFoO"),
    ("null", r"~|null|Null|NULL|", ["~", "n", "N", ""]),
    ("merge", r"<<", "<"),
    ("int", r"[-+]?(0[bB][01_]+|0[0-7_]*|0o[0-7_]+|[1-9][0-9_]*|0[xX][0-9a-fA-F_]+)", "-+0123456789"),
    ("float", r"[-+]?(\.[0-9][0-9_]*|[0-9][0-9_]*(\.[0-9_]*)?)([eE][-+]?[0-9]+)?", "-+0123456789."),
):
    _KubectlLoader.add_implicit_resolver(f"tag:yaml.org,2002:{_tag}", re.compile(f"^(?:{_pattern})$"), list(_first))


def _bool(loader, node):
    return node.value.lower() in ("y", "yes", "on", "true")


def _int(loader, node):
    text = node.value.replace("_", "")
    sign, digits = (-1 if text.startswith("-") else 1), text.lstrip("+-").lower()
    for prefix, base in (("0x", 16), ("0b", 2), ("0o", 8), ("0", 8)):
        if digits.startswith(prefix) and digits != "0":
            return sign * int(digits[len(prefix):] or "0", base)
    return sign * int(digits)


def _mapping(loader, node):
    for key, _ in node.value:
        if not isinstance(key, yaml.ScalarNode):
            raise ManifestError(f"line {key.start_mark.line + 1}: a key must be a plain value")
    loader.flatten_mapping(node)
    # When a key appears twice the last one wins, as in kubectl.
    pairs = [(loader.construct_object(k), loader.construct_object(v, deep=True)) for k, v in node.value]
    return {k if isinstance(k, str) else json.dumps(k): v for k, v in pairs}


_KubectlLoader.add_constructor("tag:yaml.org,2002:bool", _bool)
_KubectlLoader.add_constructor("tag:yaml.org,2002:int", _int)
_KubectlLoader.add_constructor("tag:yaml.org,2002:float", lambda loader, node: float(node.value.replace("_", "")))
_KubectlLoader.add_constructor("tag:yaml.org,2002:map", _mapping)
_KubectlLoader.add_constructor(
    "tag:yaml.org,2002:binary", lambda loader, node: yaml.SafeLoader.construct_yaml_binary(loader, node).decode()
)


def _count(node, known):
    """How many values a YAML node stands for once its aliases are written out."""
    if id(node) not in known:
        known[id(node)] = 1  # a node inside itself is refused by the loader
        parts = [part for child in node.value for part in (child if isinstance(child, tuple) else [child])] \
            if isinstance(node.value, list) else []
        known[id(node)] = 1 + sum(_count(part, known) for part in parts)
    return known[id(node)]


def load(text):
    """Every object in a YAML or JSON file, with lists unpacked."""
    return [obj for obj, _ in split(text)]


def split(text):
    """[(object, text)]: every object with its own piece of the file, spelled as in the original.

    An item of a list keeps a list around it, because some scanners do not read lists.
    """
    return [
        (obj, _wrap(text, *parent, node) if parent else text[node.start_mark.index : node.end_mark.index])
        for obj, node, parent in read(text)
    ]


def read(text):
    """[(object, YAML node, parent)]: `parent` is None or the list (document, items node) around the object."""
    try:
        nodes = list(yaml.compose_all(text, Loader=_KubectlLoader))
        if sum(_count(node, {}) for node in nodes if node) > MAX_VALUES:
            raise ManifestError("the aliases stand for too many values")
        docs = list(yaml.load_all(text, Loader=_KubectlLoader))
    except (yaml.YAMLError, RecursionError, ValueError) as error:
        raise ManifestError(str(error)) from error
    found = []
    for node, doc in zip(nodes, docs, strict=True):
        if not isinstance(doc, dict) or not doc.get("kind"):
            continue
        if "items" not in doc:
            found.append((doc, node, None))
            continue
        # kubectl takes any object with items for a list, whatever its kind says.
        items = next(value for key, value in node.value if key.value == "items")
        for item, item_node in zip(doc["items"] or [], getattr(items, "value", []), strict=False):
            if not isinstance(item, dict):
                continue
            if doc["kind"].endswith("List") and doc["kind"] != "List":
                item = {"apiVersion": doc.get("apiVersion"), "kind": doc["kind"][:-4], **item}
            if item.get("kind"):
                found.append((item, item_node, (doc, items)))
    return found


def _wrap(text, doc, items, node):
    body = text[node.start_mark.index : node.end_mark.index]
    if items.flow_style:
        return f'{{"apiVersion": "v1", "kind": {json.dumps(doc["kind"])}, "items": [{body}]}}\n'
    indent = " " * max(node.start_mark.column - 2, 0)
    return f"apiVersion: {doc.get('apiVersion')}\nkind: {doc['kind']}\nitems:\n{indent}- {body}\n"


def pod_template(obj):
    """(metadata, spec) of the Pod that this object creates, or None."""
    kind, spec = obj.get("kind"), obj.get("spec")
    if not isinstance(spec, dict) or API_VERSIONS.get(kind, "") != obj.get("apiVersion"):
        return None
    if kind == "Pod":
        return obj.get("metadata") or {}, spec
    if kind == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    template = spec.get("template") or {}
    if not template.get("spec"):
        return None
    return template.get("metadata") or {}, template["spec"]


def _clean_path(path):
    return re.sub("^//", "/", posixpath.normpath(path)) if path else path


def scan_view(obj):
    """The Pod of a workload, or the object itself when it creates no Pod."""
    found = pod_template(obj)
    if not found:
        return obj
    template_meta, spec = found
    spec = copy.deepcopy(spec)
    own = obj.get("metadata") or {}

    containers = list(spec.get("containers") or [])
    for container in spec.pop("initContainers", None) or []:
        container.pop("restartPolicy", None)
        containers.append(container)
    spec["containers"] = containers
    for volume in spec.get("volumes") or []:
        host = volume.get("hostPath")
        if host and host.get("path"):
            host["path"] = _clean_path(host["path"])

    name = own.get("name") or own.get("generateName") or "unnamed"
    meta = {"name": name}
    if own.get("namespace"):
        meta["namespace"] = own["namespace"]
    if template_meta.get("labels"):
        meta["labels"] = template_meta["labels"]
    # Scanners read their skip comments from the annotations of either object.
    meta["annotations"] = {
        **(own.get("annotations") or {}),
        **(template_meta.get("annotations") or {}),
        ORIGIN: f"{obj['kind']}/{name}",
    }
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec}


class _Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def _text(dumper, value):
    # Quote every string that some YAML reader could take for another type.
    plain = re.fullmatch(r"[A-Za-z/][A-Za-z0-9_./-]*", value) and not re.fullmatch(
        r"(?i)y|n|yes|no|on|off|true|false|null", value
    )
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=None if plain else '"')


_Dumper.add_representer(str, _text)


def dump(objects):
    return yaml.dump_all(objects, Dumper=_Dumper, sort_keys=False, explicit_start=True, width=10**6)


def normalize(text):
    objects = load(text)
    if not objects and text.strip():
        raise ManifestError("no Kubernetes object found")
    return dump([scan_view(obj) for obj in objects])
