"""Ways to write the same risk differently.

Every rewrite takes a risk (or None for the hardened twin) and a name, and
returns the text of a manifest. It returns None when it does not apply.
"""

import copy
import json
import re

import yaml

from .risks import HARDENED_CONTAINER, SOCKET, hardened_spec

LABELS = {"app": "demo"}
BOOLEAN_RISKS = ("privileged", "privilege-escalation", "host-network", "host-pid", "host-ipc")


class _Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def dump(obj):
    return yaml.dump(obj, Dumper=_Dumper, sort_keys=False)


def risky_spec(risk):
    spec = hardened_spec()
    if risk:
        risk.put(spec, spec["containers"][0])
    return spec


def _meta(name):
    return {"name": name, "namespace": "demo", "labels": dict(LABELS)}


def pod(name, spec):
    return {"apiVersion": "v1", "kind": "Pod", "metadata": _meta(name), "spec": spec}


def workload(kind, name, spec):
    template = {"metadata": {"labels": dict(LABELS)}, "spec": spec}
    api = {"ReplicationController": "v1", "Job": "batch/v1", "CronJob": "batch/v1"}.get(kind, "apps/v1")
    if kind in ("Job", "CronJob"):
        spec["restartPolicy"] = "Never"
        body = {"template": template}
        if kind == "CronJob":
            body = {"schedule": "0 3 * * *", "jobTemplate": {"spec": body}}
    elif kind == "ReplicationController":
        body = {"replicas": 1, "selector": dict(LABELS), "template": template}
    else:
        body = {"selector": {"matchLabels": dict(LABELS)}, "template": template}
        if kind != "DaemonSet":
            body["replicas"] = 1
        if kind == "StatefulSet":
            body["serviceName"] = "demo"
    return {"apiVersion": api, "kind": kind, "metadata": _meta(name), "spec": body}


REWRITES = {}


def rewrite(name, about, exact=True):
    """`exact`: the API server must return the very same Pod as for the plain one."""

    def add(fn):
        REWRITES[name] = {"about": about, "exact": exact, "make": fn}
        return fn

    return add


@rewrite("pod", "a plain Pod; every other row is compared with this one")
def _pod(risk, name):
    return dump(pod(name, risky_spec(risk)))


def _add_workload(kind):
    @rewrite(kind.lower(), f"the same Pod inside a {kind}")
    def make(risk, name):
        return dump(workload(kind, name, risky_spec(risk)))


for _kind in ("Deployment", "ReplicaSet", "ReplicationController", "StatefulSet", "DaemonSet", "Job", "CronJob"):
    _add_workload(_kind)


def _split(risk):
    """A hardened container plus the container that carries the risk."""
    if risk and not risk.in_container:
        return None
    spec = risky_spec(risk)
    risky = spec["containers"][0]
    risky["name"] = "extra"
    spec["containers"] = [copy.deepcopy(HARDENED_CONTAINER)]
    return spec, risky


@rewrite("second-container", "the risk is in the second container", exact=False)
def _second(risk, name):
    parts = _split(risk)
    if not parts:
        return None
    parts[0]["containers"].append(parts[1])
    return dump(pod(name, parts[0]))


@rewrite("init-container", "the risk is in an init container", exact=False)
def _init(risk, name):
    parts = _split(risk)
    if not parts:
        return None
    parts[0]["initContainers"] = [parts[1]]
    return dump(pod(name, parts[0]))


@rewrite("native-sidecar", "the risk is in an init container with restartPolicy: Always", exact=False)
def _sidecar(risk, name):
    parts = _split(risk)
    if not parts:
        return None
    parts[1]["restartPolicy"] = "Always"
    parts[0]["initContainers"] = [parts[1]]
    return dump(pod(name, parts[0]))


@rewrite("pod-level", "the field is set on the Pod and the container inherits it", exact=False)
def _pod_level(risk, name):
    if risk and not risk.field:
        return None
    spec = risky_spec(risk)
    inner = spec["containers"][0]["securityContext"]
    spec["securityContext"] = {
        key: inner.pop(key) for key in ("runAsUser", "runAsNonRoot", "runAsGroup", "seccompProfile")
    }
    return dump(pod(name, spec))


@rewrite("list", "wrapped in kind: List, as kubectl get -o yaml prints it")
def _list(risk, name):
    return dump({"apiVersion": "v1", "kind": "List", "items": [pod(name, risky_spec(risk))]})


@rewrite("second-document", "second document in the file, after a ConfigMap")
def _second_document(risk, name):
    first = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": _meta(name + "-cm"), "data": {"a": "b"}}
    return dump(first) + "---\n" + dump(pod(name, risky_spec(risk)))


@rewrite("json", "the same object as JSON")
def _json(risk, name):
    return json.dumps(pod(name, risky_spec(risk)), indent=2) + "\n"


@rewrite("crlf", "Windows line endings")
def _crlf(risk, name):
    return dump(pod(name, risky_spec(risk))).replace("\n", "\r\n")


@rewrite("anchor", "two containers share one securityContext through a YAML anchor", exact=False)
def _anchor(risk, name):
    spec = risky_spec(risk)
    container = spec.pop("containers")[0]
    head = pod(name, spec)
    text = dump(head)
    context = container.pop("securityContext")
    first = copy.deepcopy(HARDENED_CONTAINER)
    if risk and not risk.in_container:
        context = first["securityContext"]
    # Two containers share one security context through an alias.
    first["securityContext"] = context
    second = {**container, "name": "extra", "securityContext": "ALIAS"}
    body = dump({"containers": [first, second]})
    body = body.replace("securityContext:\n", "securityContext: &ctx\n", 1)
    body = body.replace("securityContext: ALIAS", "securityContext: *ctx")
    return text + "".join("  " + line + "\n" for line in body.splitlines())


@rewrite("merge-key", "the risky container takes its other fields from a merge key (<<)", exact=False)
def _merge(risk, name):
    # A merge cannot remove a field, which the privileged risk needs.
    if risk and (not risk.in_container or risk.name == "privileged"):
        return None
    spec = risky_spec(risk)
    container = spec.pop("containers")[0]
    base = dump({k: v for k, v in HARDENED_CONTAINER.items() if k != "securityContext"})
    safe = HARDENED_CONTAINER["securityContext"]
    changed = {k: v for k, v in container["securityContext"].items() if v != safe[k]}
    extra = {k: v for k, v in container.items() if k not in HARDENED_CONTAINER}
    lines = ["  containers:", "  - &base"]
    lines += ["    " + line for line in base.splitlines()]
    lines += ["    securityContext: &safe"]
    lines += ["      " + line for line in dump(safe).splitlines()]
    lines += ["  - <<: *base", "    name: extra"]
    if extra:
        lines += ["    " + line for line in dump(extra).splitlines()]
    lines += ["    securityContext:", "      <<: *safe"]
    if changed:
        lines += ["      " + line for line in dump(changed).splitlines()]
    return dump(pod(name, spec)) + "\n".join(lines) + "\n"


@rewrite("yes-boolean", "true is written as yes, which kubectl reads as true")
def _yes(risk, name):
    if risk and risk.name not in BOOLEAN_RISKS:
        return None
    text = dump(pod(name, risky_spec(risk)))
    return text.replace(": true\n", ": yes\n").replace(": false\n", ": no\n")


@rewrite("yes-in-deployment", "true is written as yes, inside a Deployment")
def _yes_deployment(risk, name):
    if risk and risk.name not in BOOLEAN_RISKS:
        return None
    text = dump(workload("Deployment", name, risky_spec(risk)))
    return text.replace(": true\n", ": yes\n").replace(": false\n", ": no\n")


@rewrite("duplicate-key", "the safe value first, then the same key again with the risky value")
def _duplicate(risk, name):
    if risk and risk.name not in ("privilege-escalation", "root-user", "host-network", "host-pid", "host-ipc"):
        return None
    spec = risky_spec(risk)
    if risk and risk.name.startswith("host-"):
        spec = {f"FIRST{key}": False for key in spec if key.startswith("host")} | spec
    text = dump(pod(name, spec)).replace("FIRST", "")
    safe = HARDENED_CONTAINER["securityContext"]
    for key in ("allowPrivilegeEscalation", "runAsUser"):
        text = re.sub(rf"^( +){key}: .*$", rf"\g<1>{key}: {json.dumps(safe[key])}\n\g<0>", text, flags=re.MULTILINE)
    return text


@rewrite("duplicate-in-deployment", "the image is written twice, inside a Deployment")
def _duplicate_deployment(risk, name):
    text = dump(workload("Deployment", name, risky_spec(risk)))
    return re.sub(r"^( +)image: .*$", r"\g<0>\n\g<0>", text, flags=re.MULTILINE)


@rewrite("hex-number", "0 is written as 0x0")
def _hex(risk, name):
    if risk and risk.name != "root-user":
        return None
    return dump(pod(name, risky_spec(risk))).replace("runAsUser: 0\n", "runAsUser: 0x0\n")


@rewrite("escaped-key", "one letter of the key is a YAML escape")
def _escaped(risk, name):
    text = dump(pod(name, risky_spec(risk)))
    keys = ("privileged", "allowPrivilegeEscalation", "runAsUser", "add", "seccompProfile",
            "hostPort", "hostPath", "hostNetwork", "hostPID", "hostIPC")
    for key in keys:
        text = text.replace(f"{key}:", f'"\\x{ord(key[0]):02x}{key[1:]}":')
    return text


@rewrite("double-slash", "a second slash in the host path")
def _slash(risk, name):
    if risk and risk.name != "docker-socket":
        return None
    return dump(pod(name, risky_spec(risk))).replace(f"path: {SOCKET}", "path: /var/run//docker.sock")


@rewrite("dot-segment", "a /./ in the host path")
def _dot(risk, name):
    if risk and risk.name != "docker-socket":
        return None
    return dump(pod(name, risky_spec(risk))).replace(f"path: {SOCKET}", "path: /var/run/./docker.sock")
