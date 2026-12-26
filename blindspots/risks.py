"""The risky settings, each one a single change to a hardened Pod spec.

`put` adds the risk. `present` reads the object that the Kubernetes API server
returned and says whether the risk is really there.
"""

import copy
import json
import posixpath
from collections.abc import Callable
from dataclasses import dataclass

SOCKET = "/var/run/docker.sock"

HARDENED_CONTAINER = {
    "name": "app",
    "image": "registry.example.com/app@sha256:" + "a" * 64,
    "imagePullPolicy": "Always",
    "resources": {
        "requests": {"cpu": "100m", "memory": "64Mi"},
        "limits": {"cpu": "200m", "memory": "128Mi"},
    },
    "securityContext": {
        "privileged": False,
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "runAsNonRoot": True,
        "runAsUser": 20000,
        "runAsGroup": 20000,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": {"type": "RuntimeDefault"},
    },
}


def hardened_spec():
    return {
        "automountServiceAccountToken": False,
        "containers": [copy.deepcopy(HARDENED_CONTAINER)],
    }


def _containers(spec):
    return [*(spec.get("initContainers") or []), *(spec.get("containers") or [])]


def _has(spec, field, value):
    # json.dumps keeps 0 and false apart, which Python treats as equal.
    return json.dumps(value) in [json.dumps(v) for v in _effective(spec, field)]


def _effective(spec, field):
    """Container value, or the Pod value when the container sets none."""
    pod = spec.get("securityContext") or {}
    return [
        (c.get("securityContext") or {}).get(field, pod.get(field))
        for c in _containers(spec)
    ]


@dataclass(frozen=True)
class Risk:
    name: str
    put: Callable  # (spec, container) -> None
    present: Callable  # (spec) -> bool
    in_container: bool
    field: str = ""  # securityContext field that a Pod can also set


def _privileged(spec, c):
    c["securityContext"]["privileged"] = True
    # The API server rejects privileged with allowPrivilegeEscalation: false.
    del c["securityContext"]["allowPrivilegeEscalation"]


def _escalation(spec, c):
    c["securityContext"]["allowPrivilegeEscalation"] = True


def _root(spec, c):
    c["securityContext"]["runAsUser"] = 0
    c["securityContext"]["runAsNonRoot"] = False


def _sys_admin(spec, c):
    c["securityContext"]["capabilities"]["add"] = ["SYS_ADMIN"]


def _seccomp(spec, c):
    c["securityContext"]["seccompProfile"] = {"type": "Unconfined"}


def _host_port(spec, c):
    c["ports"] = [{"containerPort": 8080, "hostPort": 8080}]


def _docker_socket(spec, c):
    spec["volumes"] = [{"name": "sock", "hostPath": {"path": SOCKET}}]
    c["volumeMounts"] = [{"name": "sock", "mountPath": SOCKET, "readOnly": True}]


def _host(field):
    def put(spec, c):
        spec[field] = True

    return put


def _mounts_socket(spec):
    # Kubernetes keeps the path as written; the kernel ignores "//" and "/./".
    names = {
        v.get("name")
        for v in spec.get("volumes") or []
        if posixpath.normpath((v.get("hostPath") or {}).get("path") or "x").replace("//", "/") == SOCKET
    }
    return any(
        m.get("name") in names for c in _containers(spec) for m in c.get("volumeMounts") or []
    )


RISKS = [
    Risk("privileged", _privileged, lambda s: _has(s, "privileged", True), True),
    Risk(
        "privilege-escalation",
        _escalation,
        lambda s: _has(s, "allowPrivilegeEscalation", True),
        True,
    ),
    Risk("root-user", _root, lambda s: _has(s, "runAsUser", 0), True, "runAsUser"),
    Risk(
        "cap-sys-admin",
        _sys_admin,
        lambda s: any(
            "SYS_ADMIN" in (((c.get("securityContext") or {}).get("capabilities") or {}).get("add") or [])
            for c in _containers(s)
        ),
        True,
    ),
    Risk(
        "seccomp-unconfined",
        _seccomp,
        lambda s: _has(s, "seccompProfile", {"type": "Unconfined"}),
        True,
        "seccompProfile",
    ),
    Risk(
        "host-port",
        _host_port,
        lambda s: any(p.get("hostPort") for c in _containers(s) for p in c.get("ports") or []),
        True,
    ),
    Risk("docker-socket", _docker_socket, _mounts_socket, True),
    Risk("host-network", _host("hostNetwork"), lambda s: s.get("hostNetwork") is True, False),
    Risk("host-pid", _host("hostPID"), lambda s: s.get("hostPID") is True, False),
    Risk("host-ipc", _host("hostIPC"), lambda s: s.get("hostIPC") is True, False),
]
