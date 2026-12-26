import json

import pytest

from blindspots import measure
from blindspots.normalize import ManifestError, load, normalize, scan_view, split
from blindspots.rewrites import REWRITES
from blindspots.risks import RISKS

# What kubectl 1.35 makes of a plain value, recorded with `kubectl create --dry-run=client -o json`.
KUBECTL = {
    "yes": True, "Yes": True, "yEs": "yEs", "y": True, "N": False, "on": True, "oN": "oN", "off": False,
    "TRUE": True, "tRUE": "tRUE", "0x0": 0, "0X1F": 31, "-0x1f": -31, "0o17": 15, "0o18": "0o18", "0o": "0o",
    "010": 8, "00": 0, "08": 8.0, "0b101": 5, "1_000": 1000, "1_0.5": 10.5, ".5_0": 0.5, "1:20": "1:20",
    "1e3": 1000, "1.": 1, "+5": 5, "~": None, "nULL": "nULL", "2024-01-01": "2024-01-01", "=": "=",
    "1.2.3": "1.2.3", "100m": "100m", "!!str yes": "yes",
}


@pytest.mark.parametrize("text, value", KUBECTL.items())
def test_values_are_read_as_kubectl_reads_them(text, value):
    got = load(f"kind: X\nvalue: {text}\n")[0]["value"]
    assert got == value
    assert isinstance(got, bool) == isinstance(value, bool)


def test_the_last_of_two_equal_keys_wins():
    assert load("kind: X\na: 1\na: 2\n")[0]["a"] == 2


def test_a_number_as_key_becomes_text():
    assert load("kind: X\n010: a\nyes: b\n")[0] == {"kind": "X", "8": "a", "true": "b"}


@pytest.mark.parametrize("text", ["kind: [", "kind: X\n? [a]\n: b\n", "a: !!python/object:os.system {}\n", "a: &a [*a]\nb: *c\n"])
def test_a_file_that_cannot_be_read_is_an_error(text):
    with pytest.raises(ManifestError):
        load(text)


def test_every_form_of_a_risk_normalizes_to_a_plain_pod(tmp_path):
    files = measure.build(tmp_path)
    for (form, rewrite, label), path in files.items():
        if form != "normalized":
            continue
        pods = [o for o in load(path.read_text()) if o["kind"] == "Pod"]
        assert len(pods) == 1, path.name
        assert "initContainers" not in pods[0]["spec"]
        found = {r.name for r in RISKS if r.present(pods[0]["spec"])}
        assert label in found if label != "hardened" else not found, path.name


def test_other_objects_pass_through_and_the_input_stays_untouched():
    service = {"apiVersion": "v1", "kind": "Service", "spec": {"ports": [{"port": 80}]}}
    assert scan_view(service) == service
    text = REWRITES["cronjob"]["make"](RISKS[0], "demo")
    (obj,) = load(text)
    before = json.dumps(obj)
    scan_view(obj)
    assert json.dumps(obj) == before


def test_text_that_looks_like_another_type_stays_quoted():
    text = normalize('kind: ConfigMap\ndata: {a: "yes", b: "010", c: "1.5", d: "null", e: "a: b", f: "x\\ny"}\n')
    assert load(text)[0]["data"] == {"a": "yes", "b": "010", "c": "1.5", "d": "null", "e": "a: b", "f": "x\ny"}
    assert '"yes"' in text and '"010"' in text


def test_the_origin_and_the_labels_are_kept():
    text = REWRITES["deployment"]["make"](None, "demo")
    meta = load(normalize(text))[0]["metadata"]
    assert meta["annotations"] == {"blindspots/origin": "Deployment/demo"}
    assert meta["labels"] == {"app": "demo"}


def test_a_workload_in_a_removed_api_version_is_left_alone():
    text = REWRITES["deployment"]["make"](RISKS[0], "demo").replace("apps/v1", "extensions/v1beta1")
    (obj,) = load(text)
    assert scan_view(obj) == obj


POD = {"metadata": {"name": "a"}, "spec": {"containers": [{"name": "a", "image": "b"}]}}


@pytest.mark.parametrize(
    "doc, kinds",
    [
        # Each of these was checked with kubectl 1.35.
        ({"apiVersion": "v1", "kind": "PodList", "items": [POD]}, ["Pod"]),
        ({"apiVersion": "v1", "kind": "List", "items": [POD]}, []),
        ({"apiVersion": "v1", "kind": "Pod", **POD, "items": []}, []),
        ({"apiVersion": "v1", "kind": "Pod", **POD, "items": None}, []),
        ({"apiVersion": "v1", "kind": "ConfigMap", "items": [{"apiVersion": "v1", "kind": "Pod", **POD}]}, ["Pod"]),
    ],
)
def test_lists_are_unpacked_as_kubectl_unpacks_them(doc, kinds):
    assert [obj["kind"] for obj in load(json.dumps(doc))] == kinds


def test_a_piece_of_a_file_means_the_same_and_keeps_its_spelling():
    for rewrite in REWRITES.values():
        text = rewrite["make"](None, "demo")
        for obj, piece in split(text):
            assert load(piece) == [obj]
    first, second = split("kind: A\nx: yes # why\n---\nkind: B\nv: 0x0\n")
    assert first[1].startswith("kind: A\nx: yes") and second[1] == "kind: B\nv: 0x0\n"
    two = "kind: List\nitems:\n  - kind: A\n    x: yes\n  - kind: B\n    v: {z: 0x0}\n"
    assert [load(piece) for _, piece in split(two)] == [[{"kind": "A", "x": True}], [{"kind": "B", "v": {"z": 0}}]]
    assert "yes" in split(two)[0][1]


def test_a_file_without_an_object_is_an_error():
    with pytest.raises(ManifestError):
        normalize("replicas: 3\n")


@pytest.mark.parametrize("path", ["/var/run//docker.sock", "/var/run/./docker.sock", "//var/run/docker.sock", "/var/run/docker.sock/"])
def test_host_paths_are_written_in_one_way(path):
    text = REWRITES["pod"]["make"](next(r for r in RISKS if r.name == "docker-socket"), "demo")
    text = text.replace("path: /var/run/docker.sock", f"path: {path}")
    (pod,) = load(normalize(text))
    assert pod["spec"]["volumes"][0]["hostPath"]["path"] == "/var/run/docker.sock"


def test_false_is_not_taken_for_user_zero():
    root = next(r for r in RISKS if r.name == "root-user")
    assert root.present({"securityContext": {"runAsUser": 0}, "containers": [{}]})
    assert not root.present({"securityContext": {"runAsUser": False}, "containers": [{}]})


def test_aliases_of_aliases_are_refused():
    levels = ["x0: &a0 [z, z, z, z, z, z, z, z, z]"]
    levels += [f"x{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 9)}]" for i in range(1, 9)]
    with pytest.raises(ManifestError, match="too many values"):
        normalize("\n".join(levels) + "\nkind: Pod\n")
