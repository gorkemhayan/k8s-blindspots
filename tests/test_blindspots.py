import json

import pytest
import yaml

from blindspots import measure, report
from blindspots.judge import pod_specs
from blindspots.rewrites import REWRITES
from blindspots.risks import RISKS
from blindspots.scanners import Report


@pytest.fixture(scope="module")
def files(tmp_path_factory):
    return measure.build(tmp_path_factory.mktemp("manifests"))


def specs_of(path):
    """Read a manifest with PyYAML, which follows YAML 1.1 like kubectl."""
    docs = [d for d in yaml.safe_load_all(path.read_text()) if d]
    return pod_specs("\n".join(json.dumps(d) for d in docs))


def test_every_rewrite_keeps_the_risk_and_every_twin_is_clean(files):
    for (rewrite, label), path in files.items():
        specs = specs_of(path)
        found = {r.name for r in RISKS for s in specs if r.present(s)}
        if label == "hardened":
            assert not found, path.name
        else:
            assert label in found, path.name


def test_a_rewrite_really_changes_the_text(files):
    for (rewrite, label), path in files.items():
        if rewrite == "pod" or label == "hardened":
            continue
        plain = files["pod", label].read_bytes().replace(b"pod-" + label.encode(), b"X")
        assert path.read_bytes().replace(f"{rewrite}-{label}".encode(), b"X") != plain, path.name


@pytest.mark.parametrize(
    "risky, twin, plain, expected",
    [
        (Report({"R"}), Report(), {"R"}, measure.CAUGHT),
        (Report(), Report(), {"R"}, measure.MISSED),
        (Report(error="cannot parse"), Report(), {"R"}, measure.NOT_SCANNED),
        (Report(), Report(), set(), measure.NO_RULE),
        # A rule that also fires on the hardened twin says nothing about the risk.
        (Report({"R"}), Report({"R"}), {"R"}, measure.SAME_ALERT),
        # The noisy rule must not hide that the specific one stayed silent.
        (Report({"NOISE"}), Report({"NOISE"}), {"NOISE", "R"}, measure.MISSED),
        # An unrelated alert is not a catch.
        (Report({"OTHER"}), Report(), {"R"}, measure.MISSED),
    ],
)
def test_verdict(risky, twin, plain, expected):
    assert measure.verdict(risky, twin, plain) == expected


def pod_only_scanner(path):
    """A toy scanner that knows privileged, but only in a plain Pod."""
    with open(path) as file:
        pods = [doc["spec"] for doc in yaml.safe_load_all(file) if doc["kind"] == "Pod"]
    risky = any(c["securityContext"].get("privileged") for pod in pods for c in pod["containers"])
    return Report({"PRIV"} if risky else set())


def test_measure_finds_the_gaps_of_a_toy_scanner(files):
    rows = measure.measure(files, {"toy": pod_only_scanner})
    got = {r["rewrite"]: r["verdict"] for r in rows if r["risk"] == "privileged"}
    assert got["pod"] == got["second-container"] == got["yes-boolean"] == measure.CAUGHT
    assert got["deployment"] == got["init-container"] == got["list"] == measure.MISSED
    assert {r["verdict"] for r in rows if r["risk"] == "host-pid"} == {measure.NO_RULE}


class LyingJudge:
    def read(self, path):
        return [{"containers": [{"name": "app"}]}], ""


def test_confirm_reports_a_risk_that_the_api_server_does_not_see(files):
    problems = measure.confirm(files, LyingJudge())
    assert len(problems) == sum(label != "hardened" for _, label in files)


def test_report_covers_every_rewrite(files):
    rows = measure.measure(files, {"toy": pod_only_scanner})
    text, chart = report.markdown(rows, {"toy": "1.0.0"}), report.svg(rows)
    for rewrite in REWRITES:
        assert f"`{rewrite}`" in text and f">{rewrite}<" in chart
