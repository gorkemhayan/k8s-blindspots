import json
import re
from pathlib import Path

import pytest

from blindspots import __main__ as cli
from blindspots import audit, measure, report, scanners
from blindspots.judge import pod_specs
from blindspots.normalize import load
from blindspots.rewrites import REWRITES
from blindspots.risks import RISKS
from blindspots.scanners import Report

ROOT = Path(__file__).parent.parent


@pytest.fixture(scope="module")
def files(tmp_path_factory):
    return measure.build(tmp_path_factory.mktemp("manifests"))


def specs_of(path):
    return pod_specs("\n".join(json.dumps(obj) for obj in load(path.read_bytes().decode())))


class Judge:
    """Stands in for the API server; `change` can make it lie."""

    def __init__(self, change=lambda spec: spec):
        self.change = change

    def read(self, path):
        return [self.change(spec) for spec in specs_of(path)], ""


def test_every_file_keeps_its_risk_and_every_twin_is_clean(files):
    assert measure.confirm(files, Judge()) == []


def test_confirm_notices_a_risk_that_is_not_there(files):
    problems = measure.confirm(files, Judge(lambda spec: {"containers": [{"name": "app"}]}))
    assert sum("sees no risk" in p for p in problems) == sum(label != "hardened" for *_, label in files)


def test_confirm_notices_a_second_risk(files):
    problems = measure.confirm(files, Judge(lambda spec: {**spec, "hostPID": True}))
    assert any("sees host-pid, privileged" in p for p in problems)


def test_confirm_notices_a_rewrite_that_changes_the_pod(files):
    def change(spec):
        if spec.get("restartPolicy") == "Never":  # only Job and CronJob
            spec["containers"][0]["image"] = "other"
        return spec

    problems = measure.confirm(files, Judge(change))
    assert problems
    assert all("another Pod" in p and "job--" in p for p in problems)


def test_a_rewrite_really_changes_the_text(files):
    for (form, rewrite, label), path in files.items():
        if form == "written" and rewrite != "pod" and label != "hardened":
            assert path.read_bytes() != files["written", "pod", label].read_bytes(), path.name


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
        # The twin was not scanned, so nothing shows that the rule means the risk.
        (Report({"R"}), Report(error="cannot parse"), {"R"}, measure.NOT_SCANNED),
        # An unrelated alert is not a catch.
        (Report({"OTHER"}), Report(), {"R"}, measure.MISSED),
    ],
)
def test_verdict(risky, twin, plain, expected):
    assert measure.verdict(risky, twin, plain) == expected


def pod_only_scanner(path):
    """A toy scanner that knows privileged, but only in the containers of a plain Pod."""
    with open(path) as file:
        pods = [obj["spec"] for obj in load(file.read()) if obj["kind"] == "Pod"]
    risky = any(c["securityContext"].get("privileged") for pod in pods for c in pod["containers"])
    return Report({"PRIV"} if risky else set())


def test_measure_finds_the_gaps_of_a_toy_scanner_and_normalizing_closes_them(files):
    rows = measure.measure(files, {"toy": pod_only_scanner})
    mine = {r["rewrite"]: r for r in rows if r["risk"] == "privileged"}
    for rewrite in ("pod", "second-container", "yes-boolean", "list"):
        assert mine[rewrite]["verdict"] == measure.CAUGHT
    for rewrite in ("deployment", "cronjob", "init-container"):
        assert mine[rewrite]["verdict"] == measure.MISSED
    assert {r["normalized"] for r in mine.values()} == {measure.CAUGHT}
    assert {r["verdict"] for r in rows if r["risk"] == "host-pid"} == {measure.NO_RULE}


def test_reports_cover_every_rewrite(files):
    rows = measure.measure(files, {"toy": pod_only_scanner})
    versions = {"toy": "1.0.0"}
    text, chart, page = report.markdown(rows, versions), report.svg(rows), report.page(rows, versions, files, ROOT / "examples")
    for rewrite in REWRITES:
        assert f"`{rewrite}`" in text
        assert REWRITES[rewrite]["about"].split(";")[0].replace("<", "&lt;") in chart
        assert f'"{rewrite}--hardened"' in page
    assert report.rules(rows) == {"toy": {"privileged": ["PRIV"]}}


@pytest.fixture
def run_audit(tmp_path, monkeypatch, capsys):
    """Run `blindspots audit` with a toy scanner on the given files."""

    def run(scan, **texts):
        monkeypatch.setattr(audit, "known_rules", lambda: {"kubesec": {"privileged": ["PRIV"]}})
        monkeypatch.setitem(cli.SCANNERS, "kubesec", lambda binary, path: scan(path))
        monkeypatch.setattr(cli.shutil, "which", lambda name: name)
        monkeypatch.setattr(cli, "version", lambda name, binary: audit.measured_versions()[name])
        for name, text in texts.items():
            (tmp_path / f"{name}.yaml").write_text(text)
        code = cli.main(["audit", "--scanner", "kubesec", str(tmp_path)])
        return code, *capsys.readouterr()

    return run


PRIVILEGED = RISKS[0]


def risky(rewrite, name="demo", risk=PRIVILEGED):
    return REWRITES[rewrite]["make"](risk, name)


def test_audit_finds_a_hidden_risk(run_audit):
    code, out, _ = run_audit(pod_only_scanner, safe=risky("cronjob", risk=None), pod=risky("pod"), cron=risky("cronjob"))
    assert code == 1
    assert re.search(r"cron.yaml:\d+: privileged in CronJob/demo\n    kubesec does not see it, but it does after normalizing", out)
    assert "3 files with Pods, 2 risks, 1 hidden from kubesec" in out


def test_audit_is_quiet_when_every_risk_is_reported(run_audit):
    code, out, err = run_audit(pod_only_scanner, pod=risky("pod"), chart="kind: Pod\nspec: {{ .Values.spec }}\n")
    assert code == 0
    assert out == "1 files with Pods, 1 risks, 0 hidden from kubesec\n"
    assert "chart.yaml" in err


def test_a_reported_object_does_not_cover_for_another_one_in_the_same_file(run_audit):
    code, out, _ = run_audit(pod_only_scanner, both=risky("pod", "seen") + "---\n" + risky("cronjob", "missed"))
    assert code == 1
    assert "CronJob/missed" in out and "Pod/seen" not in out


def test_an_object_with_an_alias_from_outside_is_scanned_with_its_file(run_audit):
    shared = (
        "apiVersion: v1\nkind: List\nitems:\n"
        "- {apiVersion: v1, kind: ConfigMap, metadata: {name: a, labels: &shared {app: a}}}\n"
        "- {apiVersion: v1, kind: Pod, metadata: {name: b, labels: *shared},"
        " spec: {containers: [{name: c, image: d, securityContext: {privileged: true}}]}}\n"
    )
    code, out, _ = run_audit(pod_only_scanner, shared=shared)
    assert code == 0
    assert "1 risks, 0 hidden" in out


def test_audit_tells_an_unreadable_form_from_a_silent_rule(run_audit):
    def no_lists(path):
        with open(path) as file:
            return Report(error="lists are not supported") if "List" in file.read() else pod_only_scanner(path)

    code, out, _ = run_audit(no_lists, items=risky("list"))
    assert code == 1
    assert "cannot read this file, but it finds the risk after normalizing" in out


def test_audit_does_not_blame_the_form_for_an_exemption(run_audit):
    code, out, _ = run_audit(lambda path: Report(), pod=risky("pod"))
    assert code == 0
    assert "does not report it in any form" in out


def test_audit_says_when_the_scanner_itself_failed(run_audit):
    code, out, _ = run_audit(lambda path: Report(error="no network"), pod=risky("pod"))
    assert code == 2
    assert "no network" in out


def test_audit_counts_risks_without_a_rule(run_audit):
    code, _, err = run_audit(lambda path: Report(), pod=risky("pod", risk=RISKS[-1]))
    assert code == 0
    assert "kubesec has no rule for 1 of the risks" in err


def test_audit_does_not_take_an_unknown_answer_for_a_clean_one(run_audit):
    code, out, _ = run_audit(lambda path: {}["results"], pod=risky("pod"))
    assert code == 2
    assert "unexpected output" in out


def test_audit_points_to_the_line_of_each_risk(run_audit):
    both = risky("cronjob", "a") + "---\n" + risky("cronjob", "b")
    _, out, _ = run_audit(pod_only_scanner, both=both)
    lines = [int(n) for n in re.findall(r"both.yaml:(\d+): privileged", out)]
    assert [both.splitlines()[n - 1].strip() for n in lines] == ["privileged: true"] * 2
    assert lines[0] != lines[1]


def test_audit_warns_about_a_version_that_was_not_measured(run_audit, monkeypatch, tmp_path, capsys):
    run_audit(pod_only_scanner, pod=risky("pod"))
    monkeypatch.setattr(cli, "version", lambda name, binary: "1.0.0")
    cli.main(["audit", "--scanner", "kubesec", str(tmp_path)])
    assert "kubesec 1.0.0 is installed, but its rules were measured with" in capsys.readouterr().err


def test_a_scanner_that_hangs_is_an_error(monkeypatch):
    monkeypatch.setattr(scanners, "TIMEOUT", 0.1)
    assert "no answer" in scanners._json(scanners._run(["sleep", "5"]))[1]


def test_normalize_command_reports_a_broken_file(tmp_path, capsys):
    good, bad = tmp_path / "good.yaml", tmp_path / "bad.yaml"
    good.write_text(REWRITES["list"]["make"](None, "a"))
    bad.write_text("kind: [\n")
    assert cli.main(["normalize", str(bad), str(good)]) == 1
    out, err = capsys.readouterr()
    assert "kind: Pod" in out and "bad.yaml" in err


@pytest.mark.parametrize("kind, failed", [("ConfigMap", False), ("ReplicationController", True), ("List", True)])
def test_kubesec_only_counts_an_unsupported_workload_as_an_error(monkeypatch, kind, failed):
    answer = [
        {"object": f"{kind}/a.demo", "valid": True, "message": "This resource kind is not supported by kubesec", "scoring": {}},
        {"object": "Pod/b.demo", "valid": True, "message": "Passed with a score of 9 points", "scoring": {}},
    ]
    monkeypatch.setattr(scanners, "_json", lambda run: (answer, ""))
    monkeypatch.setattr(scanners, "_run", lambda args: None)
    assert bool(scanners.kubesec("kubesec", "x.yaml").error) == failed


def test_a_stored_error_does_not_name_the_folders_of_this_computer():
    error = 'loading\nError: cannot load "/home/me/work/a.yaml": bad file /tmp/x/a.yaml'
    assert measure.short(error) == 'Error: cannot load "a.yaml": bad file a.yaml'
    assert measure.short("") == ""


def test_a_rule_about_the_missing_escalation_field_is_no_proof_of_privileged(files):
    def scan(path):
        with open(path) as file:
            contexts = [c["securityContext"] for obj in load(file.read()) if obj["kind"] == "Pod"
                        for c in obj["spec"]["containers"]]
        noise = any(c.get("allowPrivilegeEscalation") is not False for c in contexts)
        return Report({"NOISE"} if noise else set())

    rows = measure.measure(files, {"toy": scan})
    assert {r["verdict"] for r in rows if r["risk"] == "privileged"} == {measure.NO_RULE}
    assert report.rules(rows)["toy"]["privilege-escalation"] == ["NOISE"]
