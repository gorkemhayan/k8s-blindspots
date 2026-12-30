import json
from pathlib import Path
from xml.etree import ElementTree

import pytest

from blindspots import __main__ as cli
from blindspots import report
from blindspots.explain import REASONS, explain
from blindspots.rewrites import REWRITES
from blindspots.risks import RISKS

ROOT = Path(__file__).parent.parent
RESULTS = json.loads((ROOT / "results" / "results.json").read_text())["rows"]
MEANING = {"caught": "seen", "same alert": "seen", "missed": "hidden", "not scanned": "hidden", "no rule": "no rule"}


def hidden_from(text, risk, suffix=".yaml"):
    (row,) = [row for row in explain(text, suffix) if row["risk"] == risk]
    return {name for name, answer in row["scanners"].items() if answer["result"] == "hidden"}


def test_explain_agrees_with_every_measurement():
    texts = {(r["rewrite"], r["risk"]) for r in RESULTS}
    said = {}
    for rewrite, risk in texts:
        text = REWRITES[rewrite]["make"](next(r for r in RISKS if r.name == risk), "demo")
        (row,) = [r for r in explain(text, ".json" if rewrite == "json" else ".yaml") if r["risk"] == risk]
        said[rewrite, risk] = row["scanners"]
    wrong = [r for r in RESULTS if said[r["rewrite"], r["risk"]][r["scanner"]]["result"] != MEANING[r["verdict"]]]
    assert wrong == []


def test_every_measured_gap_has_a_reason():
    assert {r["rewrite"] for r in RESULTS if MEANING[r["verdict"]] == "hidden"} <= set(REASONS)


@pytest.mark.parametrize(
    "name, risk, line, hidden",
    [
        # Each expectation was checked by running the scanners on the file.
        ("plain-pod", "privileged", 10, set()),
        ("yes", "privileged", 10, {"trivy"}),
        ("cronjob", "privileged", 16, {"kubesec"}),
        ("list", "privileged", 13, {"trivy", "polaris", "kubesec"}),
        ("harmless-no", "privileged", 17, {"polaris"}),
        ("init-container", "root-user", 11, {"checkov"}),
        ("init-container", "privilege-escalation", 10, {"kubescape"}),
        ("double-slash", "docker-socket", 15, {"checkov", "kubesec"}),
        ("dot-segment", "docker-socket", 15, {"checkov", "kubesec"}),
        ("hex-number", "root-user", 10, {"trivy"}),
        ("duplicate-key", "privileged", 11, {"trivy", "kubescape"}),
        ("replicaset", "privileged", 16, {"kube-score", "kubesec"}),
        ("duplicate-in-deployment", "privileged", 17, {"trivy", "kubescape", "polaris"}),
        ("replicationcontroller", "privileged", 15, {"kubescape", "kube-score", "kubesec"}),
    ],
)
def test_examples(name, risk, line, hidden):
    text = (ROOT / "examples" / f"{name}.yaml").read_text()
    assert hidden_from(text, risk) == hidden
    assert [row["line"] for row in explain(text) if row["risk"] == risk] == [line]


def test_a_risk_in_an_ordinary_container_too_is_not_blamed_on_the_init_container():
    text = (ROOT / "examples" / "init-container.yaml").read_text().replace("runAsUser: 20000", "runAsUser: 0")
    assert hidden_from(text, "root-user") == set()


def test_every_risk_points_to_a_line_that_holds_it():
    for risk in RISKS:
        text = REWRITES["pod"]["make"](risk, "demo")
        (row,) = explain(text)
        assert text.splitlines()[row["line"] - 1] not in REWRITES["pod"]["make"](None, "demo").splitlines(), risk.name


def test_command(capsys):
    assert cli.main(["explain", str(ROOT / "examples" / "plain-pod.yaml")]) == 0
    assert cli.main(["explain", str(ROOT / "examples")]) == 1
    out = capsys.readouterr().out
    assert "yes.yaml:10: privileged in Pod/web\n    trivy: the word is taken for text" in out
    assert "14 risks, 13 hidden from at least one scanner" in out


def test_one_scanner_can_be_asked_alone(capsys):
    assert cli.main(["explain", "--scanner", "polaris", str(ROOT / "examples" / "yes.yaml")]) == 0
    assert cli.main(["explain", "--scanner", "polaris", "--scanner", "trivy", str(ROOT / "examples" / "yes.yaml")]) == 1
    assert "1 risk, 1 hidden from polaris or trivy" in capsys.readouterr().out


def test_a_file_that_cannot_be_read_does_not_pass(tmp_path, capsys):
    broken = tmp_path / "chart.yaml"
    broken.write_text("kind: Pod\nspec: {{ .Values.spec }}\n")
    assert cli.main(["explain", str(broken)]) == 2
    # In a folder it is probably a template.
    assert cli.main(["explain", str(tmp_path)]) == 0
    assert cli.main(["explain", "--strict", str(tmp_path)]) == 2
    assert capsys.readouterr().err.count("not checked: ") == 3


def test_github_annotations(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a,b.yaml").write_text((ROOT / "examples" / "yes.yaml").read_text().replace("web", "50%"))
    cli.main(["explain", "--format", "github", str(tmp_path)])
    assert capsys.readouterr().out.splitlines()[0] == (
        "::warning file=a%2Cb.yaml,line=10,title=Hidden from a scanner::"
        "privileged in Pod/50%25%0Atrivy: the word is taken for text, but kubectl reads it as true"
    )


def test_sarif(monkeypatch, capsys):
    monkeypatch.chdir(ROOT)
    cli.main(["explain", "--format", "sarif", "examples"])
    (run,) = json.loads(capsys.readouterr().out)["runs"]
    assert len(run["results"]) == 13
    places = {(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
               r["locations"][0]["physicalLocation"]["region"]["startLine"]) for r in run["results"]}
    assert ("examples/yes.yaml", 10) in places
    assert {r["ruleId"] for r in run["results"]} == {rule["id"] for rule in run["tool"]["driver"]["rules"]}


def test_a_risky_init_container_is_reported_when_another_container_may_be_root():
    # Found in Calico: Checkov reports the object because of its other container.
    text = (ROOT / "examples" / "init-container.yaml").read_text()
    safe = "      runAsNonRoot: true\n      runAsUser: 20000\n"
    assert safe in text
    assert hidden_from(text.replace(safe, ""), "root-user") == set()


def test_the_chart_shows_what_explain_says():
    drawing = report.chart(ROOT / "examples")
    assert "CronJob: not reported by kubesec;" in drawing
    assert "true: reported by all;" in drawing
    ElementTree.fromstring(drawing)


def test_the_published_page_is_up_to_date():
    page = (ROOT / "docs" / "index.html").read_text()
    text = page.split("const DATA = ", 1)[1].split(";\nconst PYODIDE", 1)[0]
    assert page == (ROOT / "blindspots" / "page.html").read_text().replace("/*DATA*/null", text), "run scripts/build-page.py"
    data = json.loads(text)
    for name, text in data["python"].items():
        assert text == (ROOT / "blindspots" / name).read_text(), name
    assert (ROOT / "docs" / "chart.svg").read_text() == report.chart(ROOT / "examples")
    assert (ROOT / "docs" / "chart-dark.svg").read_text() == report.chart(ROOT / "examples", report.DARK)


def _contrast(one, two):
    def light(color):
        digits = color[1:] if len(color) == 7 else "".join(c * 2 for c in color[1:])
        parts = [int(digits[i:i + 2], 16) / 255 for i in (0, 2, 4)]
        parts = [p / 12.92 if p <= 0.04045 else ((p + 0.055) / 1.055) ** 2.4 for p in parts]
        return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]

    low, high = sorted((light(one), light(two)))
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("colors", [report.LIGHT, report.DARK])
def test_the_chart_can_be_read_in_both_modes(colors):
    paper, *inks = colors
    assert min(_contrast(paper, ink) for ink in inks) >= 4.5


def test_standard_input(monkeypatch, capsys):
    from io import BytesIO, TextIOWrapper

    from blindspots import audit

    listed = (ROOT / "examples" / "list.yaml").read_text().replace("name: web", "name: web\n    namespace: prod", 1)
    audit._stdin.cache_clear()
    monkeypatch.setattr("sys.stdin", TextIOWrapper(BytesIO(listed.encode())))
    assert cli.main(["explain", "--scanner", "trivy", "-"]) == 1
    assert capsys.readouterr().out.startswith("prod/Pod/web: privileged\n    trivy: a file with kind: List is not read")
    audit._stdin.cache_clear()
