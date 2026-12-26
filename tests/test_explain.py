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
    assert "9 risks, 8 hidden from at least one scanner" in out


def test_the_animation_shows_what_explain_says():
    drawing = report.animation(ROOT / "examples")
    assert "kind: CronJob: kubesec;" in drawing
    assert "privileged: true: none;" in drawing
    ElementTree.fromstring(drawing)


def test_the_published_page_is_up_to_date():
    page = (ROOT / "docs" / "index.html").read_text()
    data = json.loads(page.split("const DATA = ", 1)[1].split(";\nconst PYODIDE", 1)[0])
    for name, text in data["python"].items():
        assert text == (ROOT / "blindspots" / name).read_text(), name
    assert (ROOT / "docs" / "eyes.svg").read_text() == report.animation(ROOT / "examples")
