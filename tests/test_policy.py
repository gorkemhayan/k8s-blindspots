import sys

import pytest

from blindspots import __main__ as cli
from blindspots import policy, scanners

# A policy as many people write it: it knows the Pod template, but no init containers and no CronJob.
POLICY = """
import sys, yaml
for obj in yaml.safe_load_all(open(sys.argv[1])):
    spec = obj.get("spec", {})
    spec = spec.get("template", {}).get("spec", spec)
    for c in spec.get("containers", []):
        if c["securityContext"].get("privileged"):
            print("FAIL", sys.argv[1], "privileged container", c["name"])
            sys.exit(1)
"""


@pytest.fixture
def run(tmp_path, capsys):
    script = tmp_path / "policy.py"
    script.write_text(POLICY)

    def run(*options, rules="privileged container"):
        code = cli.main(["policy", *(["--rules", rules] if rules else []), "--out", str(tmp_path / "cases"), *options,
                         "--", sys.executable, str(script), "{}"])
        return code, *capsys.readouterr()

    return run


def test_the_gaps_of_a_policy(run):
    code, out, _ = run()
    assert code == 1
    assert "reports 1 of the 10 risks: privileged." in out
    forms = {line.split()[0] for line in out.splitlines() if line.startswith("  ")}
    assert forms == {"cronjob", "init-container", "native-sidecar", "list"}


def test_the_words_of_the_output_are_enough(run, tmp_path):
    with_rules = run()[1]
    # Noise that every run prints must not hide or fake a finding.
    (tmp_path / "policy.py").write_text("import time\nprint('checked', time.time_ns(), 'rules')\n" + POLICY)
    assert run(rules=None)[1] == with_rules


def test_a_form_can_be_left_out(run):
    code, out, _ = run("--skip", "cronjob", "--skip", "init-container", "--skip", "native-sidecar", "--skip", "list")
    assert code == 0
    assert "16 of 16 manifests reported" in out


def test_only_new_gaps_fail_with_a_baseline(run, tmp_path):
    known = str(tmp_path / "known.json")
    assert run("--write-baseline", known)[0] == 0
    code, out, _ = run("--baseline", known)
    assert code == 0 and "0 new since" in out
    (tmp_path / "policy.py").write_text(POLICY.replace(
        'spec.get("template", {}).get("spec", spec)', 'spec if obj["kind"] != "DaemonSet" else {}'))
    code, out, _ = run("--baseline", known)
    assert code == 1
    assert "new gap: privileged in daemonset" in out


def test_a_rule_that_is_gone_is_a_regression():
    rows = [{"risk": risk, "rewrite": "pod", "verdict": policy.measure.CAUGHT} for risk in ("privileged", "host-pid")]
    assert policy.regressions(rows[:1], policy.baseline(rows)) == [("host-pid", "pod")]


def test_a_missing_baseline_is_an_error(run, tmp_path):
    with pytest.raises(SystemExit) as stop:
        run("--baseline", str(tmp_path / "nothing.json"))
    assert stop.value.code == 2


def test_the_name_of_the_file_is_not_a_finding(run):
    # Every file with this risk is called ...--privileged.yaml, and the policy prints that name.
    code, _, err = run(rules="[-]-privileged")
    assert code == 2
    assert "says nothing about a risk" in err


def test_a_crash_is_not_a_missed_risk(run, tmp_path):
    (tmp_path / "policy.py").write_text(POLICY.replace("for obj", "assert 'CronJob' not in open(sys.argv[1]).read(), 'no CronJob'\nfor obj"))
    _, out, _ = run()
    assert "It fails on these forms:\n  cronjob" in out
    assert "AssertionError: no CronJob" in out


def test_a_logged_traceback_is_not_a_crash(run, tmp_path):
    expected = run()[1]
    (tmp_path / "policy.py").write_text(
        "import sys\nprint('Traceback (most recent call last):\\nOSError: offline', file=sys.stderr)\nprint('done')\n" + POLICY)
    assert run(rules=None)[1] == expected


def test_the_cause_of_a_go_crash_is_its_first_line():
    crash = scanners.subprocess.CompletedProcess([], 2, "", "panic: not a list\n\ngoroutine 1 [running]:\n\tmain.go:21 +0x89\n")
    assert policy._cause(crash) == "panic: not a list"


@pytest.mark.parametrize("arguments, message", [
    (["--rules", "x", "--", "true"], "needs a {}"),
    (["--rules", "x", "--", "no-such-program", "{}"], "not on PATH"),
    (["--rules", "(", "--", "true", "{}"], "not a regular expression"),
    (["--rules", "x", "--skip", "nope", "--", "true", "{}"], "unknown form: nope"),
])
def test_wrong_use(arguments, message, capsys):
    with pytest.raises(SystemExit):
        cli.main(["policy", *arguments])
    assert message in capsys.readouterr().err
