import argparse
import functools
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections import Counter
from importlib import metadata
from pathlib import Path

from . import audit, measure, output, policy, report
from .explain import explain
from .judge import Judge
from .normalize import ManifestError, normalize
from .rewrites import REWRITES
from .scanners import SCANNERS


def version(name, binary):
    argument = "--version" if name == "checkov" else "version"
    run = subprocess.run([binary, argument], capture_output=True, text=True, check=False)
    found = re.search(r"\d+\.\d+\.\d+", run.stdout + run.stderr)
    return found.group() if found else "unknown"


def find_scanners(parser, wanted):
    found = {name: shutil.which(name) for name in wanted or SCANNERS}
    missing = [name for name, path in found.items() if not path]
    if missing and (wanted or len(missing) == len(found)):
        parser.error("not on PATH: " + ", ".join(missing))
    if missing:
        print("skipped, not on PATH: " + ", ".join(missing), file=sys.stderr)
    return {name: path for name, path in found.items() if path}


def run_normalize(parser, args):
    failed = False
    for path in args.files:
        try:
            text = sys.stdin.read() if path == "-" else Path(path).read_text()
            sys.stdout.write(normalize(text))
        except (ManifestError, OSError, UnicodeDecodeError) as error:
            print(f"{path}: {error}", file=sys.stderr)
            failed = True
    return 1 if failed else 0


def own_version():
    try:
        return metadata.version("k8s-blindspots")
    except metadata.PackageNotFoundError:
        return "0"


def show(findings, summary, args):
    """Print the findings. SARIF is one JSON document, so its summary goes to standard error."""
    if args.format == "sarif":
        print(output.sarif(findings, own_version()))
        print(summary, file=sys.stderr)
        return
    for line in getattr(output, args.format)(findings):
        print(line)
    print(summary)


def skipped(unreadable, args):
    """Name the files that could not be read. The exit code is 2 if such a file must not pass."""
    for path, error in unreadable:
        print(f"not checked: {path}: {error}", file=sys.stderr)
    # A folder often holds templates that are not YAML yet. A file that was named must be readable.
    named = {Path(path) for path in args.paths}
    return 2 if any(args.strict or path in named for path, _ in unreadable) else 0


def run_explain(parser, args):
    findings, total, unreadable = [], 0, []
    for path in audit.manifests(args.paths):
        try:
            rows = explain(*audit.contents(path))
        except (ManifestError, UnicodeDecodeError, AttributeError, TypeError) as error:
            unreadable.append((path, str(error).splitlines()[0]))
            continue
        total += len(rows)
        for row in rows:
            blind = {name: s["reason"] for name, s in row["scanners"].items()
                     if s["result"] == "hidden" and name in (args.scanner or SCANNERS)}
            notes = [f"{', '.join(n for n in blind if blind[n] == reason)}: {reason[0].lower()}{reason[1:]}"
                     for reason in dict.fromkeys(blind.values())]
            if notes:
                findings.append({"file": path, "line": row["line"], "risk": row["risk"], "object": row["object"],
                                 "namespace": row["namespace"], "notes": notes})
    who = " or ".join(args.scanner) if args.scanner else "at least one scanner"
    show(findings, f"{total} {'risk' if total == 1 else 'risks'}, {len(findings)} hidden from {who}", args)
    return max(1 if findings else 0, skipped(unreadable, args))


def run_audit(parser, args):
    ((name, binary),) = find_scanners(parser, [args.scanner]).items()
    measured, installed = audit.measured_versions().get(name), version(name, binary)
    if installed != measured:
        print(f"{name} {installed} is installed, but its rules were measured with {measured}", file=sys.stderr)
    scan = functools.partial(SCANNERS[name], binary)
    rows, files, unreadable = audit.audit(args.paths, name, scan, args.jobs)
    say = {
        audit.HIDDEN: "{scanner} does not see it, but it does after normalizing",
        audit.UNREAD: "{scanner} cannot read this file, but it finds the risk after normalizing",
        audit.SILENT: "{scanner} does not report it in any form, check its exemptions",
        audit.FAILED: "{scanner} failed: {error}",
    }
    findings = [
        {**row, "notes": [say[row["result"]].format(scanner=name, error=" ".join(row["error"].split())[-200:])]}
        for row in rows if row["result"] in say
    ]
    count = Counter(row["result"] for row in rows)
    hidden = count[audit.HIDDEN] + count[audit.UNREAD]
    show(findings, f"{files} {'file' if files == 1 else 'files'} with Pods, {len(rows)} {'risk' if len(rows) == 1 else 'risks'}, {hidden} hidden from {name}", args)
    if not hidden and not count[audit.FAILED] and count[audit.REPORTED]:
        print(f"{name} {installed} reports these risks in the form that you use. "
              "This is a check of the scanner, not of the manifests.", file=sys.stderr)
    if count[audit.NO_RULE]:
        print(f"{name} has no rule for {count[audit.NO_RULE]} of the risks", file=sys.stderr)
    return max(1 if hidden else 0, 2 if count[audit.FAILED] else 0, skipped(unreadable, args))


def run_policy(parser, args):
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not any("{}" in part for part in command):
        parser.error("the command needs a {} where the name of the file goes")
    if not shutil.which(command[0]):
        parser.error(f"not on PATH: {command[0]}")
    try:
        re.compile(args.rules or "")
    except re.error as error:
        parser.error(f"--rules is not a regular expression: {error}")
    unknown = set(args.skip) - set(REWRITES)
    if unknown:
        parser.error(f"unknown form: {', '.join(sorted(unknown))}. Forms: {', '.join(REWRITES)}")
    if args.baseline and not args.baseline.is_file():
        parser.error(f"{args.baseline} does not exist. Write it with --write-baseline {args.baseline}")
    rows = policy.test(args.out, command, args.rules, args.jobs, args.skip)
    if not rows:
        example = args.out / "written" / "pod--privileged.yaml"
        print(f"The output of the command says nothing about a risk in a plain Pod. Look at what it prints for {example}", file=sys.stderr)
        return 2
    print("\n".join(policy.text(rows)))
    lost = sum(row["verdict"] in policy.GAPS for row in rows)
    print(f"\n{len(rows) - lost} of {len(rows)} manifests reported. The files are in {args.out / 'written'}/")
    if args.write_baseline:
        args.write_baseline.write_text(policy.baseline(rows))
        print(f"Wrote {args.write_baseline}")
        return 0
    if args.baseline:
        worse = [(risk, form) for risk, form in policy.regressions(rows, args.baseline.read_text()) if form not in args.skip]
        for risk, form in worse:
            print(f"new gap: {risk} in {form}")
        print(f"{len(worse)} new since {args.baseline}")
        return 1 if worse else 0
    return 1 if lost else 0


def run_test(parser, args):
    if not args.kubectl.strip():
        parser.error("--kubectl is empty: the API server did not start")
    found = find_scanners(parser, args.scanner)
    files = measure.build(args.out / "manifests")
    problems = measure.confirm(files, Judge(shlex.split(args.kubectl)))
    if problems:
        sys.exit("The API server disagrees with the test files:\n" + "\n".join(problems))
    print(f"{len(files)} manifests confirmed by the API server", file=sys.stderr)

    versions = {name: version(name, path) for name, path in found.items()}
    rows = measure.measure(files, {n: functools.partial(SCANNERS[n], p) for n, p in found.items()}, args.jobs)
    (args.out / "results.json").write_text(json.dumps({"versions": versions, "rows": rows}, indent=1) + "\n")
    (args.out / "results.md").write_text(report.markdown(rows, versions))
    (args.out / "results.svg").write_text(report.svg(rows))
    if args.update:
        # What `audit`, `explain` and the web page know about the scanners.
        code = Path(__file__).parent
        (code / "rules.json").write_text(json.dumps(report.rules(rows), indent=1) + "\n")
        (code / "versions.json").write_text(json.dumps(versions, indent=1) + "\n")
        (code / "gaps.json").write_text(json.dumps(report.gaps(rows), indent=1) + "\n")
        page = report.page(rows, versions, files, code.parent / "examples")
        (code.parent / "docs" / "index.html").write_text(page)
        (code.parent / "docs" / "chart.svg").write_text(report.chart(code.parent / "examples"))
        (code.parent / "docs" / "chart-dark.svg").write_text(report.chart(code.parent / "examples", report.DARK))
    gaps = (measure.MISSED, measure.NOT_SCANNED)
    for name in found:
        mine = [r for r in rows if r["scanner"] == name]
        before = sum(r["verdict"] in gaps for r in mine)
        after = sum(r["normalized"] in gaps for r in mine)
        tested = before + sum(r["verdict"] == measure.CAUGHT for r in mine)
        print(f"{name:12} {versions[name]:9} {tested:4} tested  {before:3} gaps  {after:3} after normalizing")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="blindspots",
        description="Find risky Kubernetes settings that a scanner stops seeing when they are written differently.",
    )
    commands = parser.add_subparsers(required=True, metavar="command")

    normal = commands.add_parser("normalize", help="rewrite manifests into a form that scanners read well")
    normal.add_argument("files", nargs="+", metavar="FILE", help="manifest, or - for standard input")
    normal.set_defaults(run=run_normalize)

    tell = commands.add_parser("explain", help="say which scanners would miss a risk in your manifests, and why")
    tell.add_argument("paths", nargs="+", type=Path, metavar="PATH", help="manifest, folder, or - for standard input")
    tell.add_argument("--scanner", action="append", choices=SCANNERS, help="only this scanner; can be repeated")
    tell.add_argument("--strict", action="store_true", help="also fail when a file in a folder cannot be read")
    tell.add_argument("--format", choices=output.FORMATS, default="text")
    tell.set_defaults(run=run_explain)

    own = commands.add_parser("audit", help="list the risks in your manifests that a scanner does not report")
    own.add_argument("paths", nargs="+", metavar="PATH", help="manifest, folder, or - for standard input")
    own.add_argument("--scanner", required=True, choices=SCANNERS)
    own.add_argument("--strict", action="store_true", help="also fail when a file in a folder cannot be read")
    own.add_argument("--format", choices=output.FORMATS, default="text")
    own.add_argument("--jobs", type=int, default=4)
    own.set_defaults(run=run_audit)

    mine = commands.add_parser(
        "policy", help="test your own policy or any other scanner with every form of the ten risks",
        usage="blindspots policy [--rules REGEX] [--skip FORM] [--baseline FILE | --write-baseline FILE] [--out DIR] [--jobs N] -- COMMAND {}",
        description="Example: blindspots policy -- conftest test --policy policy/ {}",
    )
    mine.add_argument("--rules", metavar="REGEX", help="count only what this pattern finds in the output of the command")
    mine.add_argument("--out", type=Path, default=Path("blindspots-cases"), help="folder for the test manifests")
    mine.add_argument("--skip", action="append", default=[], metavar="FORM", help="a form that the policy leaves out on purpose")
    known = mine.add_mutually_exclusive_group()
    known.add_argument("--baseline", type=Path, metavar="FILE", help="fail only for gaps that are new since this file")
    known.add_argument("--write-baseline", type=Path, metavar="FILE", help="write what the policy reports today")
    mine.add_argument("--jobs", type=int, default=4)
    mine.add_argument("command", nargs=argparse.REMAINDER, metavar="COMMAND", help="{} stands for the manifest")
    mine.set_defaults(run=run_policy)

    test = commands.add_parser("test", help="test the scanners themselves (needs an API server)")
    test.add_argument("--kubectl", default="kubectl", help="kubectl command for a test cluster, with its flags")
    test.add_argument("--scanner", action="append", choices=SCANNERS, help="default: every scanner on PATH")
    test.add_argument("--out", type=Path, default=Path("results"))
    test.add_argument("--jobs", type=int, default=4)
    test.add_argument("--update", action="store_true", help="also update the knowledge of explain and audit, and the web page")
    test.set_defaults(run=run_test)

    args = parser.parse_args(argv)
    try:
        return args.run(parser, args)
    except BrokenPipeError:
        # The reader, such as `head`, has seen enough.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1


if __name__ == "__main__":
    sys.exit(main())
