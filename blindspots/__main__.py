import argparse
import functools
import json
import re
import shlex
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

from . import audit, measure, report
from .judge import Judge
from .normalize import ManifestError, normalize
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


def run_audit(parser, args):
    ((name, binary),) = find_scanners(parser, [args.scanner]).items()
    scan = functools.partial(SCANNERS[name], binary)
    rows, files, unreadable = audit.audit(args.paths, name, scan, args.jobs)
    for path, error in unreadable:
        print(f"skipped {path}: {error}", file=sys.stderr)
    say = {
        audit.HIDDEN: "{scanner} does not see {risk}, but it does after normalizing",
        audit.UNREAD: "{scanner} cannot read this file, but it finds {risk} after normalizing",
        audit.SILENT: "{scanner} does not report {risk} in any form, check its exemptions",
        audit.FAILED: "{scanner} failed: {error}",
    }
    for row in rows:
        if row["result"] in say:
            text = say[row["result"]].format(scanner=name, **{**row, "error": " ".join(row["error"].split())[-200:]})
            print(f"{row['file']}: {row['object']}: {text}")
    count = Counter(row["result"] for row in rows)
    hidden = count[audit.HIDDEN] + count[audit.UNREAD]
    print(f"{files} files with Pods, {len(rows)} risks, {hidden} hidden from {name}")
    if count[audit.NO_RULE]:
        print(f"{name} has no rule for {count[audit.NO_RULE]} of the risks")
    if count[audit.FAILED]:
        return 2
    return 1 if hidden else 0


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
    (args.out / "index.html").write_text(report.page(rows, versions, files))
    (args.out / "rules.json").write_text(json.dumps(report.rules(rows), indent=1) + "\n")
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

    own = commands.add_parser("audit", help="list the risks in your manifests that a scanner does not report")
    own.add_argument("paths", nargs="+", metavar="PATH", help="manifest or folder")
    own.add_argument("--scanner", required=True, choices=SCANNERS)
    own.add_argument("--jobs", type=int, default=4)
    own.set_defaults(run=run_audit)

    test = commands.add_parser("test", help="test the scanners themselves (needs an API server)")
    test.add_argument("--kubectl", default="kubectl", help="kubectl command for a test cluster, with its flags")
    test.add_argument("--scanner", action="append", choices=SCANNERS, help="default: every scanner on PATH")
    test.add_argument("--out", type=Path, default=Path("results"))
    test.add_argument("--jobs", type=int, default=4)
    test.set_defaults(run=run_test)

    args = parser.parse_args(argv)
    return args.run(parser, args)


if __name__ == "__main__":
    sys.exit(main())
