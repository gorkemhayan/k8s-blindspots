import argparse
import functools
import json
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from . import measure, report
from .judge import Judge
from .scanners import SCANNERS

VERSION_ARGS = {"checkov": ["--version"]}


def version(name, binary):
    run = subprocess.run([binary, *VERSION_ARGS.get(name, ["version"])], capture_output=True, text=True, check=False)
    found = re.search(r"\d+\.\d+\.\d+", run.stdout + run.stderr)
    return found.group() if found else "unknown"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="blindspots", description="Find risky Kubernetes settings that a scanner stops seeing when they are written differently.")
    parser.add_argument("--kubectl", default="kubectl", help="kubectl command for a test cluster, with its flags")
    parser.add_argument("--scanner", action="append", choices=SCANNERS, help="scanner to test (default: every one on PATH)")
    parser.add_argument("--out", type=Path, default=Path("results"))
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args(argv)

    wanted = args.scanner or list(SCANNERS)
    found = {name: shutil.which(name) for name in wanted}
    missing = [name for name in wanted if not found[name]]
    if missing and args.scanner or len(missing) == len(wanted):
        parser.error("not on PATH: " + ", ".join(missing))
    if missing:
        print("skipped, not on PATH: " + ", ".join(missing), file=sys.stderr)
    found = {name: path for name, path in found.items() if path}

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
    for name in found:
        mine = [r["verdict"] for r in rows if r["scanner"] == name]
        print(f"{name:12} {versions[name]:9} " + "  ".join(f"{v}: {mine.count(v)}" for v in dict.fromkeys(mine)))


if __name__ == "__main__":
    main()
