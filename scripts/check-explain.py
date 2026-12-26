#!/usr/bin/env python3
"""Compare `blindspots explain` with the real scanners on random mixtures of forms.

The mixtures were not part of the measurement that `explain` is built on.
"""

import argparse
import functools
import random
import re
import shutil
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from blindspots.audit import known_rules
from blindspots.explain import explain
from blindspots.normalize import API_VERSIONS
from blindspots.rewrites import _split, dump, pod, risky_spec, workload
from blindspots.risks import RISKS, SOCKET
from blindspots.scanners import SCANNERS


def mixture(rng):
    risk, kind = rng.choice(RISKS), rng.choice(list(API_VERSIONS))
    place = rng.choice(["main", "init", "sidecar"]) if risk.in_container else "main"
    if place == "main":
        spec = risky_spec(risk)
    else:
        spec, container = _split(risk)
        if place == "sidecar":
            container["restartPolicy"] = "Always"
        spec["initContainers"] = [container]
    text = dump(pod("demo", spec) if kind == "Pod" else workload(kind, "demo", spec))
    word, path = rng.choice(["true", "true", "yes", "on", "Yes", "True"]), rng.choice([SOCKET, "/var/run//docker.sock"])
    text = text.replace(": true\n", f": {word}\n").replace(f"path: {SOCKET}", f"path: {path}")
    if rng.random() < 0.15:
        text = re.sub(r"^( +)(image: .*)$", r"\1\2\n\1\2", text, count=1, flags=re.MULTILINE)
    if rng.random() < 0.15:
        text = text.replace("runAsGroup: 20000", "runAsGroup: 0x4e20", 1)
    if rng.random() < 0.25:
        first, *rest = text.splitlines()
        text = "apiVersion: v1\nkind: List\nitems:\n- " + "\n  ".join([first, *rest]) + "\n"
    return risk.name, text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=3)
    args = parser.parse_args()
    rng, rules = random.Random(args.seed), known_rules()
    right, wrong = Counter(), []
    with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(args.jobs) as pool:
        work = []
        for number in range(args.count):
            risk, text = mixture(rng)
            path = Path(folder) / f"{number}.yaml"
            path.write_text(text)
            (row,) = [row for row in explain(text) if row["risk"] == risk]
            for name, scanner in SCANNERS.items():
                if shutil.which(name) and risk in rules[name]:
                    scan = functools.partial(scanner, shutil.which(name), str(path))
                    work.append((name, risk, text, row["scanners"][name]["result"], pool.submit(scan)))
        for name, risk, text, guess, job in work:
            real = "seen" if set(rules[name][risk]) & job.result().rules else "hidden"
            right[name, guess == real] += 1
            if guess != real:
                wrong.append((name, risk, guess, text))
    for name, risk, guess, text in wrong:
        print(f"--- {name}, {risk}: explain says {guess}, which is wrong\n{text}")
    for name in dict.fromkeys(name for name, _ in right):
        print(f"{name:12} {right[name, True]} of {right[name, True] + right[name, False]} right")


if __name__ == "__main__":
    main()
