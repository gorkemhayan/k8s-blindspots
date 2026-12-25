# k8s-blindspots

**The same risky Kubernetes setting, written differently. Does your scanner still see it?**

A scanner that finds `privileged: true` in a Pod should also find it in a CronJob,
in an init container, or when it is written as `privileged: yes`. This tool checks
that, and a real Kubernetes API server decides what each file means.

![Risks caught by each scanner for each way of writing them](results/results.svg)

Every number compares a scanner with itself: how many of the risks that it finds in a
plain Pod does it still find? It is not a ranking. kube-score, for example, has a rule
for only two of the ten risks.

## What it found

Measured on 26 December 2026 with 10 risks, 22 ways of writing them, 5 scanners and 200 manifests.

- **Trivy 0.77.0** reads `yes` as text. `privileged: yes` starts a privileged container,
  but the check for privileged containers stays silent. A file with `kind: List` is reported as
  "Not scanned", and the exit code is 0 even with `--exit-code 1`, so a CI job passes.
- **Checkov 3.4.17** does not look at init containers for root users and seccomp profiles,
  and `/var/run//docker.sock` passes its Docker socket check.
- **kubesec 2.15.0** gives a privileged Job, CronJob or ReplicaSet 0 points and "Passed".
  The same Pod in a Deployment gets -18 points and "Failed".
- **kube-score 1.20.0** prints nothing for a ReplicaSet or a ReplicationController and exits with 0.
- **KubeLinter 0.8.3** found every risk that it has a rule for, in every form.

All gaps, with the rule names: [results/results.md](results/results.md).

## How it works

1. Start from a hardened Pod that has none of the risks.
2. Add one risk, then write the result in 23 forms: the plain Pod and 22 rewrites.
3. Write the same 23 forms without the risk. These are the hardened twins.
4. Send every file to a Kubernetes API server with `--dry-run=server`. The run stops unless the
   server sees the risk in each risky file and no risk in each twin.
5. Run the scanners. A risk counts as caught only if a rule fires on the risky file and not on
   its twin.

The twin matters. Without it, a rule that complains about every CronJob looks like a rule that
found the problem.

| Result | Meaning |
| --- | --- |
| caught | a rule for this risk fires, and only on the risky file |
| missed | the file was scanned and the rule stayed silent |
| not scanned | the scanner could not read the file, or does not support its kind |
| same alert | the rules also fire on the twin, so they prove nothing; left out of the numbers |
| no rule | the scanner does not find this risk in a plain Pod either; left out of the numbers |

## Run it

Linux x86-64, Python 3.10 or newer. Nothing is deployed: the API server has no nodes, and every
request is a dry run.

```bash
pip install -e . checkov==3.4.17
scripts/install-scanners.sh .scanners
export PATH="$PWD/.scanners:$PATH"
blindspots --kubectl "$(scripts/api-server.sh)"
```

The full run takes about six minutes on two cores. `--scanner trivy` tests one scanner, and
`TRIVY=0.76.0 scripts/install-scanners.sh` installs another version. The local API server keeps
running until you stop it:

```bash
kill $(cat .cluster/api-server.pid .cluster/etcd.pid)
```

## Add your own

- A risk is one function that adds it and one that recognises it: [risks.py](blindspots/risks.py)
- A rewrite is one function that returns the text of a manifest: [rewrites.py](blindspots/rewrites.py)
- A scanner is one function that returns the rules that fired: [scanners.py](blindspots/scanners.py)

## Limits

- The scanners run with their default rules. KubeLinter also gets its optional built-in checks.
- The API server proves that a manifest is valid and carries the risk. It does not run containers.
- For the two path rewrites, the claim that `//` and `/./` lead to the same file comes from how
  Linux resolves paths, not from the API server.
- Only settings of Pods are covered. RBAC and network policies are not.

The idea is [metamorphic testing](https://en.wikipedia.org/wiki/Metamorphic_testing): change the
input in a way that must not change the answer, and look for answers that change.
