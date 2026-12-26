# k8s-blindspots

An eye test for seven Kubernetes security scanners.

[![An eye chart. The largest word is true, reported by all seven scanners. The smaller words are missed by one, two and three of them.](docs/chart.svg)](https://gorkemhayan.github.io/k8s-blindspots/)

Each label is a risky manifest that Kubernetes accepts. Smaller text means that more scanners missed the risk, and
the red names say which. [On the web page](https://gorkemhayan.github.io/k8s-blindspots/) you can open each manifest
and try your own. Three examples:

- `privileged: yes` is `true` for kubectl. Trivy reads the word as text, and its rule does not fire.
- `automountServiceAccountToken: no` makes a Deployment *safer*. Polaris then skips the file and scores it 100.
- kubesec calls a privileged CronJob "Passed".

I tested ten risky settings in up to 26 forms. In **149 of 1,118** comparisons, a scanner missed a risk that it
reports in a plain Pod.

## Check your manifests

Python 3.10 or newer, no cluster.

```console
$ pip install git+https://github.com/gorkemhayan/k8s-blindspots
$ blindspots audit --scanner trivy k8s/
k8s/web.yaml:10: privileged in Pod/web
    trivy does not see it, but it does after normalizing
12 files with Pods, 9 risks, 1 hidden from trivy
```

`audit` runs the scanner that you have installed, on each object as you wrote it and rewritten as a plain Pod. It
lists the risks that show up only in the second run, at their line in your file.

`explain` needs no scanner. It looks up the form of each risk in my measurements and also says why it is missed:

```console
$ blindspots explain --scanner trivy --scanner kubesec k8s/
k8s/backup.yaml:16: privileged in CronJob/backup
    kubesec: this kind of object is not checked
```

Both exit with 1 when a scanner misses a risk and with 2 when a scanner fails or a named file cannot be read.
`--strict` also fails for unreadable files in a folder, and `--format github` or `--format sarif` puts the findings
into a pull request or into code scanning. As a GitHub Action, `explain` marks the lines in the pull request:

```yaml
- uses: gorkemhayan/k8s-blindspots@v1
  with:
    path: k8s
    scanner: trivy
```

`normalize` prints the rewritten manifests, so that you can give them to a scanner yourself. They are only for
scanning, so do not deploy them, and keep scanning the originals too: rules about the workload itself need them.

```bash
blindspots normalize k8s/*.yaml > view.yaml
trivy config --exit-code 1 view.yaml
```

## Results

Measured on 26 December 2026.

| Scanner | Compared | Missed | Not scanned | After `normalize` |
| --- | --- | --- | --- | --- |
| Trivy 0.77.0 | 193 | 8 | 26 | 0 |
| Checkov 3.4.17 | 195 | 6 | 0 | 0 |
| Kubescape 4.0.23 | 197 | 16 | 15 | 0 |
| KubeLinter 0.8.3 | 158 | 0 | 0 | 0 |
| Polaris 10.2.9 | 177 | 0 | 32 | 0 |
| kube-score 1.20.0 | 42 | 0 | 4 | 0 |
| kubesec 2.15.0 | 156 | 26 | 16 | 0 |
| **Total** | **1,118** | **56** | **93** | **0** |

This is not a ranking, and a gap is not always a bug: some scanners leave out a kind of object on purpose. Each scanner is compared with itself: *Compared* counts the files with a risk that
it finds in a plain Pod, and kube-score has a rule for only two of the ten. *Missed* means that the rule
stayed silent, *Not scanned* that the scanner could not read the file or its kind.

<details>
<summary>All 26 forms</summary>

![Risks found by each scanner for each form](results/results.svg)

</details>

**Does this happen in real projects?** Not often in my sample. I checked the manifests of 35 well-known projects. Of 214
files with at least one of the ten risks, 4 hid one from a scanner: a Job in Calico, a
ReplicationController in a Cilium example, and two lists in Weave.
[Files and commits](results/real-projects.md).

So the gaps matter little for an average file. They matter when a scanner is the gate for manifests that
somebody else wrote or a program generated.

**Proposed fixes** (status on 26 December 2026):

| Gap | Pull request | Status |
| --- | --- | --- |
| Polaris scores a privileged Deployment inside `kind: List` 100 | [Polaris #1299](https://github.com/FairwindsOps/polaris/pull/1299) | open |
| kubesec calls a privileged Job, CronJob or ReplicaSet "Passed" | [kubesec #748](https://github.com/controlplaneio/kubesec/pull/748) | open |

## Why you can trust the numbers

- A real Kubernetes API server reads all 446 test files and returns the objects. The test runs only if
  each one carries exactly the intended risk.
- Every risky file has a hardened twin. A rule counts only if it fires on the risky file and not on the twin.
- `explain` does not run the scanners. It looks up the measured forms, so I tested it on 200 random
  mixtures that were not part of the measurement: 1132 of 1139 answers matched the real scanners.
  The other 7 are a Checkov rule that fires on every CronJob and ReplicationController, safe or not.
- I also compared `explain` with the scanners on the 214 real files. They missed a risk in 18 cases, and `explain`
  named 17 of them. The other one is in a Kustomize patch, not a complete manifest. The first run also gave 11 false
  alarms, all about one Checkov rule. I fixed that with the same files, so they no longer count as an independent test.

[docs/causes.md](docs/causes.md) shows the lines of code behind each gap, and [docs/method.md](docs/method.md) describes the test, its limits, and how to run it yourself. The idea is
[metamorphic testing](https://en.wikipedia.org/wiki/Metamorphic_testing): change the input in a way that
must not change the answer, and look for answers that change.

## Limits

- Ten Pod settings are covered. RBAC, network policies and everything else are not. A clean answer does
  not mean that a file is safe.
- The answers hold for the scanner versions in the table and their default rules. KubeLinter also ran its
  optional built-in rules.
- Render Helm charts first: `helm template . | blindspots normalize -`.

Found a form that blinds a scanner? [Open an issue](https://github.com/gorkemhayan/k8s-blindspots/issues)
with the manifest. MIT licensed.
