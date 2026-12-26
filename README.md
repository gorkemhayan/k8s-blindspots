# k8s-blindspots

**One risk, 26 ways to write it. Which Kubernetes scanner stops seeing it?**

[![Seven eyes, one for each scanner. They close when the scanner misses a privileged container.](docs/eyes.svg)](https://gorkemhayan.github.io/k8s-blindspots/)

**[Try it in your browser](https://gorkemhayan.github.io/k8s-blindspots/)**: type a manifest and watch the eyes close.

Every line above belongs to a file with a privileged container, and Kubernetes accepts every one of them.
Yet the scanners do not agree:

- `privileged: yes` is `true` for kubectl. Trivy reads the word as text, and its rule stays silent.
- `automountServiceAccountToken: no` makes a Deployment *safer*. Polaris then skips the file and scores it 100.
- kubesec calls a privileged CronJob "Passed".

I tested seven scanners against ten risks. In **149 of 1,118** comparisons a scanner lost a risk that it finds in a
plain Pod. After `blindspots normalize`, it lost **none** of them.

## Check your manifests

No cluster and no scanner needed. Python 3.10 or newer.

```console
$ pip install git+https://github.com/gorkemhayan/k8s-blindspots
$ blindspots explain k8s/
k8s/backup.yaml:16: privileged in CronJob/backup
    kubesec: this kind of object is not checked
k8s/web.yaml:10: privileged in Pod/web
    trivy: the word is taken for text, but kubectl reads it as true
```

In a GitHub workflow, this fails when a scanner would miss a risk:

```yaml
- uses: gorkemhayan/k8s-blindspots@v1
  with:
    path: k8s
```

To close the gaps, scan the normalized files as well. They hold every workload as a plain Pod:

```bash
blindspots normalize k8s/*.yaml > view.yaml
trivy config --exit-code 1 view.yaml
```

The view is only for scanners, so do not deploy it. Keep scanning the original files too, because rules
about the workload itself need them.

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

This is not a ranking. Each scanner is compared with itself: *Compared* counts the files with a risk that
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
