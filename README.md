# k8s-blindspots

**The same risky Kubernetes setting, written differently. Does your scanner still see it?**

I wrote ten risky settings in 24 ways that mean the same to Kubernetes, had a real API server confirm
that, and gave the files to seven security scanners. In 111 of 1,031 comparisons the scanner no longer
reported a risk that it finds in a plain Pod.

For example, kubesec on a privileged CronJob, and on the same file after `blindspots normalize`:

```console
$ kubesec scan backup.yaml | jq -r '.[].message'
Passed with a score of 0 points
$ blindspots normalize backup.yaml > view.yaml
$ kubesec scan view.yaml | jq -r '.[].message'
Failed with a score of -18 points
```

![Risks caught by each scanner for each way of writing them](results/results.svg)

## Results

Measured on 26 December 2026.

| Scanner | Compared | Missed | Not scanned | Both, after `normalize` |
| --- | --- | --- | --- | --- |
| Trivy 0.77.0 | 179 | 4 | 16 | 0 |
| Checkov 3.4.17 | 180 | 6 | 0 | 0 |
| Kubescape 4.0.23 | 182 | 16 | 5 | 0 |
| KubeLinter 0.8.3 | 145 | 0 | 0 | 0 |
| Polaris 10.2.9 | 163 | 0 | 18 | 0 |
| kube-score 1.20.0 | 39 | 0 | 4 | 0 |
| kubesec 2.15.0 | 143 | 26 | 16 | 0 |
| **Total** | **1,031** | **52** | **59** | **0** |

*Compared* counts the files with a risk that this scanner finds in a plain Pod, so the table is not a
ranking: kube-score has a rule for only two of the ten risks. *Missed* means that the rule stayed
silent. *Not scanned* means that the scanner could not read the file or its kind.

- **Trivy** reads `yes` as text, so its rule for `privileged: yes` stays silent. It does not scan
  `kind: List`, and still exits with 0 when `--exit-code 1` is set.
- **Polaris** scores a privileged Pod with 80. The same Pod in a `kind: List`, or in a file that ends in
  `.json`, scores 100.
- **kubesec** calls a privileged Job, CronJob or ReplicaSet "Passed".
- **Checkov** and **Kubescape** skip init containers in some of their rules.
- **Kubescape** stops with an error when a key appears twice. That is a safe answer. It is still
  counted as not scanned, because the risk is not reported.

Every file next to its result: open [results/index.html](results/index.html) in a browser. All gaps as a
table: [results/results.md](results/results.md).

### Does this happen in real projects?

I collected the manifests of 35 well-known projects, without their test folders. 214 files
carried at least one of the ten risks, 640 risks in total. For 4 of these files, one or more scanners
did not report a risk because of the way it is written: a Job in Calico, a ReplicationController in a
Cilium example, and two `kind: List` files in Weave. The API server confirmed each of them.
Files, commits and method: [results/real-projects.md](results/real-projects.md).

So these gaps matter little for an average file. They matter when a scanner is the gate for manifests
that somebody else wrote or a program generated.

## Use it on your manifests

Python 3.10 or newer, no cluster needed.

```bash
pip install git+https://github.com/gorkemhayan/k8s-blindspots
```

`audit` checks whether your scanner reports the ten risks in your files:

```console
$ blindspots audit --scanner kubesec k8s/
k8s/backup.yaml: CronJob/backup: kubesec does not see privileged, but it does after normalizing
12 files with Pods, 3 risks, 1 hidden from kubesec
```

It exits with 1 when a risk is hidden and with 2 when the scanner fails.

`normalize` writes a view that scanners read well:

```bash
blindspots normalize k8s/*.yaml > view.yaml
trivy config --exit-code 1 view.yaml
```

It unpacks lists, reads values as kubectl does, and turns Deployments, ReplicaSets,
ReplicationControllers, StatefulSets, DaemonSets, Jobs and CronJobs into their Pods. Init containers
become ordinary containers. An annotation names the original object.

- Do not deploy the view.
- Scan the original files as well. Rules about the workload itself, such as replica counts, and rules
  about init containers need them. Line numbers in the view differ.

## How the test works

1. Start from a hardened Pod that has none of the risks.
2. Add one risk and write the result in 24 forms: the plain Pod and 23 rewrites.
3. Write the same forms without the risk. These are the hardened twins.
4. Send every file to a Kubernetes API server with `--dry-run=server` and look at the object that comes
   back. It must carry this one risk and no other. For 17 rewrites its containers, volumes, security
   context and host settings must also equal those of the plain Pod. The other 6 move the risk to
   another container or to the Pod level. Nothing is scanned unless every file passes.
5. Run the scanners. A risk counts as caught only if a rule fires on the risky file and not on its
   twin. Without the twin, a rule that complains about every CronJob looks like a rule that found the
   risk.

This is [metamorphic testing](https://en.wikipedia.org/wiki/Metamorphic_testing): change the input in a
way that must not change the answer, and look for answers that change.

## Run the test yourself

Linux x86-64. The API server has no nodes and every request is a dry run, so no container starts.

```bash
git clone https://github.com/gorkemhayan/k8s-blindspots && cd k8s-blindspots
pip install -e . checkov==3.4.17
scripts/install-scanners.sh .scanners
export PATH="$PWD/.scanners:$PATH" KUBESCAPE_POLICIES="$PWD/.scanners/policies"
blindspots test --kubectl "$(scripts/api-server.sh)"
kill $(cat .cluster/api-server.pid .cluster/etcd.pid)
```

This takes about 15 minutes on two cores. `--scanner trivy` tests one scanner, and
`TRIVY=0.76.0 scripts/install-scanners.sh` installs another version. A new risk, rewrite or scanner is
one function in [risks.py](blindspots/risks.py), [rewrites.py](blindspots/rewrites.py) or
[scanners.py](blindspots/scanners.py).

## Limits

- The scanners run with their default rules, except that KubeLinter also runs its optional built-in ones.
- The zeros in the last column hold for these 24 forms and ten risks, not for every manifest.
- Only settings of Pods are covered. RBAC and network policies are not.
- `audit` compares rules per object. If a scanner reports a risk in one container and misses the same
  risk in another container of the same Pod, `audit` does not notice.
- That `//` and `/./` lead to the same file comes from how Linux resolves paths, not from the API server.
- Render Helm charts first: `helm template . | blindspots normalize -`.
