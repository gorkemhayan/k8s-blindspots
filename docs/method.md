# Method

## The test

1. Start from a hardened Pod that has none of the ten risks.
2. Add one risk and write the result in 26 forms: the plain Pod and 25 rewrites.
3. Write the same forms without the risk. These are the hardened twins.
4. Normalize every file as well.
5. Send all files to a Kubernetes API server with `--dry-run=server` and look at the object that comes back.
   It must carry the intended risk and no other. For 19 rewrites its containers, volumes, security context
   and host settings must also equal those of the plain Pod. The other 6 move the risk to another container
   or to the Pod level. Nothing is scanned unless every file passes.
6. Run the scanners on every file.

| Result | Meaning |
| --- | --- |
| caught | a rule for this risk fires on the risky file and not on its twin |
| missed | the file was scanned and the rule stayed silent |
| not scanned | the scanner could not read the file, or does not support its kind |
| same alert | every rule for the risk also fires on the twin, so it proves nothing; left out of the numbers |
| no rule | the scanner does not find this risk in a plain Pod either; left out of the numbers |

The rules for a risk are the ones that fire on the plain Pod with the risk and not on the hardened Pod. The
API server refuses `privileged: true` next to `allowPrivilegeEscalation: false`, so the privileged file
lacks that second field. Rules about the missing field do not count as finding the privileged container.

## Run it

Linux x86-64, Python 3.10 or newer. The API server has no nodes and every request is a dry run, so no
container starts.

```bash
git clone https://github.com/gorkemhayan/k8s-blindspots && cd k8s-blindspots
pip install -e . checkov==3.4.17
scripts/install-scanners.sh .scanners
export PATH="$PWD/.scanners:$PATH" KUBESCAPE_POLICIES="$PWD/.scanners/policies"
blindspots test --kubectl "$(scripts/api-server.sh)"
kill $(cat .cluster/api-server.pid .cluster/etcd.pid)
```

This takes about 20 minutes on two cores. `--scanner trivy` tests one scanner, and
`TRIVY=0.76.0 scripts/install-scanners.sh` installs another version. `--update` also rebuilds what `explain`
knows and the web page.

`scripts/check-explain.py --count 200 --seed 2` compares `explain` with the scanners on random mixtures of
kinds, containers, words, paths, lists and repeated keys. An earlier version of this check found a gap that
the single forms did not show: Polaris reads `yes` in a Pod, but not in a Deployment.

## The other commands

`explain` finds the risks in your files, works out the forms that they are written in, and looks up which
scanners missed those forms.

`audit --scanner NAME` runs a scanner on each object twice, as written and normalized, and lists the risks
that only show up in the normalized form. It is slower than `explain`, but it asks the scanner itself. It covers the
ten risks only, on purpose: other rules can fire on the normalized Pod just because it is a Pod now.

Manifests can come from strangers, so the tool never runs or applies them. It reads YAML with the safe loader, refuses
files whose aliases stand for more than a million values, and gives a scanner 180 seconds per object.

`policy` builds the same files as the test and runs any command on them. It has no API server, so it relies on the
confirmation of `blindspots test`, which runs for every change of this project. The rules of a policy are the words
of its output, or the matches of `--rules`, that appear for the plain Pod with the risk and not for the hardened one.
To check the first way, I ran it on six scanners whose answers are known from the test. Where both gave a verdict,
900 of 901 were the same, and the other one is a gap that the words did not show. For Polaris, the words did not
recognize the host port at all.

`normalize` unpacks lists, reads values as kubectl does, and turns Deployments, ReplicaSets,
ReplicationControllers, StatefulSets, DaemonSets, Jobs and CronJobs into their Pods. Init containers become
ordinary containers, and an annotation names the original object. Rules about init containers and about the
workload itself still need the original file.

## Extend it

A risk, a rewrite and a scanner are each one function, in [risks.py](../blindspots/risks.py),
[rewrites.py](../blindspots/rewrites.py) and [scanners.py](../blindspots/scanners.py).

The web page is [page.html](../blindspots/page.html). After a change, rebuild it from the saved results with
`scripts/build-page.py`, which needs no scanner and takes a second.

`scripts/install-scanners.sh` checks every download against [checksums.txt](../scripts/checksums.txt). If you test another
version, add its checksum there.

## Limits

- Ten settings of Pods are covered. RBAC, network policies and all other settings are not.
- The scanners run with their default rules, except that KubeLinter also runs its optional built-in ones.
- The zeros after `normalize` hold for these 26 forms and ten risks, not for every manifest.
- `explain` and `audit` compare rules per object. If a scanner reports a risk in one container and misses it
  in another container of the same Pod, `audit` does not notice.
- That `//` and `/./` lead to the same file comes from how Linux resolves paths, not from the API server.
