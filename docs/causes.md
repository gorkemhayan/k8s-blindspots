# Why the scanners go blind

Each gap comes from a few lines of code. The links point to the versions that were measured.

## Trivy 0.77.0

- **`yes`, `on`, `no`**: Trivy parses manifests with [`gopkg.in/yaml.v3`](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/iac/scanners/kubernetes/parser/manifest.go#L59), which
  follows YAML 1.2 here and tags these words as strings. The value stays [the text "yes"](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/iac/scanners/kubernetes/parser/manifest_node.go#L84), and a
  rule that compares it with `true` does not fire. kubectl follows YAML 1.1, where they are booleans.
- **`0x0`**: integers go through [`strconv.Atoi`](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/iac/scanners/kubernetes/parser/manifest_node.go#L87), which accepts only decimal digits. The error ends the
  scan of the file.
- **`kind: List`**: file detection asks for [`apiVersion`, `kind` and `metadata`](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/iac/detection/detect.go#L226) at the top. A list often has no
  `metadata`. A list that has it is not unpacked either.
- **Repeated keys**: `yaml.v3` refuses them, and the file counts as "not Kubernetes".

## Polaris 10.2.9

- **`yes`, `no` and repeated keys in a workload**: a [Pod](https://github.com/FairwindsOps/polaris/blob/v10.2.9/pkg/kube/resources.go#L448) goes through the decoder of Kubernetes. Every other
  workload goes through [`gopkg.in/yaml.v3`](https://github.com/FairwindsOps/polaris/blob/v10.2.9/pkg/kube/resource.go#L132), which reads the words as strings and refuses repeated keys. The object is
  skipped with a log message, and the score of an empty audit is 100.
- **`.json`**: a folder or file is read only if its name ends in [`.yml` or `.yaml`](https://github.com/FairwindsOps/polaris/blob/v10.2.9/pkg/kube/resources.go#L204).
- **`kind: List`**: the items of the list are not visited. An [open pull request](https://github.com/FairwindsOps/polaris/pull/1299) adds them.

## kubesec 2.15.0

- **ReplicaSet, ReplicationController, Job, CronJob**: most rules name [four kinds](https://github.com/controlplaneio/kubesec/blob/v2.15.0/pkg/ruler/ruleset.go#L40), and these are not among them.
  The few rules that do run give 0 points, which reads as "Passed".
  An [open pull request](https://github.com/controlplaneio/kubesec/pull/748) adds all but ReplicationController.
- **`/var/run//docker.sock`**: the rule searches for [the exact text](https://github.com/controlplaneio/kubesec/blob/v2.15.0/pkg/rules/dockerSock.go#L21).

## Checkov 3.4.17

- **Init containers**: the rules for [root users](https://github.com/bridgecrewio/checkov/blob/3.4.17/checkov/kubernetes/checks/resource/k8s/RootContainers.py#L30) and [seccomp](https://github.com/bridgecrewio/checkov/blob/3.4.17/checkov/kubernetes/checks/resource/k8s/Seccomp.py#L35) read `containers` only. The seccomp gap has an
  [open pull request](https://github.com/bridgecrewio/checkov/pull/8033).
- **`/var/run//docker.sock`**: the path is compared with [`==`](https://github.com/bridgecrewio/checkov/blob/3.4.17/checkov/kubernetes/checks/resource/k8s/DockerSocketVolume.py#L53).

## Kubescape 4.0.23

- **ReplicationController**: the rules name [the kinds that they match](https://github.com/kubescape/regolibrary/blob/v2.0.39/rules/rule-privileged-container/rule.metadata.json#L9), and this one is missing.
  An [open pull request](https://github.com/kubescape/regolibrary/pull/1034) adds it.
- **Init containers**: some rules, such as the one for [host ports](https://github.com/kubescape/regolibrary/blob/v2.0.39/rules/container-hostPort/raw.rego#L11), read `containers` only.
  There is an [open issue](https://github.com/kubescape/regolibrary/issues/849) for two of them.
- **Repeated keys**: the file is refused with an error. This is the safe answer.

## kube-score 1.20.0

- **ReplicaSet, ReplicationController**: the parser knows [a fixed set of kinds](https://github.com/zegl/kube-score/blob/v1.20.0/parser/parse.go#L268) and leaves out the rest without a message.

## KubeLinter 0.8.3

No gap in any of the 26 forms.
