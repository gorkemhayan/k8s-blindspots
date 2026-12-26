# Real projects

`blindspots audit` on the manifests of 35 projects, 26 December 2026.

- Taken: every YAML and JSON file with a Pod or a workload, without duplicates and without folders for tests, fixtures and archives.
- 214 files carried at least one of the ten risks, 640 risks in total.
- A finding counts only if a Kubernetes 1.35 API server accepts the object as written and returns it with the risk.

## Confirmed

| File | Object | Risk | Not reported by |
| --- | --- | --- | --- |
| [cilium/cilium: examples/kubernetes-es/es-sw-app.yaml](https://github.com/cilium/cilium/blob/7fd225f729ef079cc26a3eaf95c0da867edb0ab3/examples/kubernetes-es/es-sw-app.yaml) | ReplicationController/es | privileged | kube-score, kubescape, kubesec |
| [projectcalico/calico: manifests/canal-etcd.yaml](https://github.com/projectcalico/calico/blob/a981b25c1c641b56bc52184d2e8ac9cc9ae0b968/manifests/canal-etcd.yaml) | Job/configure-canal | host-network | kubesec |
| [weaveworks/weave: prog/weave-kube/weave-daemonset-k8s-1.11.yaml](https://github.com/weaveworks/weave/blob/8c8476381d48820891356497bfcee6337e99a401/prog/weave-kube/weave-daemonset-k8s-1.11.yaml) | DaemonSet/weave-net | host-network | kubesec, polaris, trivy |
| [weaveworks/weave: prog/weave-kube/weave-daemonset-k8s-1.11.yaml](https://github.com/weaveworks/weave/blob/8c8476381d48820891356497bfcee6337e99a401/prog/weave-kube/weave-daemonset-k8s-1.11.yaml) | DaemonSet/weave-net | privileged | kubesec, polaris, trivy |
| [weaveworks/weave: prog/weave-kube/weave-daemonset-k8s-1.9.yaml](https://github.com/weaveworks/weave/blob/8c8476381d48820891356497bfcee6337e99a401/prog/weave-kube/weave-daemonset-k8s-1.9.yaml) | DaemonSet/weave-net | host-network | kubesec, polaris, trivy |
| [weaveworks/weave: prog/weave-kube/weave-daemonset-k8s-1.9.yaml](https://github.com/weaveworks/weave/blob/8c8476381d48820891356497bfcee6337e99a401/prog/weave-kube/weave-daemonset-k8s-1.9.yaml) | DaemonSet/weave-net | privileged | kubesec, polaris, trivy |

The weave repository is archived. Checkov and KubeLinter reported every one of these risks.

## Not counted

| File | Reason |
| --- | --- |
| metallb: config/frr/speaker-patch.yaml | a Kustomize patch, not a complete object |
| rook: deploy/examples/cleanup-job.yaml | the name holds a placeholder; kubesec does not report the privileged Job |
| flannel: kube-flannel.yml, 2 copies | Polaris exempts `kube-flannel-ds` from its host network rule by default |

## Projects with at least one risky file

| Project | Commit | Files |
| --- | --- | --- |
| NVIDIA/k8s-device-plugin | `c1969123a5d3` | 5 |
| argoproj/argo-cd | `cd019193688f` | 1 |
| aws/amazon-vpc-cni-k8s | `26db384aa0cb` | 35 |
| cilium/cilium | `7fd225f729ef` | 15 |
| elastic/cloud-on-k8s | `bbf282ba1733` | 2 |
| falcosecurity/deploy-kubernetes | `38b0c725e1a5` | 1 |
| flannel-io/flannel | `0fe97c434f5e` | 2 |
| grafana/k8s-monitoring-helm | `1f28a3825077` | 41 |
| istio/istio | `126dc3f6c101` | 4 |
| kubernetes-csi/csi-driver-nfs | `c2f4689373a3` | 49 |
| kubernetes-sigs/aws-ebs-csi-driver | `c5deeb90ac1b` | 1 |
| kubernetes/ingress-nginx | `dbb11b92ddb7` | 2 |
| kubernetes/kubernetes | `83ac48fc3a61` | 8 |
| kubernetes/node-problem-detector | `e63a17cc2182` | 2 |
| kubevirt/kubevirt | `04ff8da99329` | 4 |
| longhorn/longhorn | `19e6893d71f0` | 7 |
| metallb/metallb | `ef9ab5d843da` | 8 |
| projectcalico/calico | `a981b25c1c64` | 22 |
| prometheus-operator/kube-prometheus | `54a465834112` | 1 |
| rook/rook | `0625b6429ccc` | 2 |
| weaveworks/weave | `8c8476381d48` | 2 |
