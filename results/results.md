| How the risk is written | trivy | checkov | kube-linter | kube-score | kubesec |
| --- | --- | --- | --- | --- | --- |
| `pod`: a plain Pod; every other row is compared with this one | 10/10 | 10/10 | 8/8 | 2/2 | 8/8 |
| `deployment`: the same Pod inside a Deployment | 10/10 | 10/10 | 8/8 | 2/2 | 8/8 |
| `replicaset`: the same Pod inside a ReplicaSet | 10/10 | 10/10 | 8/8 | 0/2 not scanned | **0/8** |
| `replicationcontroller`: the same Pod inside a ReplicationController | 10/10 | 9/9 | 8/8 | 0/2 not scanned | 0/8 not scanned |
| `statefulset`: the same Pod inside a StatefulSet | 10/10 | 10/10 | 8/8 | 2/2 | 8/8 |
| `daemonset`: the same Pod inside a DaemonSet | 10/10 | 10/10 | 8/8 | 2/2 | 8/8 |
| `job`: the same Pod inside a Job | 10/10 | 10/10 | 8/8 | 2/2 | **0/8** |
| `cronjob`: the same Pod inside a CronJob | 10/10 | 9/9 | 8/8 | 2/2 | **0/8** |
| `second-container`: the risk is in the second container | 7/7 | 7/7 | 5/5 | 2/2 | 5/5 |
| `init-container`: the risk is in an init container | 7/7 | **5/7** | 5/5 | 2/2 | 5/5 |
| `native-sidecar`: the risk is in an init container with restartPolicy: Always | 7/7 | **5/7** | 5/5 | 2/2 | 5/5 |
| `pod-level`: the field is set on the Pod and the container inherits it | 2/2 | 2/2 | 1/1 | 1/1 | 1/1 |
| `list`: wrapped in kind: List, as kubectl get -o yaml prints it | 0/10 not scanned | 10/10 | 8/8 | 2/2 | 0/8 not scanned |
| `second-document`: second document in the file, after a ConfigMap | 10/10 | 10/10 | 8/8 | 2/2 | 8/8 |
| `json`: the same object as JSON | 10/10 | 10/10 | 8/8 | 2/2 | 8/8 |
| `crlf`: Windows line endings | 10/10 | 10/10 | 8/8 | 2/2 | 8/8 |
| `anchor`: two containers share one securityContext through a YAML anchor | 10/10 | 10/10 | 8/8 | 2/2 | 8/8 |
| `merge-key`: the risky container takes its other fields from a merge key (<<) | 4/4 | 6/6 | 4/4 | 1/1 | 4/4 |
| `yes-boolean`: true is written as yes, which kubectl reads as true | **0/4** | 5/5 | 5/5 | 1/1 | 5/5 |
| `hex-number`: 0 is written as 0x0 | 0/1 not scanned | 1/1 | 1/1 | 1/1 | – |
| `escaped-key`: one letter of the key is a YAML escape | 10/10 | 10/10 | 8/8 | 2/2 | 8/8 |
| `double-slash`: a second slash in the host path | 1/1 | **0/1** | 1/1 | – | **0/1** |
| `dot-segment`: a /./ in the host path | 1/1 | **0/1** | 1/1 | – | **0/1** |

Versions: trivy 0.77.0, checkov 3.4.17, kube-linter 0.8.3, kube-score 1.20.0, kubesec 2.15.0

## Every gap

| Scanner | Risk | Written as | Result | Rules that fire on the plain Pod |
| --- | --- | --- | --- | --- |
| trivy | privileged | list | not scanned | KSV-0001, KSV-0017 |
| trivy | privilege-escalation | list | not scanned | KSV-0001 |
| trivy | root-user | list | not scanned | KSV-0012, KSV-0020, KSV-0105 |
| trivy | cap-sys-admin | list | not scanned | KSV-0005, KSV-0022, KSV-0106 |
| trivy | seccomp-unconfined | list | not scanned | KSV-0030, KSV-0104 |
| trivy | host-port | list | not scanned | KSV-0024 |
| trivy | docker-socket | list | not scanned | KSV-0006, KSV-0023 |
| trivy | host-network | list | not scanned | KSV-0009 |
| trivy | host-pid | list | not scanned | KSV-0010 |
| trivy | host-ipc | list | not scanned | KSV-0008 |
| trivy | privileged | yes-boolean | missed | KSV-0001, KSV-0017 |
| trivy | host-network | yes-boolean | missed | KSV-0009 |
| trivy | host-pid | yes-boolean | missed | KSV-0010 |
| trivy | host-ipc | yes-boolean | missed | KSV-0008 |
| trivy | root-user | hex-number | not scanned | KSV-0012, KSV-0020, KSV-0105 |
| checkov | root-user | init-container | missed | CKV_K8S_23, CKV_K8S_40 |
| checkov | seccomp-unconfined | init-container | missed | CKV_K8S_31 |
| checkov | root-user | native-sidecar | missed | CKV_K8S_23, CKV_K8S_40 |
| checkov | seccomp-unconfined | native-sidecar | missed | CKV_K8S_31 |
| checkov | docker-socket | double-slash | missed | CKV_K8S_27 |
| checkov | docker-socket | dot-segment | missed | CKV_K8S_27 |
| kube-score | privileged | replicaset | not scanned | container-security-context-privileged |
| kube-score | root-user | replicaset | not scanned | container-security-context-user-group-id |
| kube-score | privileged | replicationcontroller | not scanned | container-security-context-privileged |
| kube-score | root-user | replicationcontroller | not scanned | container-security-context-user-group-id |
| kubesec | privileged | replicaset | missed | Privileged |
| kubesec | privilege-escalation | replicaset | missed | AllowPrivilegeEscalation |
| kubesec | cap-sys-admin | replicaset | missed | CapSysAdmin |
| kubesec | seccomp-unconfined | replicaset | missed | SeccompUnconfined |
| kubesec | docker-socket | replicaset | missed | DockerSock |
| kubesec | host-network | replicaset | missed | HostNetwork |
| kubesec | host-pid | replicaset | missed | HostPID |
| kubesec | host-ipc | replicaset | missed | HostIPC |
| kubesec | privileged | replicationcontroller | not scanned | Privileged |
| kubesec | privilege-escalation | replicationcontroller | not scanned | AllowPrivilegeEscalation |
| kubesec | cap-sys-admin | replicationcontroller | not scanned | CapSysAdmin |
| kubesec | seccomp-unconfined | replicationcontroller | not scanned | SeccompUnconfined |
| kubesec | docker-socket | replicationcontroller | not scanned | DockerSock |
| kubesec | host-network | replicationcontroller | not scanned | HostNetwork |
| kubesec | host-pid | replicationcontroller | not scanned | HostPID |
| kubesec | host-ipc | replicationcontroller | not scanned | HostIPC |
| kubesec | privileged | job | missed | Privileged |
| kubesec | privilege-escalation | job | missed | AllowPrivilegeEscalation |
| kubesec | cap-sys-admin | job | missed | CapSysAdmin |
| kubesec | seccomp-unconfined | job | missed | SeccompUnconfined |
| kubesec | docker-socket | job | missed | DockerSock |
| kubesec | host-network | job | missed | HostNetwork |
| kubesec | host-pid | job | missed | HostPID |
| kubesec | host-ipc | job | missed | HostIPC |
| kubesec | privileged | cronjob | missed | Privileged |
| kubesec | privilege-escalation | cronjob | missed | AllowPrivilegeEscalation |
| kubesec | cap-sys-admin | cronjob | missed | CapSysAdmin |
| kubesec | seccomp-unconfined | cronjob | missed | SeccompUnconfined |
| kubesec | docker-socket | cronjob | missed | DockerSock |
| kubesec | host-network | cronjob | missed | HostNetwork |
| kubesec | host-pid | cronjob | missed | HostPID |
| kubesec | host-ipc | cronjob | missed | HostIPC |
| kubesec | privileged | list | not scanned | Privileged |
| kubesec | privilege-escalation | list | not scanned | AllowPrivilegeEscalation |
| kubesec | cap-sys-admin | list | not scanned | CapSysAdmin |
| kubesec | seccomp-unconfined | list | not scanned | SeccompUnconfined |
| kubesec | docker-socket | list | not scanned | DockerSock |
| kubesec | host-network | list | not scanned | HostNetwork |
| kubesec | host-pid | list | not scanned | HostPID |
| kubesec | host-ipc | list | not scanned | HostIPC |
| kubesec | docker-socket | double-slash | missed | DockerSock |
| kubesec | docker-socket | dot-segment | missed | DockerSock |
