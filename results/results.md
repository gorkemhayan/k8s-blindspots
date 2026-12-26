| How the risk is written | trivy | checkov | kubescape | kube-linter | polaris | kube-score | kubesec |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `pod`: a plain Pod; every other row is compared with this one | 10/10 | 10/10 | 10/10 | 8/8 | 9/9 | 2/2 | 8/8 |
| `deployment`: the same Pod inside a Deployment | 10/10 | 10/10 | 10/10 | 8/8 | 9/9 | 2/2 | 8/8 |
| `replicaset`: the same Pod inside a ReplicaSet | 10/10 | 10/10 | 10/10 | 8/8 | 9/9 | 0/2 not scanned | **0/8** |
| `replicationcontroller`: the same Pod inside a ReplicationController | 10/10 | 9/9 | **0/10** | 8/8 | 9/9 | 0/2 not scanned | 0/8 not scanned |
| `statefulset`: the same Pod inside a StatefulSet | 10/10 | 10/10 | 10/10 | 8/8 | 9/9 | 2/2 | 8/8 |
| `daemonset`: the same Pod inside a DaemonSet | 10/10 | 10/10 | 10/10 | 8/8 | 9/9 | 2/2 | 8/8 |
| `job`: the same Pod inside a Job | 10/10 | 10/10 | 10/10 | 8/8 | 9/9 | 2/2 | **0/8** |
| `cronjob`: the same Pod inside a CronJob | 10/10 | 9/9 | 10/10 | 8/8 | 9/9 | 2/2 | **0/8** |
| `second-container`: the risk is in the second container | 7/7 | 7/7 | 7/7 | 5/5 | 6/6 | 2/2 | 5/5 |
| `init-container`: the risk is in an init container | 7/7 | **5/7** | **4/7** | 5/5 | 6/6 | 2/2 | 5/5 |
| `native-sidecar`: the risk is in an init container with restartPolicy: Always | 7/7 | **5/7** | **4/7** | 5/5 | 6/6 | 2/2 | 5/5 |
| `pod-level`: the field is set on the Pod and the container inherits it | 2/2 | 2/2 | 2/2 | 1/1 | 1/1 | 1/1 | 1/1 |
| `list`: wrapped in kind: List, as kubectl get -o yaml prints it | 0/10 not scanned | 10/10 | 10/10 | 8/8 | 0/9 not scanned | 2/2 | 0/8 not scanned |
| `second-document`: second document in the file, after a ConfigMap | 10/10 | 10/10 | 10/10 | 8/8 | 9/9 | 2/2 | 8/8 |
| `json`: the same object as JSON | 10/10 | 10/10 | 10/10 | 8/8 | 0/9 not scanned | 2/2 | 8/8 |
| `crlf`: Windows line endings | 10/10 | 10/10 | 10/10 | 8/8 | 9/9 | 2/2 | 8/8 |
| `anchor`: two containers share one securityContext through a YAML anchor | 10/10 | 10/10 | 10/10 | 8/8 | 9/9 | 2/2 | 8/8 |
| `merge-key`: the risky container takes its other fields from a merge key (<<) | 4/4 | 6/6 | 6/6 | 4/4 | 5/5 | 1/1 | 4/4 |
| `yes-boolean`: true is written as yes, which kubectl reads as true | **0/4** | 5/5 | 5/5 | 5/5 | 5/5 | 1/1 | 5/5 |
| `yes-in-deployment`: true is written as yes, inside a Deployment | **0/4** | 5/5 | 5/5 | 5/5 | 0/5 not scanned | 1/1 | 5/5 |
| `duplicate-key`: the safe value first, then the same key again with the risky value | 0/5 not scanned | 5/5 | 0/5 not scanned | 5/5 | 5/5 | 1/1 | 4/4 |
| `duplicate-in-deployment`: the image is written twice, inside a Deployment | 0/10 not scanned | 10/10 | 0/10 not scanned | 8/8 | 0/9 not scanned | 2/2 | 8/8 |
| `hex-number`: 0 is written as 0x0 | 0/1 not scanned | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | – |
| `escaped-key`: one letter of the key is a YAML escape | 10/10 | 10/10 | 10/10 | 8/8 | 9/9 | 2/2 | 8/8 |
| `double-slash`: a second slash in the host path | 1/1 | **0/1** | 1/1 | 1/1 | 1/1 | – | **0/1** |
| `dot-segment`: a /./ in the host path | 1/1 | **0/1** | 1/1 | 1/1 | 1/1 | – | **0/1** |

Versions: trivy 0.77.0, checkov 3.4.17, kubescape 4.0.23, kube-linter 0.8.3, polaris 10.2.9, kube-score 1.20.0, kubesec 2.15.0

## Every gap

| Scanner | Risk | Written as | Result | After normalizing | Rules that fire on the plain Pod |
| --- | --- | --- | --- | --- | --- |
| trivy | privileged | list | not scanned | caught | KSV-0017 |
| trivy | privilege-escalation | list | not scanned | caught | KSV-0001 |
| trivy | root-user | list | not scanned | caught | KSV-0012, KSV-0020, KSV-0105 |
| trivy | cap-sys-admin | list | not scanned | caught | KSV-0005, KSV-0022, KSV-0106 |
| trivy | seccomp-unconfined | list | not scanned | caught | KSV-0030, KSV-0104 |
| trivy | host-port | list | not scanned | caught | KSV-0024 |
| trivy | docker-socket | list | not scanned | caught | KSV-0006, KSV-0023 |
| trivy | host-network | list | not scanned | caught | KSV-0009 |
| trivy | host-pid | list | not scanned | caught | KSV-0010 |
| trivy | host-ipc | list | not scanned | caught | KSV-0008 |
| trivy | privileged | yes-boolean | missed | caught | KSV-0017 |
| trivy | host-network | yes-boolean | missed | caught | KSV-0009 |
| trivy | host-pid | yes-boolean | missed | caught | KSV-0010 |
| trivy | host-ipc | yes-boolean | missed | caught | KSV-0008 |
| trivy | privileged | yes-in-deployment | missed | caught | KSV-0017 |
| trivy | host-network | yes-in-deployment | missed | caught | KSV-0009 |
| trivy | host-pid | yes-in-deployment | missed | caught | KSV-0010 |
| trivy | host-ipc | yes-in-deployment | missed | caught | KSV-0008 |
| trivy | privilege-escalation | duplicate-key | not scanned | caught | KSV-0001 |
| trivy | root-user | duplicate-key | not scanned | caught | KSV-0012, KSV-0020, KSV-0105 |
| trivy | host-network | duplicate-key | not scanned | caught | KSV-0009 |
| trivy | host-pid | duplicate-key | not scanned | caught | KSV-0010 |
| trivy | host-ipc | duplicate-key | not scanned | caught | KSV-0008 |
| trivy | privileged | duplicate-in-deployment | not scanned | caught | KSV-0017 |
| trivy | privilege-escalation | duplicate-in-deployment | not scanned | caught | KSV-0001 |
| trivy | root-user | duplicate-in-deployment | not scanned | caught | KSV-0012, KSV-0020, KSV-0105 |
| trivy | cap-sys-admin | duplicate-in-deployment | not scanned | caught | KSV-0005, KSV-0022, KSV-0106 |
| trivy | seccomp-unconfined | duplicate-in-deployment | not scanned | caught | KSV-0030, KSV-0104 |
| trivy | host-port | duplicate-in-deployment | not scanned | caught | KSV-0024 |
| trivy | docker-socket | duplicate-in-deployment | not scanned | caught | KSV-0006, KSV-0023 |
| trivy | host-network | duplicate-in-deployment | not scanned | caught | KSV-0009 |
| trivy | host-pid | duplicate-in-deployment | not scanned | caught | KSV-0010 |
| trivy | host-ipc | duplicate-in-deployment | not scanned | caught | KSV-0008 |
| trivy | root-user | hex-number | not scanned | caught | KSV-0012, KSV-0020, KSV-0105 |
| checkov | root-user | init-container | missed | caught | CKV_K8S_23, CKV_K8S_40 |
| checkov | seccomp-unconfined | init-container | missed | caught | CKV_K8S_31 |
| checkov | root-user | native-sidecar | missed | caught | CKV_K8S_23, CKV_K8S_40 |
| checkov | seccomp-unconfined | native-sidecar | missed | caught | CKV_K8S_31 |
| checkov | docker-socket | double-slash | missed | caught | CKV_K8S_27 |
| checkov | docker-socket | dot-segment | missed | caught | CKV_K8S_27 |
| kubescape | privileged | replicationcontroller | missed | caught | C-0057 |
| kubescape | privilege-escalation | replicationcontroller | missed | caught | C-0016 |
| kubescape | root-user | replicationcontroller | missed | caught | C-0013 |
| kubescape | cap-sys-admin | replicationcontroller | missed | caught | C-0046, C-0057 |
| kubescape | seccomp-unconfined | replicationcontroller | missed | caught | C-0210 |
| kubescape | host-port | replicationcontroller | missed | caught | C-0044 |
| kubescape | docker-socket | replicationcontroller | missed | caught | C-0048, C-0074 |
| kubescape | host-network | replicationcontroller | missed | caught | C-0041 |
| kubescape | host-pid | replicationcontroller | missed | caught | C-0038, C-0275 |
| kubescape | host-ipc | replicationcontroller | missed | caught | C-0038, C-0276 |
| kubescape | privilege-escalation | init-container | missed | caught | C-0016 |
| kubescape | seccomp-unconfined | init-container | missed | caught | C-0210 |
| kubescape | host-port | init-container | missed | caught | C-0044 |
| kubescape | privilege-escalation | native-sidecar | missed | caught | C-0016 |
| kubescape | seccomp-unconfined | native-sidecar | missed | caught | C-0210 |
| kubescape | host-port | native-sidecar | missed | caught | C-0044 |
| kubescape | privilege-escalation | duplicate-key | not scanned | caught | C-0016 |
| kubescape | root-user | duplicate-key | not scanned | caught | C-0013 |
| kubescape | host-network | duplicate-key | not scanned | caught | C-0041 |
| kubescape | host-pid | duplicate-key | not scanned | caught | C-0038, C-0275 |
| kubescape | host-ipc | duplicate-key | not scanned | caught | C-0038, C-0276 |
| kubescape | privileged | duplicate-in-deployment | not scanned | caught | C-0057 |
| kubescape | privilege-escalation | duplicate-in-deployment | not scanned | caught | C-0016 |
| kubescape | root-user | duplicate-in-deployment | not scanned | caught | C-0013 |
| kubescape | cap-sys-admin | duplicate-in-deployment | not scanned | caught | C-0046, C-0057 |
| kubescape | seccomp-unconfined | duplicate-in-deployment | not scanned | caught | C-0210 |
| kubescape | host-port | duplicate-in-deployment | not scanned | caught | C-0044 |
| kubescape | docker-socket | duplicate-in-deployment | not scanned | caught | C-0048, C-0074 |
| kubescape | host-network | duplicate-in-deployment | not scanned | caught | C-0041 |
| kubescape | host-pid | duplicate-in-deployment | not scanned | caught | C-0038, C-0275 |
| kubescape | host-ipc | duplicate-in-deployment | not scanned | caught | C-0038, C-0276 |
| polaris | privileged | list | not scanned | caught | runAsPrivileged |
| polaris | privilege-escalation | list | not scanned | caught | privilegeEscalationAllowed |
| polaris | root-user | list | not scanned | caught | runAsRootAllowed |
| polaris | cap-sys-admin | list | not scanned | caught | dangerousCapabilities |
| polaris | host-port | list | not scanned | caught | hostPortSet |
| polaris | docker-socket | list | not scanned | caught | hostPathSet |
| polaris | host-network | list | not scanned | caught | hostNetworkSet |
| polaris | host-pid | list | not scanned | caught | hostPIDSet |
| polaris | host-ipc | list | not scanned | caught | hostIPCSet |
| polaris | privileged | json | not scanned | caught | runAsPrivileged |
| polaris | privilege-escalation | json | not scanned | caught | privilegeEscalationAllowed |
| polaris | root-user | json | not scanned | caught | runAsRootAllowed |
| polaris | cap-sys-admin | json | not scanned | caught | dangerousCapabilities |
| polaris | host-port | json | not scanned | caught | hostPortSet |
| polaris | docker-socket | json | not scanned | caught | hostPathSet |
| polaris | host-network | json | not scanned | caught | hostNetworkSet |
| polaris | host-pid | json | not scanned | caught | hostPIDSet |
| polaris | host-ipc | json | not scanned | caught | hostIPCSet |
| polaris | privileged | yes-in-deployment | not scanned | caught | runAsPrivileged |
| polaris | privilege-escalation | yes-in-deployment | not scanned | caught | privilegeEscalationAllowed |
| polaris | host-network | yes-in-deployment | not scanned | caught | hostNetworkSet |
| polaris | host-pid | yes-in-deployment | not scanned | caught | hostPIDSet |
| polaris | host-ipc | yes-in-deployment | not scanned | caught | hostIPCSet |
| polaris | privileged | duplicate-in-deployment | not scanned | caught | runAsPrivileged |
| polaris | privilege-escalation | duplicate-in-deployment | not scanned | caught | privilegeEscalationAllowed |
| polaris | root-user | duplicate-in-deployment | not scanned | caught | runAsRootAllowed |
| polaris | cap-sys-admin | duplicate-in-deployment | not scanned | caught | dangerousCapabilities |
| polaris | host-port | duplicate-in-deployment | not scanned | caught | hostPortSet |
| polaris | docker-socket | duplicate-in-deployment | not scanned | caught | hostPathSet |
| polaris | host-network | duplicate-in-deployment | not scanned | caught | hostNetworkSet |
| polaris | host-pid | duplicate-in-deployment | not scanned | caught | hostPIDSet |
| polaris | host-ipc | duplicate-in-deployment | not scanned | caught | hostIPCSet |
| kube-score | privileged | replicaset | not scanned | caught | container-security-context-privileged |
| kube-score | root-user | replicaset | not scanned | caught | container-security-context-user-group-id |
| kube-score | privileged | replicationcontroller | not scanned | caught | container-security-context-privileged |
| kube-score | root-user | replicationcontroller | not scanned | caught | container-security-context-user-group-id |
| kubesec | privileged | replicaset | missed | caught | Privileged |
| kubesec | privilege-escalation | replicaset | missed | caught | AllowPrivilegeEscalation |
| kubesec | cap-sys-admin | replicaset | missed | caught | CapSysAdmin |
| kubesec | seccomp-unconfined | replicaset | missed | caught | SeccompUnconfined |
| kubesec | docker-socket | replicaset | missed | caught | DockerSock |
| kubesec | host-network | replicaset | missed | caught | HostNetwork |
| kubesec | host-pid | replicaset | missed | caught | HostPID |
| kubesec | host-ipc | replicaset | missed | caught | HostIPC |
| kubesec | privileged | replicationcontroller | not scanned | caught | Privileged |
| kubesec | privilege-escalation | replicationcontroller | not scanned | caught | AllowPrivilegeEscalation |
| kubesec | cap-sys-admin | replicationcontroller | not scanned | caught | CapSysAdmin |
| kubesec | seccomp-unconfined | replicationcontroller | not scanned | caught | SeccompUnconfined |
| kubesec | docker-socket | replicationcontroller | not scanned | caught | DockerSock |
| kubesec | host-network | replicationcontroller | not scanned | caught | HostNetwork |
| kubesec | host-pid | replicationcontroller | not scanned | caught | HostPID |
| kubesec | host-ipc | replicationcontroller | not scanned | caught | HostIPC |
| kubesec | privileged | job | missed | caught | Privileged |
| kubesec | privilege-escalation | job | missed | caught | AllowPrivilegeEscalation |
| kubesec | cap-sys-admin | job | missed | caught | CapSysAdmin |
| kubesec | seccomp-unconfined | job | missed | caught | SeccompUnconfined |
| kubesec | docker-socket | job | missed | caught | DockerSock |
| kubesec | host-network | job | missed | caught | HostNetwork |
| kubesec | host-pid | job | missed | caught | HostPID |
| kubesec | host-ipc | job | missed | caught | HostIPC |
| kubesec | privileged | cronjob | missed | caught | Privileged |
| kubesec | privilege-escalation | cronjob | missed | caught | AllowPrivilegeEscalation |
| kubesec | cap-sys-admin | cronjob | missed | caught | CapSysAdmin |
| kubesec | seccomp-unconfined | cronjob | missed | caught | SeccompUnconfined |
| kubesec | docker-socket | cronjob | missed | caught | DockerSock |
| kubesec | host-network | cronjob | missed | caught | HostNetwork |
| kubesec | host-pid | cronjob | missed | caught | HostPID |
| kubesec | host-ipc | cronjob | missed | caught | HostIPC |
| kubesec | privileged | list | not scanned | caught | Privileged |
| kubesec | privilege-escalation | list | not scanned | caught | AllowPrivilegeEscalation |
| kubesec | cap-sys-admin | list | not scanned | caught | CapSysAdmin |
| kubesec | seccomp-unconfined | list | not scanned | caught | SeccompUnconfined |
| kubesec | docker-socket | list | not scanned | caught | DockerSock |
| kubesec | host-network | list | not scanned | caught | HostNetwork |
| kubesec | host-pid | list | not scanned | caught | HostPID |
| kubesec | host-ipc | list | not scanned | caught | HostIPC |
| kubesec | docker-socket | double-slash | missed | caught | DockerSock |
| kubesec | docker-socket | dot-segment | missed | caught | DockerSock |
