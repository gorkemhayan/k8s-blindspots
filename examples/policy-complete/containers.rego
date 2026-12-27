package main

import data.workloads
import rego.v1

deny contains msg if {
	some container in workloads.containers
	container.securityContext.privileged
	msg := sprintf("%s: privileged container", [container.name])
}

deny contains "docker socket" if {
	some pod in workloads.pods
	some volume in pod.volumes
	workloads.clean_path(volume.hostPath.path) == "/var/run/docker.sock"
}
