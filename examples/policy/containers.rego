package main

import rego.v1

containers contains c if some c in input.spec.containers
containers contains c if some c in input.spec.template.spec.containers

deny contains msg if {
	some c in containers
	c.securityContext.privileged
	msg := sprintf("%s: privileged container", [c.name])
}

deny contains "docker socket" if {
	some v in input.spec.volumes
	v.hostPath.path == "/var/run/docker.sock"
}
