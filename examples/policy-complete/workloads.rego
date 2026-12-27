# Finds the Pods in every kind of workload. Import it and write rules about `pods` and `containers`.
package workloads

import rego.v1

# "kubectl get -o yaml" wraps several objects in a List.
objects contains input if not input.items

objects contains object if some object in input.items

pods contains object.spec if {
	some object in objects
	object.kind == "Pod"
}

# Deployment, ReplicaSet, ReplicationController, StatefulSet, DaemonSet and Job
pods contains object.spec.template.spec if some object in objects

pods contains object.spec.jobTemplate.spec.template.spec if some object in objects

containers contains container if {
	some pod in pods
	some field in ["containers", "initContainers", "ephemeralContainers"]
	some container in pod[field]
}

# Linux treats /var/run//docker.sock, /var/run/./docker.sock and /var/run/docker.sock/ as the same path.
clean_path(path) := concat("/", array.concat([""], parts)) if {
	parts := [part | some part in split(path, "/"); not part in {"", "."}]
}
