package main

import rego.v1

workload_kinds := {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}

is_k8s_workload if {
	is_object(input)
	input.kind in workload_kinds
}

pod_spec := input.spec if {
	input.kind == "Pod"
} else := input.spec.jobTemplate.spec.template.spec if {
	input.kind == "CronJob"
} else := input.spec.template.spec if {
	input.kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}
}

all_containers contains c if {
	is_k8s_workload
	some c in pod_spec.containers
}

all_containers contains c if {
	is_k8s_workload
	some c in object.get(pod_spec, "initContainers", [])
}

has_key(obj, k) if {
	_ = obj[k]
}

effective_run_as_non_root(c, spec) if {
	c.securityContext.runAsNonRoot == true
} else if {
	not has_key(object.get(c, "securityContext", {}), "runAsNonRoot")
	spec.securityContext.runAsNonRoot == true
}

effective_run_as_user(c, _) := c.securityContext.runAsUser if {
	has_key(object.get(c, "securityContext", {}), "runAsUser")
}

effective_run_as_user(c, spec) := spec.securityContext.runAsUser if {
	not has_key(object.get(c, "securityContext", {}), "runAsUser")
	has_key(object.get(spec, "securityContext", {}), "runAsUser")
}

effective_seccomp_type(c, _) := c.securityContext.seccompProfile.type if {
	has_key(object.get(c, "securityContext", {}), "seccompProfile")
}

effective_seccomp_type(c, spec) := spec.securityContext.seccompProfile.type if {
	not has_key(object.get(c, "securityContext", {}), "seccompProfile")
	spec.securityContext.seccompProfile.type
}

drops_all_capabilities(c) if {
	some cap in c.securityContext.capabilities.drop
	upper(cap) == "ALL"
}

is_pinned_container_image(image) if {
	contains(image, "@sha256:")
}

is_pinned_container_image(image) if {
	not contains(image, "@sha256:")
	parts := split(image, "/")
	last := parts[count(parts) - 1]
	contains(last, ":")
	tag := split(last, ":")[1]
	tag != ""
	lower(tag) != "latest"
}

# Require non-root execution to mitigate container breakout impact.
deny contains msg if {
	some c in all_containers
	not effective_run_as_non_root(c, pod_spec)
	msg := sprintf("%s container %q must enforce securityContext.runAsNonRoot == true", [input.kind, c.name])
}

# Enforce high UID (>= 10000) to avoid collisions with host system accounts.
deny contains msg if {
	some c in all_containers
	not effective_run_as_user(c, pod_spec)
	msg := sprintf("%s container %q must set runAsUser >= 10000", [input.kind, c.name])
}

deny contains msg if {
	some c in all_containers
	uid := effective_run_as_user(c, pod_spec)
	uid < 10000
	msg := sprintf("%s container %q runAsUser (%d) must be >= 10000", [input.kind, c.name, uid])
}

# Immutable root filesystem prevents runtime binary tampering and dropper writes.
deny contains msg if {
	some c in all_containers
	not c.securityContext.readOnlyRootFilesystem == true
	msg := sprintf("%s container %q must set securityContext.readOnlyRootFilesystem == true", [input.kind, c.name])
}

# Block setuid/setgid privilege escalation inside the container.
deny contains msg if {
	some c in all_containers
	not c.securityContext.allowPrivilegeEscalation == false
	msg := sprintf("%s container %q must set securityContext.allowPrivilegeEscalation == false", [input.kind, c.name])
}

# Drop all Linux capabilities by default; none are required for this workload.
deny contains msg if {
	some c in all_containers
	not drops_all_capabilities(c)
	msg := sprintf("%s container %q must drop ALL capabilities", [input.kind, c.name])
}

# Enforce seccomp filtering to restrict kernel syscall surface.
deny contains msg if {
	some c in all_containers
	not effective_seccomp_type(c, pod_spec) in {"RuntimeDefault", "Localhost"}
	msg := sprintf("%s container %q must configure seccompProfile.type as RuntimeDefault or Localhost", [input.kind, c.name])
}

# Require explicit CPU and memory requests/limits to prevent noisy-neighbor DoS.
deny contains msg if {
	some c in all_containers
	not c.resources.requests.cpu
	msg := sprintf("%s container %q must define resources.requests.cpu", [input.kind, c.name])
}

deny contains msg if {
	some c in all_containers
	not c.resources.requests.memory
	msg := sprintf("%s container %q must define resources.requests.memory", [input.kind, c.name])
}

deny contains msg if {
	some c in all_containers
	not c.resources.limits.cpu
	msg := sprintf("%s container %q must define resources.limits.cpu", [input.kind, c.name])
}

deny contains msg if {
	some c in all_containers
	not c.resources.limits.memory
	msg := sprintf("%s container %q must define resources.limits.memory", [input.kind, c.name])
}

# Disallow mutable :latest or untagged images to guarantee reproducible deployments.
deny contains msg if {
	some c in all_containers
	not is_pinned_container_image(c.image)
	msg := sprintf("%s container %q image %q must use a pinned tag (never :latest)", [input.kind, c.name, c.image])
}
