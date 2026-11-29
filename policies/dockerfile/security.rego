package main

import rego.v1

is_dockerfile if is_array(input)

from_indices := [i |
	some i, instr in input
	instr.Cmd == "from"
]

stage_aliases := {lower(instr.Value[2]) |
	some instr in input
	instr.Cmd == "from"
	count(instr.Value) >= 3
	lower(instr.Value[1]) == "as"
}

is_pinned_image(image) if {
	contains(image, "@sha256:")
}

is_pinned_image(image) if {
	not contains(image, "@sha256:")
	parts := split(image, "/")
	last := parts[count(parts) - 1]
	contains(last, ":")
	tag := split(last, ":")[1]
	tag != ""
	lower(tag) != "latest"
}

is_root_user(user) if {
	uid := split(lower(user), ":")[0]
	uid in {"root", "0"}
}

# Require multi-stage builds so compilers and package managers never ship to production.
deny contains msg if {
	is_dockerfile
	count(from_indices) < 2
	msg := "Dockerfile must use a multi-stage build (at least two FROM stages)"
}

# Enforce pinned base image tags or immutable digests to prevent supply-chain drift.
deny contains msg if {
	is_dockerfile
	some instr in input
	instr.Cmd == "from"
	image := instr.Value[0]
	lower(image) != "scratch"
	not lower(image) in stage_aliases
	not is_pinned_image(image)
	msg := sprintf("Base image %q must use an explicit non-latest tag or @sha256 digest", [image])
}

# Block ADD with remote URLs because it bypasses explicit checksum/signature verification.
deny contains msg if {
	is_dockerfile
	some instr in input
	instr.Cmd == "add"
	some arg in instr.Value
	regex.match(`^https?://`, lower(arg))
	msg := sprintf("Dockerfile must not use ADD from remote URL %q; download and verify explicitly or use COPY", [arg])
}

final_stage_users := [instr.Value[0] |
	some i, instr in input
	count(from_indices) > 0
	i > max(from_indices)
	instr.Cmd == "user"
]

# Require an explicit non-root USER in the final runtime stage.
deny contains msg if {
	is_dockerfile
	count(from_indices) > 0
	count(final_stage_users) == 0
	msg := "Dockerfile final stage must explicitly set a non-root USER"
}

deny contains msg if {
	is_dockerfile
	count(from_indices) > 0
	count(final_stage_users) > 0
	final_user := final_stage_users[count(final_stage_users) - 1]
	is_root_user(final_user)
	msg := sprintf("Dockerfile final stage USER must be non-root, got %q", [final_user])
}
