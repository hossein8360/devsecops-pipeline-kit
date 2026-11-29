#!/usr/bin/env bash
set -euo pipefail

# Prevent Git Bash / MSYS2 from rewriting POSIX container paths on Windows hosts.
export MSYS_NO_PATHCONV=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

IMAGE_NAME="devsecops-demo:local"
REGISTRY_CONTAINER="devsecops-local-registry"
REGISTRY_ADDR="localhost:5050"
LOCAL_REGISTRY_IMAGE="${REGISTRY_ADDR}/${IMAGE_NAME}"

GO_IMAGE="golang:1.23-bookworm"
HADOLINT_IMAGE="hadolint/hadolint:v2.12.0-alpine"
GITLEAKS_IMAGE="zricethezav/gitleaks:v8.21.2"
CONFTEST_IMAGE="openpolicyagent/conftest:v0.56.0"
SYFT_IMAGE="anchore/syft:v1.18.1"
TRIVY_IMAGE="aquasec/trivy:0.58.1"
COSIGN_IMAGE="gcr.io/projectsigstore/cosign:v2.4.1"
REGISTRY_IMAGE="registry:2"

TMP_KEY_DIR=""

host_path() {
	local p="$1"
	if command -v cygpath >/dev/null 2>&1; then
		cygpath -m "$p"
	else
		printf '%s' "$p"
	fi
}

cleanup() {
	if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "${REGISTRY_CONTAINER}"; then
		docker rm -f "${REGISTRY_CONTAINER}" >/dev/null 2>&1 || true
	fi
	if [[ -n "${TMP_KEY_DIR}" && -d "${TMP_KEY_DIR}" ]]; then
		rm -rf "${TMP_KEY_DIR}"
	fi
}
trap cleanup EXIT INT TERM

require_docker() {
	if ! command -v docker >/dev/null 2>&1; then
		echo "ERROR: docker is required but not installed in PATH." >&2
		exit 1
	fi
	if ! docker info >/dev/null 2>&1; then
		echo "ERROR: docker daemon is not running or unreachable." >&2
		exit 1
	fi
}

stage_test() {
	echo "==> [test] Running Go unit tests with race detector..."
	local work_mount
	work_mount="$(host_path "${ROOT_DIR}/app")"
	docker run --rm \
		-v "${work_mount}:/src" \
		-w /src \
		"${GO_IMAGE}" \
		go test -race -v ./...
}

stage_lint() {
	echo "==> [lint] Running Hadolint and Gitleaks..."
	local root_mount
	root_mount="$(host_path "${ROOT_DIR}")"

	docker run --rm -i \
		-v "${root_mount}:/work:ro" \
		-w /work \
		"${HADOLINT_IMAGE}" \
		hadolint --config /work/.hadolint.yaml /work/app/Dockerfile

	local gitleaks_args=(detect --source=/repo --config=/repo/.gitleaks.toml --verbose)
	if ! git -C "${ROOT_DIR}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
		gitleaks_args+=(--no-git)
	fi

	docker run --rm \
		-v "${root_mount}:/repo:ro" \
		"${GITLEAKS_IMAGE}" \
		"${gitleaks_args[@]}"
}

stage_policy() {
	echo "==> [policy] Evaluating OPA/Conftest policies against Dockerfile and k8s manifests..."
	local root_mount
	root_mount="$(host_path "${ROOT_DIR}")"

	local policy_targets=("/work/app/Dockerfile")
	local manifest
	for manifest in "${ROOT_DIR}"/k8s/*.yaml; do
		policy_targets+=("/work/k8s/$(basename "${manifest}")")
	done

	docker run --rm \
		-v "${root_mount}:/work:ro" \
		-w /work \
		"${CONFTEST_IMAGE}" \
		test --policy /work/policies "${policy_targets[@]}"
}

stage_build() {
	echo "==> [build] Building distroless container image (${IMAGE_NAME})..."
	local commit_sha version_tag build_date
	commit_sha="$(git -C "${ROOT_DIR}" rev-parse --short HEAD 2>/dev/null || echo "local")"
	version_tag="$(git -C "${ROOT_DIR}" describe --tags --always 2>/dev/null || echo "0.1.0-local")"
	build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

	docker build \
		--build-arg "VERSION=${version_tag}" \
		--build-arg "COMMIT=${commit_sha}" \
		--build-arg "BUILD_DATE=${build_date}" \
		-t "${IMAGE_NAME}" \
		-f "${ROOT_DIR}/app/Dockerfile" \
		"${ROOT_DIR}/app"
}

stage_sbom_scan() {
	echo "==> [sbom-scan] Generating CycloneDX SBOM and scanning image for HIGH/CRITICAL CVEs..."
	mkdir -p "${ROOT_DIR}/build" "${ROOT_DIR}/.trivycache"

	local root_mount cache_mount
	root_mount="$(host_path "${ROOT_DIR}")"
	cache_mount="$(host_path "${ROOT_DIR}/.trivycache")"

	docker run --rm \
		-v /var/run/docker.sock:/var/run/docker.sock \
		-v "${root_mount}:/work" \
		"${SYFT_IMAGE}" \
		"docker:${IMAGE_NAME}" -o "cyclonedx-json=/work/build/sbom.cdx.json"

	docker run --rm \
		-v /var/run/docker.sock:/var/run/docker.sock \
		-v "${root_mount}:/work:ro" \
		-v "${cache_mount}:/root/.cache" \
		"${TRIVY_IMAGE}" \
		image --severity HIGH,CRITICAL --exit-code 1 --ignorefile /work/.trivyignore "${IMAGE_NAME}"
}

stage_sign_local() {
	echo "==> [sign-local] Running ephemeral OCI registry signing and SBOM attestation..."
	if [[ ! -f "${ROOT_DIR}/build/sbom.cdx.json" ]]; then
		echo "ERROR: build/sbom.cdx.json not found. Run sbom-scan first." >&2
		exit 1
	fi

	cleanup
	TMP_KEY_DIR="$(mktemp -d /tmp/cosign-local-XXXXXX)"

	docker run -d --name "${REGISTRY_CONTAINER}" -p 5050:5000 "${REGISTRY_IMAGE}" >/dev/null

	local ready=0
	for _ in $(seq 1 15); do
		if curl -fsS "http://${REGISTRY_ADDR}/v2/" >/dev/null 2>&1; then
			ready=1
			break
		fi
		sleep 1
	done
	if [[ "${ready}" -ne 1 ]]; then
		echo "ERROR: Ephemeral OCI registry failed to become ready on ${REGISTRY_ADDR}." >&2
		exit 1
	fi

	docker tag "${IMAGE_NAME}" "${LOCAL_REGISTRY_IMAGE}"
	docker push "${LOCAL_REGISTRY_IMAGE}" >/dev/null

	local digest_ref
	digest_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "${LOCAL_REGISTRY_IMAGE}")"
	if [[ -z "${digest_ref}" ]]; then
		echo "ERROR: Unable to resolve immutable digest for ${LOCAL_REGISTRY_IMAGE}." >&2
		exit 1
	fi
	echo "    Pushed digest: ${digest_ref}"

	local key_mount root_mount
	chmod 0777 "${TMP_KEY_DIR}"
	cp "${ROOT_DIR}/build/sbom.cdx.json" "${TMP_KEY_DIR}/sbom.cdx.json"
	chmod 0644 "${TMP_KEY_DIR}/sbom.cdx.json"
	key_mount="$(host_path "${TMP_KEY_DIR}")"

	docker run --rm --network host \
		-e COSIGN_PASSWORD="" \
		-v "${key_mount}:/keys" \
		-w /keys \
		"${COSIGN_IMAGE}" \
		generate-key-pair

	docker run --rm --network host \
		-e COSIGN_PASSWORD="" \
		-e COSIGN_YES="true" \
		-v "${key_mount}:/keys:ro" \
		"${COSIGN_IMAGE}" \
		sign --key /keys/cosign.key --tlog-upload=false --allow-http-registry --yes "${digest_ref}"

	docker run --rm --network host \
		-e COSIGN_PASSWORD="" \
		-e COSIGN_YES="true" \
		-v "${key_mount}:/keys:ro" \
		"${COSIGN_IMAGE}" \
		attest --key /keys/cosign.key --predicate /keys/sbom.cdx.json --type cyclonedx --tlog-upload=false --allow-http-registry --yes "${digest_ref}"

	echo "    Verifying image signature..."
	docker run --rm --network host \
		-v "${key_mount}:/keys:ro" \
		"${COSIGN_IMAGE}" \
		verify --key /keys/cosign.pub --insecure-ignore-tlog --allow-http-registry "${digest_ref}"

	echo "    Verifying CycloneDX SBOM attestation..."
	docker run --rm --network host \
		-v "${key_mount}:/keys:ro" \
		"${COSIGN_IMAGE}" \
		verify-attestation --key /keys/cosign.pub --type cyclonedx --insecure-ignore-tlog --allow-http-registry "${digest_ref}" >/dev/null

	docker rmi "${LOCAL_REGISTRY_IMAGE}" >/dev/null 2>&1 || true
	cleanup
}

run_verify() {
	local stages=(test lint policy build sbom-scan sign-local)
	local results=()
	local failed=0

	for s in "${stages[@]}"; do
		set +e
		(set -euo pipefail; "stage_${s//-/_}")
		rc=$?
		set -e
		if [[ "${rc}" -eq 0 ]]; then
			results+=("${s}|PASS")
		else
			results+=("${s}|FAIL")
			failed=1
			break
		fi
	done

	while [[ "${#results[@]}" -lt "${#stages[@]}" ]]; do
		local idx="${#results[@]}"
		results+=("${stages[$idx]}|SKIPPED")
	done

	echo ""
	echo "+----------------------+----------+"
	echo "| Stage                | Status   |"
	echo "+----------------------+----------+"
	for entry in "${results[@]}"; do
		local name="${entry%%|*}"
		local status="${entry##*|}"
		printf "| %-20s | %-8s |\n" "${name}" "${status}"
	done
	echo "+----------------------+----------+"

	if [[ "${failed}" -ne 0 ]]; then
		exit 1
	fi
}

main() {
	require_docker
	local cmd="${1:-verify}"
	case "${cmd}" in
		test) stage_test ;;
		lint) stage_lint ;;
		policy) stage_policy ;;
		build) stage_build ;;
		sbom-scan) stage_sbom_scan ;;
		sign-local) stage_sign_local ;;
		verify) run_verify ;;
		*)
			echo "Usage: $0 {test|lint|policy|build|sbom-scan|sign-local|verify}" >&2
			exit 2
			;;
	esac
}

main "$@"
