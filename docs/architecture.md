# Architecture & Threat Model

## Design Principles

`devsecops-pipeline-kit` enforces Zero-Trust principles across every stage of the software delivery lifecycle:

1. **Least-Privilege Identity Everywhere:** CI jobs default to `contents: read` and elevate (`id-token: write`, `packages: write`, `security-events: write`) only in the specific job that requires them. Runtime pods disable `automountServiceAccountToken`.
2. **Fail-Closed Policy Gates:** Misconfigurations in `app/Dockerfile` or `k8s/*.yaml` block the pipeline before container artifacts are built or pushed.
3. **Minimal, Immutable Artifacts:** The Go binary is compiled statically (`CGO_ENABLED=0`) with stripped debug symbols (`-s -w`) and deterministic paths (`-trimpath`) into `gcr.io/distroless/static-debian12:nonroot`, eliminating shells, package managers, and root UIDs.
4. **Cryptographic Provenance:** Images are promoted by immutable `@sha256:` digest and bound to both a Sigstore Cosign signature and a CycloneDX SBOM attestation.

## Stage-by-Stage Controls

### 1. Secret & Lint Gate

- **Gitleaks** scans commit history and working-tree files using [.gitleaks.toml](../.gitleaks.toml).
- **Hadolint** validates `app/Dockerfile` against [.hadolint.yaml](../.hadolint.yaml), restricting base images to `docker.io` and `gcr.io`.
- **actionlint** checks GitHub Actions workflow syntax, expression types, and shell script blocks.
- **Go Race Detector** executes `go test -race ./...` to catch concurrency bugs before packaging.

### 2. SAST & Dependency Audit

- **Semgrep** runs `p/golang`, `p/dockerfile`, `p/kubernetes`, and `p/secrets` rulesets and exports SARIF findings to GitHub Code Scanning.
- **Trivy (`fs`)** audits source files, Go module metadata, and Kubernetes YAML for known vulnerabilities and security misconfigurations (`CRITICAL`, `HIGH` fail the build).

### 3. Policy-as-Code Gate (OPA / Conftest)

Policies under `policies/` run identically in CI and via `make policy`:

- [policies/dockerfile/security.rego](../policies/dockerfile/security.rego): enforces multi-stage builds, pinned base image tags or `@sha256:` digests, non-root `USER` in the final stage, and blocks `ADD` from remote HTTP(S) URLs.
- [policies/kubernetes/deployment.rego](../policies/kubernetes/deployment.rego): enforces `runAsNonRoot: true`, `runAsUser >= 10000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type` (`RuntimeDefault` or `Localhost`), explicit CPU/memory requests and limits, and rejects `:latest` or untagged images.

### 4. Build, SBOM & Image Vulnerability Gate

- Builds a distroless image running as UID/GID `65532`.
- Generates both CycloneDX (`sbom.cdx.json`) and SPDX (`sbom.spdx.json`) bills of materials via Syft.
- Scans the built image with Trivy (`HIGH`/`CRITICAL` exit code `1`) prior to registry push.

### 5. Signing & Attestation

- **CI (GitHub Actions / GitLab CI):** Uses OIDC (`id-token: write` / `SIGSTORE_ID_TOKEN`) for keyless Sigstore Cosign signing and attaches `sbom.cdx.json` as an in-toto CycloneDX attestation against the pushed `@sha256:` digest. No long-lived private signing keys are stored in CI secrets.
- **Local Verification (`make sign-local`):** Spins up an ephemeral `registry:2` container on `localhost:5050`, generates an isolated keypair under `/tmp`, signs and attests the pushed digest, cryptographically verifies both artifacts, and destroys the ephemeral registry and keys on exit.

### 6. Kubernetes Runtime Hardening

- **Deployment:** Runs 2 replicas with `readOnlyRootFilesystem: true` and a size-bounded `emptyDir` mounted at `/tmp` (`16Mi`), `RuntimeDefault` seccomp, `ALL` capabilities dropped, and `/healthz` + `/readyz` probes wired to graceful `SIGTERM` connection draining.
- **NetworkPolicy:** Applies a namespace-wide `default-deny-all` policy for both `Ingress` and `Egress`, paired with an explicit allow policy admitting only TCP port `8080` from `ingress-nginx` or explicitly labeled pods.
