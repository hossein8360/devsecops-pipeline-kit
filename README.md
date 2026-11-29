# devsecops-pipeline-kit

Zero-Trust CI/CD and software supply chain security reference architecture. Every code change passes deterministic secret detection, static analysis, policy-as-code evaluation, reproducible distroless packaging, SBOM generation, vulnerability gating, and cryptographic signing before deployment to a least-privilege Kubernetes runtime.

## Zero-Trust Supply Chain Flow

```text
+--------+     +-------------------------+     +----------------------+
| Commit | --> | Secret, Lint & Test     | --> | SAST & FS Audit      |
+--------+     | gitleaks / hadolint /   |     | semgrep / trivy fs   |
               | actionlint / go test    |     +----------------------+
               +-------------------------+                |
                                                          v
+------------------+     +-------------------+     +------------------+
| K8s Admission    | <-- | Cosign OIDC Sign  | <-- | OPA Policy Gate  |
| Non-root, RO FS, |     | & SBOM Attest     |     | conftest (Rego)  |
| Default-Deny Net |     | (Digest-Pinned)   |     +------------------+
+------------------+     +-------------------+            |
                                   ^                      v
                                   |             +------------------+
                                   +------------ | Distroless Build |
                                                 | Syft SBOM +      |
                                                 | Trivy Image Gate |
                                                 +------------------+
```

See [docs/architecture.md](docs/architecture.md) for trust boundaries, OIDC identity federation, and runtime isolation design.

## Threat-to-Control Mapping

| Risk / Framework Reference | Threat Scenario | Control Implemented | Repository Artifact |
| :--- | :--- | :--- | :--- |
| OWASP CICD-SEC-1 / CICD-SEC-6 | Leaked credentials or API keys in commits | Pre-build secret scanning across Git history | [.gitleaks.toml](.gitleaks.toml), [.github/workflows/devsecops-pipeline.yml](.github/workflows/devsecops-pipeline.yml) |
| OWASP CICD-SEC-2 / CICD-SEC-9 | Over-privileged CI tokens and unpinned workflows | Scoped `GITHUB_TOKEN` permissions (`contents: read` default), `actionlint` validation | [.github/workflows/devsecops-pipeline.yml](.github/workflows/devsecops-pipeline.yml), [.gitlab-ci.yml](.gitlab-ci.yml) |
| OWASP CICD-SEC-4 / SLSA Build L2+ | Poisoned pipeline build environment or mutable tags | Multi-stage build, `-trimpath`, pinned tags, digest-based promotion | [app/Dockerfile](app/Dockerfile), [policies/dockerfile/security.rego](policies/dockerfile/security.rego) |
| OWASP CICD-SEC-7 / CIS K8s Benchmark | Privileged containers, host breakout, lateral movement | Non-root UID `65532`, read-only root FS, `ALL` caps dropped, `RuntimeDefault` seccomp, default-deny `NetworkPolicy` | [k8s/deployment.yaml](k8s/deployment.yaml), [k8s/networkpolicy.yaml](k8s/networkpolicy.yaml), [policies/kubernetes/deployment.rego](policies/kubernetes/deployment.rego) |
| SLSA Provenance / EO 14028 SBOM | Unverified third-party dependencies and hidden CVEs | CycloneDX and SPDX SBOM generation via Syft; `HIGH`/`CRITICAL` gate via Trivy | [Makefile](Makefile), [scripts/verify-local.sh](scripts/verify-local.sh), [.trivyignore](.trivyignore) |
| OWASP CICD-SEC-8 / SLSA Source & Build | Artifact tampering between build and cluster pull | Keyless Sigstore Cosign signing and CycloneDX SBOM attestation bound to image digest | [.github/workflows/devsecops-pipeline.yml](.github/workflows/devsecops-pipeline.yml), [scripts/verify-local.sh](scripts/verify-local.sh) |

## Quickstart (100% Local Verification)

Requirements: Docker Engine (no local Go toolchain or cloud account required).

Run the full end-to-end Zero-Trust pipeline locally:

```bash
make verify
```

`make verify` executes all stages sequentially and tears down the ephemeral `registry:2` container and temporary `/tmp` Cosign keys automatically:

| Target | Purpose |
| :--- | :--- |
| `make test` | Run Go unit tests with `-race` inside `golang:1.23-bookworm` |
| `make lint` | Run `hadolint` on `app/Dockerfile` and `gitleaks` across the workspace |
| `make policy` | Evaluate OPA/Conftest policies against `app/Dockerfile` and `k8s/*.yaml` |
| `make build` | Build the distroless `devsecops-demo:local` image (`CGO_ENABLED=0`, `-trimpath`) |
| `make sbom-scan` | Generate `build/sbom.cdx.json` with Syft and gate on `HIGH`/`CRITICAL` CVEs with Trivy |
| `make sign-local` | Push to ephemeral `localhost:5050` registry, sign and attest with Cosign, verify cryptographically, and clean up |
| `make clean` | Remove generated `build/`, `.trivycache/`, SARIF, and key artifacts |

## Verification & Proof of Work

### Secret Scanning & OPA Policy Gate
![Policy and Scan Verification](docs/images/policy-and-scan.png)

### CycloneDX SBOM & Trivy Vulnerability Scan
![SBOM and Trivy Scan Verification](docs/images/sbom-and-trivy.png)

### Cosign Image Signing & SBOM Attestation
![Cosign Signature and Attestation Verification](docs/images/cosign-verify.png)

## Repository Structure

```text
.
├── .github/workflows/devsecops-pipeline.yml
├── .gitlab-ci.yml
├── .gitleaks.toml
├── .hadolint.yaml
├── .trivyignore
├── Makefile
├── SECURITY.md
├── app/
│   ├── Dockerfile
│   ├── go.mod
│   ├── main.go
│   └── main_test.go
├── docs/
│   ├── architecture.md
│   └── images/
├── k8s/
│   ├── deployment.yaml
│   ├── networkpolicy.yaml
│   └── service.yaml
├── policies/
│   ├── dockerfile/security.rego
│   └── kubernetes/deployment.rego
└── scripts/
    └── verify-local.sh
```
