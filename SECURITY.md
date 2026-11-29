# Security Policy

## Supported Versions

Security fixes and dependency updates are applied to the latest release on `main`.

| Version | Supported |
| :--- | :--- |
| `main` (latest) | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Do not open public GitHub issues for suspected security vulnerabilities, secret exposures, or policy bypasses.

Report vulnerabilities privately using one of the following channels:

1. **GitHub Security Advisories:** Submit a private report via the repository's **Security -> Advisories -> Report a vulnerability** workflow.
2. **Direct Maintainer Contact:** Contact `Hossein Ebrahimi` (`hossein8360`) with the prefix `[SECURITY]` and include:
   - Affected file path, container digest, or CI/CD stage
   - Reproduction steps or proof-of-concept manifest/input
   - Assessment of impact and suggested remediation (if available)

## Response Timeline

- **Acknowledgment:** Within 48 hours of receipt
- **Triage & Severity Classification:** Within 5 business days
- **Remediation & Coordinated Disclosure:** Targeted within 14 days for `CRITICAL`/`HIGH` findings and 30 days for `MEDIUM`/`LOW` findings

## Suppression Policy

All vulnerability or misconfiguration suppressions must be documented in [.trivyignore](.trivyignore) with:

- Exact CVE or policy rule identifier
- Technical justification explaining why the finding is non-exploitable in this context
- Explicit expiration date for re-evaluation
