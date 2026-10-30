# Security Policy

## Supported Versions

| Version | Supported          |
|---------|--------------------|
| 0.1.x   | :white_check_mark: |

As the project matures, this table will be updated to reflect which versions
receive security patches.

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

If you discover a security vulnerability in AgentScan, we appreciate your
responsible disclosure. Please report it via email:

📧 **security@agentscan.dev**

### What to include

- A clear description of the vulnerability.
- Steps to reproduce the issue (proof of concept if possible).
- The potential impact and severity in your assessment.
- Any suggested mitigations or fixes.

### What to expect

- **Acknowledgement** within **48 hours** of your report.
- We will work with you to understand and validate the issue.
- A fix will be developed and tested privately.
- A **coordinated disclosure** timeline will be agreed upon (typically 90 days).
- You will be credited in the release notes (unless you prefer anonymity).

### Scope

The following are in scope for security reports:

- Vulnerabilities in the AgentScan scanner engine itself.
- Issues that could allow a malicious target to compromise the machine running
  AgentScan.
- Bypasses of security checks that could produce false negatives on known
  attack vectors.

The following are **out of scope**:

- Vulnerabilities in third-party dependencies (report upstream; let us know so
  we can pin/update).
- Social engineering attacks.
- Denial of service on the AgentScan CLI (it runs locally).

## Security Best Practices for Users

- Always run AgentScan in an **isolated environment** (container, VM, or
  sandboxed process) when scanning untrusted targets.
- Keep AgentScan **up to date** to benefit from the latest security checks and
  patches.
- Review scan reports carefully — AgentScan is a tool to assist, not replace,
  human security review.

---

Thank you for helping keep AgentScan and its users safe! 🔒
