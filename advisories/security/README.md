# MOSIP Security Advisories

This directory provides a central index of official security advisories published by MOSIP, covering identified security vulnerabilities, affected components or versions, potential risks, and available fixes or mitigations.

Security advisories are published through GitHub's **Security → Advisories** functionality. Each entry in this directory links to the corresponding published GitHub Security Advisory, which serves as the authoritative source of information.

## Published Security Advisories

| Advisory ID | Title | Severity | GHSA / CVE ID | Affected Modules / Versions | Published Date | Last Updated |
| --- | --- | --- | --- | --- | --- | --- |
| `MOSIP-SEC-SEV2-2026-001` | [Compromised eMudhra CA certificates may remain trusted in MOSIP CA certificate stores](https://github.com/mosip/mosip/security/advisories/GHSA-4x92-qxww-jf6c) | SEV2 – High | GHSA-4x92-qxww-jf6c / CVE-2026-91403 | keymanager, IDA, masterdata – >= 1.1.5.x, 1.2.x.x, 1.3.x | 2026-10-27 | 2026-10-27 |
| `MOSIP-SEC-SEV2-2026-002` | [Compromised eMudhra CA certificates remain trusted by unpatched JVM versions in MOSIP service images](https://github.com/mosip/mosip/security/advisories/GHSA-6mf2-5m56-7m96) | SEV2 – High | GHSA-6mf2-5m56-7m96 / CVE-2026-91403 | Any MOSIP component reaching third-party services – >= 1.1.5.x | 2026-10-29 | 2026-10-29 |
| `MOSIP-SEC-SEV2-2026-003` | [Compromised eMudhra CA certificates remain trusted by unpatched JVM versions in MOSIP service images – 8 additional intermediates (56 combined)](https://github.com/mosip/mosip/security/advisories/GHSA-wwwv-hgqp-j9xw) | SEV2 – High | GHSA-wwwv-hgqp-j9xw / CVE-2026-91403 | Any MOSIP component reaching third-party services – >= 1.1.5.x | 2026-11-20 | 2026-11-20 |
| `MOSIP-SEC-SEV2-2026-004` | [Vulnerable OpenJDK Base64 decoder enables pre-authentication RCE (Java4Shell)](https://github.com/mosip/mosip/security/advisories/GHSA-j88r-fc75-vf4f) | SEV2 – High | GHSA-j88r-fc75-vf4f / CVE-2026-114938 | All MOSIP components (service images bundling OpenJDK 21) – >= 1.3.0 | 2026-11-25 | 2026-11-25 |
+| `MOSIP-GEN-SEV2-2025-001` | [Bitnami free catalog changes affecting MOSIP images and charts](MOSIP-GEN-SEV2-2025-001.md) | SEV2 – High | | Bitnami-based MOSIP infrastructure components | 2025-09-19 | 2025-09-19 |



Advisory IDs follow the format `MOSIP-SEC-<SEVERITY>-<YEAR>-<SEQUENCE>`. Security advisories may additionally have GitHub-generated GHSA identifiers and CVE identifiers, where applicable.

For details on advisory classifications, severity levels, and naming conventions, refer to the [MOSIP Advisories Overview](https://github.com/mosip/mosip/blob/master/advisories/README.md).

## Reporting a Security Vulnerability
MOSIP welcomes responsible reporting of potential security vulnerabilities from community members, security researchers, adopters, and partners.
If you identify a potential security vulnerability in MOSIP, please report it confidentially through GitHub's private vulnerability reporting mechanism by following the steps below, or email us at security-team@mosip.io.

1.  Navigate to the [MOSIP GitHub repository](https://github.com/mosip/mosip).
2.  Open [Security and quality](https://github.com/mosip/mosip/security) → [Advisories](https://github.com/mosip/mosip/security/advisories).
3.  Select [Report a vulnerability](https://github.com/mosip/mosip/security/advisories/new).
4.  Submit the details of the potential vulnerability through GitHub's private reporting mechanism.

Reports may include the affected components or versions, a description of the issue, potential impact, and steps to reproduce it, where available.

MOSIP will assess reported vulnerabilities and determine the appropriate course of action. **Not every reported vulnerability will result in a published security advisory.** Where warranted, MOSIP may publish an advisory following its security assessment and coordinated disclosure process.

**Important:** Please do not disclose potential security vulnerabilities through public GitHub issues, pull requests, or discussion forums before they have been appropriately assessed.

For detailed reporting instructions, scope, and disclosure practices, refer to the [**MOSIP Security Vulnerability Disclosure Policy - To be published shortly**](LINK-TO-BE-PUBLISHED-SECURITY-POLICY).
