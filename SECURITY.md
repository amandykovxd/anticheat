# Security Policy

## Supported versions

| Version | Security fixes |
| --- | --- |
| `main` | Yes |
| Latest release (0.6.x) | Yes, in the next release |
| Older releases | No; upgrade to the latest release |

The project is pre-1.0. Fixes are made on `main` and published in the next
release; older releases are not patched separately.

## Reporting a vulnerability

Report security issues through
[GitHub private vulnerability reporting](https://github.com/amandykovxd/anticheat/security/advisories/new).
Do not create a public issue or discussion before remediation is available.
Include:

- collector version;
- driver protocol version;
- Windows build and architecture;
- driver signing mode;
- relevant `agent_started`, `kernel_driver_connected`, and failure events;
- minimal reproduction steps;
- crash dump and matching symbols for kernel failures.

Relevant issue classes include:

- kernel memory corruption;
- invalid IRQL usage;
- callback unload races;
- IOCTL validation bypass;
- unauthorized device access;
- queue corruption or counter overflow;
- collector memory corruption;
- privilege expansion;
- integrity-chain verification bypass;
- unbounded CPU, memory, or nonpaged-pool consumption.

## Response timeline

We acknowledge a report within 7 days and aim to publish a fix and an advisory
within 60 days. We credit reporters in the advisory unless they ask us not to.

## Disclosure process

1. The report is tracked as a private GitHub repository security advisory.
2. The fix is merged and shipped in a release.
3. The advisory is published once the fixed release is available, crediting
   the reporter unless they asked not to be named.

Published advisories are listed on the
[Security tab](https://github.com/amandykovxd/anticheat/security). For
example, the three receiver advisories fixed in v0.5.0 were published the
same day as that release; see
[the write-up](docs/posts/2026-12-08-three-receiver-vulnerabilities.md).

## Scope

The components produce telemetry for one explicitly registered target process.
Enforcement, account actions, production identity provisioning, and
production policy are outside the repository. Changes must keep this
telemetry-only boundary.

## More information

- [Security model](docs/security-model.md): trust boundaries, driver and
  collector security properties, protocol validation, queue and
  denial-of-service behavior, log integrity, driver signing, and data
  inventory.
- [Verifying releases](docs/verifying-releases.md): Sigstore signatures, SLSA
  provenance, and checksums of release packages.
- [Adversarial analysis](docs/adversarial-analysis.md): how the system is
  evaded, ordered by attacker cost.
