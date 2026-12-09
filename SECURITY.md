# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 2.0.x   | Yes       |
| 1.10.x  | Security fixes only, while deployments move to the v3 envelope |
| < 1.10  | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in `alterion-encrypt`, **please do not open a public GitHub issue.**

Report it privately by emailing:

**chaceberry686@gmail.com**

Please include:
- A description of the vulnerability
- Steps to reproduce or a proof-of-concept
- The version(s) affected
- Any potential impact or severity assessment

You can expect an acknowledgement within **72 hours**. We will work with you to understand and resolve the issue, and will coordinate a disclosure timeline.

## Design documents

- `SPEC.md`: the wire format.
- `THREAT-MODEL.md`: what is and is not defended, and what a deployer must do.
- `SECURITY-REVIEW.md`: the record of internal reviews and the known open items. No independent audit has been done.
- `vectors/`: test vectors for checking this or another implementation.
