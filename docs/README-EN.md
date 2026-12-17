# Sabino Cyber Security Lab — Ethical Hacking

## Overview

An educational cybersecurity platform built in
Python to demonstrate defensive security controls,
heuristic risk assessment and evidence integrity.

The automated workflow uses synthetic data only.

## Features

- Heuristic password assessment.
- Local authentication simulation.
- Salted password hashing.
- Authentication lockout.
- Security event logging.
- Heuristic risk classification.
- Security recommendations.
- HTML reporting.
- Bilingual security dashboard.
- CSV and JSON exports.
- SHA256 evidence verification.
- Manifest schema validation.
- Path traversal protection.
- Symbolic link rejection.
- Integrated hardened execution.

## Technology stack

Python, HTML, CSS, JavaScript, JSON, CSV,
SHA256, unittest, PowerShell and Git.

## Recommended execution

```powershell
python -m src.secure_platform
```

## Automated testing

```powershell
python -m unittest discover -s tests -v
```

## Previous acceptance results

- 110 tests executed.
- 110 tests passed.
- Zero failures.
- Zero errors.
- Zero skipped tests.

## Limitations

Risk scores are educational heuristics.

SHA256 verification is not a digital signature.

Manual browser interaction validation is pending.

The practical Kali Linux, Metasploitable 2
and SMB laboratory is pending.

## Ethical use

Use only in owned or explicitly authorized
environments.

## Additional documentation

- [Architecture](architecture/platform-architecture.md)
- [Security Controls](security/security-controls.md)
- [Ethical Use](security/ethical-use.md)
- [Practical Lab Status](security/practical-lab-status.md)
- [Validation Guide](validation-guide.md)
- [Release Roadmap](release-roadmap.md)
