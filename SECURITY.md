# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately to
[contact@ezulabs.com](mailto:contact@ezulabs.com) with the subject line
`pqc-mcu security`. Do not open a public issue.

Include, where possible:

- affected version or commit;
- target CPU, compiler, and build flags;
- a description of the issue and steps or code to reproduce it.

We aim to acknowledge reports within 3 business days and to agree on a
disclosure timeline with the reporter. Timing, power, and fault-injection
findings on real hardware are especially welcome.

## Scope

In scope: the library sources under `src/` and `include/`, including the
assembly paths. Test-only code under `tests/` and `benchmarks/` (for
example the AES-CTR-DRBG and SHA-2 helpers) is not linked into the
library and is out of scope for production security claims.
