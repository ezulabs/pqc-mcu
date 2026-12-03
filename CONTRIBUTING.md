# Contributing

Thanks for your interest in pqc-mcu. Bug reports, test results from real
hardware, and patches are welcome.

## Before you send a patch

pqc-mcu is dual-licensed (GPLv3 and commercial). To keep that possible,
EzuLabs must hold the rights to every line in the repository. External
contributions are therefore accepted only after the contributor
signs a Contributor License Agreement. Email
[contact@ezulabs.com](mailto:contact@ezulabs.com) to request one before
opening a pull request. This applies to every pull request, including
documentation changes.

Issues and benchmark reports do not need a CLA.

## Requirements for code changes

- `make test` passes on the host.
- `make qemu`, `make qemu-m3`, and `make qemu-m4` pass, with and without
  `ASM=1`, for changes that touch `src/` or `include/`.
- `make verify-pq-crystals` and the ACVP targets still pass for changes
  to any scheme.
- No secret-dependent branches or memory accesses. Run `make verify-ct`
  for changes on secret-data paths.
- No dynamic allocation and no libc dependency in library code.

Security issues: see [SECURITY.md](SECURITY.md).
