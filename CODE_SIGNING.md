# Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

## Scope
This policy governs the Authenticode code signing of Windows release binaries (`firmador-digital-cr.exe`) distributed from the `Endo/firmador-digital-cr` repository.

## Team Roles
- **Committers & Maintainers:** Alberto Mesen Blanco (`@Endo`)
- **Reviewers & Release Approvers:** Alberto Mesen Blanco (`@Endo`)

## Signing Process
1. All official release binaries are built reproducibly from source on GitHub Actions (`windows-latest`) via [`.github/workflows/release.yml`](.github/workflows/release.yml).
2. Signing requests are submitted exclusively from tagged release builds on the `main` branch.
3. Every signed release publishes a matching `SHA256SUMS.txt` alongside `firmador-digital-cr.exe` in GitHub Releases.

## Privacy Policy
`firmador-digital-cr` does not collect, store, or transmit telemetry, analytics, or user documents. All PDF signing and smart-card operations run 100% locally on the user's machine; the only outbound network requests are RFC 3161 timestamping and CRL/OCSP revocation checks to the official Costa Rica BCCR/SINPE endpoints (`tsa.sinpe.fi.cr` and `firmadigital.go.cr`).
