# Changelog

## Unreleased

- Refresh glibc, glibc-common and glibc-minimal-langpack to
  2.34-290.el9_9.3 for amd64 and arm64 (CVE-2026-146838), with verified
  RPM signatures and hashes; rebind the Java 27 qualification overlay.

- Add an opt-in, upstream-unsupported Temurin Java 27 qualification variant with
  a strict signed-artifact overlay; preserve Java 25 pins and required jobs.
- Add validated named TLS profiles, TLS 1.3 for both JSSE directions, explicit
  Java 25 classical residuals and startup policy logs. Reserve unavailable cnsa2.
- Extend native CI for both variants with actual ServerHello group/protocol
  evidence on Trino HTTPS, real Java HTTPS JWKS and a Java mTLS outbound probe;
  retain runtime/identity tests and identical blocking vulnerability gates.
- Document qualification limits, the outside TLS 1.2 listener gap and integration
  diagram follow-up. No default switch or full-stack PQ qualification is claimed.

- Pin inherited glibc, glibc-common, glibc-minimal-langpack and libgcc updates
  alongside libstdc++/zlib for both architectures, with verified RPM signatures,
  hashes and exact NEVRAs. Reject unknown, missing, duplicate or inconsistent
  RPM lock entries; preserve the existing vulnerability gates.
- Update signed Temurin JRE inputs from 25.0.5+8 to 25.0.5.1+2 on both
  architectures. The patch addresses CVE-2026-114938 on x64 and corrects
  distrusted CA root handling in the default truststore.

- Add a guarded JWT bearer authentication profile for issuer-provided tokens:
  require HTTPS-only access, protected key material or HTTPS JWKS, explicit
  issuer, audience and principal, and retain internal TLS/shared-secret guards.
  Reject mixed authenticators and insecure opt-out for JWT; preserve PASSWORD.
- Qualify JWT on both native CI architectures with a per-run CA/HTTPS JWKS stub,
  real SQL, negative token cases, mounted public key and missing-setting guards.
  Live Rauthy login and lakehouse T13 remain integration responsibilities.

- Merge the opt-in OPA slice into the Iceberg/TLS draft with its HTTPS-only
  runtime qualification preserved; test OPA against a verified HTTPS stub.
- Ship the official Trino 484 OPA access-control plugin with a pinned SHA-256,
  verified acquisition and offline assembly; leave it opt-in and preserve all
  upstream JARs and notices.
- Ship no default catalog. Move TPCH catalog configuration to a test-only fixture.
- Extend both native CI runtime suites with OPA load, unconfigured behavior,
  allow, deny and endpoint-outage fail-closed checks; document the trust boundary.

- Apply the owner-approved UBI-installable fix gate: RPM fixes available in the
  build's architecture-specific repositories block; proven unavailable fixes
  remain visible as deferred. Non-RPM fixes and query/evidence errors still block.
- Share UBI BaseOS configuration and verified metadata between lock resolution
  and vulnerability admission; compare RPM epochs, versions and releases with librpm.
- Add six-hour native rechecks and one trusted-main tracking issue, commenting
  only when the deferred set changes; preserve all required CI job names.
- Refresh RPM inputs and verified bundle hashes for amd64 and arm64; update
  libstdc++ from 11.5.0-14.el9 to UBI-published 11.5.0-17.el9_9.

- Enforce LF line endings: `.gitattributes` normalizes text to LF, a local
  pre-commit hook and CI reject any committed CRLF.
### Added

- Official digest-pinned Trino 484 Iceberg plugin for operator-supplied REST
  catalogs and S3-compatible storage with static credentials and path-style
  access; no default Iceberg catalog. Documented an environment-secret example.
- Hardened runtime checks for Iceberg registration and a mounted REST/S3 catalog
  on native amd64/arm64; Lakekeeper/SeaweedFS queries remain separate work.

- Trino 484 core plus TPCH on digest-pinned UBI 9.8 Micro, with verified Temurin
  JRE 25 and architecture-specific RPM inputs.
- Non-root, read-only-root runtime contract and fail-closed authentication guard
  with explicit isolated-test opt-out.
- Lock refresh/admission tooling, real SQL runtime tests, native amd64/arm64 CI,
  SPDX SBOMs and blocking Trivy/Grype gates without suppressions.
- Read-only lock proposal workflow and ordered qualification/release roadmap.

### Limitations

- No publishing, signing, release version, tag or production support claim.
- Unsigned upstream Trino archives are verified by locked digest only.
- Full authentication/TLS, multi-node and platform qualification remain pending.

### Phase A TLS

- Require HTTPS even with the isolated login exception; explicit internal trust
  avoids automatic certificates. Add a narrowly guarded PKCS12 JVM trust file
  for Iceberg REST and native S3, keeping general JVM overrides forbidden.
- Add per-run certificate fixtures, client-specific native negative tests,
  parsed runtime policy checks and a static verification-downgrade deny scan.
- Preserve upstream dependencies, hardened execution and blocking scan gates.
- Add an opt-in guarded PKCS#12 outbound client identity with protected JVM
  argument-file password delivery, startup validation and native mTLS tests.
- Bound HTTPS artifact/tool/metadata downloads to three attempts with backoff
  for connection errors, timeouts, 429 and 5xx; verify locked bytes before use.
