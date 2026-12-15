# Java 27 and hybrid TLS qualification

Trino 484 officially supports **Java 25 only**. Its deployment documentation
states that newer Java versions are unsupported and untested. The startup
version guard checks a minimum of 25; this is not evidence that Java 27 works.
Java 27 is an **opt-in qualification variant**, upstream-unsupported. Describe
it as "qualified by our tests, upstream-unsupported" only after all of its native
runtime and vulnerability jobs pass at the reported revision. There is no
approved default switch. Java 25's committed artifact lock remains unchanged.

## Build selection and provenance

```sh
bash scripts/build.sh amd64 java27-qualification
JAVA_VARIANT=java27-qualification CONTAINER_RUNTIME=docker python3 tests/runtime.py
```

The second build-script argument is the sole variant selector: `java25` (default)
or `java27-qualification`. Unknown values fail before acquisition. The script
passes the same identity as the `JAVA_VARIANT` build argument and installs a
read-only identity marker. Do not select variants by overriding the entrypoint.

`artifacts/java27.lock.json` overlays only JRE and extracted bundle hashes for
both architectures, and binds the SHA-256 of the entire default lock. Trino,
Iceberg, OPA, TPCH, RPMs, base images, public verification keys and plugin pruning remain
the default lock's exact inputs. The qualification release is exactly Temurin
`jdk-27.0.1.1+4`, not a moving `latest` or EA release. Changing it needs a reviewed
lock/code update. Both variants verify JRE SHA-256, byte size and detached GPG
signature against the same pinned Adoptium fingerprint. Assembly verifies the
complete locked extracted file set, independently of archive hashes.

The default image retains the original lock-file SHA-256 label. The qualification
image labels the SHA-256 of its effective lock serialized with sorted JSON keys;
its source revision identifies both committed input files. No qualification
artifact or tool is an additional runtime plugin or project dependency.

## Runtime profiles

Set only `TRINO_CRYPTO_PROFILE=hybrid-pq` (default) or `classical-compat` and
restart. `cnsa2` is reserved, unavailable and rejected, as are unknown or empty
profile names. The single policy registry is `container/crypto-profile.sh`.
Authentication mode (PASSWORD/JWT) is independent of TLS profile selection.

- `hybrid-pq`: Java 27 prefers `X25519MLKEM768`, then explicitly permits `X25519`
  and `secp256r1` fallback. Java 25 deliberately uses the two classical groups
  and logs a classical residual; no hybrid backport is inferred from its version.
- `classical-compat`: both variants permit only `X25519,secp256r1`; ML-KEM is
  excluded. This does not enable TLS 1.2.
- Both use TLS 1.3 and the SunJSSE provider, with
  `TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256`.
  Authentication remains classical; this is not CNSA 2.0 or PQ authentication.

The entrypoint configures `jdk.tls.namedGroups`, `jdk.tls.client.protocols`,
`jdk.tls.server.protocols` and both directions' cipher suites. It retains the
JRE's disabledAlgorithms security policy and additionally disables TLS 1.2
process-wide, constraining explicitly configured Jetty SSL contexts as well as
JSSE defaults. It preflights every group independently with the shipped keytool;
JSSE cannot silently discard an unavailable group from a larger list. Native
cipher/protocol/group/provider overrides in config.properties, access-control
and catalog properties are refused.
Startup logs the selected profile, provider, variant, effective groups, suites
and protocols before opening Trino's listener. Arbitrary JVM option environment
variables remain forbidden. Client-keystore validation retains strict PKCS12
format checking and the same TLS security policy.

**Outside legacy TLS 1.2 exception:** this single-listener Trino image has no
safe per-client TLS 1.2 opt-in. Enabling it in the JVM would also enable internal
clients and is forbidden. An explicitly configured, separately qualified outside
nginx listener must own any legacy exception; its upstream must retain verified
TLS 1.3 or the approved same-namespace loopback boundary. The opt-in/acceptance
case is **not implemented or qualified here**. No env flag silently enables it.

## Evidence and limits

The existing native CI job keeps its Java 25 job names and adds Java 27 entries
on the same native amd64/arm64 runners. Every entry runs the entire existing
runtime suite, generates an SBOM, inventories both scanners and applies the same
blocking vulnerability gate. There is no continue-on-error or gate exemption.

The runtime suite uses a separately acquired OpenSSL 3.5.10 test CLI from pinned,
signed Red Hat RPMs because the Ubuntu host's CLI may lack hybrid support. It is
never added to the Trino image. It connects to Trino HTTPS with verified identity
and constrained offered groups. A bounded transparent relay decodes the fresh
ServerHello's **selected** key_share, supported_version and cipher, not the
ClientHello or list of supported algorithms. Only the initial ServerHello is
retained in memory; no packets, credentials or session keys are written out.

The actual Trino Java HTTPS JWKS operation is correlated to its dedicated test
endpoint and verified by a successful JWT SQL query. The existing Java default
JSSE mTLS probe reuses the process's TLS options and protected client identity,
checks a dedicated server and records its selected group. Both directions must
negotiate X25519MLKEM768 on Java 27's hybrid profile; Java 25 records X25519.
The classical profile is separately recreated and tested in both directions;
a hybrid-only inbound client is refused. TLS 1.2 is refused inbound and by the
Java outbound probe. The previous token, trust, cert, keystore, SQL and OPA tests
remain in place.

Acceptance is per revision and architecture, never implied by this document.
Consult the PR's native job logs and `runtime-*-<variant>` / `evidence-*-<variant>`
artifacts for actual results. Java 25 retains the original artifact names; only
the Java 27 artifacts have a variant suffix. The existing deferred-fix tracker
continues consuming the two Java 25 artifacts; Java 27 has the same blocking
scanner gate and independently retained evidence. A failed gate leaves that variant unqualified.

The Iceberg branch retains its REST/S3 TLS protocol fixtures and certificate
negatives on both variants. These fixtures do not assert selected PQ groups for
the Iceberg SDK clients or qualify live Lakekeeper/SeaweedFS integration.

Not covered: live Rauthy, Iceberg REST client mTLS, deployed REST/S3 catalogs,
multi-node coordinator/worker traffic, deployed OPA HTTPS, signature agility or
CNSA/FIPS compliance. Default JSSE flags do not prove every future SDK honors
this contract. The integration coordinator must update
`lakehouse-integration/docs/diagrams/pq-target.*` and its residual register after
review; no files or branches in that repository are changed here.

References: [Trino 484 deployment](https://github.com/trinodb/trino/blob/484/docs/src/main/sphinx/installation/deployment.md),
[minimum version guard](https://github.com/trinodb/trino/blob/484/core/trino-main/src/main/java/io/trino/server/TrinoSystemRequirements.java),
[Temurin release](https://github.com/adoptium/temurin27-binaries/releases/tag/jdk-27.0.1.1%2B4),
[owner plan §5–§8](https://github.com/datopsis/lakehouse-integration/blob/ed986f6/docs/PQ-PLAN.md#5-why-nginx-goes-in-front-of-trino-now).
