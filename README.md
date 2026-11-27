# quarkus-security-testing

Automated security tests for a Quarkus REST API, as a runnable example and a small set of
reusable test helpers. Everything runs as part of a normal Gradle build: authentication and
authorization against a real Keycloak, object-level access (BOLA/IDOR), token validation,
security headers, and an OWASP ZAP scan as a separate CI job.

The project is purely defensive: it contains test and verification logic only.

## Prerequisites

- JDK 21
- Docker (Testcontainers starts Keycloak via Quarkus Dev Services, and ZAP)

The Gradle wrapper (Gradle 9.9.2) is included. The project uses the Quarkus LTS stream
(platform 3.40.1.2). Dev Services for Keycloak starts `quay.io/keycloak/keycloak:26.7.4`,
the scan uses `zaproxy/zap-stable:2.17.0`.

## Quick start

```shell
# Build, unit tests, Keycloak-backed security tests and the negative examples
./gradlew build

# OWASP ZAP scan (slow, pulls the ZAP image); reports in example-app/build/reports/zap/
./gradlew :example-app:zapScan

# Fail only on alerts of risk MEDIUM or higher (INFORMATIONAL, LOW (default), MEDIUM, HIGH)
./gradlew :example-app:zapScan -Pzap.failOnRisk=MEDIUM

# Run the example app in dev mode on http://localhost:8080 with the test realm in Keycloak
./gradlew :example-app:quarkusDev
```

## What is tested

| Test (in `example-app`)    | What it checks | OWASP API Security Top 10 (2023) |
|----------------------------|----------------|----------------------------------|
| `AuthorizationMatrixTest`  | Every endpoint × identity (anonymous, user, admin) answers exactly 200/201/204, 401 or 403 as listed in a readable table in the test | [API5:2023 Broken Function Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization/) |
| `BolaTest`                 | alice can neither read, update nor delete bob's note; a foreign note is indistinguishable from a missing one | [API1:2023 Broken Object Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) |
| `TokenValidationTest`      | Expired token, wrong or missing audience, wrong issuer, payload changed after signing, flipped signature bit, unknown signing key, `alg: none` and HS256 algorithm confusion are rejected with 401; two positive controls are accepted | [API2:2023 Broken Authentication](https://api-security.owasp.org/editions/2023/en/0xa2-broken-authentication/) |
| `SecurityHeadersTest`      | `X-Content-Type-Options`, `Content-Security-Policy`, `Referrer-Policy`, `Cross-Origin-Resource-Policy` and `Cache-Control: no-store` on success and error responses; no `Server` or `X-Powered-By` header | [API8:2023 Security Misconfiguration](https://api-security.owasp.org/editions/2023/en/0xa8-security-misconfiguration/) |
| `ZapBaselineScanTest` (tag `zap`) | Passive ZAP scan of all endpoints from the OpenAPI description, authenticated as alice; fails on alerts at or above a threshold unless allowlisted | Passive checks, mostly [API8:2023](https://api-security.owasp.org/editions/2023/en/0xa8-security-misconfiguration/) |
| `insecureDemoTest` + `verifyInsecureDemoFails` | The same suite against a deliberately insecure profile must fail (see below) | – |

### Design decisions

- **Real tokens.** The tests use real access tokens from a Keycloak container (Dev Services for
  Keycloak with `KeycloakTestClient`, as recommended in the Quarkus OIDC guides) instead of
  mocked identities.
- **Claim checks with a valid signature.** The test realm imports a test-only RSA signing key
  (`example-app/src/test/resources/keycloak/`). Tokens with a wrong `exp`, `aud` or `iss` are
  signed with that key, so a 401 can only come from the claim check, not from the signature.
  The key exists only for tests and must never be used elsewhere.
- **404 instead of 403 for foreign notes.** A note of another user answers `404 Not Found`,
  exactly like a missing note. A 403 would confirm that the ID exists and allow enumeration.
- **Deny by default.** `quarkus.security.jaxrs.deny-unannotated-endpoints=true`: an endpoint
  without a security annotation is not reachable.
- **No HSTS test.** The application only serves plain HTTP here (TLS is expected to be
  terminated in front of it), and browsers ignore `Strict-Transport-Security` on non-HTTPS
  responses ([RFC 6797, section 8.1](https://www.rfc-editor.org/rfc/rfc6797#section-8.1)).
  Test HSTS where TLS is terminated.

### Negative examples: proving the tests can fail

The config profile `insecure-demo` (in `application.properties`, parent profile `test`)
deliberately breaks the application: the admin endpoint accepts any authenticated user, the
ownership check is disabled, the CSP header is missing, a `Server` banner is sent, and expired
tokens from any issuer are accepted.

`./gradlew build` runs the whole suite a second time against this profile
(`insecureDemoTest`, failures are expected there) and `verifyInsecureDemoFails` fails the build
unless `AuthorizationMatrixTest`, `BolaTest`, `TokenValidationTest` and `SecurityHeadersTest`
all report failures. The test output of that second run therefore contains `FAILED` lines; that
is intended.

The profile can never be active outside of tests: `InsecureDemoGuard` stops the application at
startup if it is enabled in any launch mode other than `TEST`.

### OWASP ZAP scan

`ZapBaselineScanTest` starts the official ZAP image with Testcontainers and runs
[`zap-api-scan.py`](https://www.zaproxy.org/docs/docker/api-scan/) against the app's OpenAPI
description (`/q/openapi`, from `quarkus-smallrye-openapi`). The container reaches the app on the
host through `Testcontainers.exposeHostPorts` and `host.testcontainers.internal`.

- `-S` (safe mode) limits the run to a passive baseline scan: no active attacks.
- Requests carry alice's access token via ZAP's
  [`ZAP_AUTH_HEADER_VALUE`/`ZAP_AUTH_HEADER_SITE`](https://www.zaproxy.org/docs/getting-further/authentication/handling-auth-yourself/)
  environment variables, so protected endpoints are scanned with a valid session.
- Alerts at or above `zap.failOnRisk` fail the test unless their plugin ID is listed in
  [`example-app/zap/allowlist.txt`](example-app/zap/allowlist.txt) together with a reason.
  Allowlist entries that match no alert are reported.
- HTML and JSON reports are written to `example-app/build/reports/zap/`.

The first scan of this project reported a missing `Cross-Origin-Resource-Policy` header
(rule 90004); it is now set and covered by `SecurityHeadersTest`.

## Reusable helpers: `security-tests-lib`

| Class | Purpose |
|-------|---------|
| `authz.AuthzMatrix` | Parses a Markdown table (`\| Method \| Path \| <identity> ... \|`) into one JUnit test case per cell |
| `tokens.JwtTampering` | `alg: none` copy, payload replaced after signing, flipped signature bit |
| `tokens.TestKeys` | Loads PEM test keys and finds the `kid` an identity provider assigned to a key via its JWKS |
| `headers.SecurityHeaderAssertions` | REST Assured `ResponseSpecification`s for required and forbidden headers |
| `zap.ZapApiScan` | Runs `zap-api-scan.py` in Docker against an app on the host, optionally with an `Authorization` header |
| `zap.ZapReport` | Evaluates a ZAP JSON report against a risk threshold and an allowlist |

The library is used by `example-app` as a project dependency; it is not published to a
repository.

## Continuous integration

- `.github/workflows/build.yml`: `./gradlew build` on every push and pull request.
- `.github/workflows/zap.yml`: the ZAP scan weekly, on pull requests and on demand; the report
  is uploaded as the `zap-report` artifact.
- Actions are pinned to commit SHAs (version in a comment), permissions are `contents: read`,
  no secrets are needed. Dependabot updates Gradle dependencies and GitHub Actions weekly.

## Limitations

- A ZAP baseline scan is not a penetration test. It runs passive rules only, as a single user
  (alice), so admin-only endpoints answer 403 to it.
- Not covered: rate limiting / resource consumption (API4:2023, see below), object property
  level authorization (API3:2023), business flows (API6:2023), SSRF (API7:2023), inventory
  management (API9:2023) and unsafe consumption of third-party APIs (API10:2023).
- **Rate limiting is open.** The app has no login endpoint of its own (login happens at
  Keycloak). The core extension SmallRye Fault Tolerance offers `@RateLimit`, but it limits
  globally, not per client, which makes it weak as a security control. A per-client limit
  would need a Quarkiverse extension, which this project does not evaluate yet.
- The notes are stored in memory; the example is not meant for production use.
- The tests and the ZAP scan were run locally on Windows 11 with Docker Desktop.

## Project structure

```
.
├── example-app/                      Quarkus REST app (OIDC, roles user/admin, notes API)
│   ├── src/main/…                    resources, InsecureDemoGuard, application.properties
│   ├── src/test/java/…/example/      security tests and app-specific helpers (support/)
│   ├── src/test/resources/keycloak/  test realm and test-only signing key
│   └── zap/allowlist.txt             accepted ZAP alerts with reasons
├── security-tests-lib/               reusable test helpers (see above)
├── .github/                          CI workflows and Dependabot
└── gradle/, gradlew                  Gradle wrapper
```

## License

[Apache License 2.0](LICENSE)
