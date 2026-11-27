# Security Policy

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Report vulnerabilities privately through GitHub's private vulnerability reporting:

1. Open the repository's **Security and quality** tab.
2. Click **Report a vulnerability** and fill in the form.

See GitHub's guide
[Privately reporting a security vulnerability](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
for details.

## Scope

This repository contains an example application and test helpers. The example application is
not meant for production use. Some parts are intentionally insecure for testing purposes and are
not vulnerabilities:

- the `insecure-demo` configuration profile (only allowed in tests, see the README),
- the test-only Keycloak realm, its passwords and its RSA signing key in
  `example-app/src/test/resources/keycloak/`.

Reports about the test helpers (for example a check that passes although it should fail) are
welcome.

## Supported versions

Only the latest state of the `main` branch is maintained.
