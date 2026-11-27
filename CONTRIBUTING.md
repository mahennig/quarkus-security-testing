# Contributing

Thanks for your interest! Issues and pull requests are welcome.

## Before you open a pull request

- Requirements: JDK 21 and Docker.
- Run `./gradlew build`. It must pass, including `verifyInsecureDemoFails`.
- If you touch the ZAP setup, also run `./gradlew :example-app:zapScan`.
- Every new security test must be able to fail: show it against the `insecure-demo` profile
  (and extend that profile if needed) or with a positive control.
- New entries in `example-app/zap/allowlist.txt` need a reason.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/), in English.

## Security issues

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in a
public issue.
