# Contributing

Thanks for helping improve `ldap-auth-service`.

## Before you start

- Read the [specification](docs/spec.md) for the design and non-goals. The spec
  is the design record - do not rewrite it to match reality; update the user
  documentation instead.
- For anything substantial, open an issue first so the approach can be agreed
  on before you invest in it.

## Development

Prerequisites and the full task list are in [docs/development.md](docs/development.md).
In short: Go 1.27+, Task v3 and Docker.

```sh
task ci                 # fmt check, vet, lint, govulncheck, race tests, build
task test:integration   # containerized E2E (Docker)
```

Changes that affect LDAP behavior should also run the Kanidm tier when you can:

```sh
task test:integration:kanidm
```

### Dependency pinning

Every external dependency is pinned to an exact version, plus a digest/SHA
where the ecosystem has one. Renovate updates the pins (see `renovate.json`);
never introduce a floating tag such as `latest` or `v3`.

| Dependency | Pin |
| --- | --- |
| Container images (Dockerfile, compose, `test/integration/images.env`) | `major.minor.patch` tag + `@sha256:` digest |
| GitHub Actions | full commit SHA (release in the trailing comment) |
| Go modules | exact module version, verified by `go.sum` |
| Go-installed tools (`go install`) | exact version, verified by the Go checksum database |
| Helm charts, npm packages, CI tool versions | exact version |
| GitHub runners | explicit `ubuntu-24.04` label (hosted runners have no digest) |

Dockerfile `# syntax=` directives are pinned the same way as images. A pin
that cannot carry a digest (for example the distroless `nonroot` tag, which has
no versioned tag) still carries the digest; the tag is kept as descriptive as
the upstream project allows.

## Pull requests

- Branch from `main` and open a pull request; CI must pass.
- Keep the change focused. Include tests for behavior changes (unit, and the
  integration tier when the LDAP flow is involved).
- Go code must be gofmt-formatted and carry an
  `SPDX-License-Identifier: Apache-2.0` header.
- Update the docs (`README.md`, `docs/*.md` except `docs/spec.md`) when
  commands, configuration or behavior change, and keep relative links valid.
- Do not move published tags; a bad release is fixed by a new patch release.

## Reporting security issues

Never open a public issue for a suspected vulnerability - see
[SECURITY.md](SECURITY.md).

## License

Contributions are accepted under the Apache-2.0 license (see
[LICENSE](LICENSE)).
