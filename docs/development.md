# Development

How to build, test and release `ldap-auth-service` locally.

## Prerequisites

- **Go 1.27+** (`go.mod` pins the toolchain; `go env` should report 1.27 or
  newer).
- **[Task](https://taskfile.dev) v3** - all workflows are Taskfile-driven.
- **Docker** with buildx - integration tests, image builds and the release dry
  run.
- **Helm 3.8+** and **kubeconform** - `task helm:lint`, `task helm:template`.
- **kubectl** and **kind** - reproducing the kind E2E workflow locally.
- **Trivy** - `task release:scan`.

Install the pinned Go tools (golangci-lint, govulncheck) into `.bin/`:

```sh
task tools
```

## Common tasks

`task --list` shows the authoritative list. The main ones:

| Task | What it does |
| --- | --- |
| `task fmt` | `gofmt -w .` |
| `task fmt:check` | Fail if any file is not gofmt-formatted |
| `task vet` | `go vet ./...` |
| `task lint` | golangci-lint (`.golangci.yml`, includes gosec) |
| `task vuln` | govulncheck |
| `task test` | Unit tests |
| `task test:race` | Unit tests with the race detector |
| `task cover` | Coverage profile and per-function summary |
| `task test:integration` | Containerized integration tests (Docker) |
| `task test:integration:kanidm` | Kanidm compatibility tier (Docker) |
| `task test:ldap:image` | Build the test-only OpenLDAP fixture image |
| `task build` | Static binary in `bin/ldap-auth-service` |
| `task run` | `go run ./cmd/ldap-auth-service serve` |
| `task ci` | `fmt:check`, `vet`, `lint`, `vuln`, `test:race`, `build` |
| `task deploy:image` | Build the container image for the local platform |
| `task deploy:image:push` | Multi-arch image push (`linux/amd64,linux/arm64`) |
| `task helm:lint` / `task helm:template` | Lint / render + kubeconform the chart |
| `task release:dry-run` | Build the image locally and package the chart, no push |
| `task release:scan` | Local image build + Trivy (HIGH/CRITICAL, fixed only) |
| `task clean` | Remove `bin/` and `coverage.out` |

The binary has four commands: `serve` (default), `check-config`, `healthcheck`
and `version`.

## Test tiers

### 1. Unit tests

```sh
task test          # go test ./...
task test:race     # race detector, what CI runs
task cover         # coverage
```

They cover Basic-auth parsing, configuration validation, filter rendering and
escaping, the connection pool, handler status mapping with a fake
authenticator, metrics label sets, log redaction and response-header
sanitization. The in-process LDAP tests (using `gldap`) live in
`internal/ldap/client_test.go` and cover the full authentication flow,
injection payloads, ambiguous results, authorization behavior, timeout
mapping and empty-password handling. The specification targets at least 80%
statement coverage of `internal/...` from the unit and in-process tiers.

### 2. Containerized integration tests

```sh
task test:integration
```

Requires a Docker daemon. The harness builds the service image and the
test-only OpenLDAP fixture (`test/ldap/`), starts them on a Docker network with
Traefik and whoami, and covers:

- `test/integration/forwardauth_test.go` - Traefik ForwardAuth: `401`
  challenge, `200` with `X-Auth-User`/`X-Auth-Name`, wrong password, `403` for
  a non-member, CRLF full name not forwarded, `Authorization` stripped before
  whoami.
- `test/integration/security_test.go` - credential edge cases, empty password
  sends no bind, injection payloads, log/metric secret leakage.
- `test/integration/tls_test.go` - LDAPS with correct/wrong CA, StartTLS.
- `test/integration/readiness_test.go` - `/readyz` transitions and `503` when
  the directory is down.
- `test/integration/http_test.go` - probes, admin-only `/metrics`, malformed
  credentials, 404.
- `test/integration/config_test.go` - plaintext LDAP policy through
  `check-config`.

Test image references are pinned in `test/integration/images.env` and updated
by Renovate. On ARM64 hosts every pinned image needs an arm64 manifest; if one
is amd64-only, run this tier on an amd64 machine or with emulation enabled.

### 3. Kanidm compatibility tier

```sh
task test:integration:kanidm
```

Requires Docker and pulls the official `kanidm/server` and `kanidm/tools`
images. It provisions a Kanidm domain, a POSIX-password user in a group, and a
read-only service account token, then runs the service against LDAPS on 3636
with `LDAP_BIND_DN=dn=token`, `LDAP_USERNAME_ATTRIBUTE=name`,
`LDAP_FULLNAME_ATTRIBUTE=displayname`, `(&(class=account)(name={username}))`
and `memberof` authorization. It asserts `200` + identity headers, `403` for a
non-member, `401` for a wrong password and `503` when Kanidm is stopped. A
second service instance uses
`(&(|(class=account)(class=service_account))(name={username}))` with
`LDAP_TOKEN_BIND_DN=dn=token` and proves that a service account authenticates
with its API token, that the token cannot claim another account, and that a
wrong token is rejected. Application passwords are exercised end to end too: a
reset token drives the credential REPL to set a password and register a TOTP
(the harness computes the codes from the printed secret), the person logs in,
mints an application password, and the service authenticates it through
`LDAP_USER_DN_TEMPLATE`.

It runs nightly and on demand in the `Integration` workflow, and as a release
gate in the release workflow - not on every PR.

### 4. Kind E2E

The full Helm/kind forward-auth flow is `.github/workflows/helm-e2e.yml`
(triggered on PRs that touch non-docs files, and manually). There is **no
Taskfile task** for it yet; to reproduce locally, create a kind cluster and
follow the workflow steps:

```sh
kind create cluster --name e2e
# build/load the service and OpenLDAP fixture images, install Traefik,
# deploy the chart + whoami + ForwardAuth Middleware/IngressRoute
```

The workflow also documents the throwaway CA generation and the exact
assertions (401 challenge, wrong password 401, valid credentials 200 with
`X-Auth-User: alice`).

## Fuzzing

Fuzzing is **not implemented yet**: there are no fuzz targets in the tree and
no `test:fuzz` Taskfile task. The specification defines `FuzzBasicAuth`,
`FuzzFilterTemplate` and `FuzzAuthorizationHeader`. Once they land, run a
target directly, for example:

```sh
go test -fuzz=FuzzBasicAuth -fuzztime=60s ./internal/httpapi
```

The specification plans a short fuzz run in CI and a longer nightly run;
neither exists yet.

## Release dry run

Everything the release workflow does can be rehearsed locally:

```sh
task release:dry-run   # build the image locally (--load) and package the chart
task release:scan      # same build, then Trivy HIGH/CRITICAL (fixed only)
```

Requires Docker with buildx, Helm and (for the scan) Trivy. The version comes
from the nearest git tag with the leading `v` stripped, or `0.0.0-dev` without
a tag. Override it through the environment:

```sh
RELEASE_VERSION=0.1.0 task release:dry-run
```

`release:image` and `release:chart` can also be run individually; `DRY_RUN=true`
keeps both local. See [../deploy/README.md](../deploy/README.md) for the full
release pipeline, signing and registry details.

## Worktree and pull-request workflow

- `main` is the integration branch. Develop on a short-lived branch and merge
  through a pull request; the workflows in `.github/workflows/` (`CI`,
  `Integration`, `Helm`, `Kind E2E`) must pass.
- Failed runs of those workflows (and `Release`) are collected by
  `.github/workflows/ci-failure-tracker.yml`: the first failure opens an issue
  labeled `ci-failure`, later ones append a comment with the run link. Close it
  by hand after triage - it is never closed automatically.
- Parallel workstreams use `git worktree`, so each checkout has its own working
  directory but shares the repository:

  ```sh
  git worktree add ../ldap-auth-docs -b docs/guides
  cd ../ldap-auth-docs
  task ci
  git commit -am "docs: ..."
  git push -u origin docs/guides
  ```

  Run `task` from the worktree root; the Taskfiles are resolved relative to it.
- Keep commits focused and messages descriptive - GitHub release notes are
  generated from them. Do not move published tags; cut a new patch release
  instead.
- Go code must be gofmt-formatted, vet-clean and lint-clean, with an
  `SPDX-License-Identifier: Apache-2.0` header. Behavior changes should come
  with tests in the appropriate tier.
- Documentation changes: keep relative links resolvable, keep documented
  commands and environment variables in sync with the Taskfiles and
  `internal/config/config.go`, and never edit [spec.md](spec.md) to describe
  reality - update the other docs instead (the spec is the design record).

## Repository layout

```text
cmd/ldap-auth-service/    main, serve/check-config/healthcheck/version
internal/config/          environment parsing and validation
internal/ldap/            authenticator, go-ldap client, search pool
internal/httpapi/         /auth handler, probes, middleware, server, header safety
internal/metrics/         Prometheus collectors
internal/logging/         slog setup
internal/version/         build info
test/integration/         containerized E2E (build tag integration)
test/ldap/                test-only OpenLDAP image, LDIF and TLS fixtures
deploy/helm/              Helm chart
deploy/examples/          Traefik/Kanidm compose example
docs/                     this documentation and the specification
```
