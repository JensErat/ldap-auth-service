# ldap-auth-service — Specification

**Status:** draft (v0.3)
**Repository:** `github.com/JensErat/ldap-auth-service`
**Binary:** `ldap-auth-service`
**Image:** `ghcr.io/jenserat/ldap-auth-service`
**Helm chart:** `oci://ghcr.io/jenserat/charts/ldap-auth-service`

A minimal Go LDAP authentication service for forward auth. Production pairing: Traefik (forwardAuth) → this service → Kanidm LDAP.

## 1. Goals and non-goals

**Goals**

- Authenticate HTTP Basic credentials against an LDAP directory and answer the forward-auth decision (`200` allow / `401` deny / `403` forbidden / `503` directory unavailable).
- One static Go binary, no runtime dependencies, distroless non-root container.
- Operator-only configuration (env / Helm values), never request-controlled.
- Prometheus metrics, structured logs, health and readiness probes.
- Integration tests against real LDAP servers plus a security-focused edge-case suite.
- Taskfile-driven CI/CD, GitHub Actions, Renovate, permissive license.

**Non-goals**

Login form/UI, sessions/cookies, MFA/Duo, Redis or any session store, LDAP writes or user management, OIDC/OAuth, nginx-specific `auth_request` mode, multi-directory tenancy, auth-response caching, TLS termination (Traefik terminates TLS).

## 2. Lessons learned from the reference implementations

References: [nginxinc/nginx-ldap-auth](https://github.com/nginxinc/nginx-ldap-auth) and [caltechads/nginx-ldap-auth-service](https://github.com/caltechads/nginx-ldap-auth-service).

| # | Lesson | Evidence | Requirement here |
|---|--------|----------|------------------|
| L1 | Request headers as configuration is dangerous | The nginxinc daemon reads `X-Ldap-URL/BindDN/BindPass/Template` per request; caltechads added `X-Authorization-Filter`, which its own docs call a bypass risk. | Zero request-controlled configuration. Only `Authorization` is read. |
| L2 | Base64 is not protection | The nginxinc cookie carries `base64(user:password)`; its README admits "very weak scrambling". | No cookies, no sessions, no credential storage. |
| L3 | LDAP filter injection is real | The nginxinc `query-injection` test sends `user1))(|(cn=user1`; fixed with `escape_filter_chars`. | Escape every substitution with `ldap.EscapeFilter`; startup filter validation; fuzz and integration tests. |
| L4 | Empty password = unauthenticated bind | nginxinc checks `if not ctx['pass']`; RFC 4513 allows anonymous-style bind with an empty password. | Reject empty/blank username or password before any LDAP call; test asserts no bind request is sent. |
| L5 | 401-for-everything hides outages | nginxinc returns 401 even for missing config or LDAP errors. | `401` credentials, `403` authorization, `503` directory down, `500` internal. Fail closed. |
| L6 | Per-request connects are costly; stale connections break | nginxinc dials per request; caltechads built a TTL connection pool. | Bounded search-connection pool with acquire health check, idle TTL, discard-on-error. |
| L7 | TLS needs explicit policy | caltechads added cert validation, CA file/dir and a TLS 1.2 fix; Kanidm is LDAPS-only. | Verify by default, optional CA file, explicit insecure opt-ins, min TLS 1.2, LDAPS and StartTLS. |
| L8 | Never log secrets or sensitive config | caltechads 2.0.4 stopped logging the full LDAP URL; 2.4.1 fixed status endpoints exposing internals. | Redaction policy, no credentials/DNs at info level, low-cardinality metrics, terse health endpoints. |
| L9 | Ambiguous search results must not silently pick one | Both references use `results[0]` after a warning. | More than one match is an error (fail closed). |
| L10 | Redirects and URL parameters are attack surface | caltechads 2.5.0 fixed an open redirect via the service URL. | No redirects in this design. |
| L11 | Real-LDAP tests catch what mocks miss | nginxinc tests slapd including LDAPS, StartTLS, referrals and injection; caltechads mostly mocks. | Real OpenLDAP and Traefik E2E in CI; Kanidm compatibility tier. |

## 3. Architecture and layout

```
cmd/ldap-auth-service/main.go        # serve (default), check-config, healthcheck, version
internal/config/                    # env parsing, validation
internal/ldap/                      # Authenticator interface, go-ldap implementation, search pool
internal/httpapi/                   # /auth handler, health, middleware, server
internal/metrics/                   # Prometheus collectors
internal/logging/                   # slog setup + redaction/header-safety helpers
internal/version/                   # build info
test/integration/                   # build tag `integration`
test/ldap/                          # test-only OpenLDAP image, LDIF + TLS fixtures
deploy/helm/ldap-auth-service/       # Helm chart
deploy/examples/traefik-kanidm/      # compose, Traefik dynamic config, Kanidm notes
docs/                               # configuration, deployment, security, development
Taskfile.yml  renovate.json  .golangci.yml  Dockerfile  LICENSE  README.md
```

Module `github.com/JensErat/ldap-auth-service`.

## 4. HTTP contract

One public listener `:8080` (`LISTEN_ADDR`), one admin listener `:9090` (`METRICS_ADDR`, empty disables). Plain HTTP; deploy behind Traefik only.

| Endpoint | Method | Behavior |
|---|---|---|
| `/auth` | any (body never read) | Forward-auth decision. |
| `/healthz` | GET | `200 ok` always (liveness). |
| `/readyz` | GET | `200` if LDAP connect+bind succeeds (cached 5 s), else `503`. |
| `/metrics` | GET | Prometheus, admin listener only. |
| other | any | `404`. |

### `/auth` decisions

| Condition | Status | Headers |
|---|---|---|
| No `Authorization`, non-Basic scheme, malformed base64, no colon, empty user/pass, over limits, invalid UTF-8 | `401` | `WWW-Authenticate: Basic realm="<AUTH_REALM>", charset="UTF-8"`, `Cache-Control: no-store` |
| LDAP says invalid credentials | `401` | same challenge |
| Credentials valid, authorization filter does not match | `403` | `Cache-Control: no-store` |
| LDAP unreachable/timeout/busy | `503` | `Cache-Control: no-store`, optional `Retry-After: 5` |
| Internal error (ambiguous user, unexpected result) | `500` | `Cache-Control: no-store` |
| Success | `200` | `X-Auth-User: <username>`, `X-Auth-Name: <full name>` when available and safe, `Cache-Control: no-store` |

Rules: empty body on `200`; short fixed plain-text bodies otherwise; `X-Content-Type-Options: nosniff`; never echo username, DN or LDAP error text. Limits: Basic header ≤ 8 KiB, username ≤ 256 bytes, password ≤ 1024 bytes, `MaxHeaderBytes` 64 KiB. Username must be valid UTF-8 without control characters; password must be valid UTF-8 without NUL. Timeouts: ReadHeader 5 s, Read 10 s, Write 15 s, Idle 60 s; LDAP bounded by `LDAP_REQUEST_TIMEOUT` via the request context.

## 5. LDAP authentication flow

**Connection roles**

- **Search pool:** pooled, always service-bound (`LDAP_BIND_DN`, or anonymous if unset). Only these are pooled.
- **Bind connection:** dialed fresh per request, bound as the user DN, closed immediately after the bind result. Never pooled or reused.

**Sequence**

1. Parse and sanity-check credentials (L4).
2. Acquire a search connection from the pool (health check; discard if closing).
3. User search: `LDAP_BASE_DN`, subtree, `SizeLimit=2`, filter from `LDAP_USER_FILTER` with the escaped username; request DN, username attribute, full-name attribute.
4. 0 results → `401`. More than 1 → `500`, log a warning (L9).
5. Dial a bind connection and simple-bind as the found DN with the supplied password. Failure → `401`. Close the connection.
6. If `LDAP_AUTHORIZATION_FILTER` is set: on the search connection (service-bound), base-scope search on the **user's DN** with the substituted filter. No result → `403`; LDAP error → `503`/`500`.
7. Return the search connection to the pool (it never left service-bound state).
8. Emit metrics, log the outcome.

**Ordering guarantee:** `403` is only possible after a successful user bind; a wrong password is always `401`, regardless of authorization outcome. The authorization search is never executed on a user-bound connection.

**Filter semantics**

- `LDAP_USER_FILTER`: placeholders `{username}` (escaped per request), `{username_attribute}`, `{fullname_attribute}` (startup). Must contain `{username}`.
- `LDAP_AUTHORIZATION_FILTER`: evaluated against the user's own entry; `{username}` is **optional** (e.g. `(memberOf=cn=vpn-users,ou=groups,dc=example,dc=com)` or `(authorizedService=vpn)`). Supported placeholders are the same three. Filters that need to search other entries (`(&(objectClass=group)(member=…))`) are documented as unsupported.
- Both templates are validated for LDAP syntax at startup.

Referrals are not chased by default (`LDAP_REFERRALS=false`). A referral-only search response yields no entries → `401` (fail closed); it is never followed unless explicitly enabled. The service never writes to LDAP.

## 6. Configuration (environment)

| Variable | Default | Notes |
|---|---|---|
| `LISTEN_ADDR` | `:8080` | |
| `METRICS_ADDR` | `:9090` | empty disables |
| `AUTH_REALM` | `Restricted` | quotes/control chars rejected |
| `LOG_LEVEL` / `LOG_FORMAT` | `info` / `json` | `json` or `text` |
| `TRUSTED_PROXIES` | empty | CIDRs; only these may supply `X-Forwarded-For` for logs/limiting |
| `RATE_LIMIT_RPS` / `RATE_LIMIT_BURST` | `0` / `0` | in-process limiter, off by default; Traefik is the recommended edge control |
| `LDAP_URL` | — **required** | `ldap://` or `ldaps://` |
| `LDAP_STARTTLS` | `false` | only with `ldap://`; error with `ldaps://` |
| `LDAP_ALLOW_PLAINTEXT` | `false` | plain `ldap://` without StartTLS refused unless true |
| `LDAP_CA_FILE` | empty | added to the system pool |
| `LDAP_INSECURE_SKIP_VERIFY` | `false` | allowed, warned, exported as config metric |
| `LDAP_BIND_DN` / `LDAP_BIND_PASSWORD` | empty | anonymous search if both empty; **either one alone is a config error** (a DN with empty password is an unauthenticated bind); `LDAP_BIND_PASSWORD_FILE` supported |
| `LDAP_BASE_DN` | — **required** | |
| `LDAP_USER_FILTER` | `({username_attribute}={username})` | |
| `LDAP_USERNAME_ATTRIBUTE` | `uid` | Kanidm: `name` or `spn` |
| `LDAP_FULLNAME_ATTRIBUTE` | `cn` | Kanidm: `displayname` |
| `LDAP_AUTHORIZATION_FILTER` | empty | no `{username}` required |
| `LDAP_REFERRALS` | `false` | |
| `LDAP_DIAL_TIMEOUT` / `LDAP_REQUEST_TIMEOUT` | `5s` / `10s` | |
| `LDAP_POOL_SIZE` / `LDAP_POOL_IDLE_TIMEOUT` | `5` / `60s` | |
| `SHUTDOWN_TIMEOUT` | `10s` | SIGTERM → graceful drain |

Invalid configuration exits non-zero with a clear message (`check-config` validates without serving). An unreachable LDAP at startup is not fatal: the process serves, readiness reports `503`, `/auth` fails closed.

## 7. Observability

Prometheus on the admin listener only (plus Go/process collectors), never labeled by user, DN or IP:

- `ldap_auth_requests_total{result}` — `ok`, `denied_credentials`, `denied_authorization`, `ldap_unavailable`, `bad_request`, `rate_limited`, `internal_error`
- `ldap_auth_request_duration_seconds{result}` histogram
- `ldap_auth_ldap_operations_total{operation,result}` and `..._duration_seconds{operation}` — `operation`: `connect`, `search`, `bind`; `result`: `success`, `invalid_credentials`, `timeout`, `error`
- `ldap_auth_ldap_ready` gauge, `ldap_auth_inflight_requests` gauge
- `ldap_auth_build_info{version,revision,go_version}` gauge
- `ldap_auth_config_info{tls,starttls,insecure_skip_verify,authorization_filter_enabled}` gauge (no secrets)

Logs (slog JSON): `time, level, msg, request_id, method, path, remote_ip, result, duration_ms, ldap_op, ldap_result_code, username` (username only on success). Never log `Authorization`, passwords, bind credentials or tokens; LDAP server messages only at debug. A test captures logs and asserts secrets are absent.

## 8. Security requirements and threat model

**Trust boundaries:** client (untrusted) → Traefik (trusted edge; terminates TLS, strips/sets `X-Forwarded-*`, forwards only `Authorization` to this service via `authRequestHeaders`) → ldap-auth-service (trusted; holds LDAP service credentials; plaintext HTTP inside the cluster) → LDAP server (trusted; sole source of truth). Assumptions: Traefik is the only network path to the service (NetworkPolicy); the cluster network is not itself a trust boundary; a compromised LDAP server or cluster node is out of scope. Basic credentials transit Traefik and this service in cleartext inside the cluster and are also forwarded to the upstream app by default unless Traefik strips them after forwardAuth (documented with a middleware-chain example).

- **S1** Empty/blank username or password rejected before LDAP (L4).
- **S2** All user input entering filters escaped; templates validated at startup; no request-controlled config (L1, L3).
- **S3** No credential persistence: no cookies, no credential/result cache (L2).
- **S4** LDAP TLS verified by default; explicit insecure opt-ins; min TLS 1.2; Kanidm via LDAPS.
- **S5** Uniform `401` for unknown user and wrong password; no dummy bind (residual timing difference documented); no enumeration via body, metrics or logs.
- **S6** Fail closed: any LDAP/internal error denies with `5xx`, never `200`.
- **S7** Input bounds, UTF-8 validation, control-character rejection, header-size limits. **Response-header values derived from directory attributes are validated too**: CR/LF/NUL rejected, the header is dropped (response stays `200`) rather than emitted.
- **S8** Least privilege: read-only LDAP usage, base-DN-scoped search, optional authz filter.
- **S9** Server timeouts; LDAP dial/request timeouts; search size/time limits.
- **S10** Container hardening: distroless, non-root, no shell, read-only rootfs, drop all capabilities, `RuntimeDefault` seccomp (Helm defaults).
- **S11** No public exposure: ClusterIP only; NetworkPolicy allows Traefik → 8080 and monitoring → 9090; no Ingress for this service.
- **S12** Supply chain: `go vet`, golangci-lint, gosec, govulncheck, CodeQL, Trivy, SBOM, cosign signature and provenance, dependency review, Renovate, actions pinned by SHA.
- **S13** N/A by design: CSRF, cookies, redirects, sessions.

## 9. Testing strategy

**Tier 1 — unit** (`task test`, race on): Basic parsing table tests; config validation (including bind DN XOR password); filter rendering/escaping; pool acquire/discard; handler status mapping with a fake authenticator; metrics label sets; log redaction; header-value sanitization.

**Tier 2 — in-process LDAP** (`gldap`): full flow; empty password (assert zero bind requests); injection payloads; ambiguous results; authorization filter (attribute on the user entry, `memberOf`); wrong password plus authz filter configured → assert `401` and no authz search; authz mismatch after a valid bind → `403`; LDAP error/timeout mapping; referral-only response → `401` and a second LDAP server receives no request.

**Tier 3 — containerized E2E** (testcontainers, `task test:integration`): test-only OpenLDAP image (Alpine + OpenLDAP, `test/ldap/`, pinned) + service container + Traefik + whoami. Asserts: valid credentials reach whoami with `X-Auth-User`; wrong/absent → `401` + challenge; authz mismatch → `403`; LDAP stopped → `503`; `/metrics` only on the admin port; readiness transitions; TLS with the correct CA works, wrong CA fails; plaintext refused unless enabled; `Authorization` stripped after forwardAuth reaches whoami without it. Test image references live in one `test/integration/images.env` covered by a Renovate regex manager; ARM64 notes in the development docs.

**Tier 4 — Kanidm compatibility** (`task test:integration:kanidm`): official `kanidm/server` image; service-account token (`dn=token`), a person with a POSIX password, a group. Runs against LDAPS :3636 with `LDAP_USERNAME_ATTRIBUTE=name`, `LDAP_FULLNAME_ATTRIBUTE=displayname`, `(&(class=account)(name={username}))`. Bootstrapping feasibility was confirmed by a spike. Runs nightly and as a release gate, not on every PR.

**Security case matrix** (Tiers 1–3): missing header; `Basic` with empty value; malformed base64; `Bearer`/`Digest`; username `*`, `)(uid=*)`, `admin)(&`, `\`, NUL, CR/LF, invalid UTF-8; password containing colons; empty password; empty username; 10 KiB username/password; duplicate `Authorization` headers; oversized header; fullname attribute containing CRLF; wrong password with authz configured (must be `401`); referral-only response; LDAP busy/unavailable; multiple matches; bad TLS cert; assert no secret in logs and no user label in metrics.

**Fuzzing** (`task test:fuzz`; short in CI, longer nightly): `FuzzBasicAuth`, `FuzzFilterTemplate`, `FuzzAuthorizationHeader`.

Coverage target: ≥ 80 % of `internal/...` statements from unit plus in-process integration.

## 10. Packaging and distribution

**Image** (`ghcr.io/jenserat/ldap-auth-service`): multi-stage `Dockerfile` (golang builder → `gcr.io/distroless/static-debian12:nonroot`, both digest-pinned), `CGO_ENABLED=0`, `-trimpath`, ldflags version/revision, OCI labels, multi-arch `linux/amd64,linux/arm64`, `EXPOSE 8080 9090`, `HEALTHCHECK` via `ldap-auth-service healthcheck`.

**Helm chart** (`deploy/helm/ldap-auth-service`, published as `oci://ghcr.io/jenserat/charts/ldap-auth-service`): Deployment (non-root, read-only rootfs, probes, ConfigMap/Secret checksum annotations, `terminationGracePeriodSeconds` greater than `SHUTDOWN_TIMEOUT`, PDB), Service (8080; metrics port), ConfigMap for non-secret env, optional Secret or `existingSecret` for `LDAP_BIND_PASSWORD`, ServiceAccount, optional ServiceMonitor, optional NetworkPolicy, resources/affinity/tolerations. No Ingress. `values.yaml` defaults `image.repository` to `ghcr.io/jenserat/ldap-auth-service`.

**Docs/examples**: Traefik `Middleware` with `authRequestHeaders: ["Authorization"]`, `authResponseHeaders: ["X-Auth-User","X-Auth-Name"]`, plus a middleware chain that strips `Authorization` before the backend; a Traefik `rateLimit` middleware; whoami router; Kanidm setup notes (LDAPS 3636, `dn=token`, base DN from the domain, `name`/`displayname`, `(class=account)`, `memberof` authorization); OpenLDAP variant.

## 11. CI/CD, Taskfile, Renovate

**Taskfile**: `fmt`, `fmt:check`, `lint`, `vet`, `test`, `test:race`, `test:integration`, `test:integration:kanidm`, `test:fuzz`, `cover`, `vuln`, `security`, `build`, `run`, `image`, `image:push`, `helm:lint`, `helm:template`, `helm:e2e`, `ci`, `ci:full`, `release`, `tools`, `clean`. Uses `deps`, `sources`/`generates`, `run: once`, `set: [pipefail]`, `dotenv`. Tool versions pinned as Taskfile vars with `# renovate:` comments, installed into `.bin/`.

**GitHub Actions** (actions pinned by SHA, least privilege):

- `ci.yml` (PR/push): setup Go from `go.mod`, setup Task, `task ci`, `task test:integration`, image build + Trivy scan, Helm lint/template + kubeconform.
- `helm-e2e.yml`: kind cluster + Traefik + chart + whoami + IngressRoute; assert the auth flow end to end.
- `release.yml` (`v*`): multi-arch buildx push to GHCR, cosign keyless signing, SBOM and provenance attestations, `helm package` then `helm push ... oci://ghcr.io/jenserat/charts`, cosign signature for the chart digest, GitHub release.
- `codeql.yml`, `dependency-review.yml`, nightly fuzz job, nightly Kanidm job.

**Trivy policy**: image scan fails on `HIGH`/`CRITICAL` with an available fix (`ignore-unfixed: true`); filesystem scan report-only initially.

**Renovate**: `config:recommended`, gomod (grouped, `gomodTidy`), github-actions (grouped), dockerfile/docker-compose images pinned by digest, regex manager for Taskfile tool versions and `test/integration/images.env`; automerge non-major after CI.

## 12. License

**Apache-2.0**, SPDX headers in source files. Rationale: permissive like the BSD/MIT references, plus an explicit patent grant and trademark clause, appropriate for infrastructure software. Dependencies must pass an allowlist check (Apache-2.0, MIT, BSD-2/3, ISC).

## 13. Acceptance criteria

1. `task ci` passes from a clean checkout; `task test:integration` passes on a Docker host; `task helm:e2e` passes on kind.
2. All security-matrix cases pass; fuzz targets run 60 s without crashes; race detector clean.
3. Image is multi-arch, non-root, shell-less, < 25 MB, signed, with SBOM; Helm chart installs on kind and Traefik forwards auth to whoami.
4. Against real Kanidm: valid user → `200` + `X-Auth-User`; wrong password → `401`; non-member → `403`; Kanidm stopped → `503`.
5. No secret appears in logs (automated assertion).
6. Renovate opens grouped PRs for Go modules, Actions, base images and test images; CI gates them.

**Release blockers**: every L3/L4 security case; wrong password with authz configured → `401`; CRLF-bearing directory attribute never emitted as a header; authorization is evaluated only after a successful bind on a service-bound connection.

## 14. Deferred and future work

- **Auth cache: deferred.** No positive authentication cache in v1. Every `/auth` call does the LDAP work; the search pool absorbs connection cost. Revisit only if measured latency demands it, and then with a documented revocation window.
- Cross-entry authorization filters (`(&(objectClass=group)(member=…))`) are unsupported; only filters evaluated against the user's own entry are.
- No login UI/sessions (see non-goals); if ever added, it must not reintroduce the L1/L2/L10 failure modes.
