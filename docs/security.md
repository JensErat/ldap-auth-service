# Security

This page describes the threat model, the implemented controls, the residual
risks, and how credentials are handled. To report a vulnerability, follow
[SECURITY.md](../SECURITY.md) - never open a public issue for a suspected
vulnerability.

## Threat model and trust boundaries

```text
client (untrusted)
   |  HTTPS
   v
reverse proxy, e.g. Traefik (trusted edge: terminates TLS, normalizes
   |      X-Forwarded-*, forwards only Authorization to the auth service)
   v
ldap-auth-service (trusted: holds the LDAP service credential; plain HTTP
   |                 on the local network; no persistence)
   v
LDAP server (trusted: sole source of truth for identity and authorization)
```

Assets:

- user passwords in transit (Basic credentials),
- the LDAP service-account DN/password or API token,
- the directory's integrity as the authorization source,
- availability of the protected upstream application.

Assumptions:

- The reverse proxy is the only network path to the service (for example
  enforced by a Kubernetes NetworkPolicy or a firewall), and the upstream
  application is only reachable through it.
- The local network is **not** a trust boundary: Basic credentials travel
  in cleartext between the proxy and this service, and between the service
  and the directory unless LDAPS/StartTLS is used.
- A compromised LDAP server, a compromised host, a compromised reverse
  proxy, or an attacker with the service-account token is out of scope.
- The directory is authoritative: if it says a user is valid, that is the
  truth this service propagates.

Attacker capabilities considered: unauthenticated network clients able to send
arbitrary HTTP requests (methods, headers, bodies, oversized or malformed
Basic credentials, LDAP filter metacharacters, invalid UTF-8); an authenticated
low-privilege directory user trying to escalate; an attacker able to observe
logs or metrics.

## Controls

The specification numbers the controls S1-S13 (see
[spec.md](spec.md) section 8). What the implementation does today:

| # | Control | Implementation |
| --- | --- | --- |
| S1 | Empty/blank credentials rejected before LDAP | Empty or whitespace-only username, empty password, invalid UTF-8 and control characters are rejected in the HTTP layer; the LDAP client also refuses empty user/password. Integration tests assert an empty password sends no bind request. |
| S2 | Filter injection prevented | Every `{username}` substitution uses `ldap.EscapeFilter`. Templates are compiled with `ldap.CompileFilter` at startup; unknown placeholders are rejected. No request data ever configures the service (only `Authorization` is read). |
| S3 | No credential persistence | No cookies, sessions, credential or result cache. The user's password exists only in memory for the duration of one request; the user bind connection is closed immediately. |
| S4 | TLS verified by default | System roots plus optional `LDAP_CA_FILE`; minimum TLS 1.2; LDAPS or StartTLS; plaintext requires an explicit `LDAP_ALLOW_PLAINTEXT=true`; `LDAP_INSECURE_SKIP_VERIFY` is an explicit, warned opt-in. |
| S5 | No user enumeration via responses | Uniform `401` for unknown user and wrong password; no dummy bind (the timing difference is a documented residual risk, below); no user data in bodies, metrics or logs (the access log has no username field at all). |
| S6 | Fail closed | Any LDAP or internal error results in `503` or `500`, never `200`. Ambiguous user matches are an error. Referral-only responses are treated as no match. |
| S7 | Input bounds and output sanitization | Basic header <= 8 KiB, username <= 256 bytes, password <= 1024 bytes, `MaxHeaderBytes` 64 KiB; UTF-8 validation; `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`. `X-Auth-User`/`X-Auth-Name` values are rejected if they contain CR/LF/NUL and the header is dropped (response stays `200`). |
| S8 | Least privilege | Read-only LDAP usage (searches and binds only, never writes); user search scoped to `LDAP_BASE_DN`; optional authorization filter narrows access further. Use a service account with read-only access. |
| S9 | Bounded resources | HTTP server timeouts; LDAP dial timeout; per-request LDAP deadline used as search time limit; search size limits (2 for user search, 1 elsewhere); bounded connection pool. |
| S10 | Container hardening | Distroless static image, non-root (`65532`), no shell, read-only root filesystem, all capabilities dropped, `RuntimeDefault` seccomp (chart defaults). |
| S11 | No public exposure | The service has no public route of its own (ClusterIP or plain container network); network policy or firewall allows only the reverse proxy to 8080 and monitoring to 9090. |
| S12 | Supply chain | Actions pinned by SHA; `gosec` via golangci-lint; `govulncheck` (`task vuln`); Trivy scan of release images; SBOM attestation, buildx provenance, and keyless cosign signatures for image and chart; Renovate-managed dependencies. CodeQL and dependency review are specified but not yet part of the workflow set. |
| S13 | N/A by design | No CSRF surface (no cookies, no sessions), no redirects, no state-changing endpoints. |

## Residual risks

These are known and accepted for the current release; they are documented
rather than silently ignored.

1. **Timing and enumeration side channels.** Responses are uniform, but an
   unknown user costs one directory search while a known user with a wrong
   password costs a search plus a fresh dial and bind. An attacker who can
   measure latency precisely may distinguish the two. There is no dummy bind by
   design (it would add load and its own timing profile). Rate limiting at the
   edge is the practical mitigation.
2. **Per-request LDAP cost.** There is no authentication cache (deferred by
   design). Every `/auth` request performs a search, a user bind and,
   if configured, an authorization search. `LDAP_POOL_SIZE` caps concurrent
   requests, and the pool absorbs connection setup, but an attacker can still
   generate directory load and latency. Put rate limiting in front (Traefik,
   or whatever your proxy provides).
3. **Basic credentials are forwarded upstream unless stripped.** The
   reverse proxy passes the original request (including `Authorization`) to
   the backend after forward auth succeeds. Strip the header after the auth
   middleware (the Traefik chain example is in [deployment.md](deployment.md)).
   On the local network the credentials are also in cleartext on the
   proxy-to-service hop (plain HTTP by design).
4. **In-process rate limiting and trusted proxy handling are deferred.**
   `RATE_LIMIT_RPS`, `RATE_LIMIT_BURST` and `TRUSTED_PROXIES` are parsed and
   validated, but not enforced or applied; the service logs a warning when they
   are set. Use your proxy's rate limit and do not rely on client-IP
   attribution inside the service.
5. **First release is untested in the field.** No image or chart has been
   published yet. Treat the first tag as a canary, not as a battle-tested
   release, and follow the checklist below.
6. **The LDAP service credential is powerful.** The token can read the user
   entries it searches. Anyone who can read the pod environment or the Secret
   has that access. Scope the service account to the minimum, and use
   `existingSecret` with your secret manager rather than committing values.
7. **Debug logs.** `LOG_LEVEL=debug` includes LDAP error details from the
   server. They never include passwords or `Authorization`, but they may
   include DN fragments. Do not ship debug logs to long-term storage.
   Automated tests assert the no-secret property: the unit test
   `TestAuthDoesNotLogSecretsAtInfo` and the integration case
   `logs and metrics do not leak secrets` (run at debug level) check that no
   password, token or `Authorization` value appears in logs or metrics.
8. **Opt-in insecure settings.** `LDAP_INSECURE_SKIP_VERIFY=true` and
   `LDAP_ALLOW_PLAINTEXT=true` disable protections by operator choice; both are
   visible in configuration and (for skip-verify) in the config metric.

Not vulnerabilities by design: no MFA, no sessions, no login UI, no OAuth /
OIDC, no LDAP writes, no multi-directory tenancy, no cross-entry authorization
filters.

## Credential handling

- **User credentials:** read from exactly one `Authorization` header per
  request, used for one user bind, then discarded. Never logged, never
  stored, never put in metrics. Duplicate `Authorization` headers are
  rejected. Passwords may contain colons; the first colon separates username
  and password.
- **Service credential:** `LDAP_BIND_PASSWORD`, or the content of
  `LDAP_BIND_PASSWORD_FILE` (mutually exclusive). Provide it through a secret
  mechanism (for example the chart's Secret or `existingSecret` in Kubernetes). `LDAP_BIND_DN` without a password is
  a startup error to prevent an unauthenticated bind.
- **Response headers:** `X-Auth-User` and `X-Auth-Name` are sanitized before
  being emitted; unsafe values are dropped, not escaped.
- **Logging and metrics:** secrets, `Authorization`, bind credentials and
  tokens are never logged. The access log records method, path, status,
  result, duration, peer address and request ID - no username. Metrics are
  low-cardinality and carry no user, DN or IP labels.

## Supervised-canary checklist for the first tag

Run this before announcing the first release, on a disposable environment with
a directory replica (or the Kanidm compatibility tier):

- [ ] The release tag is protected and the release workflow completed both
      gates (Trivy scan, Kanidm tier) before publishing.
- [ ] Verify the image and chart signatures with `cosign verify` and the
      expected workflow identity; check the SBOM attestation.
- [ ] Install the chart from the OCI registry on a clean namespace; pods become
      ready and `/readyz` returns 200.
- [ ] Through the reverse proxy: valid member -> `200` with `X-Auth-User` and
      `X-Auth-Name`; non-member -> `403`; wrong password -> `401`; unknown user
      -> `401`; directory stopped -> `503`; no `Authorization` at the backend.
- [ ] Empty password: no bind request appears in the directory logs.
- [ ] `/metrics` is reachable only on 9090; no username, DN or IP labels; logs
      contain no password, token or `Authorization` value at `debug`.
- [ ] Network policy: direct access from another network or namespace is
      blocked, while the proxy and Prometheus work.
- [ ] LDAPS with the correct CA succeeds; with a wrong CA it fails closed;
      plaintext LDAP is refused without `LDAP_ALLOW_PLAINTEXT`.
- [ ] Rolling upgrade with two replicas causes no failed requests; if you
      deploy with Helm, `helm rollback` returns to the previous revision.
- [ ] During pod termination, in-flight requests finish within
      `SHUTDOWN_TIMEOUT` (10s default, 30s grace period).
