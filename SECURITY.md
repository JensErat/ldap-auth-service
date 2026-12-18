# Security policy

## Supported versions

`ldap-auth-service` is pre-1.0 and only the latest release is supported.
Security fixes are shipped in a new patch release of the current line; there
are no backports to older minor versions. The `main` branch contains the
latest code and is where fixes land first.

No release has been published yet. Until the first tag exists, the supported
code is `main` at the latest commit.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately**:

- Use GitHub's private vulnerability reporting: repository **Security** tab ->
  **Report a vulnerability** (this opens a private advisory), or
- contact the maintainer directly if that is unavailable.

Do **not** open a public issue, pull request or discussion for a suspected
vulnerability.

Please include:

- affected version, tag or commit,
- the configuration that matters (URL scheme, StartTLS/plaintext, bind mode,
  authorization filter on/off),
- a description of the impact and a minimal reproduction (request, payload,
  logs with secrets redacted),
- any proposed fix or mitigation.

The maintainer will acknowledge the report, investigate, and coordinate a fix
and disclosure with you through a private advisory. Timelines are best effort;
please allow time for a fix before public disclosure.

## Scope

In scope (examples):

- authentication bypass or wrong allow/deny decisions,
- LDAP filter injection through the username or other request data,
- leakage of user passwords, bind credentials or tokens in logs, metrics or
  responses,
- TLS validation bypass (certificate or hostname verification),
- response-header injection from directory attributes,
- denial of service through unbounded input or resource use in the service,
- container/Helm hardening regressions.

Out of scope:

- vulnerabilities in LDAP servers, Traefik, Kubernetes, or the container base
  images without an exploitable path through this service (report them
  upstream; they are tracked here through Renovate/govulncheck),
- misconfiguration by the operator (plaintext LDAP enabled, certificate
  verification disabled, no rate limiting at the edge, `Authorization` not
  stripped before the backend),
- brute-force or credential-stuffing against the directory - in-process rate
  limiting is not implemented, use the edge proxy,
- a compromised LDAP server, cluster node, Traefik instance, or a leaked
  service-account token (see the threat model in
  [docs/security.md](docs/security.md)),
- missing features that are documented as out of scope (MFA, sessions, login
  UI, OIDC, LDAP writes).

See [docs/security.md](docs/security.md) for the threat model, implemented
controls and residual risks.
