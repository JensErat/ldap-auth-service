# Configuration

`ldap-auth-service` is configured exclusively through environment variables.
There is no config file, no request-controlled configuration, and no hot
reload: the environment is read once at startup.

Invalid configuration makes the process exit non-zero with a clear message.
To validate without serving:

```sh
ldap-auth-service check-config
# or, in the container:
docker run --rm -e LDAP_URL=ldaps://ldap.example.com:636 \
  -e LDAP_BASE_DN=dc=example,dc=com \
  ghcr.io/jenserat/ldap-auth-service check-config
```

An unreachable LDAP server at startup is **not** fatal: the process serves,
`/readyz` reports `503`, and `/auth` fails closed until the directory is
reachable.

With the Helm chart, non-secret settings go under `config:` in `values.yaml`
(rendered into a ConfigMap, one key per environment variable).
`LDAP_BIND_PASSWORD` is handled separately through `ldapBindPassword` or
`existingSecret`; for `LDAP_BIND_PASSWORD_FILE`, mount the file with
`extraVolumes`/`extraVolumeMounts` and set the variable through `extraEnv`.

## Environment variables

Legend: **required** = no default, startup fails without it; **secret** = never
put it in a ConfigMap or logs.

| Variable | Default | Notes |
| --- | --- | --- |
| `LISTEN_ADDR` | `:8080` | Public listener: `/auth`, `/healthz`, `/readyz`. Must not be empty. |
| `METRICS_ADDR` | `:9090` | Admin listener for `/metrics`. Empty disables the admin listener. |
| `AUTH_REALM` | `Restricted` | Realm in the `WWW-Authenticate` challenge. Must be non-empty; `"`, `\` and control characters are rejected. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` (any level `slog` accepts). Invalid levels fail startup. |
| `LOG_FORMAT` | `json` | `json` or `text`. |
| `TRUSTED_PROXIES` | empty | Comma-separated CIDRs. Validated at startup, but **proxy header handling is not implemented yet**: the setting has no effect (the service logs a warning when set). |
| `RATE_LIMIT_RPS` | `0` | Must not be negative. **In-process rate limiting is not enforced yet**; the service logs a warning when non-zero. Use Traefik rate limiting at the edge. |
| `RATE_LIMIT_BURST` | `0` | Must not be negative. Same status as `RATE_LIMIT_RPS`. |
| `SHUTDOWN_TIMEOUT` | `10s` | Grace period for draining on `SIGTERM`/`SIGINT`. Must be positive. Keep the pod's `terminationGracePeriodSeconds` larger (the chart uses 30). |
| `LDAP_URL` | - **required** | `ldap://host[:port]` or `ldaps://host[:port]`. Must not embed credentials, a path, a query or a fragment. |
| `LDAP_STARTTLS` | `false` | Upgrade a `ldap://` connection with StartTLS. Combining it with `ldaps://` is an error. |
| `LDAP_ALLOW_PLAINTEXT` | `false` | Permit plain `ldap://` without StartTLS. Credentials and the bind password then travel in cleartext. |
| `LDAP_CA_FILE` | empty | PEM file with extra CA certificates, added to the system pool. Must exist and not be a directory; unreadable or unusable PEM fails startup. |
| `LDAP_INSECURE_SKIP_VERIFY` | `false` | Disable certificate verification. Allowed, but warned at startup and exported in the `ldap_auth_config_info` metric. Lab use only. |
| `LDAP_BIND_DN` | empty | Service account DN for the search connection. Set together with the password; both empty means anonymous search. |
| `LDAP_BIND_PASSWORD` | empty | **secret**. Password for `LDAP_BIND_DN`. |
| `LDAP_BIND_PASSWORD_FILE` | empty | **secret**. Read the bind password from this file instead. Mutually exclusive with `LDAP_BIND_PASSWORD`; trailing `\r`/`\n` are trimmed. Read errors fail startup. |
| `LDAP_BASE_DN` | - **required** | Base DN for the user search (subtree scope). Also used by the readiness probe. |
| `LDAP_USER_FILTER` | `({username_attribute}={username})` | Must contain `{username}` and be a valid LDAP filter. |
| `LDAP_USERNAME_ATTRIBUTE` | `uid` | Attribute that holds the login name and is available as `{username_attribute}` in filters. Kanidm: `name` (or `spn`). Must not be empty. `X-Auth-User` echoes the submitted username. |
| `LDAP_FULLNAME_ATTRIBUTE` | `cn` | Attribute reported as `X-Auth-Name`. Kanidm: `displayname`. Must not be empty. |
| `LDAP_AUTHORIZATION_FILTER` | empty | Optional filter evaluated against the user's own entry; see below. |
| `LDAP_USER_DN_TEMPLATE` | empty | Bind DN template for person entries, e.g. `user={username},app=ldap-auth,dc=example,dc=com` (Kanidm application passwords). Must contain `{username}` (escaped as a DN component) and render to a valid DN. Empty binds as the DN found by search. |
| `LDAP_TOKEN_BIND_DN` | empty | Enables service-account token authentication: entries of class `service_account` bind as this DN (Kanidm: `dn=token`) with the presented secret, and `WhoAmI` must match the entry. Must be a valid DN. |
| `LDAP_REFERRALS` | `false` | Accepted for forward compatibility. Referrals are **never followed** (go-ldap does not chase them); a referral-only response fails closed as `401`. |
| `LDAP_DIAL_TIMEOUT` | `5s` | Timeout for dialing (and TLS-handshaking) one LDAP connection. Must be positive. |
| `LDAP_REQUEST_TIMEOUT` | `10s` | Per-request LDAP deadline, LDAP connection timeout, and search time limit (in whole seconds, at least 1). Must be positive. |
| `LDAP_POOL_SIZE` | `5` | Maximum service-bound search connections. A search connection is held for the whole authentication, so this also caps concurrent `/auth` requests; further requests wait. At least 1. |
| `LDAP_POOL_IDLE_TIMEOUT` | `60s` | Idle TTL for pooled search connections; expired or closing connections are discarded and redialed. Must be positive. |

Durations use Go syntax (`500ms`, `5s`, `1m30s`). Booleans use `true`/`false`
(anything `strconv.ParseBool` accepts).

The container healthcheck command (`ldap-auth-service healthcheck`) reads one
further variable, outside the config package:

| Variable | Default | Notes |
| --- | --- | --- |
| `HEALTHCHECK_URL` | `http://127.0.0.1:8080/healthz` | URL probed by the `healthcheck` subcommand (used by the Dockerfile `HEALTHCHECK`). |

## Filter placeholders and escaping

`LDAP_USER_FILTER` and `LDAP_AUTHORIZATION_FILTER` share the same template
syntax:

| Placeholder | Substituted | Escaped |
| --- | --- | --- |
| `{username}` | per request | Yes, RFC 4515 (`ldap.EscapeFilter`): `\`, `*`, `(`, `)`, NUL become `\5c`, `\2a`, `\28`, `\29`, `\00`. |
| `{username_attribute}` | at startup, from `LDAP_USERNAME_ATTRIBUTE` | n/a |
| `{fullname_attribute}` | at startup, from `LDAP_FULLNAME_ATTRIBUTE` | n/a |

- Templates are validated at startup with `ldap.CompileFilter` after
  substituting probe values, so a syntax error or an unknown placeholder (for
  example `{user}`, which would otherwise silently match nothing) fails
  startup.
- Literal braces inside a filter value must be escaped as `\7b` / `\7d`
  (RFC 4515), otherwise they look like a placeholder.
- Only these three placeholders exist. The same template is rendered for the
  authorization filter, where `{username}` is optional.

Example:

```sh
LDAP_USER_FILTER='(&(objectClass=person)({username_attribute}={username}))'
```

## Authorization filter semantics

When `LDAP_AUTHORIZATION_FILTER` is set, it is evaluated **on the user's own
entry**, with a base-scope search whose base is the DN found for the user:

1. The user is found in `LDAP_BASE_DN` (subtree).
2. The user's password is verified with a bind on a fresh connection.
3. Only after that bind succeeds, the filter is searched against the user's
   DN on the service-bound search connection.
4. No matching entry returns `403`; an LDAP error returns `503`.

Consequences:

- A wrong password is always `401`, even if the authorization filter would
  also have failed. `403` cannot be used to enumerate users.
- The filter can use attributes of the user entry, for example:

  ```sh
  # OpenLDAP: the user entry carries memberOf
  LDAP_AUTHORIZATION_FILTER='(memberOf=cn=vpn-users,ou=groups,dc=example,dc=com)'

  # Kanidm: groups are named by SPN
  LDAP_AUTHORIZATION_FILTER='(memberof=spn=vpn-users@idm.example.com,dc=idm,dc=example,dc=com)'

  # Any attribute on the user entry
  LDAP_AUTHORIZATION_FILTER='(authorizedService=vpn)'

  # The username placeholder is optional
  LDAP_AUTHORIZATION_FILTER='(uid={username})'
  ```

- **Cross-entry filters are unsupported.** A filter such as
  `(&(objectClass=group)(member={username}))` would have to search group
  entries, but the search is base-scoped on the user's own DN. Use an attribute
  already present on the user entry (`memberOf`/`memberof`, or a custom
  attribute) instead.

## Application passwords and service accounts

`LDAP_USER_DN_TEMPLATE` and `LDAP_TOKEN_BIND_DN` handle credentials whose bind
DN is not the user's own entry DN. Leave both empty for classic binds as the
searched entry DN (for example a POSIX password).

**Application passwords (Kanidm).** A person's application password is bound as
an application-scoped DN (`user=<name>,app=<application>,<base DN>`), not as the
person DN:

```sh
LDAP_USER_DN_TEMPLATE='user={username},app=ldap-auth,dc=idm,dc=example,dc=com'
```

`{username}` is escaped as a DN component (RFC 4514). The user search still
runs and provides the entry DN for `X-Auth-Name` and the authorization filter.
Setting the template routes every person bind through it, so POSIX password
binds for people then fail; use a separate instance or leave it empty if you
need POSIX passwords.

**Service accounts.** A service account authenticates with an API token:

```sh
LDAP_TOKEN_BIND_DN='dn=token'
LDAP_USER_FILTER='(&(|(class=account)(class=service_account))(name={username}))'
```

Entries of class `service_account` bind as `LDAP_TOKEN_BIND_DN` with the
presented secret, and the identity returned by the LDAP `WhoAmI` operation must
match the searched entry, otherwise the request is `401`. A token can
therefore never claim another account. The search service account needs read
access to every account type you authenticate (for Kanidm, grant it read
privileges for people and service accounts).

When both settings are present, person entries use the template and service
accounts use the token bind.

## TLS policy

| URL / options | Behavior |
| --- | --- |
| `ldaps://...` | TLS from the start. Certificate verified against the system pool plus `LDAP_CA_FILE`. Minimum TLS 1.2. |
| `ldap://...` + `LDAP_STARTTLS=true` | Plain connect, then StartTLS. Same verification and TLS 1.2 minimum. |
| `ldap://...` without StartTLS | **Refused at startup** unless `LDAP_ALLOW_PLAINTEXT=true`. |
| `ldaps://...` + `LDAP_STARTTLS=true` | Configuration error. |
| `LDAP_INSECURE_SKIP_VERIFY=true` | No certificate verification. Warned at startup; exported as a metric label. |

Use `LDAP_CA_FILE` when the directory uses a private CA (for example a
self-signed directory CA): the file's PEM certificates are appended to the system
pool, so public certificates keep working. The TLS server name comes from the
host in `LDAP_URL`, so connect through the hostname that is in the certificate.


## Bind DN and password

- `LDAP_BIND_DN` and `LDAP_BIND_PASSWORD` must be set **together**. A DN with an
  empty password is rejected at startup, because LDAP would treat it as an
  unauthenticated bind.
- Both empty: the search connection is anonymous. This only works if the
  directory allows anonymous searches.
- `LDAP_BIND_PASSWORD_FILE` is an alternative to `LDAP_BIND_PASSWORD` (for
  example a mounted Kubernetes Secret or Docker secret). Setting both is a
  configuration error.
- The bind identity is only used for searches (user lookup, authorization,
  readiness). The user's password is verified on a separate connection that is
  bound as the user's DN and closed immediately; it is never pooled or reused.

## Pool and timeouts

- The **search pool** holds at most `LDAP_POOL_SIZE` service-bound connections.
  Each `/auth` request holds one for its whole duration (search, user bind,
  authorization), so the pool size is also the concurrency limit for
  authentication. Waiting requests are bounded by the HTTP and
  `LDAP_REQUEST_TIMEOUT` limits.
- Idle connections older than `LDAP_POOL_IDLE_TIMEOUT` are closed and redialed.
  Connections that fail a transport operation are closed and discarded rather
  than returned to the pool.
- **User bind connections are never pooled**: one fresh connection per request,
  closed right after the bind result.
- `LDAP_DIAL_TIMEOUT` bounds each dial/TLS handshake, `LDAP_REQUEST_TIMEOUT`
  bounds the LDAP work of one request (and is used as the LDAP search time
  limit). The HTTP server has its own fixed timeouts (read header 5s, read 10s,
  write 15s, idle 60s).
- `SHUTDOWN_TIMEOUT` bounds graceful draining after `SIGTERM`. The Helm chart
  sets `terminationGracePeriodSeconds` to 30s, larger than the 10s default.

## Examples

The service only needs a standards-compliant LDAP directory (OpenLDAP,
Kanidm, Active Directory, 389 Directory Server, ...). Complete examples live
in [deployment.md](deployment.md) (Traefik + Kanidm) and the
[Traefik + Kanidm example stack](../deploy/examples/traefik-kanidm/README.md).

A minimal, directory-agnostic configuration:

```yaml
config:
  LDAP_URL: ldaps://ldap.example.com:636
  LDAP_CA_FILE: /etc/ssl/certs/example-ca.pem
  LDAP_BIND_DN: cn=svc,dc=example,dc=com
  LDAP_BASE_DN: dc=example,dc=com
  LDAP_USERNAME_ATTRIBUTE: uid
  LDAP_FULLNAME_ATTRIBUTE: cn
  LDAP_USER_FILTER: (uid={username})
existingSecret: ldap-auth-service-bind
```

Adjust the attribute names and filter to your directory schema.
