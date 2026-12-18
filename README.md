# ldap-auth-service

Minimal LDAP authentication service for forward auth - the reverse proxy asks
this service whether each request may proceed before forwarding it to the
application (for example Traefik's `forwardAuth`). Written in Go.

It authenticates HTTP Basic credentials against an LDAP directory and answers
the reverse proxy with `200`, `401`, `403`, `503` or `500`. It is stateless: no
sessions, no cookies, no credential storage.

## Key properties

- **Basic-only forward auth.** The service reads only the `Authorization`
  header and never request-controlled configuration. It answers the
  forward-auth decision: `200` allow, `401` bad or invalid credentials, `403`
  authenticated but not authorized, `503` directory unavailable, `500`
  internal error.
- **Stateless.** No sessions, cookies, or authentication cache. Every request
  is checked against the directory; the search-connection pool absorbs the
  connection cost.
- **LDAP, LDAPS and StartTLS.** TLS is verified by default (minimum TLS 1.2),
  with an optional CA file and explicit insecure opt-ins. Plaintext LDAP is
  refused unless enabled.
- **Optional authorization filter.** Evaluated against the authenticated
  user's own directory entry after a successful bind, for example
  `(memberof=cn=vpn-users,ou=groups,dc=example,dc=com)`.
- **Operable.** Prometheus metrics on a separate admin listener, structured
  JSON or text logs, health and readiness probes, graceful shutdown.
- **Small and hardened.** One static Go binary in a distroless non-root
  container; the Helm chart defaults to a read-only root filesystem, no
  capabilities and `RuntimeDefault` seccomp.

## Quick start

The service is a single stateless container: Docker/Podman, Compose, Kubernetes or
anything else that runs a container works (see the [deployment guide](docs/deployment.md)).
The Helm chart is one option and is published as an OCI artifact (Helm >= 3.8, no
`helm repo add` needed):

```sh
helm install ldap-auth oci://ghcr.io/jenserat/charts/ldap-auth-service \
  --version 0.1.0 \
  --namespace auth --create-namespace \
  --set config.LDAP_URL=ldaps://kanidm.example.com:3636 \
  --set 'config.LDAP_BASE_DN=dc=idm\,dc=example\,dc=com' \
  --set config.LDAP_BIND_DN=dn=token \
  --set ldapBindPassword='<api-token>'
```

`config.LDAP_URL` and `config.LDAP_BASE_DN` are required; everything else has a
default. Comma-containing values passed with `--set` must escape the comma
(`dc=idm\,dc=example\,dc=com`), or use a values file.

If no release has been published yet, install the chart from a checkout
instead:

```sh
helm install ldap-auth deploy/helm/ldap-auth-service \
  --namespace auth --create-namespace \
  --set config.LDAP_URL=ldaps://kanidm.example.com:3636 \
  --set 'config.LDAP_BASE_DN=dc=idm\,dc=example\,dc=com'
```

Then point your reverse proxy at the service. With Traefik's ForwardAuth
middleware, for example:

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: ldap-auth
  namespace: apps
spec:
  forwardAuth:
    address: http://ldap-auth-service.auth.svc.cluster.local:8080/auth
    authRequestHeaders:
      - Authorization
    authResponseHeaders:
      - X-Auth-User
      - X-Auth-Name
```

See the [deployment guide](docs/deployment.md) for an example Traefik + Kanidm
setup, including the middleware chain that strips `Authorization` before the
request reaches the backend.

## Documentation

- [Configuration](docs/configuration.md) - every environment variable,
  filter placeholders and TLS policy.
- [Deployment](docs/deployment.md) - Traefik + Kanidm example, with a
  non-Kubernetes container path and a Kubernetes/Helm walkthrough.
- [Security](docs/security.md) - threat model, controls, residual risks and a
  first-release canary checklist.
- [Development](docs/development.md) - prerequisites, Taskfile tasks, test
  tiers and release dry runs.
- [Specification](docs/spec.md) - the full design specification.
- [Deploying and releasing](deploy/README.md) - image/chart release pipeline.
- [Traefik + Kanidm example](deploy/examples/traefik-kanidm/README.md) -
  local compose stack and Kanidm notes.

## Status

Early development. The service is implemented and covered by unit,
containerized integration and Kanidm compatibility tests; no image or chart
has been published yet. The first release is cut by pushing a `v*` tag once
the release gates pass.

## License

Apache-2.0. See [LICENSE](LICENSE).
