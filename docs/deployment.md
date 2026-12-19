# Deployment

`ldap-auth-service` is a single stateless container: it speaks HTTP to a
forward-auth capable reverse proxy and LDAP to a directory. There is no
required deployment mode - it runs under Docker or Podman directly, in
Compose, in Kubernetes, or anywhere else a container runs. Traefik and
Kanidm are used as examples throughout because that is the tested production
pairing.

Treat the service as internal-only: it has no user-facing UI and is meant to
be called by the reverse proxy (and scraped for metrics), not exposed
publicly.

The companion example stack in
[`deploy/examples/traefik-kanidm/`](../deploy/examples/traefik-kanidm/README.md)
contains the same Traefik configuration in file-provider form if you want to
try it with Docker Compose first.

## Topology

```text
client --TLS--> reverse proxy (e.g. Traefik, terminates TLS)
                  |  forward auth to /auth, only Authorization forwarded
                  v
            ldap-auth-service (plain HTTP :8080)
                  |  search (service-bound) + user bind
                  v
            LDAP directory (e.g. Kanidm, LDAPS :3636)
                  |
        protected app <-- request + X-Auth-User / X-Auth-Name
```

The service holds the LDAP service-account credential. It never stores user
credentials. Note that the reverse proxy forwards the Basic `Authorization`
header to the backend by default unless you strip it (see the middleware
chain below).

## Prerequisites

For any deployment:

- A container runtime (Docker, Podman, ...) or a Kubernetes cluster.
- A reverse proxy with forward-auth support (Traefik, nginx `auth_request`,
  Caddy, Envoy, ...).
- An LDAP directory (Kanidm, OpenLDAP, Active Directory, ...) and a read-only
  service account.

For the Kanidm example:

- Kanidm reachable over LDAPS on 3636, its CA certificate, and a service
  account with an API token that can read the people you authenticate. See
  the [Kanidm notes](../deploy/examples/traefik-kanidm/kanidm.md).

For the Kubernetes example:

- Kubernetes 1.27 or newer (the chart's `kubeVersion`).
- Helm 3.8+ (OCI charts; no `helm repo add` needed).
- Traefik installed (v3 with the `traefik.io/v1alpha1` CRDs; the kind E2E
  pins the Traefik Helm chart version in `.github/workflows/helm-e2e.yml`).

## Example: running the container directly

No orchestrator is required. The container listens on 8080 (auth, health) and
9090 (metrics):

```sh
docker run -d --name ldap-auth-service \
  -p 8080:8080 -p 9090:9090 \
  -e LDAP_URL=ldaps://ldap.example.com:636 \
  -e LDAP_CA_FILE=/etc/ldap/ca.pem \
  -e LDAP_BIND_DN=cn=svc,dc=example,dc=com \
  -e LDAP_BIND_PASSWORD_FILE=/run/secrets/ldap-bind \
  -e LDAP_BASE_DN=dc=example,dc=com \
  -v /path/to/ca.pem:/etc/ldap/ca.pem:ro \
  -v /path/to/bind-password:/run/secrets/ldap-bind:ro \
  ghcr.io/jenserat/ldap-auth-service:<version>
```

Point your reverse proxy's forward-auth endpoint at
`http://127.0.0.1:8080/auth`. The
[example stack](../deploy/examples/traefik-kanidm/README.md) does this with
Docker Compose. A systemd unit or any other supervisor works the same way;
only the container needs to run.

> **The rest of this page is one Kubernetes example.** It uses Helm and
> Traefik and is not a required deployment mode. Skip it if you run the
> container directly.

## 1. Namespace, CA and bind secret

```sh
kubectl create namespace auth

# Kanidm's CA certificate (PEM) for LDAP_CA_FILE
kubectl -n auth create secret generic kanidm-ca \
  --from-file=ca.pem=kanidm-ca.pem

# The LDAP service-account API token; the key must be ldapBindPassword
kubectl -n auth create secret generic ldap-auth-service-bind \
  --from-literal=ldapBindPassword='<api-token>'
```

`existingSecret` is the recommended way to provide the token; the chart also
supports `ldapBindPassword` to create its own Secret, or `LDAP_BIND_PASSWORD_FILE`
through `extraEnv` plus a mounted volume.

## 2. Install the chart

From the published OCI registry:

```sh
helm install ldap-auth oci://ghcr.io/jenserat/charts/ldap-auth-service \
  --version 0.1.0 \
  --namespace auth \
  -f values.yaml
```

From a checkout (until a release is published, or when testing local changes):

```sh
helm install ldap-auth deploy/helm/ldap-auth-service \
  --namespace auth \
  -f values.yaml
```

Example `values.yaml` for Kanidm:

```yaml
# Stable in-cluster name: the Traefik address below assumes it. Without the
# override the fullname is derived from the release name.
fullnameOverride: ldap-auth-service

replicaCount: 2

image:
  repository: ghcr.io/jenserat/ldap-auth-service
  tag: "0.1.0"
  # digest: sha256:...   # optional, takes precedence over the tag

config:
  LDAP_URL: ldaps://idm.example.com:3636
  LDAP_CA_FILE: /etc/ldap/kanidm-ca.pem
  LDAP_BIND_DN: dn=token
  LDAP_BASE_DN: dc=idm,dc=example,dc=com
  LDAP_USERNAME_ATTRIBUTE: name
  LDAP_FULLNAME_ATTRIBUTE: displayname
  LDAP_USER_FILTER: (&(|(class=account)(class=service_account))(name={username}))
  # Application passwords bind persons as user=<name>,app=<app>,<base DN>:
  LDAP_USER_DN_TEMPLATE: name={username},app=ldap-auth,dc=idm,dc=example,dc=com
  # Service accounts bind this DN with their API token:
  LDAP_TOKEN_BIND_DN: dn=token
  LDAP_AUTHORIZATION_FILTER: (memberof=spn=vpn-users@idm.example.com,dc=idm,dc=example,dc=com)
  # Optional tuning:
  LDAP_REQUEST_TIMEOUT: 10s
  LDAP_POOL_SIZE: "5"

existingSecret: ldap-auth-service-bind

extraVolumes:
  - name: kanidm-ca
    secret:
      secretName: kanidm-ca
extraVolumeMounts:
  - name: kanidm-ca
    mountPath: /etc/ldap
    readOnly: true

# Match your Prometheus Operator setup:
serviceMonitor:
  enabled: true
  labels:
    release: kube-prometheus-stack
```

`config.LDAP_URL` and `config.LDAP_BASE_DN` are required. Every other variable
is documented in [configuration.md](configuration.md).

Verify the rollout and probes:

```sh
kubectl -n auth rollout status deploy/ldap-auth-service
kubectl -n auth get pods
kubectl -n auth port-forward svc/ldap-auth-service 8080:8080
curl -i http://127.0.0.1:8080/healthz   # 200 ok
curl -i http://127.0.0.1:8080/readyz    # 200 with LDAP reachable, else 503
```

`/readyz` performs a real connect, service bind and base-object search, cached
for 5 seconds.

## 3. ForwardAuth middleware (Traefik example)

Only `Authorization` is forwarded to the auth service; the identity headers
are copied back on success. A second middleware removes `Authorization` so the
Basic credentials do not reach the backend.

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
---
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: strip-authorization
  namespace: apps
spec:
  headers:
    customRequestHeaders:
      Authorization: ""
---
# Edge protection before any LDAP work happens.
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: rate-limit
  namespace: apps
spec:
  rateLimit:
    average: 20
    burst: 40
---
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: auth-chain
  namespace: apps
spec:
  chain:
    middlewares:
      - rate-limit
      - ldap-auth
      - strip-authorization
```

The order matters: authenticate first, then strip. Reversing the chain would
remove the header before the auth service sees it, so every request would be
`401`.

Attach the chain to the protected application:

```yaml
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: whoami
  namespace: apps
spec:
  entryPoints:
    - websecure
  routes:
    - match: Host(`whoami.example.com`)
      kind: Rule
      services:
        - name: whoami
          port: 80
      middlewares:
        - name: auth-chain
```

Do not expose `ldap-auth-service` itself through an IngressRoute.

## 4. NetworkPolicy

The chart creates an ingress-only NetworkPolicy by default:

- port `http` (8080) from namespaces matching
  `networkPolicy.traefikNamespaceSelector` (default label
  `kubernetes.io/metadata.name: traefik`);
- port `metrics` (9090) from
  `networkPolicy.monitoringNamespaceSelector` (default `monitoring`), when
  metrics are enabled.

Adjust the selectors if Traefik or Prometheus run elsewhere (for example
`kube-system`), or disable the policy with `networkPolicy.enabled=false` if your
CNI does not enforce NetworkPolicies. Egress is unrestricted, so the service can
reach the directory.

## 5. Monitoring

Metrics are served only on the admin listener (9090), never on 8080. With the
Prometheus Operator:

```yaml
serviceMonitor:
  enabled: true
  interval: 30s
  scrapeTimeout: 10s
  labels:
    release: kube-prometheus-stack   # must match your Prometheus selector
```

This requires the `monitoring.coreos.com` CRDs. Without them, leave
`serviceMonitor.enabled=false` and scrape the metrics Service manually.

Useful series:

- `ldap_auth_requests_total{result}` - `ok`, `denied_credentials`,
  `denied_authorization`, `ldap_unavailable`, `bad_request`, `rate_limited`,
  `internal_error`
- `ldap_auth_request_duration_seconds{result}`
- `ldap_auth_ldap_operations_total{operation,result}` - `connect`, `search`,
  `bind`
- `ldap_auth_ldap_ready`, `ldap_auth_inflight_requests`
- `ldap_auth_build_info`, `ldap_auth_config_info`

Metrics are never labeled by user, DN or IP.

Suggested alerts: `ldap_auth_ldap_ready == 0` for a sustained period, a rise in
`ldap_auth_requests_total{result="ldap_unavailable"}`, and p99 of
`ldap_auth_request_duration_seconds`.

## 6. Availability and rolling upgrades

Chart defaults:

- `replicaCount: 2`, PDB `minAvailable: 1` (with one replica the PDB becomes
  `maxUnavailable: 1` so node drains are not blocked).
- Liveness `/healthz` (always 200), readiness `/readyz` (LDAP reachable).
- `terminationGracePeriodSeconds: 30`, greater than the default
  `SHUTDOWN_TIMEOUT` of 10s: `SIGTERM` stops accepting, drains in-flight
  requests, then closes the search pool.
- Requests 10m CPU / 32Mi memory, memory limit 128Mi.

Upgrade:

```sh
helm upgrade --install ldap-auth oci://ghcr.io/jenserat/charts/ldap-auth-service \
  --version 0.1.1 --namespace auth -f values.yaml

kubectl -n auth rollout status deploy/ldap-auth-service
```

The Deployment uses the default rolling update strategy. Because readiness
requires a working LDAP connection, a pod that cannot reach the directory is
not sent traffic (and `/auth` fails closed with `503` rather than allowing).
Roll back with:

```sh
helm history ldap-auth
helm rollback ldap-auth <revision>
```

For a permanent pin, install an exact chart version and image digest
(`image.digest`, which takes precedence over `image.tag`). A published tag is
never moved - cut a new patch release instead.

## 7. Registry and package visibility

The image and chart are published to GHCR by the release workflow:

- `ghcr.io/jenserat/ldap-auth-service`
- `oci://ghcr.io/jenserat/charts/ldap-auth-service`

GHCR package visibility is a registry setting, not a chart setting. Newly
published packages are private by default. Either:

- make both packages public in the GitHub package settings (for anonymous
  pulls), or
- authenticate: `helm registry login ghcr.io` for the chart and an
  `imagePullSecret` (for example `kubectl create secret docker-registry`) plus
  `imagePullSecrets: [...]` in the Helm values for the image.

Verify artifacts before deploying:

```sh
cosign verify \
  --certificate-identity-regexp '^https://github.com/JensErat/ldap-auth-service/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/jenserat/ldap-auth-service@sha256:<digest>
```

## 8. Troubleshooting

| Symptom | Check |
| --- | --- |
| Pod not ready, `/readyz` 503 | `LDAP_URL` reachable from the cluster, CA trusted (`LDAP_CA_FILE` mount), bind DN/password correct, base DN readable by the service account. |
| `/auth` returns 401 for valid credentials | The user search finds exactly one entry with `LDAP_USER_FILTER`; the password bind succeeds; check the user filter attributes. |
| `/auth` returns 403 | The user bound successfully but `LDAP_AUTHORIZATION_FILTER` did not match the user's own entry. Confirm the group DN/attribute on the entry. |
| Traefik gets 200 but backend sees no identity | `authResponseHeaders` must list `X-Auth-User`/`X-Auth-Name`; the names are case-insensitive but must match. |
| Backend still receives Basic credentials | Add the `strip-authorization` middleware after ForwardAuth. |
| Invalid configuration at startup | `kubectl -n auth logs deploy/ldap-auth-service` shows the exact variable; run `check-config` with the same environment. |

Logs are structured (`LOG_FORMAT=json` by default); set `LOG_LEVEL=debug`
temporarily for LDAP error details. Secrets, `Authorization` headers and LDAP
passwords are never logged, even at debug.
