# Deployment

Packaging for `ldap-auth-service`: the container image, the Helm chart, a
Traefik/Kanidm example, and the deploy-scoped Taskfile tasks.

## Status

The chart cannot roll out yet: the placeholder LDAP authenticator keeps
`/readyz` at `503`, and no container image has been published. Do **not** push
chart version `0.1.0` to the OCI registry until the LDAP client track is merged
and the first usable image is published.

## Container image

`Dockerfile` is a multi-stage build: a `golang` builder compiles a static
binary (`CGO_ENABLED=0`, `-trimpath`, version/revision in ldflags) and the
runtime stage is `gcr.io/distroless/static-debian12:nonroot`. The image exposes
8080 (auth/health) and 9090 (metrics), runs as non-root with no shell, and has a
`HEALTHCHECK` that calls `/ldap-auth-service healthcheck`.

Base image tags are pinned in the file; Renovate adds digest pins.

Build locally:

```sh
task deploy:image DEPLOY_VERSION=dev
```

Multi-arch push:

```sh
task deploy:image:push DEPLOY_VERSION=0.1.0
```

Both accept `DEPLOY_IMAGE` (default `ghcr.io/jenserat/ldap-auth-service`) and
`DEPLOY_VERSION` (default `git describe --tags --always --dirty`).

## Helm chart

The chart lives in `deploy/helm/ldap-auth-service` and is published as
`oci://ghcr.io/jenserat/charts/ldap-auth-service`.

```sh
helm install ldap-auth deploy/helm/ldap-auth-service \
  --namespace auth \
  --create-namespace \
  --set config.LDAP_URL=ldaps://kanidm.example.com:3636 \
  --set config.LDAP_BASE_DN=dc=idm,dc=example,dc=com \
  --set config.LDAP_BIND_DN=dn=token \
  --set ldapBindPassword='<api-token>'
```

Required settings (no chart defaults):

- `config.LDAP_URL` - `ldap://` or `ldaps://` URL of the directory.
- `config.LDAP_BASE_DN` - base DN searched for users.

Everything else in `config` maps one-to-one to the environment variables in
`docs/spec.md` section 6. Values have sensible defaults; `LDAP_USER_FILTER`
defaults to `({username_attribute}={username})`.

### Secrets

`LDAP_BIND_PASSWORD` is never placed in the ConfigMap.

- `existingSecret: ""` (default): the chart creates a Secret containing the
  key `ldapBindPassword`, filled from `ldapBindPassword`.
- `existingSecret: my-secret`: no Secret is created; the named Secret must
  already contain the key `ldapBindPassword` (for example from External
  Secrets or Sealed Secrets).

For `LDAP_BIND_PASSWORD_FILE`, mount the file with `extraVolumes` /
`extraVolumeMounts` and set the variable through `extraEnv`.

The chart only adds a Secret checksum annotation for its own Secret. If you
rotate an `existingSecret`, restart the pods yourself (`kubectl rollout
restart`).

### Exposure

The service is **internal-only**. The chart deliberately creates no Ingress:
Traefik reaches it over the cluster network with a ForwardAuth middleware.
The default NetworkPolicy allows ingress to 8080 only from the `traefik`
namespace and to 9090 only from the `monitoring` namespace; adjust
`networkPolicy.traefikNamespaceSelector` and
`networkPolicy.monitoringNamespaceSelector` to your namespaces.

### Other defaults

- 2 replicas, PDB with `minAvailable: 1`; with `replicaCount: 1` the PDB
  renders `maxUnavailable: 1` so a node drain is not blocked.
- Non-root, read-only root filesystem, all capabilities dropped,
  `RuntimeDefault` seccomp.
- Requests 10m CPU / 32Mi memory; memory limit 128Mi.
- Liveness `/healthz` and readiness `/readyz` probes.
- `terminationGracePeriodSeconds: 30` (greater than the default
  `SHUTDOWN_TIMEOUT` of 10s).
- Metrics port 9090; `serviceMonitor.enabled: false` by default (requires the
  Prometheus Operator CRDs when enabled).

Common value overrides:

```yaml
image:
  tag: "0.1.0"
config:
  LDAP_URL: ldaps://kanidm.example.com:3636
  LDAP_BASE_DN: dc=idm,dc=example,dc=com
  LDAP_USERNAME_ATTRIBUTE: name
  LDAP_FULLNAME_ATTRIBUTE: displayname
  LDAP_USER_FILTER: (&(class=account)(name={username}))
  LDAP_AUTHORIZATION_FILTER: (memberof=spn=vpn-users@idm.example.com,dc=idm,dc=example,dc=com)
existingSecret: ldap-auth-service-bind
```

## Traefik + Kanidm example

`deploy/examples/traefik-kanidm/` contains a compose stack (Traefik, whoami,
auth-service placeholder, commented-out Kanidm), the Traefik dynamic config
with the ForwardAuth middleware, an `Authorization`-stripping chain and a rate
limit, plus Kanidm notes. See its `README.md` and `kanidm.md`.

## Tasks and validation

```sh
task deploy:image
task deploy:image:push
task helm:lint
task helm:template
task helm:package
task helm:push
```

`helm:template` renders the chart and pipes it through
`kubeconform -strict -summary`. Extra arguments are passed to `helm template`,
for example:

```sh
task helm:template -- --set serviceMonitor.enabled=true
```

Renovate config is validated in CI with
`npx --yes --package renovate -- renovate-config-validator renovate.json`.
