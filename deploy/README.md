# Deployment

Packaging for `ldap-auth-service`: the container image, the Helm chart, a
Traefik/Kanidm example, the release pipeline and the deploy-scoped Taskfile
tasks.

## Status

The release pipeline is in place: pushing a `v*` tag builds and pushes the
multi-arch image, signs it, packages and pushes the chart, and creates a GitHub
release. Published versions are listed on the GitHub releases page and in the
GHCR packages. Cut a release only after the release gates have passed
on the commit being tagged: the `Integration` workflow (including its
`kanidm` job) and the `Kind E2E` workflow. The release workflow runs the
Kanidm tier itself before publishing.

## Release process

One tag drives everything:

```sh
git tag vX.Y.Z
git push origin vX.Y.Z
```

`.github/workflows/release.yml` then runs on the tag:

1. **Scan** (`scan` job, read-only): builds the image for the runner platform
   with `--load` and runs Trivy (`task release:scan`). HIGH/CRITICAL
   vulnerabilities with an available fix fail the workflow; nothing has been
   pushed at that point.
2. **Publish** (`release` job, after the scan):
   - `task release:image` builds `linux/amd64,linux/arm64` with buildx and
     pushes `ghcr.io/jenserat/ldap-auth-service:<version>`; `:latest` is added
     only for non-prerelease tags (the version is the tag with the leading `v`
     stripped).
   - The manifest-list digest is read from the buildx metadata file
     (`dist/image-metadata.json`).
   - `task release:chart` removes only chart artifacts from `dist/`,
     packages the chart with `--version`/`--app-version` set to the tag
     version, and pushes it to
     `oci://ghcr.io/jenserat/charts`. The chart digest is parsed from the
     `helm push` output (tee'd to `dist/helm-push.log`, falling back to
     `docker buildx imagetools inspect`).
   - Syft generates an SPDX SBOM of the image; it is attested to the image
     with `actions/attest` (pushed to the registry) and attached to the GitHub
     release. The index also carries buildx provenance at `mode=max`.
   - cosign signs both digests keyless (Fulcio/Rekor via GitHub OIDC).
   - `gh release create` publishes generated notes with the chart `.tgz` and
     the SBOM attached. Pre-release tags (any version containing `-`, e.g.
     `v0.2.0-rc.1`) create a pre-release.

The workflow needs no repository secrets beyond the default `GITHUB_TOKEN`. Its
job-level permissions are the contract:

| Permission | Used for |
| --- | --- |
| `contents: write` | creating the GitHub release |
| `packages: write` | pushing image, chart and attestation to GHCR |
| `id-token: write` | cosign keyless signing, SBOM attestation |
| `attestations: write` | storing the SBOM attestation |

Repository-side requirements: Actions must be allowed to create GitHub
releases and write packages (the workflow declares the permissions itself, so
the repository default can stay read-only); the `ghcr.io/jenserat/*` packages
must grant the repository write access (automatic for the first push with
`GITHUB_TOKEN` when the package does not exist yet). Tags `v*` must be
protected: the release workflow refuses to move a published tag, and tag
protection enforces the same rule in Git. A `release` environment with
required reviewers is recommended. Keyless signing needs no
`COSIGN_KEY`/`COSIGN_PASSWORD`.

### Dry run and scan locally

```sh
task release:dry-run   # builds the image locally (--load) and packages the chart
task release:scan      # same local build, then Trivy HIGH/CRITICAL (fixed only)
```

`release:dry-run` prints the would-be image and chart references. Set
`RELEASE_VERSION` (default: nearest git tag without `v`, or `0.0.0-dev`) and
`DRY_RUN=true` in the environment to override; `release:image`/`release:chart`
also run standalone. Requires Docker with buildx, Helm, and (for the scan)
Trivy on `PATH`.

### Automated patch releases

`.github/workflows/auto-release.yml` runs weekly (Monday 04:30 UTC) and on
demand:

- It computes the next patch from the highest `v*` tag and stops when no
  shipped path changed (`cmd/`, `internal/`, `go.mod`/`go.sum`, `Dockerfile`,
  `.dockerignore`, `deploy/`).
- It refuses to tag when `ci` on the head commit is not green, a breaking
  change is present, the next tag already exists, or the previous tag has no
  release. Instead it opens or updates a "Manual release needed" issue.
- Otherwise it creates the annotated tag and dispatches the Release workflow
  with `version=<next>` (`workflow_dispatch` is exempt from the
  `GITHUB_TOKEN` recursion guard).

Preview the decision without tagging:

```sh
gh workflow run auto-release.yml -f dry_run=true
```

Automatic releases are always patch releases; cut minor/major tags manually.

## Container image

`Dockerfile` is a multi-stage build: a `golang` builder compiles a static
binary (`CGO_ENABLED=0`, `-trimpath`, version/revision in ldflags) and the
runtime stage is `gcr.io/distroless/static-debian12:nonroot`. The image exposes
8080 (auth/health) and 9090 (metrics), runs as non-root with no shell, has a
`HEALTHCHECK` that calls `/ldap-auth-service healthcheck`, and carries OCI
labels (title, description, source, url, licenses, version, revision) fed by
the `VERSION`/`REVISION` build args.

Build locally:

```sh
task deploy:image DEPLOY_VERSION=dev
```

Multi-arch push (the release task is the tag-aware variant):

```sh
task deploy:image:push DEPLOY_VERSION=<version>
```

Both accept `DEPLOY_IMAGE` (default `ghcr.io/jenserat/ldap-auth-service`) and
`DEPLOY_VERSION` (default `git describe --tags --always --dirty`).

## Helm chart

The chart lives in `deploy/helm/ldap-auth-service` and is published as
`oci://ghcr.io/jenserat/charts/ldap-auth-service`.

Install from a checkout:

```sh
helm install ldap-auth deploy/helm/ldap-auth-service \
  --namespace auth \
  --create-namespace \
  --set config.LDAP_URL=ldaps://kanidm.example.com:3636 \
  --set config.LDAP_BASE_DN=dc=idm,dc=example,dc=com \
  --set config.LDAP_BIND_DN=dn=token \
  --set ldapBindPassword='<api-token>'
```

Consume the published chart (Helm >= 3.8, no `helm repo add` needed):

```sh
helm install ldap-auth oci://ghcr.io/jenserat/charts/ldap-auth-service \
  --version <version> \
  --namespace auth --create-namespace \
  --set config.LDAP_URL=ldaps://kanidm.example.com:3636 \
  --set config.LDAP_BASE_DN=dc=idm,dc=example,dc=com
```

Verify a release artifact with cosign (keyless, so the expected identity is
the release workflow):

```sh
cosign verify \
  --certificate-identity-regexp '^https://github.com/JensErat/ldap-auth-service/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/jenserat/ldap-auth-service@sha256:<digest>

cosign verify \
  --certificate-identity-regexp '^https://github.com/JensErat/ldap-auth-service/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/jenserat/charts/ldap-auth-service@sha256:<digest>
```

Digests come from the registry, not from `helm show` or the release assets:

```sh
docker buildx imagetools inspect ghcr.io/jenserat/ldap-auth-service:<version>
docker buildx imagetools inspect ghcr.io/jenserat/charts/ldap-auth-service:<version>
```

### Rollback

- Quick revert: `helm rollback ldap-auth <revision>` (`helm history ldap-auth`
  lists revisions).
- Permanent pin: install an exact chart version and image digest with
  `--set image.digest=sha256:<digest>` (takes precedence over `image.tag`).
- A bad release is never repaired by moving the tag: the release workflow
  refuses to reuse an existing tag. Revert the change and cut a new patch
  release.
- Check what is running:
  `kubectl -n auth get deploy ldap-auth-service -o jsonpath='{.spec.template.spec.containers[0].image}'`.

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

### Pod labels and annotations

`podLabels` and `podAnnotations` add metadata to the pod template, for example
for policy engines, service meshes or scrape annotations:

```yaml
podLabels:
  team: platform
podAnnotations:
  prometheus.io/scrape: "true"
```

The selector labels `app.kubernetes.io/name` and `app.kubernetes.io/instance`
are reserved: overriding them is rejected at render time because the
Deployment selector is immutable.

`deploymentLabels` and `deploymentAnnotations` do the same for the Deployment
object itself (for example GitOps tracking or policy-engine metadata). They are
merged over the chart's labels, so they can override them, and they do not
affect the pod selector:

```yaml
deploymentLabels:
  argocd.argoproj.io/instance: ldap-auth
deploymentAnnotations:
  example.com/owner: platform
```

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
  tag: "<version>"
config:
  LDAP_URL: ldaps://kanidm.example.com:3636
  LDAP_BASE_DN: dc=idm,dc=example,dc=com
  LDAP_USERNAME_ATTRIBUTE: name
  LDAP_FULLNAME_ATTRIBUTE: displayname
  LDAP_USER_FILTER: (&(|(class=account)(class=service_account))(name={username}))
  LDAP_USER_DN_TEMPLATE: name={username},app=ldap-auth,dc=idm,dc=example,dc=com
  LDAP_TOKEN_BIND_DN: dn=token
  LDAP_AUTHORIZATION_FILTER: (memberof=spn=vpn-users@idm.example.com,dc=idm,dc=example,dc=com)
existingSecret: ldap-auth-service-bind
```

## Helm E2E (kind)

`.github/workflows/helm-e2e.yml` (pull requests touching non-docs files, and
manual dispatch) runs the
full forward-auth path on a kind cluster:

1. Builds the service image and the OpenLDAP fixture from `test/ldap/`, loads
   both into kind.
2. Generates a throwaway CA and server certificate with `openssl`, creates the
   `ldap-certs` Secret, and deploys the fixture with the seeded users
   (`alice`/`alicepassword`, service account `cn=svc`).
3. Installs the chart with `LDAP_URL=ldaps://ldap.auth.svc:636` and the CA
   mounted from the Secret, so readiness proves a real LDAP connect and bind.
4. Installs Traefik from its Helm chart, deploys `traefik/whoami`, and applies a
   ForwardAuth `Middleware` plus an `IngressRoute`.
5. Port-forwards Traefik and asserts: no credentials -> `401` with a Basic
   challenge, wrong password -> `401`, valid credentials -> `200` with
   `X-Auth-User: alice` reaching whoami.

Simplifications versus production: one LDAP replica and one service replica,
no authorization filter, plain HTTP between Traefik and the service, and
`kubectl port-forward` instead of a LoadBalancer. The job is bounded to 25
minutes. To reproduce locally: `kind create cluster`, then follow the steps in
the workflow.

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
task release:image
task release:chart
task release:scan
task release:dry-run
```

`helm:template` renders the chart and pipes it through
`kubeconform -strict -summary`. Extra arguments are passed to `helm template`,
for example:

```sh
task helm:template -- --set serviceMonitor.enabled=true
```

Renovate config is validated in CI with
`npx --yes --package renovate -- renovate-config-validator renovate.json`.
