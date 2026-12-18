# ldap-auth-service

Minimal LDAP authentication service for forward auth (Traefik `forwardAuth`), written in Go.

It authenticates HTTP Basic credentials against an LDAP directory and answers the reverse proxy with `200`, `401`, `403` or `503`. It is stateless: no sessions, no cookies, no credential storage.

- OCI image: `ghcr.io/jenserat/ldap-auth-service`
- Helm chart: `oci://ghcr.io/jenserat/charts/ldap-auth-service`
- License: Apache-2.0

## Documentation

- [Specification](docs/spec.md)

## Status

Early development (M0). The LDAP client is not implemented yet.

## Development

Requires Go 1.27+, [Task](https://taskfile.dev) and Docker for integration tests.

```bash
task ci                 # format check, vet, lint, tests, build
```

Integration test tasks arrive with the LDAP client milestone.
