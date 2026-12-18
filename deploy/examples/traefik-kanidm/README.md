# Traefik + Kanidm example

A local compose setup showing Traefik ForwardAuth against
`ldap-auth-service`, with `whoami` as the protected backend.

Files:

- `docker-compose.yaml` - Traefik, `whoami`, a placeholder for the auth
  service, and a commented-out Kanidm block.
- `traefik/dynamic.yaml` - ForwardAuth middleware, the chain that strips
  `Authorization` afterwards, and a rate-limit example.
- `kanidm.md` - Kanidm connection, bind, attribute and group-authorization
  notes.

## Run it

1. Add a hosts entry for the demo router:
   ```
   127.0.0.1 whoami.example.test
   ```
2. Build the auth image from the repository root (once the Go code exists):
   ```
   docker build -t ghcr.io/jenserat/ldap-auth-service:0.1.0 .
   ```
3. Point the `ldap-auth-service` environment at your directory (see
   `kanidm.md`) and start the stack:
   ```
   docker compose up
   ```
4. Open <http://whoami.example.test:8080>. Traefik asks the auth service first;
   valid credentials reach `whoami` with `X-Auth-User` / `X-Auth-Name` and
   without the `Authorization` header.

Without a reachable LDAP server the auth service fails closed: `/auth` returns
`503`, and the browser gets no access to `whoami`.
