# OpenLDAP test fixture

Test-only OpenLDAP image used by `test/integration`. It is never shipped.

- Base: pinned Alpine image (passed as `OPENLDAP_BASE_IMAGE` from
  `test/integration/images.env`).
- Backend: `mdb`, suffix `dc=example,dc=com`, seeded at build time with
  `slapadd` from `ldif/seed.ldif`.
- Directory data: `alice` (password `alicepassword`, member of `vpn-users`),
  `bob` (password `bobpassword`, member of `other-group`), a `crlf` user whose
  `cn` contains CRLF for header-injection tests, and the search service account
  `cn=svc,dc=example,dc=com` (password `svcpassword`).
- Listeners: LDAP on 389 and LDAPS on 636; StartTLS is available on the
  plaintext listener.
- Logging: `slapd -d 256` in the foreground, so bind and search records are
  visible in the container logs for assertions (for example "no bind request
  was sent for an empty password").

## TLS material

The CA and server certificate are **generated at test runtime by the Go test**
(`test/integration`), not baked into the image. They are copied into the
container as files (`/certs/ca.crt`, `/certs/server.crt`, `/certs/server.key`)
and the entrypoint installs them under `/etc/openldap/certs` with the
permissions the `ldap` user needs.

Reason: the test can then trust the exact CA it generated (and use a different,
wrong CA for the negative case) without shipping a private key or a long-lived
certificate in the repository. The server certificate carries SANs for
`ldap`, `openldap` and `localhost` so the service can reach it by network alias.
