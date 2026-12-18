# Kanidm setup notes

These notes cover pointing `ldap-auth-service` at Kanidm. They assume a Kanidm
domain such as `idm.example.com`.

## Connection

- Use LDAPS on port 3636: `LDAP_URL=ldaps://idm.example.com:3636`.
- Kanidm does not support StartTLS. Keep `LDAP_STARTTLS=false`; combining
  StartTLS with an `ldaps://` URL is a configuration error.
- TLS is verified by default. If Kanidm uses a private CA, point
  `LDAP_CA_FILE` at that CA certificate (mounted into the container). Do not
  use `LDAP_INSECURE_SKIP_VERIFY` outside a throwaway lab.

## Bind identity

Use a service account with an API token instead of a person account:

- `LDAP_BIND_DN=dn=token` is a reserved keyword DN that tells Kanidm to
  interpret the password as an API token. The service account name is not part
  of the DN.
- `LDAP_BIND_PASSWORD=<API token>` (the chart reads this from a Secret), or
  mount the token and use `LDAP_BIND_PASSWORD_FILE`.

Create the service account in Kanidm, give it read access to the accounts you
authenticate, and generate an API token for it. The exact subcommands differ
between Kanidm releases; check `kanidm service-account --help`.

`LDAP_BIND_DN` and `LDAP_BIND_PASSWORD` must be set together (or both left
empty for anonymous search). A DN without a password is rejected at startup.

## Base DN and attributes

Kanidm's base DN follows the DNS domain:

| Domain | Base DN |
|---|---|
| `idm.example.com` | `dc=idm,dc=example,dc=com` |

Set:

```yaml
LDAP_BASE_DN: dc=idm,dc=example,dc=com
LDAP_USERNAME_ATTRIBUTE: name
LDAP_FULLNAME_ATTRIBUTE: displayname
LDAP_USER_FILTER: (&(class=account)(name={username}))
```

`{username}` is escaped by the service before it is substituted into the
filter. `name` is the Kanidm account name; `displayname` is the human-readable
full name returned in `X-Auth-Name`.

## Group authorization

To allow only members of a group, use the `memberof` attribute on the user's
own entry. Kanidm group entries are named by SPN, so the DN looks like
`spn=<group>@<domain>,<base DN>`:

```yaml
LDAP_AUTHORIZATION_FILTER: (memberof=spn=vpn-users@idm.example.com,dc=idm,dc=example,dc=com)
```

This filter runs against the authenticated user's entry after a successful
bind. Confirm the group DN in your directory first (`kanidm group get
vpn-users`, or `ldapsearch ... -b <base DN> '(memberof=*)' memberof`); the
exact container depends on the Kanidm version and domain.

Cross-entry filters such as `(&(objectClass=group)(member=...))` are not
supported: the authorization search is base-scoped on the user's own DN.

## Resulting environment

```yaml
LDAP_URL: ldaps://idm.example.com:3636
LDAP_CA_FILE: /etc/ldap/kanidm-ca.pem
LDAP_BIND_DN: dn=token
LDAP_BIND_PASSWORD_FILE: /run/secrets/kanidm-token
LDAP_BASE_DN: dc=idm,dc=example,dc=com
LDAP_USERNAME_ATTRIBUTE: name
LDAP_FULLNAME_ATTRIBUTE: displayname
LDAP_USER_FILTER: (&(class=account)(name={username}))
LDAP_AUTHORIZATION_FILTER: (memberof=spn=vpn-users@idm.example.com,dc=idm,dc=example,dc=com)
```

## OpenLDAP variant

For a stock OpenLDAP directory the defaults are usually closer: `uid` for
`LDAP_USERNAME_ATTRIBUTE`, `cn` for `LDAP_FULLNAME_ATTRIBUTE`, and a filter such
as `(uid={username})`. Authorization commonly uses `memberOf` as well, but the
group DNs are directory-specific.
