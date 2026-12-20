# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Test-only OpenLDAP fixture for the integration suite. Not shipped.
#
# The base image is passed in by the harness from test/integration/images.env
# so Renovate keeps it current; the default keeps a plain `docker build` usable.
ARG OPENLDAP_BASE_IMAGE=alpine:3.22.8@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
FROM ${OPENLDAP_BASE_IMAGE}

RUN apk add --no-cache \
      openldap \
      openldap-back-mdb \
      openldap-clients \
      openldap-overlay-memberof

COPY slapd.conf /etc/openldap/slapd.conf
COPY ldif/ /ldif/
COPY entrypoint.sh /entrypoint.sh

RUN chmod 0755 /entrypoint.sh \
    && mkdir -p /var/lib/openldap/openldap-data /run/openldap /etc/openldap/certs \
    && slapadd -f /etc/openldap/slapd.conf -l /ldif/seed.ldif \
    && chown -R ldap:ldap /var/lib/openldap /run/openldap /etc/openldap/certs

EXPOSE 389 636

ENTRYPOINT ["/entrypoint.sh"]
