#!/bin/sh
# Starts slapd in the foreground with LDAP, LDAPS and ldapi listeners.
set -eu

certdir=${CERT_DIR:-/certs}

if [ ! -f "$certdir/server.crt" ] || [ ! -f "$certdir/server.key" ] || [ ! -f "$certdir/ca.crt" ]; then
	echo "entrypoint: expected ca.crt, server.crt and server.key in $certdir" >&2
	exit 1
fi

install -d -m 0750 /etc/openldap/certs
cp "$certdir/ca.crt" /etc/openldap/certs/ca.crt
cp "$certdir/server.crt" /etc/openldap/certs/server.crt
cp "$certdir/server.key" /etc/openldap/certs/server.key
chown -R ldap:ldap /etc/openldap/certs
chmod 0644 /etc/openldap/certs/ca.crt /etc/openldap/certs/server.crt
chmod 0600 /etc/openldap/certs/server.key

chown -R ldap:ldap /var/lib/openldap /run/openldap

# -d keeps slapd in the foreground and sends its log to stderr, where the
# integration tests can read bind/search records via the container logs.
exec slapd \
	-f /etc/openldap/slapd.conf \
	-h "ldap:/// ldaps:///" \
	-d "${SLAPD_DEBUG:-256}" \
	-u ldap -g ldap
