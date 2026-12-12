#!/bin/sh
# Creates a self-signed certificate for local HTTPS (https://localhost:8443). Use a real certificate
# (for example, Let's Encrypt) anywhere else. Existing files are kept unless --force is given.
#
# The certificate is a server-only leaf (CA:FALSE, serverAuth) valid for localhost and 127.0.0.1
# only, so it is safe to trust on a development machine: even if the key leaked, it could not be
# used to vouch for any other site. To remove the browser warning on Windows, trust it once:
#   Import-Certificate -FilePath docker\nginx\certs\server.crt -CertStoreLocation Cert:\CurrentUser\Root
# (Firefox: also set security.enterprise_roots.enabled=true in about:config.)
set -eu

cd "$(dirname "$0")"
mkdir -p certs
cd certs
if [ -f server.crt ] && [ "${1:-}" != "--force" ]; then
    echo "Certificate already exists in docker/nginx/certs (use --force to replace it)."
    exit 0
fi

# A minimal config, so OpenSSL's default CA extensions (CA:TRUE) are not added. The subject comes
# from the config rather than -subj, so Git Bash on Windows has no "/CN=..." path to rewrite.
cat > openssl-dev.cnf <<'EOF'
[req]
distinguished_name = dn
x509_extensions = leaf
prompt = no

[dn]
CN = localhost

[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
subjectKeyIdentifier = hash
EOF
# Relative paths, so a Windows-native openssl (Git Bash) needs no path translation.
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -config openssl-dev.cnf \
    -keyout server.key -out server.crt
rm -f openssl-dev.cnf
chmod 600 server.key 2>/dev/null || true
echo "Created docker/nginx/certs/server.crt and server.key (valid 365 days)."
echo "If you trusted an earlier certificate, remove it from the store and trust this one instead."
