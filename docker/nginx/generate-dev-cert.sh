#!/bin/sh
# Creates a self-signed certificate for local HTTPS (https://localhost:8443). Browsers will warn
# that it is untrusted; that is expected for development. Use a real certificate (for example,
# Let's Encrypt) anywhere else. Existing files are kept unless --force is given.
set -eu
# Stop Git Bash on Windows from rewriting the "/CN=..." subject into a file path.
export MSYS_NO_PATHCONV=1

cd "$(dirname "$0")"
mkdir -p certs
cd certs
if [ -f server.crt ] && [ "${1:-}" != "--force" ]; then
    echo "Certificate already exists in docker/nginx/certs (use --force to replace it)."
    exit 0
fi

# Relative paths, so a Windows-native openssl (Git Bash) needs no path translation.
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout server.key -out server.crt
chmod 600 server.key 2>/dev/null || true
echo "Created docker/nginx/certs/server.crt and server.key (valid 365 days)."
