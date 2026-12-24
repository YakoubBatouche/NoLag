#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
RELAY_SOURCE="${REPO_ROOT}/deploy/relay"

fail() {
  printf 'NoLag OCI bootstrap: %s\n' "$*" >&2
  exit 1
}

if [[ "${EUID}" -ne 0 ]]; then
  fail "run as root: sudo bash deploy/oci/bootstrap.sh"
fi

[[ -f /etc/os-release ]] || fail "/etc/os-release is missing"
# shellcheck disable=SC1091
. /etc/os-release
[[ "${ID:-}" == "ubuntu" && "${VERSION_ID:-}" == "24.04" ]] \
  || fail "this bootstrap supports Ubuntu 24.04 LTS only"

architecture="$(dpkg --print-architecture)"
case "$architecture" in
  arm64|amd64) ;;
  *) fail "unsupported architecture: $architecture (expected arm64 or amd64)" ;;
esac

for required_file in Dockerfile compose.yaml Caddyfile deploy.sh .env.example policy.example.json; do
  [[ -f "${RELAY_SOURCE}/${required_file}" ]] || fail "missing repository file: deploy/relay/${required_file}"
done

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install --yes ca-certificates curl

install -m 0755 -d /etc/apt/keyrings
curl --fail --silent --show-error --location \
  https://download.docker.com/linux/ubuntu/gpg \
  --output /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc

cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: ${VERSION_CODENAME}
Components: stable
Architectures: ${architecture}
Signed-By: /etc/apt/keyrings/docker.asc
EOF

apt-get update
apt-get install --yes docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker

docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 installation did not validate"

install -d -o root -g root -m 0755 /opt/nolag/relay
install -d -o root -g root -m 0700 /etc/nolag
install -o root -g root -m 0644 "${RELAY_SOURCE}/compose.yaml" /opt/nolag/relay/compose.yaml
install -o root -g root -m 0644 "${RELAY_SOURCE}/Caddyfile" /opt/nolag/relay/Caddyfile
install -o root -g root -m 0755 "${RELAY_SOURCE}/deploy.sh" /opt/nolag/relay/deploy.sh

# Preserve operator configuration on repeat runs; only create examples when absent.
if [[ ! -e /etc/nolag/relay.env ]]; then
  install -o root -g root -m 0600 "${RELAY_SOURCE}/.env.example" /etc/nolag/relay.env
fi
if [[ ! -e /etc/nolag/relay-policy.json ]]; then
  install -o root -g root -m 0644 "${RELAY_SOURCE}/policy.example.json" /etc/nolag/relay-policy.json
fi
chown root:root /etc/nolag/relay.env /etc/nolag/relay-policy.json
chmod 0600 /etc/nolag/relay.env
chmod 0644 /etc/nolag/relay-policy.json

printf '\nNoLag relay host prepared. Docker is enabled and the deployment bundle is installed.\n'
printf 'Architecture: %s\n' "$architecture"
printf 'Next: edit /etc/nolag/relay.env and /etc/nolag/relay-policy.json.\n'
printf 'The checked-in policy is intentionally empty: the relay will refuse to start until verified game destinations and UDP ports are configured.\n'
printf 'Then run: sudo /opt/nolag/relay/deploy.sh\n'
