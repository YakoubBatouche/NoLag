#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_DIR="${NOLAG_RELAY_CONFIG_DIR:-/etc/nolag}"
POLICY_FILE="$CONFIG_DIR/relay-policy.json"
ENV_FILE="$CONFIG_DIR/relay.env"

fail() {
  printf 'NoLag relay deploy: %s\n' "$*" >&2
  exit 1
}

if [[ "${EUID}" -ne 0 ]]; then
  fail "run as root (for example: sudo $0)"
fi

for command in docker python3 curl; do
  command -v "$command" >/dev/null 2>&1 || fail "required command not found: $command"
done
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 plugin is required"

[[ -f "$POLICY_FILE" ]] || fail "missing $POLICY_FILE"
[[ -f "$ENV_FILE" ]] || fail "missing $ENV_FILE"

# Validate policy and secret settings without sourcing the env file as shell code.
python3 - "$POLICY_FILE" "$ENV_FILE" <<'PY'
import ipaddress
import json
import re
import sys

policy_path, env_path = sys.argv[1:3]
with open(policy_path, "r", encoding="utf-8") as handle:
    policy = json.load(handle)

destinations = policy.get("allowedDestinations")
ports = policy.get("allowedUdpPorts")
session_only = policy.get("sessionDestinationsOnly", False)
if not isinstance(session_only, bool):
    raise SystemExit("sessionDestinationsOnly must be a boolean")
if not isinstance(destinations, list) or not isinstance(ports, list):
    raise SystemExit("allowedDestinations and allowedUdpPorts must be arrays")
if session_only:
    if destinations or ports:
        raise SystemExit("session-only mode requires empty global destinations and UDP ports")
else:
    if not destinations:
        raise SystemExit("relay policy must contain at least one verified allowedDestinations CIDR")
    if not ports:
        raise SystemExit("relay policy must contain at least one explicit allowedUdpPorts range")

for value in destinations:
    if not isinstance(value, str) or value == "PROFILE_DISCOVERY_REQUIRED":
        raise SystemExit("relay policy contains an unresolved destination placeholder")
    network = ipaddress.ip_network(value, strict=False)
    if network.prefixlen == 0:
        raise SystemExit("default-route CIDRs are not permitted in the relay allowlist")

for item in ports:
    if not isinstance(item, dict):
        raise SystemExit("each UDP port range must be an object")
    start, end = item.get("start"), item.get("end")
    if (not isinstance(start, int) or isinstance(start, bool)
            or not isinstance(end, int) or isinstance(end, bool)
            or start < 1 or end > 65535 or start > end):
        raise SystemExit("relay policy contains an invalid UDP port range")
    if start == 1 and end == 65535:
        raise SystemExit("the full UDP port range is not permitted")

settings = {}
with open(env_path, "r", encoding="utf-8") as handle:
    for raw in handle:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        settings[key.strip()] = value.strip().strip('"').strip("'")

bind = settings.get("NOLAG_RELAY_ADMIN_BIND", "")
try:
    host, port_text = bind.rsplit(":", 1)
    host = host.strip("[]")
    admin_ip = ipaddress.ip_address(host)
    port = int(port_text)
except (ValueError, TypeError):
    raise SystemExit("NOLAG_RELAY_ADMIN_BIND must be a loopback IP:port")
if not admin_ip.is_loopback or not 1 <= port <= 65535:
    raise SystemExit("NOLAG_RELAY_ADMIN_BIND must use a loopback address and valid port")

token = settings.get("NOLAG_RELAY_ADMIN_TOKEN", "")
if not re.fullmatch(r"[0-9a-fA-F]{64,}", token) or len(token) % 2:
    raise SystemExit("NOLAG_RELAY_ADMIN_TOKEN must be at least 32 random bytes in hexadecimal")
public_key = settings.get("NOLAG_COORDINATOR_PUBLIC_KEY", "")
if not re.fullmatch(r"[0-9a-fA-F]{64}", public_key):
    raise SystemExit("NOLAG_COORDINATOR_PUBLIC_KEY must be exactly 32 bytes (64 hex characters)")
PY

[[ "$POLICY_FILE" == /* && "$POLICY_FILE" != *:* ]] || fail "policy path must be absolute and cannot contain a colon"
export NOLAG_RELAY_POLICY_FILE="$POLICY_FILE"
export NOLAG_RELAY_ENV_FILE="$ENV_FILE"
export NOLAG_RELAY_IMAGE_TAG="${NOLAG_RELAY_IMAGE_TAG:-main}"
COMPOSE_FILE="$SCRIPT_DIR/compose.yaml"

docker compose --file "$COMPOSE_FILE" config --quiet
printf 'Pulling NoLag relay image tag: %s\n' "$NOLAG_RELAY_IMAGE_TAG"
docker compose --file "$COMPOSE_FILE" pull
docker compose --file "$COMPOSE_FILE" up --detach --remove-orphans

printf 'Waiting for the loopback health endpoint'
for attempt in $(seq 1 30); do
  if curl --fail --silent --show-error http://127.0.0.1:8088/healthz >/dev/null 2>&1; then
    printf '\nNoLag relay is healthy (UDP :4434; health :8088 loopback-only).\n'
    exit 0
  fi
  printf '.'
  sleep 1
done

printf '\nRelay health check failed. Recent container logs:\n' >&2
docker compose --file "$COMPOSE_FILE" logs --tail 100 >&2 || true
fail "container did not become healthy; inspect logs before retrying"
