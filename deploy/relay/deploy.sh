#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_DIR="${NOLAG_RELAY_CONFIG_DIR:-/etc/nolag}"
POLICY_FILE="$CONFIG_DIR/relay-policy.json"
ENV_FILE="$CONFIG_DIR/relay.env"
COMPOSE_FILE="$SCRIPT_DIR/compose.yaml"
CADDYFILE="$SCRIPT_DIR/Caddyfile"
fail(){ printf 'NoLag relay deploy: %s\n' "$*" >&2; exit 1; }

[[ "${EUID}" -eq 0 ]] || fail "run as root (sudo $0)"
for command in docker python3 curl getent install chown chmod; do
  command -v "$command" >/dev/null 2>&1 || fail "required command not found: $command"
done
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 plugin is required"
[[ -f "$POLICY_FILE" && -f "$ENV_FILE" && -f "$CADDYFILE" && -f "$COMPOSE_FILE" ]] || fail "required deployment file is missing"

VALIDATED="$(python3 - "$POLICY_FILE" "$ENV_FILE" "$CADDYFILE" <<'PY'
import ipaddress, json, os, re, stat, sys, time
policy_path, env_path, caddy_path = sys.argv[1:4]
policy = json.load(open(policy_path, encoding="utf-8"))
if policy.get("sessionDestinationsOnly") is not True:
    raise SystemExit("League requires sessionDestinationsOnly: true")
if policy.get("allowedDestinations") != [] or policy.get("allowedUdpPorts") != []:
    raise SystemExit("session-only League policy requires empty global lists")
if stat.S_IMODE(os.stat(env_path).st_mode) & 0o077:
    raise SystemExit("relay.env must be mode 0600")
settings = {}
with open(env_path, encoding="utf-8") as handle:
    for raw in handle:
        line = raw.strip()
        if not line or line.startswith("#"): continue
        if "=" not in line: raise SystemExit("malformed relay.env line")
        key, value = line.split("=", 1)
        key = key.strip()
        if key in settings: raise SystemExit(f"duplicate setting: {key}")
        settings[key] = value.strip().strip('"').strip("'")
def loopback(name, expected):
    try:
        host, port_text = settings[name].rsplit(":", 1)
        address, port = ipaddress.ip_address(host.strip("[]")), int(port_text)
    except (KeyError, ValueError):
        raise SystemExit(f"{name} must be a loopback IP:{expected}")
    if not address.is_loopback or port != expected:
        raise SystemExit(f"{name} must bind loopback port {expected}")
loopback("NOLAG_RELAY_ADMIN_BIND", 8090)
loopback("NOLAG_COORDINATOR_BIND", 8091)
for name in ("NOLAG_RELAY_ADMIN_TOKEN", "NOLAG_COORDINATOR_PAIRING_CODE", "NOLAG_COORDINATOR_PUBLIC_KEY"):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", settings.get(name, "")):
        raise SystemExit(f"{name} must be 32 bytes of hex")
try:
    pairing_expiry = int(settings.get("NOLAG_COORDINATOR_PAIRING_EXPIRES_UNIX", ""))
except ValueError:
    raise SystemExit("NOLAG_COORDINATOR_PAIRING_EXPIRES_UNIX must be a Unix timestamp")
if pairing_expiry > int(time.time()) + 86400:
    raise SystemExit("coordinator pairing expiry cannot be more than 24 hours in the future")
if not re.fullmatch(r"sha-[0-9a-f]{40}", settings.get("NOLAG_RELAY_IMAGE_TAG", "")):
    raise SystemExit("NOLAG_RELAY_IMAGE_TAG must be immutable sha-<40 lowercase hex>")
image_repository = settings.get("NOLAG_RELAY_IMAGE_REPOSITORY", "ghcr.io/yakoubbatouche/nolag-relay")
if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]+)?/[A-Za-z0-9][A-Za-z0-9._/-]*", image_repository) or image_repository.endswith("/"):
    raise SystemExit("NOLAG_RELAY_IMAGE_REPOSITORY must be a registry/repository path without a tag")
try:
    host, port_text = settings["NOLAG_COORDINATOR_RELAY_ADDRESS"].rsplit(":", 1)
    relay_ip, port = ipaddress.ip_address(host.strip("[]")), int(port_text)
except (KeyError, ValueError):
    raise SystemExit("NOLAG_COORDINATOR_RELAY_ADDRESS must be public IPv4:4434")
if relay_ip.version != 4 or not relay_ip.is_global or port != 4434:
    raise SystemExit("coordinator relay address must be public IPv4 UDP 4434")
region_id = settings.get("NOLAG_COORDINATOR_REGION_ID", "")
if len(region_id) > 64 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", region_id) or "--" in region_id:
    raise SystemExit("NOLAG_COORDINATOR_REGION_ID must be a lowercase 1-64 character slug using letters, digits and single hyphens")
domain = settings.get("NOLAG_COORDINATOR_DOMAIN", "")
label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
if len(domain) > 253 or not re.fullmatch(label + r"(?:\." + label + r")+", domain):
    raise SystemExit("NOLAG_COORDINATOR_DOMAIN must be public DNS hostname")
if settings.get("NOLAG_COORDINATOR_SIGNING_KEY_FILE") != "/etc/nolag/coordinator-private.hex":
    raise SystemExit("invalid container signing-key path")
host_key = settings.get("NOLAG_COORDINATOR_SIGNING_KEY_HOST_FILE", "")
if not os.path.isabs(host_key) or not os.path.isfile(host_key) or os.path.islink(host_key):
    raise SystemExit("coordinator private key must be an existing regular file")
mode = stat.S_IMODE(os.stat(host_key).st_mode)
if mode & 0o077 or not mode & 0o400:
    raise SystemExit("coordinator private key must be owner-readable only (0400)")
if not re.fullmatch(r"[0-9a-fA-F]{64}", open(host_key, encoding="ascii").read().strip()):
    raise SystemExit("coordinator private key must contain exactly 32 bytes of hex")
if settings.get("NOLAG_COORDINATOR_STATE_FILE") != "/var/lib/nolag/coordinator/device.json":
    raise SystemExit("invalid coordinator state file path")
for name in ("NOLAG_COORDINATOR_STATE_DIR", "NOLAG_COORDINATOR_CADDY_DATA_DIR", "NOLAG_COORDINATOR_CADDY_CONFIG_DIR"):
    if not os.path.isabs(settings.get(name, "")): raise SystemExit(f"{name} must be absolute")
caddy = open(caddy_path, encoding="utf-8").read()
for required in ("{$NOLAG_COORDINATOR_DOMAIN}", "path /v1/*", "reverse_proxy 127.0.0.1:8091", 'respond "Not Found" 404'):
    if required not in caddy: raise SystemExit("Caddyfile missing restricted coordinator route")
if "8090" in caddy or "8088" in caddy: raise SystemExit("Caddy cannot proxy admin/health/metrics")
print(domain)
print(relay_ip)
print(host_key)
print(settings["NOLAG_COORDINATOR_STATE_DIR"])
print(settings["NOLAG_COORDINATOR_CADDY_DATA_DIR"])
print(settings["NOLAG_COORDINATOR_CADDY_CONFIG_DIR"])
PY
)" || fail "session policy, secrets, DNS name or signing key failed validation"
mapfile -t VALUES <<< "$VALIDATED"
DOMAIN="${VALUES[0]}"
RELAY_IPV4="${VALUES[1]}"
HOST_KEY_FILE="${VALUES[2]}"
STATE_DIR="${VALUES[3]}"
CADDY_DATA_DIR="${VALUES[4]}"
CADDY_CONFIG_DIR="${VALUES[5]}"

getent ahostsv4 "$DOMAIN" | awk '{print $1}' | grep -Fxq "$RELAY_IPV4" || fail "DNS for $DOMAIN must resolve to $RELAY_IPV4"
[[ "$POLICY_FILE" == /* && "$POLICY_FILE" != *:* ]] || fail "policy path must be absolute"
export NOLAG_RELAY_POLICY_FILE="$POLICY_FILE"
export NOLAG_RELAY_ENV_FILE="$ENV_FILE"
install -d -m 0700 -o 65532 -g 65532 "$STATE_DIR"
install -d -m 0700 -o 1000 -g 1000 "$CADDY_DATA_DIR" "$CADDY_CONFIG_DIR"
chown 65532:65532 "$HOST_KEY_FILE"
chmod 0400 "$HOST_KEY_FILE"

docker compose --env-file "$ENV_FILE" --file "$COMPOSE_FILE" config --quiet
docker compose --env-file "$ENV_FILE" --file "$COMPOSE_FILE" pull
docker run --rm --network none --user 1000:1000 --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  --env "NOLAG_COORDINATOR_DOMAIN=$DOMAIN" \
  --volume "$CADDYFILE:/etc/caddy/Caddyfile:ro" \
  --volume "$CADDY_DATA_DIR:/data:rw" \
  --volume "$CADDY_CONFIG_DIR:/config:rw" \
  --entrypoint caddy caddy:2.11.9-alpine validate --config /etc/caddy/Caddyfile --adapter caddyfile

docker compose --env-file "$ENV_FILE" --file "$COMPOSE_FILE" up --detach --remove-orphans
printf 'Waiting for relay and HTTPS coordinator health checks'
for attempt in $(seq 1 120); do
  relay_ok=0; https_ok=0
  curl --fail --silent http://127.0.0.1:8088/healthz >/dev/null 2>&1 && relay_ok=1
  curl --fail --silent --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/v1/health" >/dev/null 2>&1 && https_ok=1
  if [[ "$relay_ok" -eq 1 && "$https_ok" -eq 1 ]]; then
    printf '\nRelay and HTTPS coordinator are healthy. Public ports: UDP 4434, TCP 80/443 only.\n'
    exit 0
  fi
  printf '.'
  sleep 1
done
docker compose --env-file "$ENV_FILE" --file "$COMPOSE_FILE" logs --tail 100 >&2 || true
fail "relay or HTTPS coordinator failed health checks"
