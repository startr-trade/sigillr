#!/usr/bin/env bash
# Capture screenshots of Sigillr's pages through a Selenium Grid (Chromium) in Docker.
#
#   1. starts the quickstart on its own port and state folder (unless one answers already),
#   2. starts the pinned selenium/standalone-chromium container on the host network, or reuses one
#      that is running, and puts the persona certificates in it,
#   3. runs the Rust WebDriver tool (src/main.rs), which writes the PNGs and manifest.json into
#      docs/guide/images/screens/.
#
# On every exit, success or failure, the script stops the grid and the quickstart it started itself
# (DEF-030); one it found already running is left alone. SHOTS_KEEP=1 leaves both up for fast reruns;
# stop them later with:
#   tools/screenshots/capture.sh --down
#
# Usage: tools/screenshots/capture.sh        (or: make screenshots)
#        tools/screenshots/capture.sh --print-image   (the archtest's check)
set -euo pipefail
cd "$(dirname "$0")"
HERE="$(pwd)"
ROOT="$(cd ../.. && pwd)"

PORT="${SHOTS_PORT:-18444}"
USER_ID="${SHOTS_USER_ID:-shots-demo}"
CONTAINER="${SHOTS_GRID:-sigillr-screenshots-grid}"
IMAGE="${SIGILLR_SHOTS_IMAGE:-sigillr:dev}"
STATE="$HERE/state"
PROJECT="sigillr-screenshots"
# The one place the grid image is named is the compose file.
GRID_COMPOSE="${SHOTS_COMPOSE:-docker-compose.yml}"
GRID_IMAGE="$(sed -n -E 's#^ *image: *(([^ /]+/)*selenium/standalone-chromium@sha256:[0-9a-f]{64}) *$#\1#p' "$GRID_COMPOSE" | head -n1)"

quickstart() {
  SIGILLR_QUICKSTART_DIR="$STATE" SIGILLR_QUICKSTART_PORT="$PORT" \
    SIGILLR_QUICKSTART_PROJECT="$PROJECT" SIGILLR_QUICKSTART_IMAGE="$IMAGE" \
    "$ROOT/scripts/quickstart.sh" "$@"
}

case "${1:-}" in
  --print-image)
    [ -n "$GRID_IMAGE" ] || { echo "capture: no pinned grid image in $GRID_COMPOSE" >&2; exit 1; }
    printf '%s\n' "$GRID_IMAGE"
    exit 0 ;;
  --down|down|stop)
    docker rm -f "$CONTAINER" >/dev/null 2>&1 && echo "stopped $CONTAINER" || echo "$CONTAINER not running"
    quickstart --down || true
    exit 0 ;;
esac

# 1. Tools.
for tool in docker openssl curl cargo; do
  command -v "$tool" >/dev/null 2>&1 || { echo "capture: $tool is required and was not found" >&2; exit 69; }
done
[ -n "$GRID_IMAGE" ] || { echo "capture: no pinned grid image in docker-compose.yml" >&2; exit 1; }

STARTED_QS=""
STARTED_GRID=""
cleanup() {
  docker exec "$CONTAINER" sh -c 'rm -f /tmp/*.p12 /tmp/persona.sh' >/dev/null 2>&1 || true
  if [ -z "${SHOTS_KEEP:-}" ]; then
    if [ -n "$STARTED_GRID" ]; then docker rm -f "$CONTAINER" >/dev/null 2>&1 || true; fi
    if [ -n "$STARTED_QS" ]; then quickstart --down || true; fi
  fi
}
trap cleanup EXIT

# 2. The instance: the quickstart, unless one already answers on the port.
alive() { curl -sk --noproxy '*' -o /dev/null --resolve "sigillr.localhost:$PORT:127.0.0.1" "https://sigillr.localhost:$PORT/"; }
if ! alive; then
  docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "capture: the image $IMAGE is not here: run make image" >&2; exit 1; }
  STARTED_QS=1
  quickstart --user-id "$USER_ID" --yes
fi

# 3. The newcomer: a certificate that is not registered, made as the quickstart makes its own.
mkdir -p "$STATE/newcomer"
if [ ! -f "$STATE/newcomer/client.key" ]; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$STATE/newcomer/client.key"
fi
if [ ! -f "$STATE/newcomer/client.crt" ]; then
  openssl req -config "$STATE/openssl.cnf" -new -x509 -key "$STATE/newcomer/client.key" \
    -subj "/CN=sigillr screenshots - local development only" -extensions client -days 30 -sha256 \
    -out "$STATE/newcomer/client.crt"
fi
. "$HERE/seed.sh"
make_persona_certs
seed_registry
seed_directory
P12DIR="$(mktemp -d)"
trap 'rm -rf "$P12DIR"; cleanup' EXIT
openssl pkcs12 -export -inkey "$STATE/client/client.key" -in "$STATE/client/client.crt" \
  -name registered -passout pass:shots -out "$P12DIR/registered.p12"
openssl pkcs12 -export -inkey "$STATE/newcomer/client.key" -in "$STATE/newcomer/client.crt" \
  -name newcomer -passout pass:shots -out "$P12DIR/newcomer.p12"
for name in $PERSONAS; do
  openssl pkcs12 -export -inkey "$STATE/$name/client.key" -in "$STATE/$name/client.crt" \
    -name "$name" -passout pass:shots -out "$P12DIR/$name.p12"
done

# 4. The grid: reuse it, or start it with the policy mounted; wait until it is ready.
if docker ps --format '{{.Names}}' | grep -qx "$CONTAINER"; then
  echo "reusing running $CONTAINER"
else
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  STARTED_GRID=1
  echo "starting $GRID_IMAGE (the first run pulls it, about 1 GB)"
  docker run -d --rm --name "$CONTAINER" --network host --shm-size 2g -e SE_START_VNC=false \
    -v "$HERE/grid/policy.json:/etc/chromium/policies/managed/sigillr.json:ro" \
    "$GRID_IMAGE" >/dev/null
  ready=""
  for _ in $(seq 1 90); do
    if curl -fsS "http://localhost:4444/status" 2>/dev/null | grep -qE '"ready"[[:space:]]*:[[:space:]]*true'; then ready=1; break; fi
    sleep 1
  done
  if [ -z "$ready" ]; then
    echo "capture: the grid did not become ready in 90 s" >&2
    docker logs --tail 20 "$CONTAINER" >&2 || true
    exit 1
  fi
fi
docker cp grid/persona.sh "$CONTAINER:/tmp/persona.sh"
for name in registered newcomer $PERSONAS; do
  docker cp "$P12DIR/$name.p12" "$CONTAINER:/tmp/$name.p12"
  # seluser cannot read a file copied in as root.
  docker exec -u 0 "$CONTAINER" chmod 644 "/tmp/$name.p12" /tmp/persona.sh
done

# 5. The tool.
SHOTS_BASE="https://login.sigillr.localhost:$PORT" SHOTS_PUBLIC="https://sigillr.localhost:$PORT" \
  SHOTS_USER_ID="$USER_ID" SHOTS_GRID="$CONTAINER" \
  cargo run --locked --quiet

if [ -n "${SHOTS_KEEP:-}" ]; then
  echo "(SHOTS_KEEP set: grid '$CONTAINER' and the quickstart left running: stop them with tools/screenshots/capture.sh --down)"
fi
