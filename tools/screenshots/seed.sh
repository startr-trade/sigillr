#!/usr/bin/env bash
# Makes the demonstration identities of a screenshot run (DOC-008 T16) in the run's own local
# registry, through the JSON API with each identity's own certificate. Sourced by capture.sh, which
# sets STATE, PORT, PROJECT, ROOT, IMAGE and the grid helpers.
#
#   shots-demo    the quickstart's identity; issues the organisation's invite code
#   shots-org     an organisation (its own login administers it)
#   shots-admin   a member with the admin role, a pseudonym and tags
#   shots-member  a member, with a pseudonym and tags
#   shots-guest   an invitation waiting
#   shots-leaver  disables itself during the run
#   shots-parked  parked by the park job, run with short times for this one identity only
#   shots-dir-NN  seventy identities for the directory screens (FTR-035): interests, languages and
#                 countries held by enough of them to clear every threshold (3, 10 and 10)
#
# Every name exists only in the run's local registry; none is a real person.

LOGINH="login.sigillr.localhost"
PERSONAS="org admin member pending leaver parkee soloorg soloadmin parkedorg stranded multi bigorg bigadmin removed samcur samold"
declare -A SHOTS_ID=([org]=shots-org [admin]=shots-admin [member]=shots-member [pending]=shots-guest [leaver]=shots-leaver [parkee]=shots-parked
  [soloorg]=shots-solo-org [soloadmin]=shots-solo [parkedorg]=shots-parked-org [stranded]=shots-stranded [multi]=shots-multi
  [bigorg]=shots-big-org [bigadmin]=shots-big-admin [removed]=shots-removed [samcur]=sam-current [samold]=sam-former)
# FTR-034: the twelve members of shots-big-org that the batch-preview screen's ids name
# (`BATCH_IDS` in src/screens.rs).
for _n in 01 02 03 04 05 06 07 08 09 10 11 12; do
  PERSONAS="$PERSONAS bigm$_n"; SHOTS_ID[bigm$_n]="shots-big-m$_n"
done

persona_dir() { if [ "$1" = registered ]; then echo "$STATE/client"; else echo "$STATE/$1"; fi; }

# Certificates for the demonstration identities, made as the quickstart makes its own.
make_persona_certs() {
  local n
  for n in $PERSONAS; do
    mkdir -p "$STATE/$n"
    if [ ! -f "$STATE/$n/client.key" ]; then
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$STATE/$n/client.key"
    fi
    if [ ! -f "$STATE/$n/client.crt" ]; then
      openssl req -config "$STATE/openssl.cnf" -new -x509 -key "$STATE/$n/client.key" \
        -subj "/CN=sigillr screenshots - local development only" -extensions client -days 30 -sha256 \
        -out "$STATE/$n/client.crt"
    fi
  done
}

# api <persona> <METHOD> <path> [json body]: prints the body, then the status on the last line.
api() {
  local d; d="$(persona_dir "$1")"
  curl -sS --noproxy '*' --resolve "$LOGINH:$PORT:127.0.0.1" --cacert "$STATE/tls/login.crt" \
    --cert "$d/client.crt" --key "$d/client.key" -X "$2" -H 'Content-Type: application/json' \
    -H 'Accept: application/json' ${4:+--data "$4"} -w '\n%{http_code}' "https://$LOGINH:$PORT$3"
}
# ok <what> <expected status> <api output>: fails with the body when the status differs.
ok() {
  local status; status="$(printf '%s' "$3" | tail -n1)"
  if [ "$status" != "$2" ]; then
    echo "seed: $1 answered $status, expected $2: $(printf '%s' "$3" | head -n -1)" >&2
    exit 1
  fi
}

NOTICE_V="" NOTICE_S=""
notice_fields() {
  NOTICE_V="$(jq -r .version "$STATE/client/notice.json")"
  NOTICE_S="$(jq -r .sha256 "$STATE/client/notice.json")"
}

# signup <persona> [extra json members, with a leading comma]: sign up and publish with the second login.
signup() {
  local id="${SHOTS_ID[$1]}" out
  out="$(api "$1" POST /signup "{\"user_id\":\"$id\",\"notice_version\":$NOTICE_V,\"notice_sha256\":\"$NOTICE_S\"${2:-}}")"
  ok "sign-up of $id" 201 "$out"
  out="$(api "$1" GET /v1/me/keys)"
  ok "the login that publishes $id" 200 "$out"
}

# accept <persona>: the persona accepts its one waiting invitation.
accept() {
  local out id
  out="$(api "$1" GET /v1/me/invites)"; ok "the invitations of ${SHOTS_ID[$1]}" 200 "$out"
  id="$(printf '%s' "$out" | head -n -1 | jq -r '.invites[0].invite_id')"
  out="$(api "$1" POST "/v1/me/invites/$id/accept" "{\"notice\":{\"version\":$NOTICE_V,\"sha256\":\"$NOTICE_S\"}}")"
  ok "accepting as ${SHOTS_ID[$1]}" 200 "$out"
}

invite() {
  local out; out="$(api org POST /v1/me/orgs/shots-org/invites "{\"member\":\"${SHOTS_ID[$1]}\"}")"
  ok "inviting ${SHOTS_ID[$1]}" 201 "$out"
}

# FTR-034: invite_to <org persona> <persona>; join <org persona> <persona> (invite and accept).
invite_to() {
  local o="${SHOTS_ID[$1]}" out
  out="$(api "$1" POST "/v1/me/orgs/$o/invites" "{\"member\":\"${SHOTS_ID[$2]}\"}")"
  ok "inviting ${SHOTS_ID[$2]} to $o" 201 "$out"
}
join() { invite_to "$1" "$2"; accept "$2"; }
ack_json() { printf '{"notice":{"version":%s,"sha256":"%s"}%s}' "$NOTICE_V" "$NOTICE_S" "${1:-}"; }
org_signup() { # org_signup <org persona>: a code from the quickstart identity, then the sign-up
  local out code
  out="$(api registered POST /v1/me/org-codes '{}')"; ok "issuing a code for ${SHOTS_ID[$1]}" 201 "$out"
  code="$(printf '%s' "$out" | head -n -1 | jq -r .code)"
  signup "$1" ",\"kind\":\"organisation\",\"org_code\":\"$code\""
}

# FTR-034: members that leave, are removed and drop out; an organisation whose only admin cannot
# go; a parked organisation; a person with memberships over time; a large organisation for the
# batch screens. Every span is made at the time the seed runs, so the drill-down screens show
# the run's own year and month.
seed_lifecycle() {
  [ -f "$STATE/seeded-ftr034" ] && return 0
  notice_fields
  local out p fp
  for p in soloadmin multi removed samcur samold bigadmin; do signup "$p"; done
  # shots-org: two members whose user_ids start with "sam", one of whom leaves; one removed.
  for p in samcur samold removed multi; do invite "$p"; accept "$p"; done
  out="$(api samold DELETE /v1/me/orgs/shots-org/membership "$(ack_json)")"
  ok "sam-former leaving shots-org" 200 "$out"
  out="$(api org DELETE /v1/me/orgs/shots-org/members/shots-removed "$(ack_json)")"
  ok "removing shots-removed from shots-org" 200 "$out"
  # shots-solo-org: one admin, and the organisation's own login key revoked.
  org_signup soloorg
  join soloorg soloadmin
  join soloorg multi
  out="$(api soloorg PUT /v1/me/orgs/shots-solo-org/admins/shots-solo "$(ack_json ',"admin":true')")"
  ok "giving shots-solo the admin role" 200 "$out"
  out="$(api multi DELETE /v1/me/orgs/shots-solo-org/membership "$(ack_json)")"
  ok "shots-multi leaving shots-solo-org" 200 "$out"
  fp="$(api soloorg GET /v1/me/keys | head -n -1 | jq -r '.keys[0].fingerprint')"
  out="$(api soloorg POST "/v1/me/keys/$fp/revoke" "$(ack_json ',"reason":"user","confirm_last_key":true')")"
  ok "revoking shots-solo-org's own login key" 200 "$out"
  # shots-big-org: its admin, and shots-multi removed from it.
  org_signup bigorg
  join bigorg bigadmin
  join bigorg multi
  for p in bigm01 bigm02 bigm03 bigm04 bigm05 bigm06 bigm07 bigm08 bigm09 bigm10 bigm11 bigm12; do
    signup "$p"; join bigorg "$p"
  done
  out="$(api bigorg PUT /v1/me/orgs/shots-big-org/admins/shots-big-admin "$(ack_json ',"admin":true')")"
  ok "giving shots-big-admin the admin role" 200 "$out"
  out="$(api bigorg DELETE /v1/me/orgs/shots-big-org/members/shots-multi "$(ack_json)")"
  ok "removing shots-multi from shots-big-org" 200 "$out"
  # shots-parked-org: signed up under short binding and parking times, with one member, parked.
  park_org
  touch "$STATE/seeded-ftr034"
}

# FTR-034: the parked organisation, made as park_one makes the parked identity.
park_org() {
  signup stranded
  compose_up "$HERE/park.override.yaml"
  org_signup parkedorg
  join parkedorg stranded
  local i
  for i in $(seq 1 60); do
    sleep 2
    if [ "$(api parkedorg GET /me/unpark | tail -n1)" = 200 ]; then
      compose_up
      return 0
    fi
  done
  echo "seed: ${SHOTS_ID[parkedorg]} was not parked in 120 s" >&2
  exit 1
}

compose_up() { # compose_up [extra compose file]: restarts the service with the run's settings
  local qs_uid qs_gid; qs_uid="$(id -u)"; qs_gid="$(id -g)"
  case "$(docker info --format '{{.SecurityOptions}}' 2>/dev/null)" in *rootless*) qs_uid=0; qs_gid=0 ;; esac
  QS_DIR="$STATE" QS_PORT="$PORT" QS_IMAGE="$IMAGE" QS_UID="$qs_uid" QS_GID="$qs_gid" \
    QS_DB_PASSWORD="$(cat "$STATE/secrets/db-password")" \
    docker compose -p "$PROJECT" -f "$ROOT/deploy/quickstart/compose.yaml" -f "$HERE/run.override.yaml" ${1:+-f "$1"} \
    up -d --force-recreate --no-deps --wait --wait-timeout 120 sigillr >/dev/null
}

seed_registry() {
  [ -f "$STATE/seeded-v1" ] && return 0
  notice_fields
  compose_up
  local out code
  # The organisation: an active identity issues a code; the organisation signs up with it.
  out="$(api registered POST /v1/me/org-codes '{}')"; ok "issuing the organisation's code" 201 "$out"
  code="$(printf '%s' "$out" | head -n -1 | jq -r .code)"
  signup org ",\"kind\":\"organisation\",\"org_code\":\"$code\""
  signup admin ',"pseudonym":"Admin Example","tags":["rust","identity","lang:en","geo:ca"]'
  signup member ',"pseudonym":"Member Example","tags":["rust","open-source","lang:fr"]'
  signup pending
  signup leaver
  invite admin; accept admin
  invite member; accept member
  out="$(api org PUT /v1/me/orgs/shots-org/admins/shots-admin "{\"admin\":true,\"notice\":{\"version\":$NOTICE_V,\"sha256\":\"$NOTICE_S\"}}")"
  ok "giving shots-admin the admin role" 200 "$out"
  invite pending
  park_one
  touch "$STATE/seeded-v1"
  seed_lifecycle
}

# The parked identity: the service restarts with short binding and parking times, the identity signs
# up, its key lapses and the park job parks it; then the service restarts with its usual settings.
park_one() {
  compose_up "$HERE/park.override.yaml"
  signup parkee
  local i
  for i in $(seq 1 60); do
    sleep 2
    if [ "$(api parkee GET /me/unpark | tail -n1)" = 200 ]; then
      compose_up
      return 0
    fi
  done
  echo "seed: ${SHOTS_ID[parkee]} was not parked in 120 s" >&2
  exit 1
}

# The directory's identities (FTR-035): shots-dir-01 to shots-dir-70, each with its own certificate
# (not loaded into the browser: they are only signed up here). Every one carries `rust`, so a
# combined-tag screen has a long list; the other tags are spread so each group of the cloud has tags
# above its threshold, and five countries clear 10 identities with counts from 10 to 40.
dir_tags() { # dir_tags <n>: the JSON tags of shots-dir-<n>
  local n=$1 t='"rust"'
  [ $((n % 7)) -lt 5 ] && t="$t,\"identity\""
  [ $((n % 2)) -eq 0 ] && t="$t,\"open-source\""
  [ $((n % 9)) -eq 0 ] && t="$t,\"chess\""
  [ $((n % 7)) -ne 0 ] && t="$t,\"lang:en\""
  [ $((n % 2)) -eq 1 ] && t="$t,\"lang:fr\""
  [ $((n % 4)) -eq 0 ] && t="$t,\"lang:de\""
  [ $((n % 6)) -eq 0 ] && t="$t,\"lang:es\""
  [ $((n % 7)) -eq 1 ] && t="$t,\"lang:ja\""
  [ "$n" -le 40 ] && t="$t,\"geo:de\""
  [ "$n" -ge 36 ] && [ "$n" -le 65 ] && t="$t,\"geo:fr\""
  [ "$n" -ge 50 ] && [ "$n" -le 64 ] && t="$t,\"geo:ca\""
  [ "$n" -ge 60 ] && t="$t,\"geo:jp\""
  [ "$n" -ge 61 ] && t="$t,\"geo:br\""
  printf '%s' "$t"
}

seed_directory() {
  [ -f "$STATE/seeded-dir-v1" ] && return 0
  notice_fields
  compose_up
  local n name
  for n in $(seq 1 70); do
    name="dir$(printf %02d "$n")"
    SHOTS_ID[$name]="shots-dir-$(printf %02d "$n")"
    mkdir -p "$STATE/$name"
    if [ ! -f "$STATE/$name/client.key" ]; then
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$STATE/$name/client.key"
      openssl req -config "$STATE/openssl.cnf" -new -x509 -key "$STATE/$name/client.key" \
        -subj "/CN=sigillr screenshots - local development only" -extensions client -days 30 -sha256 \
        -out "$STATE/$name/client.crt"
    fi
    signup "$name" ",\"pseudonym\":\"Directory Example $n\",\"tags\":[$(dir_tags "$n")]"
  done
  touch "$STATE/seeded-dir-v1"
}
