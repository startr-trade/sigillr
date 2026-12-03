#!/usr/bin/env bash
# Runs inside the grid container as seluser: leave exactly one certificate in the browser's NSS
# database, the persona's, or none. Chromium reads client certificates from that database.
#
#   persona.sh <registered|newcomer|none|one of seed.sh's PERSONAS>
set -euo pipefail

db="sql:${HOME}/.pki/nssdb"
name="${1:-}"
case "$name" in
  registered|newcomer|none|org|admin|member|pending|leaver|parkee|soloorg|soloadmin|parkedorg|stranded|multi|bigorg|bigadmin|removed|samcur|samold) ;;
  *) echo "persona.sh: unknown persona '$name' (registered, newcomer, none or a demonstration identity)" >&2; exit 2 ;;
esac

# Delete every certificate: the listing has one "<nickname>  <trust flags>" line per certificate.
certutil -d "$db" -L | sed -n 's/[[:space:]][[:space:]]*[A-Za-z]*,[A-Za-z]*,[A-Za-z]*$//p' | while IFS= read -r nick; do
  if [ -n "$nick" ]; then certutil -d "$db" -D -n "$nick"; fi
done

if [ "$name" != none ]; then
  pk12util -d "$db" -i "/tmp/$name.p12" -W shots >/dev/null
fi
echo "persona.sh: $name"
