#!/usr/bin/env bash
# Runs inside the grid container as seluser: leave exactly one certificate in the browser's NSS
# database, the persona's, or none. Chromium reads client certificates from that database.
#
#   persona.sh <registered|newcomer|none>
set -euo pipefail

db="sql:${HOME}/.pki/nssdb"
name="${1:-}"
case "$name" in
  registered|newcomer|none) ;;
  *) echo "persona.sh: unknown persona '$name' (registered, newcomer or none)" >&2; exit 2 ;;
esac

# Delete every certificate: the listing is a header, a blank line, then "<nickname>  <trust flags>".
certutil -d "$db" -L | tail -n +4 | sed 's/[[:space:]][[:space:]]*[A-Za-z,]*$//' | while IFS= read -r nick; do
  [ -n "$nick" ] && certutil -d "$db" -D -n "$nick"
done

if [ "$name" != none ]; then
  pk12util -d "$db" -i "/tmp/$name.p12" -W shots >/dev/null
fi
echo "persona.sh: $name"
