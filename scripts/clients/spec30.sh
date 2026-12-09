#!/usr/bin/env bash
# Print the verifier contract as OpenAPI 3.0.3 for the client generators (FTR-017): OpenAPI
# Generator's typescript-fetch generator mis-handles the 3.1 file utoipa emits, so every
# generator reads this script's output instead. It is never committed.
#
# Usage: scripts/clients/spec30.sh <openapi.json>
#
# The rewrite: `openapi` set to 3.0.3; `type: [X, "null"]` becomes `type: X` with
# `nullable: true`; `const` becomes a one-value `enum`; a `oneOf` of one schema and
# `{"type": "null"}` becomes `allOf` of that schema with `nullable: true`; `propertyNames`,
# which 3.0.3 lacks, is dropped (a map's key is a string there anyway); and `info.license`
# loses its 3.1-only `identifier` (the licence name stays).
set -euo pipefail

jq '
  walk(
    if type == "object" then
      (if (.type | type) == "array" and ((.type | index("null")) != null)
       then .type = ((.type - ["null"]) | if length == 1 then .[0] else . end) | .nullable = true
       else . end)
      | (if has("const") then .enum = [.const] | del(.const) else . end)
      | del(.propertyNames)
      | (if (.oneOf | type) == "array" and (.oneOf | any(. == {"type": "null"}))
         then (.oneOf - [{"type": "null"}]) as $rest
              | if ($rest | length) == 1 then del(.oneOf) | .allOf = $rest else .oneOf = $rest end
              | .nullable = true
         else . end)
    else . end)
  | .openapi = "3.0.3"
  | del(.info.license.identifier)
' "${1:?usage: scripts/clients/spec30.sh <openapi.json>}"
