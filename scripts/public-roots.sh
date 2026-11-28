#!/bin/sh
# The public root bundle for FTR-012: Mozilla's web and email roots, from CCADB.
# Usage: scripts/public-roots.sh [--from <csv>] [--date YYYY-MM-DD]
#   --from  read a saved copy of the CCADB report instead of fetching it (offline rerun)
#   --date  the fetch date written into SOURCE and used for the expiry cut (default: today, UTC)
# Run by hand at release time (`make public-roots`); the output under crates/sigillr-pki/public-roots/
# is committed and compiled into the binary. Nothing in ci, the tests or the image build runs this.
# The same --from and --date give byte-identical output.
#
# The rule (FTR-012 Design, with the coordinator's refinements of 2026-11-28):
#   - a row is read when its Trust Bits name Websites or Email;
#   - distrust dates are per purpose: "Distrust for TLS After Date" removes the Websites bit only and
#     "Distrust for S/MIME After Date" the Email bit only; a root is kept when at least one of its
#     bits is left, and dropped when every purpose it is trusted for has a distrust date (the
#     conservative reading: certificates issued before the date are not kept trusted);
#   - "Mozilla Applied Constraints": an empty cell or exactly "No name constraints are to be applied"
#     is unconstrained; a list of DNS name patterns (such as "*.tr") is a constraint Sigillr cannot
#     apply, so the row is dropped; any other wording stops the script for a person to look at;
#   - a root whose "Valid To [GMT]" is before --date is dropped.
set -eu

URL='https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportPEMCSV'
OUT_DIR="$(cd "$(dirname "$0")/.." && pwd)/crates/sigillr-pki/public-roots"

FROM=''
DATE=''
while [ $# -gt 0 ]; do
  case "$1" in
    --from) FROM="$2"; shift 2 ;;
    --date) DATE="$2"; shift 2 ;;
    *) echo "usage: $0 [--from <csv>] [--date YYYY-MM-DD]" >&2; exit 2 ;;
  esac
done
[ -n "$DATE" ] || DATE="$(date -u +%Y-%m-%d)"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM
if [ -z "$FROM" ]; then
  curl --fail --silent --show-error --proto =https --tlsv1.2 -o "$TMP/report.csv" "$URL"
  FROM="$TMP/report.csv"
fi

mkdir -p "$OUT_DIR"
python3 -I - "$FROM" "$DATE" "$URL" "$OUT_DIR" <<'EOF'
import base64, csv, datetime, hashlib, io, re, sys

src, date, url, out_dir = sys.argv[1:5]

# The CCADB column names, confirmed on the first fetch (2026-11-28).
COL_OWNER = "Owner"
COL_NAME = "Common Name or Certificate Name"
COL_TRUST = "Trust Bits"
COL_DISTRUST_TLS = "Distrust for TLS After Date"
COL_DISTRUST_SMIME = "Distrust for S/MIME After Date"
COL_CONSTRAINTS = "Mozilla Applied Constraints"
COL_VALID_TO = "Valid To [GMT]"
COL_PEM = "PEM Info"
COLUMNS = [COL_OWNER, COL_NAME, COL_TRUST, COL_DISTRUST_TLS, COL_DISTRUST_SMIME,
           COL_CONSTRAINTS, COL_VALID_TO, COL_PEM]

cut = datetime.date.fromisoformat(date)
raw = open(src, "rb").read()
report_sha = hashlib.sha256(raw).hexdigest()
reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""))
missing = [c for c in COLUMNS if c not in (reader.fieldnames or [])]
if missing:
    sys.exit("public-roots: the CCADB report lacks column(s): " + ", ".join(repr(c) for c in missing))

def parse_day(s):
    return datetime.date(*[int(p) for p in s.strip().replace(".", "-").replace("/", "-").split("-")])

NO_CONSTRAINTS = "No name constraints are to be applied"
NAME_LIST = re.compile(r"^\*?\.?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*(\s*[,;]\s*\*?\.?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*)*$")

def constrained(cell):
    cell = cell.strip()
    if cell == "" or cell == NO_CONSTRAINTS:
        return False
    if NAME_LIST.match(cell):
        return True
    sys.exit("public-roots: unrecognised Mozilla Applied Constraints wording: %r" % cell)

def der_of(pem):
    body = pem.strip().strip("'\"")
    lines = [l.strip() for l in body.splitlines()]
    if not lines or lines[0] != "-----BEGIN CERTIFICATE-----" or lines[-1] != "-----END CERTIFICATE-----":
        raise ValueError("not one PEM certificate")
    return base64.b64decode("".join(lines[1:-1]), validate=True)

roots = {}
rows = 0
counts = {"read": 0, "not-web-or-email": 0, "distrust": 0, "constraints": 0, "expired": 0, "duplicate": 0}
for row in reader:
    rows += 1
    bits = [b.strip() for b in row[COL_TRUST].split(";")]
    if "Websites" not in bits and "Email" not in bits:
        counts["not-web-or-email"] += 1
        continue
    counts["read"] += 1
    kept_bits = []
    if "Websites" in bits and not row[COL_DISTRUST_TLS].strip():
        kept_bits.append("Websites")
    if "Email" in bits and not row[COL_DISTRUST_SMIME].strip():
        kept_bits.append("Email")
    if not kept_bits:
        counts["distrust"] += 1
        continue
    if constrained(row[COL_CONSTRAINTS]):
        counts["constraints"] += 1
        continue
    if parse_day(row[COL_VALID_TO]) < cut:
        counts["expired"] += 1
        continue
    der = der_of(row[COL_PEM])
    h = hashlib.sha256(der).hexdigest()
    if h in roots:
        counts["duplicate"] += 1
        continue
    label = "%s / %s | %s | sha256:%s" % (row[COL_OWNER].strip(), row[COL_NAME].strip(),
                                         ", ".join(kept_bits), h)
    roots[h] = (label.replace("\n", " ").replace("\r", " "), der)

out = []
for h in sorted(roots):
    label, der = roots[h]
    b64 = base64.b64encode(der).decode("ascii")
    out.append("# " + label + "\n")
    out.append("-----BEGIN CERTIFICATE-----\n")
    out.extend(b64[i:i + 64] + "\n" for i in range(0, len(b64), 64))
    out.append("-----END CERTIFICATE-----\n")
bundle = "".join(out).encode("utf-8")
with open(out_dir + "/public-roots.pem", "wb") as f:
    f.write(bundle)

source = "".join(k + ": " + v + "\n" for k, v in [
    ("source", url),
    ("fetched", date),
    ("report-sha256", report_sha),
    ("trust-bits", "Websites, Email"),
    ("rule-distrust", "per purpose: a TLS distrust date removes Websites, an S/MIME one Email; dropped when no bit is left"),
    ("rule-applied-constraints", "dropped when Mozilla applies name constraints; empty or \"" + NO_CONSTRAINTS + "\" is none"),
    ("rule-expired", "dropped when Valid To is before fetched"),
    ("rows", str(rows)),
    ("rows-not-web-or-email", str(counts["not-web-or-email"])),
    ("rows-web-or-email", str(counts["read"])),
    ("roots", str(len(roots))),
    ("excluded-distrust-after", str(counts["distrust"])),
    ("excluded-applied-constraints", str(counts["constraints"])),
    ("excluded-expired", str(counts["expired"])),
    ("excluded-duplicate", str(counts["duplicate"])),
    ("bundle-sha256", hashlib.sha256(bundle).hexdigest()),
    ("licence", "CDLA-Permissive-2.0 (CCADB Data Usage Terms, https://www.ccadb.org/rootstores/usage#ccadb-data-usage-terms)"),
    ("generator", "scripts/public-roots.sh"),
])
with open(out_dir + "/SOURCE", "wb") as f:
    f.write(source.encode("utf-8"))
print("public-roots: %d of %d web or email rows kept (dropped: %d distrust-after, %d applied constraints, %d expired, %d duplicate)"
      % (len(roots), counts["read"], counts["distrust"], counts["constraints"], counts["expired"], counts["duplicate"]))
EOF
