#!/bin/sh
# Regenerates the trusted-time fixtures of tests/trusted_time.rs (FTR-036 T8, T9). Run by hand,
# never by cargo; the outputs are committed. Every key here is a test key and is thrown away.
#   trusted-time/subject.bin            the subject bytes the tokens are over
#   trusted-time/tsa-root.pem           the test TSA root (the verifier's configured anchor)
#   trusted-time/good.tsr               a granted TimeStampResp over subject.bin (SHA-256)
#   trusted-time/accuracy.tsr           the same with accuracy 1 s 500 ms
#   trusted-time/wrong-imprint.tsr      a token over other bytes
#   trusted-time/tampered.tsr           good.tsr with the last signature byte flipped
#   trusted-time/unknown-root.tsr       a token from a TSA under another root
#   trusted-time/no-eku.der             a TimeStampToken signed by a certificate without the
#                                       time-stamping extended key usage (CMS, re-signed TSTInfo)
#   trusted-time/bundle-v2.json         a Sigstore bundle (v0.3) without an integrated time: a
#                                       message signature over subject.bin and an RFC 3161
#                                       timestamp over that signature
#   trusted-time/bundle-foreign.json    the same, its timestamp over another signature
set -eu
cd "$(dirname "$0")"
out=trusted-time
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
days=36500

ca() { # name subject
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/$1.key"
    openssl req -x509 -new -key "$tmp/$1.key" -sha256 -days "$days" -subj "$2" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$tmp/$1.pem"
}
leaf() { # name subject ca extfile
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/$1.key"
    openssl req -new -key "$tmp/$1.key" -subj "$2" -out "$tmp/$1.csr"
    openssl x509 -req -in "$tmp/$1.csr" -CA "$tmp/$3.pem" -CAkey "$tmp/$3.key" \
        -CAcreateserial -days "$days" -sha256 -extfile "$4" -out "$tmp/$1.pem"
}
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n' >"$tmp/tsa.ext"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' >"$tmp/noeku.ext"

ca root "/CN=sigillr-client trusted-time test TSA root"
ca other "/CN=sigillr-client trusted-time other root"
leaf tsa "/CN=sigillr-client test TSA" root "$tmp/tsa.ext"
leaf othertsa "/CN=sigillr-client other TSA" other "$tmp/tsa.ext"
leaf noeku "/CN=sigillr-client test signer without EKU" root "$tmp/noeku.ext"
cp "$tmp/root.pem" "$out/tsa-root.pem"

printf 'tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@example> 1764547200 +0000\ncommitter A <a@example> 1764547200 +0000\n\nsigned work\n' >"$out/subject.bin"
printf 'other bytes\n' >"$tmp/other.bin"

conf() { # name signer accuracy
    cat >"$tmp/$1.cnf" <<EOF
[ tsa ]
default_tsa = tsa_config
[ tsa_config ]
dir = $tmp
serial = $tmp/$1.serial
crypto_device = builtin
signer_cert = $tmp/$2.pem
certs = $tmp/$2.pem
signer_key = $tmp/$2.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256, sha384, sha512
$3
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
EOF
    echo 01 >"$tmp/$1.serial"
}
stamp() { # conf data out
    openssl ts -query -data "$2" -sha256 -cert -out "$tmp/q.tsq"
    openssl ts -reply -config "$tmp/$1.cnf" -queryfile "$tmp/q.tsq" -out "$3"
}
conf good tsa ""
conf acc tsa "accuracy = secs:1, millisecs:500"
conf other othertsa ""
stamp good "$out/subject.bin" "$out/good.tsr"
stamp acc "$out/subject.bin" "$out/accuracy.tsr"
stamp good "$tmp/other.bin" "$out/wrong-imprint.tsr"
stamp other "$out/subject.bin" "$out/unknown-root.tsr"
python3 - "$out/good.tsr" "$out/tampered.tsr" <<'EOF'
import sys
b = bytearray(open(sys.argv[1], 'rb').read())
b[-1] ^= 0x01
open(sys.argv[2], 'wb').write(b)
EOF
# No EKU: the TSTInfo of good.tsr re-signed with CMS by a certificate without timeStamping.
openssl ts -reply -in "$out/good.tsr" -token_out -out "$tmp/good.tst"
openssl cms -verify -noverify -binary -inform DER -in "$tmp/good.tst" -out "$tmp/tstinfo.der"
openssl cms -sign -binary -nodetach -nosmimecap -md sha256 -outform DER \
    -econtent_type 1.2.840.113549.1.9.16.1.4 -in "$tmp/tstinfo.der" \
    -signer "$tmp/noeku.pem" -inkey "$tmp/noeku.key" -out "$out/no-eku.der"

# A Rekor v2 style bundle: a message signature over subject.bin by a self-signed key, and an
# RFC 3161 timestamp over the signature bytes.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/signer.key"
openssl req -x509 -new -key "$tmp/signer.key" -sha256 -days "$days" \
    -subj "/CN=sigillr-client test bundle signer" -out "$tmp/signer.pem"
openssl dgst -sha256 -sign "$tmp/signer.key" -out "$tmp/sig.bin" "$out/subject.bin"
openssl dgst -sha256 -sign "$tmp/signer.key" -out "$tmp/sig2.bin" "$tmp/other.bin"
stamp good "$tmp/sig.bin" "$tmp/sig.tsr"
stamp good "$tmp/sig2.bin" "$tmp/sig2.tsr"
openssl ts -reply -in "$tmp/sig.tsr" -token_out -out "$tmp/sig.tst"
openssl ts -reply -in "$tmp/sig2.tsr" -token_out -out "$tmp/sig2.tst"
python3 - "$out" "$tmp" <<'EOF'
import base64, hashlib, json, subprocess, sys
out, tmp = sys.argv[1], sys.argv[2]
b64 = lambda p: base64.b64encode(open(p, 'rb').read()).decode()
cert = subprocess.run(['openssl', 'x509', '-in', f'{tmp}/signer.pem', '-outform', 'DER'],
                      capture_output=True, check=True).stdout
digest = base64.b64encode(hashlib.sha256(open(f'{out}/subject.bin', 'rb').read()).digest()).decode()
def bundle(tst):
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "certificate": {"rawBytes": base64.b64encode(cert).decode()},
            "tlogEntries": [],
            "timestampVerificationData": {"rfc3161Timestamps": [{"signedTimestamp": b64(tst)}]},
        },
        "messageSignature": {
            "messageDigest": {"algorithm": "SHA2_256", "digest": digest},
            "signature": b64(f'{tmp}/sig.bin'),
        },
    }
json.dump(bundle(f'{tmp}/sig.tst'), open(f'{out}/bundle-v2.json', 'w'), indent=2)
json.dump(bundle(f'{tmp}/sig2.tst'), open(f'{out}/bundle-foreign.json', 'w'), indent=2)
EOF
