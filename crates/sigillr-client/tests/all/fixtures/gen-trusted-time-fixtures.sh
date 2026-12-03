#!/bin/sh
# Regenerates the trusted-time fixtures of tests/all/trusted_time.rs (FTR-036 T8, T9). Run by hand,
# never by cargo; the outputs are committed. Every key here is a test key and is thrown away.
#   trusted-time/subject.bin            the subject bytes the tokens are over
#   trusted-time/tsa-root.pem           the test TSA root (the verifier's configured anchor)
#   trusted-time/good.tsr               a granted TimeStampResp over subject.bin (SHA-256)
#   trusted-time/accuracy.tsr           the same with accuracy 1 s 500 ms
#   trusted-time/fraction.tsr           the same with a genTime holding milliseconds
#   trusted-time/wrong-imprint.tsr      a token over other bytes
#   trusted-time/tampered.tsr           good.tsr with the last signature byte flipped
#   trusted-time/unknown-root.tsr       a token from a TSA under another root
#   trusted-time/no-eku.der             a TimeStampToken signed by a certificate without the
#                                       time-stamping extended key usage (CMS, re-signed TSTInfo)
#   trusted-time/bundle-v2.json         a Sigstore bundle (v0.3) without an integrated time: a
#                                       message signature over subject.bin and an RFC 3161
#                                       timestamp over that signature
#   trusted-time/bundle-foreign.json    the same, its timestamp over another signature
#   trusted-time/rekor-log.pem          a test transparency log key (ECDSA P-256)
#   trusted-time/other-log.pem          another log key, configured by no bundle
#   trusted-time/bundle-v1.json         a Rekor v1 style bundle over subject.bin: a hashedrekord
#                                       entry at index 3 of a 5-leaf tree, its signed entry
#                                       timestamp, inclusion proof and signed checkpoint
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
conf frac tsa "clock_precision_digits = 3"
stamp good "$out/subject.bin" "$out/good.tsr"
stamp acc "$out/subject.bin" "$out/accuracy.tsr"
# A genTime whose milliseconds are not all zero (DER then writes no fraction).
for _ in 1 2 3 4 5; do
    stamp frac "$out/subject.bin" "$out/fraction.tsr"
    openssl ts -reply -in "$out/fraction.tsr" -text | grep -q '^Time stamp: .*:[0-9][0-9]\.[0-9]' && break
    sleep 0.01
done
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

# A Rekor v1 style bundle, signed by a test log key.
for k in rekor-log other-log; do
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/$k.key"
    openssl pkey -in "$tmp/$k.key" -pubout -out "$out/$k.pem"
done
python3 - "$out" "$tmp" <<'EOF'
import base64, hashlib, json, subprocess, sys
out, tmp = sys.argv[1], sys.argv[2]
b64e = lambda b: base64.b64encode(b).decode()
def sign(data):
    open(f'{tmp}/msg', 'wb').write(data)
    subprocess.run(['openssl', 'dgst', '-sha256', '-sign', f'{tmp}/rekor-log.key', '-out',
                    f'{tmp}/msg.sig', f'{tmp}/msg'], check=True)
    return open(f'{tmp}/msg.sig', 'rb').read()
spki = subprocess.run(['openssl', 'pkey', '-pubin', '-in', f'{out}/rekor-log.pem', '-outform',
                       'DER'], capture_output=True, check=True).stdout
log_id = hashlib.sha256(spki).digest()
subject = open(f'{out}/subject.bin', 'rb').read()
sig = open(f'{tmp}/sig.bin', 'rb').read()
cert_pem = open(f'{tmp}/signer.pem', 'rb').read()
body = json.dumps({"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {
    "data": {"hash": {"algorithm": "sha256", "value": hashlib.sha256(subject).hexdigest()}},
    "signature": {"content": b64e(sig), "publicKey": {"content": b64e(cert_pem)}}}},
    separators=(',', ':')).encode()
H = lambda b: hashlib.sha256(b).digest()
leaf = lambda d: H(b'\x00' + d)
node = lambda l, r: H(b'\x01' + l + r)
def mth(ls):
    if len(ls) == 1: return ls[0]
    k = 1
    while k * 2 < len(ls): k *= 2
    return node(mth(ls[:k]), mth(ls[k:]))
def path(m, ls):
    if len(ls) == 1: return []
    k = 1
    while k * 2 < len(ls): k *= 2
    return path(m, ls[:k]) + [mth(ls[k:])] if m < k else path(m - k, ls[k:]) + [mth(ls[:k])]
leaves = [leaf(b'entry %d' % i) for i in range(5)]
index, size = 3, 5
leaves[index] = leaf(body)
root = mth(leaves)
proof = path(index, leaves)
integrated = 1764547300
cbody = b64e(body)
payload = json.dumps({"body": cbody, "integratedTime": integrated, "logID": log_id.hex(),
                      "logIndex": index}, separators=(',', ':'), sort_keys=True).encode()
note = f"rekor.test - 1\n{size}\n{b64e(root)}\n".encode()
note_sig = b64e(log_id[:4] + sign(note))
bundle = {
    "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
    "verificationMaterial": {
        "certificate": {"rawBytes": b64e(subprocess.run(['openssl', 'x509', '-in', f'{tmp}/signer.pem', '-outform', 'DER'], capture_output=True, check=True).stdout)},
        "tlogEntries": [{
            "logIndex": str(index),
            "logId": {"keyId": b64e(log_id)},
            "kindVersion": {"kind": "hashedrekord", "version": "0.0.1"},
            "integratedTime": str(integrated),
            "inclusionPromise": {"signedEntryTimestamp": b64e(sign(payload))},
            "inclusionProof": {"logIndex": str(index), "rootHash": b64e(root), "treeSize": str(size),
                               "hashes": [b64e(h) for h in proof],
                               "checkpoint": {"envelope": note.decode() + "\n\u2014 rekor.test " + note_sig + "\n"}},
            "canonicalizedBody": cbody,
        }],
    },
    "messageSignature": {"messageDigest": {"algorithm": "SHA2_256", "digest": b64e(H(subject))},
                         "signature": b64e(sig)},
}
json.dump(bundle, open(f'{out}/bundle-v1.json', 'w'), indent=2)
EOF
