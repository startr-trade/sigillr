## macOS {#macos}

You need OpenSSL 3, for example from Homebrew (`brew install openssl@3`), and its `openssl` first on your path. Run these commands in a folder you control. The first makes a key and a self-signed certificate that lasts 365 days and is marked for client login. The last writes a password-protected `.p12` file; the extra flags make a file that Keychain accepts.

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout sigillr-key.pem -out sigillr-cert.pem -days 365 \
  -subj "/CN=sigillr login" \
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=clientAuth"
chmod 600 sigillr-key.pem
openssl pkcs12 -export -inkey sigillr-key.pem -in sigillr-cert.pem -name "sigillr" -out sigillr.p12 -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1
```

The last command asks for an export password. Choose one and keep it in a password manager. Then import `sigillr.p12` as the next section describes.

A self-signed certificate is accepted. The key must be ECDSA P-256 or P-384, or RSA of at least 2048 bits.
