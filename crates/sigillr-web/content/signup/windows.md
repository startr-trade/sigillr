## Windows {#windows}

PowerShell can make the certificate without installing anything. Open PowerShell and run this. It makes a key and a self-signed certificate that lasts 365 days and is marked for client login, puts it in your personal certificate store, and writes a password-protected `sigillr.pfx` file as a backup. The last command asks for a passphrase. Choose one and keep it in a password manager.

```powershell
$cert = New-SelfSignedCertificate -Subject "CN=sigillr login" -KeyAlgorithm ECDSA_nistP256 `
  -CurveExport CurveName -KeyUsage DigitalSignature -Type Custom `
  -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.2") `
  -CertStoreLocation "Cert:\CurrentUser\My" -NotAfter (Get-Date).AddDays(365) -KeyExportPolicy Exportable
Export-PfxCertificate -Cert $cert -FilePath sigillr.pfx -Password (Read-Host -AsSecureString "Passphrase")
```

If you have OpenSSL 3 on Windows, you can use it instead. The commands are the same as on Linux, with the PowerShell line-continuation backtick, and without the `chmod` line:

```powershell
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes `
  -keyout sigillr-key.pem -out sigillr-cert.pem -days 365 `
  -subj "/CN=sigillr login" `
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=clientAuth"
openssl pkcs12 -export -inkey sigillr-key.pem -in sigillr-cert.pem -name "sigillr" -out sigillr.p12
```

A self-signed certificate is accepted. The key must be ECDSA P-256 or P-384, or RSA of at least 2048 bits.
