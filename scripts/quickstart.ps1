# Sigillr quickstart (FTR-003): a local development aid, not for production.
# The PowerShell twin of scripts/quickstart.sh: same steps, options, state files and output.
# One command starts a local Sigillr with its database (deploy/quickstart/compose.yaml), makes a
# self-signed client certificate, registers a user_id with it over mTLS and looks its key up.
# Every certificate, key and secret it makes stays in the state folder; it contacts no host but the
# local instance.
#
#   scripts/quickstart.ps1 [-UserId ID] [-Yes] [-Down] [-Help]
#
# Run it as:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\quickstart.ps1   (Windows)
#   pwsh -NoProfile -File scripts/quickstart.ps1                                 (PowerShell 7.2+)
#
# Needs: docker with Compose v2.20+ (Docker Desktop), openssl (OpenSSL 1.1.1+ or LibreSSL 3.3+),
# ssh-keygen (OpenSSH) and curl 7.68+. On Windows, Git for Windows provides openssl. A curl built
# with OpenSSL is given the PEM certificate and key; a curl built with Schannel (Windows' own
# curl.exe, Git for Windows' ucrt64 curl) cannot read a PEM key, so it is given a PKCS#12 file
# (client/client.p12, its random password in client/p12-password) and --ssl-no-revoke.
#
# Environment:
#   SIGILLR_QUICKSTART_DIR      the state folder (default <repo>/deploy/quickstart/state)
#   SIGILLR_QUICKSTART_PORT     the loopback port, fixed at the first run (default 8443)
#   SIGILLR_QUICKSTART_IMAGE    the sigillr image (default ghcr.io/startr-trade/sigillr:<workspace version>)
#   SIGILLR_QUICKSTART_PROJECT  the Compose project name (default sigillr-quickstart)
#   SIGILLR_QUICKSTART_TIMEOUT  seconds to wait for the service's health check (default 120)
#
# Exit codes: 0 done; 1 a step failed; 2 usage, a refused user_id, the notice not acknowledged, or a
# port or user_id differing from the stored one; 69 a required tool or the container runtime is missing.
# Targets Windows PowerShell 5.1 and PowerShell 7.2+.
param(
  [string]$UserId = '',
  [switch]$Yes,
  [switch]$Down,
  [switch]$Help,
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$Rest
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$root = Split-Path -Parent $PSScriptRoot
$onWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or $IsWindows
# The null device for a native command's output: PowerShell drops a $null argument (DEF-050).
$nullDevice = if ($onWindows) { 'NUL' } else { '/dev/null' }
$script:step = 'start-up'

function Out-Line([string]$Text) { [Console]::Out.WriteLine($Text) }
function Err-Line([string]$Text) { [Console]::Error.WriteLine($Text) }
function Say([string]$Name) { $script:step = $Name; Out-Line "quickstart: $Name" }

function Show-Usage {
  Out-Line 'usage: scripts/quickstart.ps1 [-UserId ID] [-Yes] [-Down] [-Help]'
  Out-Line ''
  Out-Line 'Starts a local Sigillr (a development aid, not for production), registers an identity with a'
  Out-Line 'newly made self-signed certificate and looks its key up. A rerun reuses everything.'
  Out-Line ''
  Out-Line '  -UserId ID     the user_id to register on the first run (default qs-<8 random letters>)'
  Out-Line '  -Yes           acknowledge the permanence notice without a prompt (needed without a terminal)'
  Out-Line '  -Down          remove the quickstart''s containers, networks, volume and state folder'
  Out-Line '  -Help          this text'
  Out-Line ''
  Out-Line 'Environment:'
  Out-Line '  SIGILLR_QUICKSTART_DIR      the state folder (default <repo>/deploy/quickstart/state)'
  Out-Line '  SIGILLR_QUICKSTART_PORT     the loopback port, fixed at the first run (default 8443)'
  Out-Line '  SIGILLR_QUICKSTART_IMAGE    the sigillr image (default ghcr.io/startr-trade/sigillr:<workspace version>)'
  Out-Line '  SIGILLR_QUICKSTART_PROJECT  the Compose project name (default sigillr-quickstart)'
  Out-Line '  SIGILLR_QUICKSTART_TIMEOUT  seconds to wait for the service''s health check (default 120)'
}

if ($Help) { Show-Usage; exit 0 }
if ($Rest) { Err-Line "quickstart: unknown argument: $($Rest -join ' ')"; Show-Usage; exit 2 }

# Runs a native command with its output discarded and returns its exit code. Windows PowerShell 5.1
# turns a redirected native stderr into errors, so the preference is relaxed inside.
function Invoke-Quiet([scriptblock]$Block) {
  $ErrorActionPreference = 'Continue'
  & $Block *> $null
  return $LASTEXITCODE
}

function Show-Failure {
  $ErrorActionPreference = 'Continue'
  Err-Line "quickstart: FAILED at $script:step"
  & docker compose -p $project -f $compose logs --tail 50 sigillr 2>$null | ForEach-Object { Err-Line "$_" }
  if (@('registry', 'migrations', 'start') -contains $script:step) {
    if ((Invoke-Quiet { & docker image inspect $image }) -ne 0) {
      Err-Line "quickstart: the image $image is not here; set SIGILLR_QUICKSTART_IMAGE, for example make image and SIGILLR_QUICKSTART_IMAGE=sigillr:dev"
    }
  }
  Err-Line 'quickstart: fix the cause and run the script again, or run scripts/quickstart.sh --down to start over'
}

function Fail([int]$Code, [string]$Msg) {
  Err-Line "quickstart: $Msg"
  if ($Code -eq 1) { Show-Failure }
  exit $Code
}

function Assert-Exit([string]$Name) {
  if ($LASTEXITCODE -ne 0) { throw "$Name exited $LASTEXITCODE" }
}

function Write-StateFile([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text) }

$version = (Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version = "(.*)"$' | Select-Object -First 1).Matches[0].Groups[1].Value
$dir = if ($env:SIGILLR_QUICKSTART_DIR) { $env:SIGILLR_QUICKSTART_DIR } else { Join-Path $root 'deploy/quickstart/state' }
if (-not [IO.Path]::IsPathRooted($dir)) { $dir = Join-Path (Get-Location).Path $dir }
$dir = $dir.TrimEnd('/', '\')
$port = if ($env:SIGILLR_QUICKSTART_PORT) { $env:SIGILLR_QUICKSTART_PORT } else { '8443' }
$project = if ($env:SIGILLR_QUICKSTART_PROJECT) { $env:SIGILLR_QUICKSTART_PROJECT } else { 'sigillr-quickstart' }
$compose = Join-Path $root 'deploy/quickstart/compose.yaml'
$image = if ($env:SIGILLR_QUICKSTART_IMAGE) { $env:SIGILLR_QUICKSTART_IMAGE } else { "ghcr.io/startr-trade/sigillr:$version" }
$timeout = if ($env:SIGILLR_QUICKSTART_TIMEOUT) { $env:SIGILLR_QUICKSTART_TIMEOUT } else { '120' }
$public = 'sigillr.localhost'
$login = 'login.sigillr.localhost'

$env:QS_DIR = $dir.Replace('\', '/')
$env:QS_PORT = $port
$env:QS_IMAGE = $image
if ($onWindows) {
  # Docker Desktop's file sharing ignores the uid.
  $env:QS_UID = '65532'
  $env:QS_GID = '65532'
} else {
  $env:QS_UID = (& id -u).Trim()
  $env:QS_GID = (& id -g).Trim()
}


# The set-up and run; -Down (the teardown) is at the end.
if (-not $Down) {
trap {
  Err-Line "quickstart: $_"
  Show-Failure
  exit 1
}

# 1. Tools and runtime.
Say 'tools'
# The TLS library a curl --version first line names: 'openssl' for OpenSSL (or LibreSSL), else 'schannel'.
function Get-CurlTls([string]$VersionLine) {
  if ($VersionLine -match 'OpenSSL|LibreSSL') { return 'openssl' }
  return 'schannel'
}

# Whether a curl --version first line names curl 7.68 or later (Schannel honours --cacert from 7.60 and
# reads PKCS#12 reliably from about 7.68; Windows 10's own 7.55 curl.exe is too old).
function Test-CurlVersion([string]$VersionLine) {
  if ($VersionLine -notmatch '^curl (\d+)\.(\d+)') { return $false }
  return ([int]$Matches[1] -gt 7) -or ([int]$Matches[1] -eq 7 -and [int]$Matches[2] -ge 68)
}

# Exports the client certificate and key to a PKCS#12 file for a Schannel curl, with the password
# kept in a file of the state folder (never printed). Triple-DES and SHA-1 are what every OpenSSL
# (1.1.1 and 3.x) writes without its legacy provider and Windows reads.
function New-ClientP12([string]$Openssl, [string]$ClientDir) {
  $pw = "$ClientDir/p12-password"
  if (-not (Test-Path -LiteralPath $pw)) {
    [IO.File]::WriteAllText($pw, ((& $Openssl rand -hex 24) -join '').Trim())
    if ($LASTEXITCODE -ne 0) { throw "material exited $LASTEXITCODE" }
  }
  & $Openssl pkcs12 -export -inkey "$ClientDir/client.key" -in "$ClientDir/client.crt" -out "$ClientDir/client.p12" -passout "file:$pw" -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1
  if ($LASTEXITCODE -ne 0) { throw "material exited $LASTEXITCODE" }
}

function Find-Tool([string[]]$Candidates) {
  foreach ($c in $Candidates) {
    if (-not $c) { continue }
    $cmd = Get-Command $c -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Path }
    if (Test-Path -LiteralPath $c -PathType Leaf) { return $c }
  }
  return $null
}
$gitHint = ''
if ($onWindows) {
  $gitHint = '; Git for Windows provides openssl and an OpenSSL curl'
  $gitRoot = Join-Path "$env:ProgramFiles" 'Git'
  $openssl = Find-Tool @('openssl.exe', (Join-Path $gitRoot 'usr\bin\openssl.exe'))
  $sshkeygen = Find-Tool @((Join-Path "$env:SystemRoot" 'System32\OpenSSH\ssh-keygen.exe'), 'ssh-keygen.exe', (Join-Path $gitRoot 'usr\bin\ssh-keygen.exe'))
  $curl = $null
  $curlTls = ''
  # Git for Windows keeps curl in mingw64\bin, or in ucrt64\bin (clangarm64\bin on ARM) in newer releases.
  # A curl built with OpenSSL is preferred; otherwise the first curl found, which uses a PKCS#12 file.
  foreach ($candidate in @('curl.exe', (Join-Path $gitRoot 'mingw64\bin\curl.exe'), (Join-Path $gitRoot 'ucrt64\bin\curl.exe'), (Join-Path $gitRoot 'clangarm64\bin\curl.exe'))) {
    $found = Find-Tool @($candidate)
    if (-not $found) { continue }
    $ErrorActionPreference = 'Continue'
    $first = (& $found --version 2>$null | Where-Object { "$_" -match '^curl ' } | Select-Object -First 1)
    $ErrorActionPreference = 'Stop'
    if (-not (Test-CurlVersion "$first")) { continue }
    $tls = Get-CurlTls "$first"
    if (-not $curl -or $tls -eq 'openssl') { $curl = $found; $curlTls = $tls }
    if ($tls -eq 'openssl') { break }
  }
} else {
  $openssl = Find-Tool @('openssl')
  $sshkeygen = Find-Tool @('ssh-keygen')
  $curl = Find-Tool @('curl')
  $curlTls = 'openssl'
}
if (-not (Find-Tool @('docker'))) { Fail 69 "docker is required and was not found$gitHint" }
if (-not $openssl) { Fail 69 "openssl is required and was not found$gitHint" }
if (-not $sshkeygen) { Fail 69 "ssh-keygen is required and was not found$gitHint" }
if (-not $curl) { Fail 69 "curl 7.68 or later is required and was not found$gitHint" }
$ErrorActionPreference = 'Continue'
$composeVersion = "$(& docker compose version --short 2>$null)".Trim()
$ErrorActionPreference = 'Stop'
if (-not $composeVersion) { Fail 69 'docker compose (Compose v2.20 or later) is required and was not found' }
$parts = $composeVersion.TrimStart('v').Split('.')
$composeMajor = [int]($parts[0] -replace '[^0-9]', '')
$composeMinor = 0
if ($parts.Length -gt 1) { $composeMinor = [int]($parts[1] -replace '[^0-9]', '') }
if ($composeMajor -lt 2 -or ($composeMajor -eq 2 -and $composeMinor -lt 20)) {
  Fail 69 "docker compose $composeVersion is too old; Compose v2.20 or later is required"
}
if ((Invoke-Quiet { & docker info }) -ne 0) { Fail 69 'the container runtime is not running' }
if (-not $onWindows) {
  $ErrorActionPreference = 'Continue'
  $securityOptions = "$(& docker info --format '{{.SecurityOptions}}' 2>$null)"
  $ErrorActionPreference = 'Stop'
  if ($securityOptions -match 'rootless') { $env:QS_UID = '0'; $env:QS_GID = '0' }
}

# 2. Folder.
Say 'folder'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
if ($onWindows) {
  & icacls $dir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null
  Assert-Exit 'folder'
}
foreach ($sub in @('tls', 'secrets', 'client', 'registry')) {
  New-Item -ItemType Directory -Force -Path (Join-Path $dir $sub) | Out-Null
}
if (-not $onWindows) {
  & chmod 700 $dir "$dir/tls" "$dir/secrets" "$dir/client" "$dir/registry"
  Assert-Exit 'folder'
}
if (Test-Path -LiteralPath "$dir/port") {
  $storedPort = ([IO.File]::ReadAllText("$dir/port")).Trim()
  if ($storedPort -ne $port) {
    Fail 2 "this quickstart was set up on port $storedPort; use that port or run ``scripts/quickstart.sh --down``"
  }
} else {
  Write-StateFile "$dir/port" "$port`n"
}
$cnf = @'
[ req ]
distinguished_name = dn
prompt = no

[ dn ]

[ server_public ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:sigillr.localhost

[ server_login ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:login.sigillr.localhost

[ client ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
'@
Write-StateFile "$dir/openssl.cnf" ($cnf.Replace("`r`n", "`n") + "`n")

# 3. Material: each file is made only when it is missing, so a rerun never changes one.
Say 'material'
if (Test-Path -LiteralPath "$dir/client/user-id") {
  $qsUser = ([IO.File]::ReadAllText("$dir/client/user-id")).Trim()
  if ($UserId -and $UserId -ne $qsUser) {
    Fail 2 "this quickstart registered $qsUser; use that user_id or run ``scripts/quickstart.sh --down``"
  }
} else {
  if ($UserId) { $qsUser = $UserId } else {
    # Digits 0 to 9 become the letters g to p: a run of digits could read as a phone number.
    $qsHex = "$(& $openssl rand -hex 4)".Trim()
    $qsUser = 'qs-' + (-join ($qsHex.ToCharArray() | ForEach-Object { if ($_ -match '[0-9]') { [char](103 + [int][string]$_) } else { $_ } }))
  }
  if (-not ($qsUser -cmatch '^[a-z0-9]+(-[a-z0-9]+)*$') -or $qsUser.Length -lt 3 -or $qsUser.Length -gt 32) {
    Fail 2 "the user_id $qsUser is refused: 3 to 32 lower-case letters, digits and single hyphens"
  }
}
if (-not (Test-Path -LiteralPath "$dir/tls/public.key")) {
  # doc: public key
  & $openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/tls/public.key"
  Assert-Exit 'material'
}
if (-not (Test-Path -LiteralPath "$dir/tls/public.crt")) {
  # doc: public certificate
  & $openssl req -config "$dir/openssl.cnf" -new -x509 -key "$dir/tls/public.key" -subj "/CN=sigillr.localhost" -extensions server_public -days 30 -sha256 -out "$dir/tls/public.crt"
  Assert-Exit 'material'
}
if (-not (Test-Path -LiteralPath "$dir/tls/login.key")) {
  # doc: login key
  & $openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/tls/login.key"
  Assert-Exit 'material'
}
if (-not (Test-Path -LiteralPath "$dir/tls/login.crt")) {
  # doc: login certificate
  & $openssl req -config "$dir/openssl.cnf" -new -x509 -key "$dir/tls/login.key" -subj "/CN=login.sigillr.localhost" -extensions server_login -days 30 -sha256 -out "$dir/tls/login.crt"
  Assert-Exit 'material'
}
if (-not (Test-Path -LiteralPath "$dir/secrets/registry-signing-key")) {
  # Before 7.3 an empty native argument is dropped, so the empty passphrase is passed as "".
  $noPass = if ($PSVersionTable.PSVersion -lt [version]'7.3') { '""' } else { '' }
  # doc: registry signing key
  & $sshkeygen -q -t ed25519 -N $noPass -C sigillr-quickstart -f "$dir/secrets/registry-signing-key"
  Assert-Exit 'material'
}
if (-not (Test-Path -LiteralPath "$dir/secrets/db-password")) {
  # doc: database password
  [IO.File]::WriteAllText("$dir/secrets/db-password", (& $openssl rand -hex 24).Trim())
  Assert-Exit 'material'
}
if (-not (Test-Path -LiteralPath "$dir/secrets/database-url")) {
  # doc: database URL
  [IO.File]::WriteAllText("$dir/secrets/database-url", ('postgres://sigillr:{0}@postgres:5432/sigillr' -f [IO.File]::ReadAllText("$dir/secrets/db-password")))
}
if (-not (Test-Path -LiteralPath "$dir/secrets/csrf-key")) {
  # doc: form token key
  [IO.File]::WriteAllText("$dir/secrets/csrf-key", (& $openssl rand -base64 32).Trim())
  Assert-Exit 'material'
}
if (-not (Test-Path -LiteralPath "$dir/secrets/seal-key")) {
  # doc: sealing key
  [IO.File]::WriteAllText("$dir/secrets/seal-key", (& $openssl rand -base64 32).Trim())
  Assert-Exit 'material'
}
if (-not (Test-Path -LiteralPath "$dir/client/client.key")) {
  # doc: client key
  & $openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/client/client.key"
  Assert-Exit 'material'
}
if (-not (Test-Path -LiteralPath "$dir/client/client.crt")) {
  # doc: client certificate
  & $openssl req -config "$dir/openssl.cnf" -new -x509 -key "$dir/client/client.key" -subj "/CN=sigillr quickstart - local development only" -extensions client -days 30 -sha256 -out "$dir/client/client.crt"
  Assert-Exit 'material'
}
if ($curlTls -eq 'schannel' -and -not (Test-Path -LiteralPath "$dir/client/client.p12")) {
  # A curl built with Schannel cannot read the PEM key: a PKCS#12 file of the same certificate and key.
  New-ClientP12 $openssl "$dir/client"
}
if (-not (Test-Path -LiteralPath "$dir/client/user-id")) {
  Write-StateFile "$dir/client/user-id" "$qsUser`n"
}
if (-not $onWindows) {
  & chmod 600 (Get-ChildItem -LiteralPath "$dir/secrets" -File | ForEach-Object { $_.FullName }) "$dir/tls/public.key" "$dir/tls/login.key" "$dir/client/client.key"
  Assert-Exit 'material'
  & chmod 644 "$dir/tls/public.crt" "$dir/tls/login.crt" "$dir/client/client.crt" "$dir/secrets/registry-signing-key.pub"
  Assert-Exit 'material'
}
$env:QS_DB_PASSWORD = [IO.File]::ReadAllText("$dir/secrets/db-password")

# 4. Port free, unless the service is already running.
Say 'port'
$running = & docker compose -p $project -f $compose ps --status running -q sigillr
Assert-Exit 'port'
if (-not $running) {
  $c = [Net.Sockets.TcpClient]::new()
  try { $inUse = $c.ConnectAsync('127.0.0.1', [int]$port).Wait(500) } catch { $inUse = $false }
  $c.Dispose()
  if ($inUse) { Fail 1 "port $port is in use; set SIGILLR_QUICKSTART_PORT" }
}

# 5. Registry.
Say 'registry'
if (-not (Test-Path -LiteralPath "$dir/registry/HEAD")) {
  # doc: registry init, and records its first head
  & docker compose -p $project -f $compose run --rm sigillr registry init --if-absent
  Assert-Exit 'registry'
}

# 6. Migrations, safe to repeat.
Say 'migrations'
# doc: migrations
& docker compose -p $project -f $compose run --rm sigillr migrate
Assert-Exit 'migrations'

# 7. Start.
Say 'start'
# doc: start
& docker compose -p $project -f $compose up -d --wait --wait-timeout $timeout sigillr
Assert-Exit 'start'

# What each curl call adds: the client certificate as PEM for an OpenSSL curl, or as PKCS#12 for a
# Schannel curl (colons in the path escaped for curl's file:password form), which also gets
# --ssl-no-revoke because the local certificates have no revocation endpoint.
$certArgs = @('--cert', "$dir/client/client.crt", '--key', "$dir/client/client.key")
$curlExtra = @()
if ($curlTls -eq 'schannel') {
  $p12Password = [IO.File]::ReadAllText("$dir/client/p12-password").Trim()
  $certArgs = @('--cert', ("$dir/client/client.p12".Replace(':', '\:') + ':' + $p12Password), '--cert-type', 'P12')
  $curlExtra = @('--ssl-no-revoke')
}

# 8. Notice.
Say 'notice'
# doc: notice
& $curl -sS --noproxy '*' --resolve "${login}:${port}:127.0.0.1" --cacert "$dir/tls/login.crt" @certArgs @curlExtra -H 'Accept: application/json' -o "$dir/client/notice.json" "https://${login}:${port}/notice/permanence"
Assert-Exit 'notice'
$notice = [IO.File]::ReadAllText("$dir/client/notice.json") | ConvertFrom-Json
$noticeVersion = [int]$notice.version
$noticeSha = [string]$notice.sha256
Out-Line ([string]$notice.line)
Out-Line "This registry is local: nothing leaves this machine. On a public instance the same sign-up is published permanently. Full text: https://login.sigillr.localhost:$port/notice/permanence"
if (-not $Yes) {
  if (-not [Console]::IsInputRedirected) {
    $answer = Read-Host "Register $qsUser in this local registry? [y/N]"
    if (@('y', 'yes') -notcontains "$answer".Trim().ToLowerInvariant()) { Fail 2 'not acknowledged; nothing was sent' }
  } else {
    Fail 2 'pass -Yes to acknowledge the notice'
  }
}

# 9. Sign-up, the body sent from a file so both scripts send the same bytes.
Say 'sign-up'
$body = [ordered]@{ user_id = $qsUser; notice_version = $noticeVersion; notice_sha256 = $noticeSha } | ConvertTo-Json -Compress
Write-StateFile "$dir/client/signup-request.json" $body
# doc: sign-up
$code = & $curl -sS --noproxy '*' --resolve "${login}:${port}:127.0.0.1" --cacert "$dir/tls/login.crt" @certArgs @curlExtra -H 'Content-Type: application/json' -H 'Accept: application/json' --data "@$dir/client/signup-request.json" -o "$dir/client/signup.json" -w '%{http_code}' "https://${login}:${port}/signup"
Assert-Exit 'sign-up'
$signupText = ''
if (Test-Path -LiteralPath "$dir/client/signup.json") { $signupText = [IO.File]::ReadAllText("$dir/client/signup.json") }
$message = ''
try {
  $signup = $signupText | ConvertFrom-Json
  if ($signup -and $signup.PSObject.Properties['message']) { $message = [string]$signup.message }
} catch { $message = '' }
if (-not $message) { $message = $signupText }
if ("$code" -eq '201') {
  Out-Line "registered $qsUser"
} elseif ("$code" -eq '409' -and $signupText.Contains('"already_registered"')) {
  Out-Line 'already registered (a rerun)'
} elseif ("$code".StartsWith('4')) {
  Fail 2 "sign-up refused (${code}): $message"
} else {
  Fail 1 "sign-up failed (${code}): $message"
}

# 9b. A second login publishes the provisional sign-up (SIGILLR_PROVISIONAL_CONFIRM_AFTER=0s).
& $curl -sS --noproxy '*' --resolve "${login}:${port}:127.0.0.1" --cacert "$dir/tls/login.crt" @certArgs @curlExtra -H 'Accept: application/json' -o $nullDevice "https://${login}:${port}/v1/me/keys"
Assert-Exit 'publish'

# 10. Fingerprint: the SHA-256 of the certificate's SubjectPublicKeyInfo DER, through files.
Say 'fingerprint'
# doc: client public key
& $openssl x509 -in "$dir/client/client.crt" -pubkey -noout -out "$dir/client/client.pub.pem"
Assert-Exit 'fingerprint'
# doc: client key DER
& $openssl pkey -pubin -in "$dir/client/client.pub.pem" -outform DER -out "$dir/client/client.spki.der"
Assert-Exit 'fingerprint'
# doc: fingerprint
$fp = (Get-FileHash -Algorithm SHA256 "$dir/client/client.spki.der").Hash.ToLowerInvariant()
Write-StateFile "$dir/client/fingerprint" "$fp`n"

# 11. Lookup, retried while the index catches up.
Say 'lookup'
$tries = 0
while ($true) {
  # doc: lookup
  $code = & $curl -sS --noproxy '*' --resolve "${public}:${port}:127.0.0.1" --cacert "$dir/tls/public.crt" @curlExtra -o "$dir/client/lookup.json" -w '%{http_code}' "https://${public}:${port}/v1/keys/sha256-$fp"
  Assert-Exit 'lookup'
  if ("$code" -eq '503' -and $tries -lt 10) {
    $tries = $tries + 1
    Start-Sleep -Seconds 1
    continue
  }
  break
}
if ("$code" -ne '200') { Fail 1 "the lookup answered $code" }
$lookupText = [IO.File]::ReadAllText("$dir/client/lookup.json")
if (-not $lookupText.Contains('"user_id":"' + $qsUser + '"')) { Fail 1 "the lookup answer does not name $qsUser" }

if (-not $onWindows) {
  & chmod 600 "$dir/client/notice.json" "$dir/client/signup.json" "$dir/client/lookup.json" "$dir/client/signup-request.json" "$dir/client/client.pub.pem" "$dir/client/client.spki.der" "$dir/client/fingerprint" "$dir/client/user-id" "$dir/port" "$dir/openssl.cnf"
  Assert-Exit 'lookup'
}

# 12. Summary.
$script:step = 'summary'
$here = (Get-Location).Path.TrimEnd('/', '\')
$shown = $dir
if ($dir.StartsWith($here + '/') -or $dir.StartsWith($here + '\')) { $shown = $dir.Substring($here.Length + 1) }
$curlName = 'curl'
$downLine = 'scripts/quickstart.sh --down'
if ($onWindows) { $curlName = 'curl.exe'; $downLine = 'scripts\quickstart.ps1 -Down' }
Out-Line ''
Out-Line 'Sigillr quickstart is running on this machine only (local development aid, not for production).'
Out-Line ''
Out-Line "  Lookup API       https://${public}:${port}/v1/keys/{fingerprint}   API docs: https://${public}:${port}/docs"
Out-Line "  Sign-in host     https://${login}:${port}   (asks for your certificate)"
Out-Line "  user_id          $qsUser"
Out-Line "  Certificate      $shown/client/client.crt   key: $shown/client/client.key"
Out-Line "  Fingerprint      sha256-$fp"
Out-Line ''
Out-Line 'The lookup answer for your key:'
[Console]::Out.Write($lookupText)
Out-Line ''
Out-Line ''
Out-Line 'Look it up yourself:'
Out-Line "  $curlName --resolve ${public}:${port}:127.0.0.1 --cacert $shown/tls/public.crt \"
Out-Line "    https://${public}:${port}/v1/keys/sha256-$fp"
Out-Line "  $curlName --resolve ${public}:${port}:127.0.0.1 --cacert $shown/tls/public.crt \"
Out-Line "    https://${public}:${port}/v1/identities/$qsUser"
Out-Line ''
Out-Line "Stop and remove everything: $downLine"
exit 0
}

# -Down: the teardown.
Say 'teardown'
if (Test-Path -LiteralPath $dir) {
  if (-not ($dir.Replace('\', '/').EndsWith('/state')) -and -not (Test-Path -LiteralPath (Join-Path $dir 'port'))) {
    Fail 2 "refusing to remove ${dir}: it does not end in /state and holds no file port"
  }
}
$pwFile = Join-Path $dir 'secrets/db-password'
if (Test-Path -LiteralPath $pwFile) { $env:QS_DB_PASSWORD = [IO.File]::ReadAllText($pwFile) } else { $env:QS_DB_PASSWORD = 'placeholder' }
# doc: teardown
& docker compose -p $project -f $compose down -v --remove-orphans
Assert-Exit 'teardown'
if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
Out-Line "removed the quickstart containers, volume and $dir"
exit 0
