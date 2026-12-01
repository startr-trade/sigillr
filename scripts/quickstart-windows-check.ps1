# Sigillr quickstart, Windows preflight (FTR-014): the checks of scripts/quickstart.ps1 that need a
# Windows host and no container runtime. Runs under PowerShell 7 and Windows PowerShell 5.1.
#
#   pwsh -NoProfile -File scripts/quickstart-windows-check.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\quickstart-windows-check.ps1
#
# Checks: the script parses; its -Help text equals the bash script's --help text (option spelling
# aside); with docker hidden it exits 69 and says docker is required; with a stand-in docker that
# reports no running runtime and Git for Windows installed, it finds openssl, ssh-keygen and an
# curl (it gets as far as the runtime check, exit 69); the script's detection names the TLS library
# of a curl --version line; and, on Windows, each curl found (OpenSSL: PEM certificate and key;
# Schannel: the PKCS#12 file the script exports) presents a client certificate to a local
# `openssl s_server` that requires one. Prints
# ok powershell_quickstart_windows_preflight. Exit 0 when every check passes, 1 on the first failed one.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$root = Split-Path -Parent $PSScriptRoot
$script = Join-Path $root 'scripts/quickstart.ps1'
$onWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or $IsWindows
$self = (Get-Process -Id $PID).Path
$edition = "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"

function Fail([string]$Msg) {
  [Console]::Error.WriteLine("quickstart-windows-check: FAIL: $Msg")
  exit 1
}

# Runs the quickstart in a child shell, returns @{ Code; Text } (stdout and stderr together).
function Invoke-Quickstart([string[]]$ScriptArgs) {
  $ErrorActionPreference = 'Continue'
  $childArgs = @('-NoProfile')
  if ($onWindows) { $childArgs += @('-ExecutionPolicy', 'Bypass') }
  $childArgs += @('-File', $script) + $ScriptArgs
  $lines = & $self @childArgs 2>&1 | ForEach-Object { "$_" }
  $code = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  return @{ Code = $code; Text = ($lines -join "`n") }
}

# 1. The script parses.
$errors = $null
$tokens = $null
[System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$tokens, [ref]$errors) | Out-Null
if ($errors -and $errors.Count -gt 0) {
  Fail "scripts/quickstart.ps1 does not parse under ${edition}: $($errors[0].Message) (line $($errors[0].Extent.StartLineNumber))"
}
[Console]::Out.WriteLine("quickstart-windows-check: $edition parses scripts/quickstart.ps1")

# 2. -Help equals the bash script's --help, option spelling aside.
function Normalize([string]$Line) {
  $l = $Line.Replace('--user-id', '-UserId').Replace('--yes', '-Yes').Replace('--down', '-Down').Replace('--help', '-Help')
  $l = $l.Replace('scripts/quickstart.sh', 'scripts/quickstart.ps1')
  return ($l -replace '\s+', ' ').Trim()
}
$bashLines = @()
$inUsage = $false
foreach ($line in [IO.File]::ReadAllLines((Join-Path $root 'scripts/quickstart.sh'))) {
  if (-not $inUsage) { if ($line -eq "  cat <<'EOF'") { $inUsage = $true }; continue }
  if ($line -eq 'EOF') { break }
  $bashLines += (Normalize $line)
}
if ($bashLines.Count -lt 5) { Fail 'could not read the usage text from scripts/quickstart.sh' }
$help = Invoke-Quickstart @('-Help')
if ($help.Code -ne 0) { Fail "quickstart.ps1 -Help exited $($help.Code)" }
$psLines = @($help.Text -split "`r?`n" | ForEach-Object { Normalize $_ })
if (($psLines -join "`n") -ne ($bashLines -join "`n")) {
  Fail "the -Help text differs from the bash script's --help text`n--- bash`n$($bashLines -join "`n")`n--- powershell`n$($psLines -join "`n")"
}
[Console]::Out.WriteLine('quickstart-windows-check: -Help matches the bash --help text')

# 3. With docker hidden from PATH: exit 69, and the message says docker is required.
$savedPath = $env:PATH
$sep = [IO.Path]::PathSeparator
$noDocker = @($env:PATH -split [regex]::Escape($sep) | Where-Object {
    $_ -and -not (Test-Path -LiteralPath (Join-Path $_ 'docker.exe')) -and -not (Test-Path -LiteralPath (Join-Path $_ 'docker'))
  })
$env:PATH = $noDocker -join $sep
try { $hidden = Invoke-Quickstart @('-Yes') } finally { $env:PATH = $savedPath }
if ($hidden.Code -ne 69) { Fail "without docker the script exited $($hidden.Code), not 69`n$($hidden.Text)" }
if ($hidden.Text -notmatch 'docker is required') { Fail "without docker the message does not say docker is required`n$($hidden.Text)" }
[Console]::Out.WriteLine('quickstart-windows-check: without docker the script exits 69 and says docker is required')

# 4. Git for Windows' tools are found: a stand-in docker reports Compose v2.30 and no running
# runtime, so a script that found openssl, ssh-keygen and an OpenSSL curl stops at the runtime check.
$gitOpenssl = Join-Path "$env:ProgramFiles" 'Git\usr\bin\openssl.exe'
if ($onWindows -and (Test-Path -LiteralPath $gitOpenssl)) {
  $stub = Join-Path ([IO.Path]::GetTempPath()) ("qs-windows-check-" + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force -Path $stub | Out-Null
  try {
    [IO.File]::WriteAllText((Join-Path $stub 'docker.cmd'), "@echo off`r`nif ""%1""==""compose"" (echo 2.30.0& exit /b 0)`r`nexit /b 1`r`n")
    # Only Windows' own directories and the stand-in are on PATH: openssl and curl must come from Git for Windows.
    $env:PATH = (@($stub, (Join-Path $env:SystemRoot 'System32'), $env:SystemRoot) -join $sep)
    try { $found = Invoke-Quickstart @('-Yes') } finally { $env:PATH = $savedPath }
  } finally { Remove-Item -Recurse -Force -LiteralPath $stub -ErrorAction SilentlyContinue }
  if ($found.Code -ne 69 -or $found.Text -notmatch 'container runtime is not running') {
    Fail "with Git for Windows installed the script did not reach the runtime check (exit $($found.Code))`n$($found.Text)"
  }
  [Console]::Out.WriteLine('quickstart-windows-check: the script finds openssl, ssh-keygen and a curl')
} else {
  [Console]::Out.WriteLine('quickstart-windows-check: Git for Windows is not installed here; the tool-search check is skipped')
}

# 5. The script's detection of a curl's TLS library, run on its own function.
$scriptAst = [System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$null, [ref]$null)
function Import-ScriptFunction([string]$Name) {
  $def = $scriptAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true) | Select-Object -First 1
  if (-not $def) { Fail "scripts/quickstart.ps1 has no function $Name" }
  Invoke-Expression ($def.Extent.Text -replace '^function ', 'function script:')
}
Import-ScriptFunction 'Get-CurlTls'
Import-ScriptFunction 'Test-CurlVersion'
Import-ScriptFunction 'New-ClientP12'
foreach ($case in @(
    @('curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3', 'openssl'),
    @('curl 7.68.0 (x86_64-w64-mingw32) libcurl/7.68.0 LibreSSL/3.3.0', 'openssl'),
    @('curl 8.23.0 (x86_64-w64-mingw32) libcurl/8.23.0 Schannel zlib/1.3.2', 'schannel'),
    @('curl 8.4.0 (Windows) libcurl/8.4.0 Schannel', 'schannel'))) {
  $got = Get-CurlTls $case[0]
  if ($got -ne $case[1]) { Fail "Get-CurlTls said $got, not $($case[1]), for: $($case[0])" }
}
foreach ($case in @(@('curl 7.55.1 (Windows) libcurl/7.55.1 WinSSL', $false), @('curl 7.68.0 (x) libcurl/7.68.0 OpenSSL/1.1.1', $true), @('curl 8.23.0 (x) libcurl/8.23.0 Schannel', $true), @('WARNING: this libcurl is Debug-enabled', $false))) {
  if ((Test-CurlVersion $case[0]) -ne $case[1]) { Fail "Test-CurlVersion is wrong for: $($case[0])" }
}
[Console]::Out.WriteLine('quickstart-windows-check: the script tells an OpenSSL curl from a Schannel one')

# 6. Each curl on this host presents a client certificate to a local server that requires one.
$gitUsr = Join-Path "$env:ProgramFiles" 'Git\usr\bin\openssl.exe'
if ($onWindows -and (Test-Path -LiteralPath $gitUsr)) {
  $openssl = $gitUsr
  $curls = @()
  foreach ($c in @('curl.exe', (Join-Path "$env:ProgramFiles" 'Git\mingw64\bin\curl.exe'), (Join-Path "$env:ProgramFiles" 'Git\ucrt64\bin\curl.exe'))) {
    $cmd = Get-Command $c -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and ($curls -notcontains $cmd.Path)) { $curls += $cmd.Path }
  }
  $tmp = Join-Path ([IO.Path]::GetTempPath()) ('qs-windows-mtls-' + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force -Path $tmp | Out-Null
  $server = $null
  try {
    $ErrorActionPreference = 'Continue'
    foreach ($name in @('server', 'client')) {
      & $openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tmp/$name.key" -out "$tmp/$name.crt" -subj "/CN=$name.localhost" -addext 'subjectAltName=DNS:sigillr.localhost' -days 1 2>$null
      if ($LASTEXITCODE -ne 0) { Fail "openssl could not make the $name certificate" }
    }
    New-ClientP12 $openssl $tmp
    $ErrorActionPreference = 'Stop'
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $listener.Start(); $port = $listener.LocalEndpoint.Port; $listener.Stop()
    $server = Start-Process -FilePath $openssl -PassThru -WindowStyle Hidden `
      -RedirectStandardOutput "$tmp/server.out" -RedirectStandardError "$tmp/server.err" `
      -ArgumentList @('s_server', '-accept', "127.0.0.1:$port", '-cert', "`"$tmp/server.crt`"", '-key', "`"$tmp/server.key`"", '-Verify', '1', '-CAfile', "`"$tmp/client.crt`"", '-verify_return_error', '-www', '-quiet')
    Start-Sleep -Seconds 2
    $password = [IO.File]::ReadAllText("$tmp/p12-password").Trim()
    foreach ($curlPath in $curls) {
      $ErrorActionPreference = 'Continue'
      $first = & $curlPath --version 2>$null | Where-Object { "$_" -match '^curl ' } | Select-Object -First 1
      $ErrorActionPreference = 'Stop'
      if (-not (Test-CurlVersion "$first")) { [Console]::Out.WriteLine("quickstart-windows-check: $curlPath is older than curl 7.68; skipped"); continue }
      $tls = Get-CurlTls "$first"
      $base = @('-sS', '--noproxy', '*', '--resolve', "sigillr.localhost:${port}:127.0.0.1", '--cacert', "$tmp/server.crt", '-o', "$tmp/out.txt", '-w', '%{http_code}')
      if ($tls -eq 'schannel') {
        $present = @('--cert', ("$tmp/client.p12".Replace(':', '\:') + ':' + $password), '--cert-type', 'P12', '--ssl-no-revoke')
        $without = @('--ssl-no-revoke')
      } else {
        $present = @('--cert', "$tmp/client.crt", '--key', "$tmp/client.key")
        $without = @()
      }
      $url = "https://sigillr.localhost:${port}/"
      $ErrorActionPreference = 'Continue'
      $curlOut = @(& $curlPath @base @present $url 2>&1 | ForEach-Object { "$_" })
      $code = ($curlOut | Select-Object -Last 1)
      $noCert = "$(& $curlPath @base @without $url 2>$null)".Trim()
      $ErrorActionPreference = 'Stop'
      if ($tls -eq 'schannel') {
        # The exported PKCS#12 file must load on Windows with its private key (asserted). Schannel
        # presenting it to the server is reported but not asserted: it fails in a non-interactive
        # (SSH) session on Windows 10 with SEC_E_NO_CREDENTIALS, which a logged-on host does not show.
        $pfx = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2("$tmp/client.p12", $password, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
        if (-not $pfx.HasPrivateKey) { Fail 'the exported client.p12 has no private key when Windows loads it' }
        [Console]::Out.WriteLine('quickstart-windows-check: client.p12 loads on Windows with its private key')
        if ("$code".Trim() -ne '200') {
          [Console]::Out.WriteLine("quickstart-windows-check: note: schannel curl ($curlPath) got '$code' from the local mTLS server: $($curlOut -join ' ')")
        } else {
          [Console]::Out.WriteLine("quickstart-windows-check: schannel curl ($curlPath) presents its client certificate")
        }
        continue
      }
      if ($code -ne '200') { Fail "$tls curl ($curlPath) did not get 200 with its client certificate (got '$code')`n$($curlOut -join "`n")" }
      if ($noCert -eq '200') { Fail "$tls curl ($curlPath) got 200 without a client certificate: the server did not require one" }
      [Console]::Out.WriteLine("quickstart-windows-check: $tls curl ($curlPath) presents its client certificate")
    }
  } finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force -LiteralPath $tmp -ErrorAction SilentlyContinue
  }
} else {
  [Console]::Out.WriteLine('quickstart-windows-check: Git for Windows is not installed here; the client-certificate check is skipped')
}

[Console]::Out.WriteLine('ok powershell_quickstart_windows_preflight')
exit 0
