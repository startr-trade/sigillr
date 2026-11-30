# Sigillr quickstart, Windows preflight (FTR-014): the checks of scripts/quickstart.ps1 that need a
# Windows host and no container runtime. Runs under PowerShell 7 and Windows PowerShell 5.1.
#
#   pwsh -NoProfile -File scripts/quickstart-windows-check.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\quickstart-windows-check.ps1
#
# Checks: the script parses; its -Help text equals the bash script's --help text (option spelling
# aside); with docker hidden it exits 69 and says docker is required; with a stand-in docker that
# reports no running runtime and Git for Windows installed, it finds openssl, ssh-keygen and an
# OpenSSL curl (it gets as far as the runtime check, exit 69). Prints
# ok powershell_quickstart_windows_preflight. Exit 1 on the first failed check.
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
  [Console]::Out.WriteLine("quickstart-windows-check: the script finds openssl, ssh-keygen and an OpenSSL curl (Git for Windows)")
} else {
  [Console]::Out.WriteLine('quickstart-windows-check: Git for Windows is not installed here; the tool-search check is skipped')
}

[Console]::Out.WriteLine('ok powershell_quickstart_windows_preflight')
