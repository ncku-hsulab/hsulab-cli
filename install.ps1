# Install the HsuLab CLI (hsulab) from GitHub Releases on Windows.
#
#   irm https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.ps1 | iex
#
# Environment:
#   HSULAB_VERSION      release tag to install (default: latest)
#   HSULAB_INSTALL_DIR  target directory (default: %LOCALAPPDATA%\Programs\hsulab)
#   HSULAB_NO_COMPLETION=1  do not set up PowerShell completion (`hsulab completion install`)
#
# The archive is checked against checksums.txt. When cosign is installed, the Sigstore
# signature on checksums.txt is verified as well (hsulab update always verifies it).
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repo = 'ncku-hsulab/hsulab-cli'

# GitHub's CDN sometimes answers with a transient error; each download is tried three times.
function Get-WithRetry([string]$Uri, [string]$OutFile) {
    for ($attempt = 1; ; $attempt++) {
        try {
            if ($OutFile) { Invoke-WebRequest $Uri -OutFile $OutFile -UseBasicParsing; return }
            return Invoke-RestMethod $Uri
        } catch {
            if ($attempt -ge 3) { throw "hsulab install: download failed: $Uri ($($_.Exception.Message))" }
            Start-Sleep -Seconds (5 * $attempt)
        }
    }
}
$installDir = if ($env:HSULAB_INSTALL_DIR) { $env:HSULAB_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\hsulab' }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { 'amd64' }
    'ARM64' { 'arm64' }
    default { throw "hsulab install: unsupported architecture $env:PROCESSOR_ARCHITECTURE" }
}

$version = $env:HSULAB_VERSION
if (-not $version) {
    $version = (Get-WithRetry "https://api.github.com/repos/$repo/releases/latest").tag_name
}
if ($version -notmatch '^v[0-9]') { throw "hsulab install: invalid version $version" }

$archive = "hsulab_$($version.TrimStart('v'))_windows_$arch.zip"
$base = "https://github.com/$repo/releases/download/$version"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("hsulab-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Write-Host "Downloading hsulab $version for windows/$arch..."
    Get-WithRetry "$base/$archive" (Join-Path $tmp $archive)
    Get-WithRetry "$base/checksums.txt" (Join-Path $tmp 'checksums.txt')

    if (Get-Command cosign -ErrorAction SilentlyContinue) {
        Get-WithRetry "$base/checksums.txt.sigstore.json" (Join-Path $tmp 'checksums.txt.sigstore.json')
        & cosign verify-blob (Join-Path $tmp 'checksums.txt') `
            --bundle (Join-Path $tmp 'checksums.txt.sigstore.json') `
            --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' `
            --certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$version" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'hsulab install: signature verification failed' }
        Write-Host 'Signature verified.'
    }

    $line = Get-Content (Join-Path $tmp 'checksums.txt') | Where-Object { ($_ -split '\s+')[1] -eq $archive }
    if (-not $line) { throw "hsulab install: checksums.txt has no entry for $archive" }
    $expected = ($line -split '\s+')[0].ToLower()
    $actual = (Get-FileHash (Join-Path $tmp $archive) -Algorithm SHA256).Hash.ToLower()
    if ($expected -ne $actual) { throw "hsulab install: checksum mismatch for $archive" }

    Expand-Archive (Join-Path $tmp $archive) -DestinationPath $tmp -Force
    try {
        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        $probe = Join-Path $installDir (".hsulab-probe-" + [guid]::NewGuid())
        New-Item -ItemType File -Path $probe | Out-Null
        Remove-Item $probe -Force
    } catch {
        throw "hsulab install: cannot write to $installDir. Use a folder you own (unset HSULAB_INSTALL_DIR for the default), or run PowerShell as administrator."
    }
    $target = Join-Path $installDir 'hsulab.exe'
    # Leftovers of earlier updates; one that is still running stays until next time.
    Get-ChildItem -Path $installDir -Filter 'hsulab.exe.old*' -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
    # A running hsulab.exe (an `hsulab service` agent, another terminal) cannot be overwritten,
    # but it can be renamed; the new binary then takes its place.
    if (Test-Path $target) {
        Move-Item $target ("$target.old-" + [guid]::NewGuid().ToString('N')) -Force
    }
    Copy-Item (Join-Path $tmp 'hsulab.exe') $target -Force
    Write-Host "Installed $target"

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $userPath) { $userPath = '' }
    if (($userPath -split ';') -notcontains $installDir) {
        $newPath = if ($userPath) { "$($userPath.TrimEnd(';'));$installDir" } else { $installDir }
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
        Write-Host "Added $installDir to your user PATH; open a new terminal to use it."
    }
    # One marked block in the PowerShell profile; the command prints how to undo it.
    if ($env:HSULAB_NO_COMPLETION -ne '1') {
        & (Join-Path $installDir 'hsulab.exe') completion install --auto
    }
    Write-Host 'Next: hsulab auth login | Trusted personal computer: hsulab connect machine add --personal | Shared: hsulab connect machine add --code | Discover: hsulab connect --help'
}
finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
