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
$installDir = if ($env:HSULAB_INSTALL_DIR) { $env:HSULAB_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\hsulab' }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { 'amd64' }
    'ARM64' { 'arm64' }
    default { throw "hsulab install: unsupported architecture $env:PROCESSOR_ARCHITECTURE" }
}

$version = $env:HSULAB_VERSION
if (-not $version) {
    $version = (Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest").tag_name
}
if ($version -notmatch '^v[0-9]') { throw "hsulab install: invalid version $version" }

$archive = "hsulab_$($version.TrimStart('v'))_windows_$arch.zip"
$base = "https://github.com/$repo/releases/download/$version"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("hsulab-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Write-Host "Downloading hsulab $version for windows/$arch..."
    Invoke-WebRequest "$base/$archive" -OutFile (Join-Path $tmp $archive)
    Invoke-WebRequest "$base/checksums.txt" -OutFile (Join-Path $tmp 'checksums.txt')

    if (Get-Command cosign -ErrorAction SilentlyContinue) {
        Invoke-WebRequest "$base/checksums.txt.sigstore.json" -OutFile (Join-Path $tmp 'checksums.txt.sigstore.json')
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
    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    Copy-Item (Join-Path $tmp 'hsulab.exe') (Join-Path $installDir 'hsulab.exe') -Force
    Write-Host "Installed $(Join-Path $installDir 'hsulab.exe')"

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($userPath -split ';') -notcontains $installDir) {
        [Environment]::SetEnvironmentVariable('Path', "$userPath;$installDir", 'User')
        Write-Host "Added $installDir to your user PATH; open a new terminal to use it."
    }
    # One marked block in the PowerShell profile; the command prints how to undo it.
    if ($env:HSULAB_NO_COMPLETION -ne '1') {
        & (Join-Path $installDir 'hsulab.exe') completion install --auto
    }
    Write-Host 'Next: hsulab auth login'
}
finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
