<#
.SYNOPSIS
Builds a fastdpi release on this computer: the archive, SHA256SUMS and its
signature. Publishes nothing.

.DESCRIPTION
Builds fastdpi.exe (cargo build --release --locked), packs it with the
licenses and the README into fastdpi-<version>-x86_64-pc-windows-msvc.zip,
writes SHA256SUMS, signs it with the release key (SHA256SUMS.sig), checks the
result the way `fastdpi update` checks a download, and prints the
`gh release create` command that publishes it. See "Releasing" in
CONTRIBUTING.md.

.PARAMETER OutDir
Where the release files go; emptied first. Default: dist\ in the repository.

.PARAMETER Key
The private release key (PKCS#8), which never enters the repository.
Default: $env:FASTDPI_RELEASE_KEY, else %USERPROFILE%\.fastdpi-release\release-ed25519.pk8.
#>
[CmdletBinding()]
param(
    [string]$OutDir,
    [string]$Key
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Runs a program; its exit code decides. (Windows PowerShell turns what a
# program writes to stderr into errors when output is redirected.)
function Invoke-Checked {
    param([string]$File, [string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$File $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $OutDir) { $OutDir = Join-Path $root 'dist' }
if (-not $Key) {
    $Key = if ($env:FASTDPI_RELEASE_KEY) { $env:FASTDPI_RELEASE_KEY }
    else { Join-Path $env:USERPROFILE '.fastdpi-release\release-ed25519.pk8' }
}
if (-not (Test-Path -LiteralPath $Key -PathType Leaf)) {
    throw "no release key at $Key (set FASTDPI_RELEASE_KEY or pass -Key)"
}

Push-Location $root
try {
    if (git status --porcelain) { Write-Warning 'the working tree has changes that are not committed' }
    $commit = (git rev-parse HEAD).Trim()

    Invoke-Checked cargo @('build', '--release', '--locked', '-p', 'fastdpi')
    $exe = Join-Path $root 'target\release\fastdpi.exe'
    $version = ((& $exe --version) -replace '^fastdpi\s+', '').Trim()
    if ($version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') { throw "unexpected version '$version'" }
    $name = "fastdpi-$version-x86_64-pc-windows-msvc.zip"

    if (Test-Path -LiteralPath $OutDir) { Remove-Item -LiteralPath $OutDir -Recurse -Force }
    New-Item -ItemType Directory -Path $OutDir | Out-Null
    $OutDir = (Resolve-Path -LiteralPath $OutDir).Path
    $archive = Join-Path $OutDir $name

    # Flat: fastdpi.exe and the documents at the top of the archive.
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::Open($archive, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($file in @($exe, 'LICENSE-MIT', 'LICENSE-APACHE', 'README.md')) {
            $full = (Resolve-Path -LiteralPath $file).Path
            $entry = Split-Path -Leaf $full
            [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $full, $entry, 'Optimal')
        }
    }
    finally { $zip.Dispose() }

    # `sha256sum` format, LF, no byte order mark: these exact bytes are signed.
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
    $sums = Join-Path $OutDir 'SHA256SUMS'
    [System.IO.File]::WriteAllText($sums, "$hash  $name`n", (New-Object System.Text.UTF8Encoding $false))

    $tool = @('run', '--release', '--locked', '-q', '-p', 'fastdpi', '--example', 'release-sign', '--')
    Invoke-Checked cargo ($tool + @('sign', $Key, $sums))
    # Checked as `fastdpi update` checks a download, with the keys it embeds.
    Invoke-Checked cargo ($tool + @('verify', $OutDir))

    Write-Host ''
    Write-Host "fastdpi $version, built from $commit, in ${OutDir}:"
    Get-ChildItem -LiteralPath $OutDir | ForEach-Object { Write-Host "  $($_.Name)  ($($_.Length) bytes)" }
    Write-Host ''
    Write-Host 'Once that commit is pushed, publish it with:'
    Write-Host ("  gh release create v$version --repo MeFax/fastdpi --target $commit --title `"fastdpi $version`" " +
        "--generate-notes `"$archive`" `"$sums`" `"$sums.sig`"")
}
finally {
    Pop-Location
}
