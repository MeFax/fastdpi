<#
.SYNOPSIS
Builds a fastdpi release on this computer: the archive, SHA256SUMS and its
signature. Publishes nothing.

.DESCRIPTION
Builds fastdpi.exe (cargo build --release --locked) from a clean checkout,
packs it with the licenses and the README into
fastdpi-<version>-x86_64-pc-windows-msvc.zip, writes SHA256SUMS, signs it
with the release key (SHA256SUMS.sig), checks the result the way
`fastdpi update` checks a download, and prints the `gh release create`
command that publishes it. See "Releasing" in CONTRIBUTING.md.

The release key is kept encrypted with DPAPI for this Windows account, and
is decrypted only in memory, for the signing tool.

.PARAMETER OutDir
Where the release files go; emptied first. Default: dist\ in the repository.

.PARAMETER Key
The release key, encrypted with DPAPI. Default: $env:FASTDPI_RELEASE_KEY,
else %USERPROFILE%\.fastdpi-release\release-ed25519.pk8.dpapi.

.PARAMETER NewKey
Make a new release key at -Key instead (never over an existing one), print
its public half and stop.
#>
[CmdletBinding()]
param(
    [string]$OutDir,
    [string]$Key,
    [switch]$NewKey
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security

# Runs a program; its exit code decides, its output is returned. (Windows
# PowerShell turns what a program writes to stderr into errors when output
# is redirected.) -InputText goes to its stdin.
function Invoke-Checked {
    param([string]$File, [string[]]$Arguments, [string]$InputText)
    $ErrorActionPreference = 'Continue'
    # Plain ASCII on stdin: a UTF-8 console encoding would put a byte order mark first.
    $OutputEncoding = New-Object System.Text.ASCIIEncoding
    if ($InputText) { $InputText | & $File @Arguments } else { & $File @Arguments }
    if ($LASTEXITCODE -ne 0) { throw "$File $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $OutDir) { $OutDir = Join-Path $root 'dist' }
if (-not $Key) {
    $Key = if ($env:FASTDPI_RELEASE_KEY) { $env:FASTDPI_RELEASE_KEY }
    else { Join-Path $env:USERPROFILE '.fastdpi-release\release-ed25519.pk8.dpapi' }
}
$scope = [Security.Cryptography.DataProtectionScope]::CurrentUser
$tool = @('run', '--release', '--locked', '-q', '-p', 'fastdpi', '--example', 'release-sign', '--')

Push-Location $root
try {
    if ($NewKey) {
        if (Test-Path -LiteralPath $Key) { throw "$Key exists; a new key goes elsewhere" }
        $folder = Split-Path -Parent $Key
        New-Item -ItemType Directory -Force -Path $folder | Out-Null
        # This account only, before the key is in it.
        Invoke-Checked icacls @($folder, '/inheritance:r', '/grant:r', "$($env:USERNAME):(OI)(CI)F") | Out-Null
        $hex = (Invoke-Checked cargo ($tool + @('keygen')) | Select-Object -Last 1).Trim()
        $plain = [Text.Encoding]::ASCII.GetBytes($hex)
        [IO.File]::WriteAllBytes($Key, [Security.Cryptography.ProtectedData]::Protect($plain, $null, $scope))
        [Array]::Clear($plain, 0, $plain.Length)
        Write-Host "release key written to $Key (DPAPI, this Windows account only); back it up as CONTRIBUTING.md says"
        return
    }

    if (-not (Test-Path -LiteralPath $Key -PathType Leaf)) {
        throw "no release key at $Key (set FASTDPI_RELEASE_KEY, pass -Key, or make one with -NewKey)"
    }
    # A release is exactly a commit: nothing that is not in it.
    $dirty = git status --porcelain
    if ($dirty) { throw "the working tree has changes that are not committed:`n$($dirty -join "`n")" }
    $commit = (git rev-parse HEAD).Trim()

    Invoke-Checked cargo @('build', '--release', '--locked', '-p', 'fastdpi')
    $exe = Join-Path $root 'target\release\fastdpi.exe'
    $version = ((& $exe --version) -replace '^fastdpi\s+', '').Trim()
    if ($version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') { throw "unexpected version '$version'" }
    $tagged = git rev-parse -q --verify "refs/tags/v$version^{commit}"
    if ($tagged -and $tagged.Trim() -ne $commit) { throw "tag v$version is $($tagged.Trim()), not HEAD ($commit)" }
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

    # Decrypted in memory only, and handed to the signing tool on its stdin.
    try { $plain = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($Key), $null, $scope) }
    catch { throw "cannot decrypt ${Key}: it is not a release key protected for this Windows account ($($_.Exception.Message))" }
    try { Invoke-Checked cargo ($tool + @('sign', $sums)) -InputText ([Text.Encoding]::ASCII.GetString($plain)) }
    finally { [Array]::Clear($plain, 0, $plain.Length) }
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
