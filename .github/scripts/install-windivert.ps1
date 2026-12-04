# Installs the WinDivert release that fastdpi pins, for CI's live test.
#
# The download URL and the SHA-256 of the zip, of x64\WinDivert.dll and of
# x64\WinDivert64.sys are read from crates/fastdpi-windivert/src/driver.rs,
# the same values `fastdpi driver install` checks, so this script cannot
# drift from the code. The zip is checked and unpacked in memory.
#
# With -Destination, the two files are written there and the folder is
# made one that an elevated process may load them from (see
# fastdpi_sys::fsacl::writable_by_non_admins): owned by Administrators,
# with a protected DACL that lets only SYSTEM and Administrators change it.
# Its parent folders must not let anyone else delete or rename it, so pick
# one directly under %ProgramFiles%. Needs an elevated shell.
#
# Without -Destination it only downloads and checks (no elevation needed).

param(
    [string] $Source = 'crates/fastdpi-windivert/src/driver.rs',
    [string] $Destination
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http
Add-Type -AssemblyName System.IO.Compression

$code = Get-Content -Raw -LiteralPath $Source
function Get-Pinned([string] $Name) {
    $match = [regex]::Match($code, 'pub const ' + $Name + ': &str = "([^"]+)";')
    if (-not $match.Success) { throw "$Source pins no $Name" }
    return $match.Groups[1].Value
}

function Get-Sha256([byte[]] $Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return -join ($sha.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
}

function Assert-Hash([string] $What, [byte[]] $Bytes, [string] $Expected) {
    $actual = Get-Sha256 $Bytes
    if ($actual -ne $Expected) { throw "$What has SHA-256 $actual, expected the pinned $Expected" }
    Write-Host "$What ($($Bytes.Length) bytes): SHA-256 $actual, as pinned"
}

$url = Get-Pinned 'DOWNLOAD_URL'
$files = @(
    @{ Name = (Get-Pinned 'DLL_NAME'); Hash = (Get-Pinned 'DLL_SHA256') },
    @{ Name = (Get-Pinned 'SYS_NAME'); Hash = (Get-Pinned 'SYS_SHA256') }
)

$client = [System.Net.Http.HttpClient]::new()
$client.Timeout = [TimeSpan]::FromSeconds(60)
$zip = $null
foreach ($attempt in 1..3) {
    try {
        Write-Host "Downloading $url (attempt $attempt)"
        $zip = $client.GetByteArrayAsync($url).GetAwaiter().GetResult()
        break
    } catch {
        if ($attempt -eq 3) { throw }
        Write-Host "  failed: $($_.Exception.Message)"
        Start-Sleep -Seconds (5 * $attempt)
    }
}
Assert-Hash 'the release zip' $zip (Get-Pinned 'ZIP_SHA256')

$archive = [System.IO.Compression.ZipArchive]::new([System.IO.MemoryStream]::new($zip))
foreach ($file in $files) {
    # Releases nest everything under WinDivert-<version>-A/.
    $entry = $archive.Entries | Where-Object { $_.FullName -match ('(^|/)x64/' + [regex]::Escape($file.Name) + '$') } |
        Select-Object -First 1
    if (-not $entry) { throw "x64/$($file.Name) is missing from the archive" }
    $stream = $entry.Open()
    $buffer = [System.IO.MemoryStream]::new()
    try { $stream.CopyTo($buffer) } finally { $stream.Dispose() }
    $file.Bytes = $buffer.ToArray()
    Assert-Hash $entry.FullName $file.Bytes $file.Hash
}

if (-not $Destination) { return }

New-Item -ItemType Directory -Force -Path $Destination | Out-Null
foreach ($file in $files) {
    [System.IO.File]::WriteAllBytes((Join-Path $Destination $file.Name), $file.Bytes)
}
# Administrators own the folder and the files; SYSTEM and Administrators
# may change them, Users may read and run them, nobody else gets anything.
& icacls $Destination /setowner '*S-1-5-32-544' /T /C /Q
if ($LASTEXITCODE -ne 0) { throw "icacls /setowner failed ($LASTEXITCODE)" }
# The folder only: the (OI)(CI) inheritance flags mean nothing on a file,
# and applied there with /T they left the files with an empty DACL that
# nobody could open (seen on the first CI run).
& icacls $Destination /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /C /Q
if ($LASTEXITCODE -ne 0) { throw "icacls /grant failed ($LASTEXITCODE)" }
# The files take exactly what the folder passes on.
foreach ($file in $files) {
    & icacls (Join-Path $Destination $file.Name) /reset /C /Q
    if ($LASTEXITCODE -ne 0) { throw "icacls /reset failed for $($file.Name) ($LASTEXITCODE)" }
}
# Windows Defender reports WinDivert as potentially unwanted software on
# some machines; keep it from quarantining the files mid-test.
try { Add-MpPreference -ExclusionPath $Destination -ErrorAction Stop } catch { Write-Host "No Defender exclusion: $_" }

# What the live test's checks will look at, for the log.
foreach ($path in @($Destination) + ($files | ForEach-Object { Join-Path $Destination $_.Name }) +
    @((Split-Path $Destination -Parent), [System.IO.Path]::GetPathRoot($Destination))) {
    & icacls $path
}

# icacls above only reports; failures to change anything threw earlier.
exit 0
