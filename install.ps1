<#
.SYNOPSIS
Installs fastdpi from its latest GitHub release.

.DESCRIPTION
    irm https://raw.githubusercontent.com/MeFax/fastdpi/main/install.ps1 | iex

Downloads the latest release archive and its SHA256SUMS from GitHub over
HTTPS, checks the archive against SHA256SUMS, puts fastdpi.exe in
%ProgramFiles%\fastdpi (which only administrators can change) and adds that
folder to the machine PATH. Asks for administrator rights (UAC) when it does
not have them, and goes on in a new window. Everything runs inside one
script block, so nothing is left behind in the PowerShell it ran in.

PowerShell cannot check the Ed25519 signature of SHA256SUMS, so this script
trusts HTTPS and GitHub for the first install. fastdpi itself checks that
signature for every update it installs afterwards. See docs/security.md.

.PARAMETER Service
Also run `fastdpi service install`: start fastdpi as a Windows service at boot.

.PARAMETER Uninstall
Remove fastdpi (and its service) from %ProgramFiles%\fastdpi and the PATH.
The data directory, %ProgramData%\fastdpi, is left.

.PARAMETER ZipPath
Install from this release archive instead of downloading it; the release's
SHA256SUMS must be next to it. Both are trusted as they are, so this only
runs from an elevated PowerShell (or with -DryRun).

.PARAMETER DryRun
Check the release and say what would change, without changing anything and
without administrator rights.
#>
& {
    [CmdletBinding()]
    param(
        [switch]$Service,
        [switch]$Uninstall,
        [string]$ZipPath,
        [switch]$DryRun
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    # The script that is running, to run it again with administrator rights.
    $Self = $MyInvocation.MyCommand.ScriptBlock.ToString()
    $Repository = 'MeFax/fastdpi'
    $Target = 'x86_64-pc-windows-msvc'
    $Files = @('fastdpi.exe', 'LICENSE-MIT', 'LICENSE-APACHE', 'README.md')
    $EnvironmentKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'

    function Test-Administrator {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }

    # The command line of an elevated PowerShell that runs this very script
    # (the text that is running, compressed into the command line) with
    # `$Forward`: never a file that programs of this account could change
    # meanwhile, nor a new download, which could differ from what was started.
    function Get-ElevatedArguments([string[]]$Forward) {
        $buffer = New-Object IO.MemoryStream
        $gzip = New-Object IO.Compression.GZipStream($buffer, [IO.Compression.CompressionMode]::Compress)
        $bytes = [Text.Encoding]::UTF8.GetBytes($Self)
        $gzip.Write($bytes, 0, $bytes.Length)
        $gzip.Dispose()
        $packed = [Convert]::ToBase64String($buffer.ToArray())
        $bootstrap = "`$s = New-Object IO.StreamReader((New-Object IO.Compression.GZipStream(" +
            "(New-Object IO.MemoryStream(,[Convert]::FromBase64String('$packed'))), " +
            "[IO.Compression.CompressionMode]::Decompress)), [Text.Encoding]::UTF8); " +
            "& ([scriptblock]::Create(`$s.ReadToEnd())) $($Forward -join ' ')"
        $arguments = '-NoProfile -ExecutionPolicy Bypass -NoExit -EncodedCommand ' +
            [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($bootstrap))
        # Windows takes at most 32767 characters.
        if ($arguments.Length -gt 30000) { throw "the installer is too large to restart elevated ($($arguments.Length) characters)" }
        $arguments
    }

    # Runs this script again with administrator rights, in a new window that
    # stays open. Only switches are passed on.
    function Start-Elevated {
        $forward = @()
        if ($Service) { $forward += '-Service' }
        if ($Uninstall) { $forward += '-Uninstall' }
        Write-Host 'fastdpi installs into %ProgramFiles%, which needs administrator rights; continuing in a new window...'
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList (Get-ElevatedArguments $forward)
    }

    function New-WebClient {
        $client = New-Object System.Net.WebClient
        # fastdpi's installer and nothing else.
        $client.Headers['User-Agent'] = 'fastdpi-installer'
        $client
    }

    # The release to install: its version, archive name, archive bytes and SHA256SUMS.
    function Get-Release {
        if ($ZipPath) {
            $path = (Resolve-Path -LiteralPath $ZipPath).Path
            $name = Split-Path -Leaf $path
            if ($name -notmatch "^fastdpi-(.+)-$Target\.zip$") { throw "$name is not a fastdpi release archive" }
            return @{
                Version = $Matches[1]
                Name    = $name
                Archive = [IO.File]::ReadAllBytes($path)
                Sums    = [IO.File]::ReadAllText((Join-Path (Split-Path -Parent $path) 'SHA256SUMS'))
            }
        }
        $client = New-WebClient
        try {
            $client.Headers['Accept'] = 'application/vnd.github+json'
            try { $latest = $client.DownloadString("https://api.github.com/repos/$Repository/releases/latest") | ConvertFrom-Json }
            catch { throw "cannot find the latest release of fastdpi ($($_.Exception.Message)); see https://github.com/$Repository/releases" }
            $tag = [string]$latest.tag_name
            if ($tag -notmatch '^v(\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?)$') { throw "unexpected release tag '$tag'" }
            $version = $Matches[1]
            $name = "fastdpi-$version-$Target.zip"
            $base = "https://github.com/$Repository/releases/download/$tag"
            Write-Host "downloading fastdpi $version..."
            $client.Headers['Accept'] = 'application/octet-stream'
            $sums = $client.DownloadString("$base/SHA256SUMS")
            # Kept in memory, never in a folder other programs could change.
            $archive = $client.DownloadData("$base/$name")
            return @{ Version = $version; Name = $name; Archive = $archive; Sums = $sums }
        }
        finally { $client.Dispose() }
    }

    # The files of a release archive whose SHA-256 matches its line in SHA256SUMS.
    function Get-CheckedFiles($Release) {
        $expected = $null
        foreach ($line in ($Release.Sums -split "`r?`n")) {
            if ($line -match '^([0-9a-f]{64}) [ *](.+)$' -and $Matches[2] -ceq $Release.Name) { $expected = $Matches[1] }
        }
        if (-not $expected) { throw "SHA256SUMS lists no $($Release.Name)" }
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $actual = -join ($sha.ComputeHash($Release.Archive) | ForEach-Object { $_.ToString('x2') }) }
        finally { $sha.Dispose() }
        if ($actual -ne $expected) { throw "$($Release.Name) does not match SHA256SUMS (got $actual, expected $expected); nothing was installed" }

        Add-Type -AssemblyName System.IO.Compression
        $zip = New-Object System.IO.Compression.ZipArchive([IO.MemoryStream]::new($Release.Archive), 'Read')
        try {
            $found = @{}
            foreach ($entry in $zip.Entries) {
                if ($Files -notcontains $entry.FullName) { continue }
                $stream = $entry.Open()
                $buffer = New-Object IO.MemoryStream
                try { $stream.CopyTo($buffer) } finally { $stream.Dispose() }
                $found[$entry.FullName] = $buffer.ToArray()
            }
        }
        finally { $zip.Dispose() }
        if (-not $found.ContainsKey('fastdpi.exe')) { throw "$($Release.Name) holds no fastdpi.exe" }
        $found
    }

    function Get-InstallDir {
        if (-not [Environment]::Is64BitOperatingSystem) { throw 'fastdpi needs 64-bit Windows' }
        if (-not [Environment]::Is64BitProcess) { throw 'run this from 64-bit PowerShell' }
        # From the system's known folder, not the ProgramFiles variable.
        Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'fastdpi'
    }

    # The machine PATH as written, %variables% unexpanded.
    function Get-MachinePath {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($EnvironmentKey)
        try { [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames') } finally { $key.Close() }
    }

    function Test-SameDir([string]$Entry, [string]$Dir) {
        [Environment]::ExpandEnvironmentVariables($Entry).TrimEnd('\') -ieq $Dir.TrimEnd('\')
    }

    function Test-InPath([string]$Dir) {
        [bool](((Get-MachinePath) -split ';') | Where-Object { Test-SameDir $_ $Dir })
    }

    function Set-MachinePath([string[]]$Entries) {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($EnvironmentKey, $true)
        try { $key.SetValue('Path', ($Entries -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString) }
        finally { $key.Close() }
        # Tell Explorer, so that terminals started from now on see the change.
        if (-not ('Fastdpi.Installer' -as [type])) {
            Add-Type -Namespace Fastdpi -Name Installer -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, UIntPtr wParam, string lParam, uint flags, uint timeout, out UIntPtr result);
'@
        }
        $result = [UIntPtr]::Zero
        [void][Fastdpi.Installer]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
    }

    # Runs fastdpi.exe; a failure is reported, not thrown.
    function Invoke-Fastdpi([string]$Exe, [string[]]$Arguments) {
        $ErrorActionPreference = 'Continue'
        & $Exe @Arguments
        $LASTEXITCODE
    }

    function Install-Fastdpi {
        $dir = Get-InstallDir
        $release = Get-Release
        $found = Get-CheckedFiles $release
        $exe = Join-Path $dir 'fastdpi.exe'
        if ($DryRun) {
            Write-Host "fastdpi $($release.Version): $($release.Name) matches SHA256SUMS"
            Write-Host "would install $(($Files | Where-Object { $found.ContainsKey($_) }) -join ', ') into $dir"
            if (-not (Test-InPath $dir)) { Write-Host "would add $dir to the machine PATH" }
            if ($Service) { Write-Host 'would run `fastdpi service install`' }
            return
        }

        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        foreach ($name in $Files) {
            if (-not $found.ContainsKey($name)) { continue }
            $path = Join-Path $dir $name
            if ($name -ne 'fastdpi.exe') { [IO.File]::WriteAllBytes($path, $found[$name]); continue }
            # A running fastdpi.exe cannot be overwritten, but it can be renamed.
            $new = "$path.new"
            $old = "$path.old"
            [IO.File]::WriteAllBytes($new, $found[$name])
            if (Test-Path -LiteralPath $old) {
                try { Remove-Item -LiteralPath $old -Force }
                catch { Remove-Item -LiteralPath $new -Force; throw "$old is still running; run ``fastdpi stop`` and try again" }
            }
            try {
                if (Test-Path -LiteralPath $path) { Move-Item -LiteralPath $path -Destination $old }
                Move-Item -LiteralPath $new -Destination $path
            }
            catch {
                Remove-Item -LiteralPath $new -Force
                if ((Test-Path -LiteralPath $old) -and -not (Test-Path -LiteralPath $path)) { Move-Item -LiteralPath $old -Destination $path }
                throw "cannot replace ${path}: $($_.Exception.Message)"
            }
        }
        if (-not (Test-InPath $dir)) {
            Set-MachinePath (@(((Get-MachinePath) -split ';') | Where-Object { $_ }) + $dir)
            Write-Host "added $dir to the machine PATH"
        }
        if (-not (($env:Path -split ';') -contains $dir)) { $env:Path = "$env:Path;$dir" }

        $reported = (& $exe --version) -join ''
        if ($reported -ne "fastdpi $($release.Version)") { Write-Warning "$exe reports '$reported'" }
        Write-Host "fastdpi $($release.Version) is installed in $dir"
        if ($Service) {
            $code = Invoke-Fastdpi $exe @('service', 'install')
            if ($code -ne 0) { throw "``fastdpi service install`` failed (exit code $code)" }
        }
        Write-Host ''
        Write-Host 'Open a new terminal, then:'
        if (-not $Service) { Write-Host '  fastdpi on        start bypassing (asks for administrator rights)' }
        Write-Host '  fastdpi status    what it is doing'
        Write-Host '  fastdpi --help    everything else'
        Write-Host 'Updates: the engine installs new signed releases by itself; `fastdpi update` does it at once.'
    }

    function Uninstall-Fastdpi {
        $dir = Get-InstallDir
        $exe = Join-Path $dir 'fastdpi.exe'
        if ($DryRun) {
            Write-Host "would stop fastdpi and remove $dir"
            if (Test-InPath $dir) { Write-Host "would remove $dir from the machine PATH" }
            return
        }
        if (Test-Path -LiteralPath $exe) {
            if (Get-Service -Name 'fastdpi' -ErrorAction SilentlyContinue) {
                [void](Invoke-Fastdpi $exe @('service', 'uninstall'))
            }
            else {
                [void](Invoke-Fastdpi $exe @('stop'))
            }
        }
        # What updates and interrupted installs leave behind too. A file that
        # cannot go now does not stop the rest, the PATH included.
        foreach ($pattern in $Files + @('fastdpi.exe.old', 'fastdpi.exe.new', '.fastdpi.exe.*')) {
            foreach ($item in @(Get-ChildItem -LiteralPath $dir -Filter $pattern -Force -ErrorAction SilentlyContinue)) {
                try { Remove-Item -LiteralPath $item.FullName -Force }
                catch { Write-Warning "cannot delete $($item.FullName) ($($_.Exception.Message)); delete it after a restart" }
            }
        }
        if ((Test-Path -LiteralPath $dir) -and -not (Get-ChildItem -LiteralPath $dir -Force)) {
            try { Remove-Item -LiteralPath $dir } catch { Write-Warning "cannot delete ${dir}: $($_.Exception.Message)" }
        }
        if (Test-InPath $dir) {
            Set-MachinePath @(((Get-MachinePath) -split ';') | Where-Object { $_ -and -not (Test-SameDir $_ $dir) })
            Write-Host "removed $dir from the machine PATH"
        }
        Write-Host 'fastdpi is uninstalled. Its data directory, %ProgramData%\fastdpi (profiles, learned state,'
        Write-Host 'WinDivert files), is left: delete it from an elevated terminal if you no longer need it.'
    }

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $elevated = Test-Administrator
    if ($ZipPath -and -not $DryRun -and -not $elevated) {
        throw ('-ZipPath installs files from this computer as they are, which the elevated installer would ' +
            'have to trust: run it from an elevated PowerShell, or check the files with -DryRun')
    }
    if (-not $DryRun -and -not $elevated) {
        Start-Elevated
    }
    elseif ($Uninstall) {
        Uninstall-Fastdpi
    }
    else {
        Install-Fastdpi
    }
} @args
