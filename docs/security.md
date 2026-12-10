# Security model

`on`, `run`, `auto` and the service run `fastdpi.exe` with administrator
rights, and the engine they start changes traffic for the whole machine.
So fastdpi only lets administrators decide what that elevated process runs
and loads: the executable, the data directory, the driver and the control
pipe. This page says how.

## The executable

Keep `fastdpi.exe` where only administrators can change it:
`C:\Program Files\fastdpi\` (see [Installing](../README.md#installing)).
In `Downloads` or any other folder your account can write, any program
running as you could replace it or drop a DLL next to it, and so take over
the administrator rights it is started with. `fastdpi doctor` and the
elevated commands warn about this.

`fastdpi service install` copies the running binary into
`%ProgramFiles%\fastdpi`, holding the file so it cannot be swapped
meanwhile (this needs an NTFS drive). It restricts that folder to
administrators, checks the permissions of the copy and of every folder
above it, and only then registers the service to run as SYSTEM.
`fastdpi service uninstall` removes the service and the copy.

## Updates

A release is a GitHub release of `MeFax/fastdpi` with three files:
`fastdpi-<version>-x86_64-pc-windows-msvc.zip` (`fastdpi.exe`, the
licenses and the README; not WinDivert, which the engine downloads and
checks against its pinned hashes as before), `SHA256SUMS`, and
`SHA256SUMS.sig`, an Ed25519 signature of the exact bytes of
`SHA256SUMS`. Releases are built from a clean checkout and signed on the
maintainer's computer (`scripts/release.ps1`, see CONTRIBUTING.md) with a
key that is kept there, encrypted with DPAPI for the maintainer's Windows
account, never in the repository or on GitHub; `fastdpi.exe` carries the
public keys it accepts.

Before `fastdpi update`, or the engine, installs a release:

* `SHA256SUMS.sig` must be a signature of `SHA256SUMS` by one of the keys
  built into the running `fastdpi.exe`.
* `SHA256SUMS` must name exactly one archive for this platform, and the
  version is part of that name, so a signed `SHA256SUMS` of an older
  release cannot pass for a newer one. A release that is not newer than
  the running version is never installed, and the `fastdpi.exe` it
  replaces must still be the program that runs: one that another update
  replaced meanwhile (and that may be newer) is left alone.
* The archive must match its line in `SHA256SUMS` and hold `fastdpi.exe`.

A release the engine downloaded is checked again, from the bytes that are
then installed, when it is installed. With administrator rights that
happens only after the data directory has been locked down, and only
files that administrators alone can change are read (like `config.toml`,
see [Reads before the lockdown](#reads-before-the-lockdown)); even then
what lies there is believed only as far as its signature goes.

Where an update may go:

* With administrator rights (an elevated terminal, the daemon, the
  service) only to `%ProgramFiles%\fastdpi\fastdpi.exe`, and only when no
  account but administrators can change it or any folder above it. A
  `fastdpi.exe` in a folder other accounts can change
  (`%USERPROFILE%\.cargo\bin`, `Downloads`) is never written or deleted
  with administrator rights: whoever controls that folder could swap the
  file in between, or have the write land elsewhere. `fastdpi update`
  refuses and says to run it without elevation. A copy in another folder
  that only administrators can change is left to whoever put it there.
* Without administrator rights, only a `fastdpi.exe` in a folder of your
  own; for `%ProgramFiles%\fastdpi`, `fastdpi update` asks for them (UAC).

The running program cannot be overwritten, so it is renamed to
`fastdpi.exe.old` and the new one takes its name; a failure puts the old
one back. `fastdpi.exe.old` stays, as the way back, until the new version
has started an engine; then it is deleted, with administrator rights only
from a folder that only administrators can change. If an update is killed
between the two renames (the service, say, at shutdown), the next start
of a fastdpi in that folder finds no `fastdpi.exe` and puts
`fastdpi.exe.old` back under that name.

`fastdpi update` restarts what ran the old program: the service, or the
background engine `fastdpi on` started, with the same profile and, when
it was off, off from the start. A foreground `fastdpi run` is left alone;
end it and start it again.

### Automatic updates

With `auto-update` on (the default; `auto-update = false` in `config.toml`
turns it off), the daemon and the service ask for the latest release two
minutes after they start and then at most once a day. A check counts once
fastdpi knows there is nothing newer (or no release at all) or has kept a
newer one; a failed request or download is tried again an hour later.
That is one request to
`https://api.github.com/repos/MeFax/fastdpi/releases/latest` with the
header `User-Agent: fastdpi/<version>` and nothing else about you or the
computer; fastdpi sends no other telemetry. When the release is newer, its
three files are downloaded from
`https://github.com/MeFax/fastdpi/releases/download/v<version>/`, checked
as above, and kept in `%ProgramData%\fastdpi\update` together with the
time of the last check. `fastdpi status` then says that an update is
waiting. It is installed, after the lockdown and the checks above once
more:

* by `fastdpi on`, before it starts an engine, when it may replace the
  executable; the new program then carries on with the command;
* otherwise by the elevated daemon that `on` starts, which then starts the
  new program in its place;
* by the service when it stops, so that its next start runs the new
  version (`fastdpi service uninstall` deletes it first, so the stop it
  asks for installs nothing).

### When GitHub is compromised

Someone who controls the repository, its releases or the downloads
(GitHub itself, a stolen account or token, a proxy that breaks TLS) still
cannot make `fastdpi update` or the engine install anything: without a
private release key the signature does not check out, and the download is
refused and deleted. They can withhold updates (keep an old release as the
latest), which fastdpi cannot tell from no update, but not install an older
release.

The installer is weaker, and only used once. Windows PowerShell 5.1 cannot
check Ed25519 signatures, so `install.ps1` relies on HTTPS and on GitHub:
it checks the archive against `SHA256SUMS` from the same release, which
catches a damaged download but not someone who controls the repository,
its releases or `install.ps1` itself. It keeps the download in memory,
and asks for administrator rights by starting PowerShell again with its
own text in the command line: no file that your programs could change
meanwhile runs elevated, and it does not download the script again
(which could differ from what you started). `-ZipPath` installs a zip and
`SHA256SUMS` from your disk as they are, so it only runs from an elevated
PowerShell, where you vouch for those files. To check a release yourself, verify
the signature from a checkout with
`cargo run --example release-sign -- verify DIR` (DIR holding the three
files): it uses the keys and the checks `fastdpi update` uses.

### The release key

Automatic updates are on by default, so the release key is the most
valuable secret of the project: whoever holds it and can publish a release
(or controls GitHub's downloads) can run their code as SYSTEM or as an
administrator on every fastdpi with `auto-update` on within a day. It is
kept on one computer, encrypted with DPAPI for one Windows account
(decrypted only in memory while a release is signed), with one offline
backup. That protects it on a lost or copied disk, not from malware
running as that account. If you would rather approve each update, set
`auto-update = false` and run `fastdpi update` yourself.

### Key rotation

A new key (`scripts/release.ps1 -NewKey -Key PATH`) is added to
`RELEASE_KEYS` in `crates/fastdpi/src/release.rs` next to the old one, in a
release signed with the old key. Later releases are signed with the new
key, and the old one is removed once those are out. A build trusts exactly
the keys it carries: if a private key leaks, the release that drops it must
be signed with another key the builds out there already trust, and a copy
that never installs that release keeps trusting the leaked key.

## The data directory

Profiles, plugins and the WinDivert files live in `%ProgramData%\fastdpi`,
which elevated commands restrict to administrators. It is the `ProgramData`
folder Windows defines: a `ProgramData` or `SystemDrive` variable in your
environment does not move it. Other users can read it, except `state`
(learned hosts) and `logs`, which name the sites people visit and are
readable by administrators only. Junctions and symbolic links in it are
removed or refused, never followed (see
[troubleshooting](troubleshooting.md#links-in-the-data-directory)).

### Reads before the lockdown

A standard user can create `%ProgramData%\fastdpi` before fastdpi first
runs elevated, and put a junction in it (or make it one) that leads to
`\RPC Control`, where an object-manager link can point at a file on
another computer. An elevated process that opened `config.toml` through
it would authenticate to that computer with the administrator's (or, for
the service, the machine's) credentials. So with administrator rights
fastdpi reads nothing from the data directory plainly, not even before it
has locked it down:

* `on`, `run`, `auto`, `service install`, the daemon and the service lock
  the directory down first and read `config.toml`, the profile and what
  it names only afterwards, from checked handles, and only what
  administrators control. `run --profile-file` is not opened before then
  either, and then only on a local drive, through no link, and only if
  administrators alone can change it.
* Every other elevated command (`status`, `profile`, `plugin`, `list`,
  `doctor`, ...) reads `config.toml`, profiles, plugins and lists through
  handles opened without following links, folder by folder from the root
  of the drive down: the data directory is opened by its name inside the
  folder opened just before it, and so is every folder and file below it,
  never through a path, and each is refused if it is a link. So a folder
  that another account renames, or swaps for a junction, while fastdpi is
  between it and the next one cannot send the read anywhere else: the
  next open looks only inside the folder already in hand, and never
  reaches `\RPC Control` or another computer. Before it reads, fastdpi
  also checks that the file really is where its path says, and refuses it
  when a folder on the way was moved meanwhile. It lists the profiles,
  plugins and lists folders while holding every folder on the way, so
  none can be swapped for a link meanwhile, and never asks whether a file
  exists by opening it through a link. A file you name outside the data
  directory is read the same way, from the root of its drive down, and
  only from a local drive. A data directory that is, or is reached
  through, a link is refused (`fastdpi doctor` reports it without looking
  inside). That check, too, looks at each folder from the root of the
  drive down, by name inside the one before it, and follows none.
* What else looks at the data directory with administrator rights before
  the lockdown does it the same way: the check for a quarantine folder
  (see [Quarantine](#quarantine)), the checks of a `--home` folder (see
  [Another data directory](#another-data-directory)), the listings that
  `status` and `doctor` make of the data directory, its quarantine
  folders and the driver folder, and the check of who can change a file
  or folder (`doctor`, the warnings before an elevated start, the engine
  judging another program's executable): each folder is opened by its
  name inside the one before it, from the root of the drive down, a link
  on the way is reported or refused rather than followed, and a path that
  is not on a local drive is not opened at all. `doctor`'s test of
  whether it can write the data directory holds the folder open, so it
  cannot be renamed or replaced, before it creates its probe file there.
* The lockdown itself (`secure`, which the commands that start an engine
  run first) opens the data directory by its path without following it,
  once the folders above it are known to be administrators' own
  (`%ProgramData%`, or a `--home` folder checked as described below).
  Below it, it lists every folder from that folder's own handle and opens
  what is in it by name inside that folder, never through a path, both
  when it surveys the tree and when it copies it into a rebuilt one; a
  folder swapped for a junction while it walks is not followed. Repairs
  in place, which still replace and delete some files by their paths,
  only happen to a tree in which no other account owns anything or may
  change any folder, so nobody else can swap anything in it.
* On Windows 11 22H2 and later, elevated fastdpi also turns on Windows'
  redirection guard for itself: it does not follow a junction that a
  non-administrator created, whatever opens the path.

Without administrator rights fastdpi reads its data directory as before.

### Rebuilt when another account could have touched it

Any user can create that folder before fastdpi first runs elevated, and a
program that opened it then keeps its access after the permissions change.
So the elevated start rebuilds the folder when another account owns
something in it or could change one of its folders or files: new folders
and files take its place and the old ones are deleted, so a handle opened
earlier only reaches the deleted copy.

A file keeps its place only if SYSTEM, Administrators or TrustedInstaller
own it, no other account could have written it, and no other account
owned or could change the folder it is in or any folder above it, up to
and including the data directory itself. A file's owner alone does not
show who put it there: a program running as you without elevation can
take a file an elevated tool left in your `%TEMP%` (Administrators own it,
but you may still change it), rewrite it, move it into a folder it made
in the data directory, and remove its own access. Files your own account
made without elevation count as another account's too: your unelevated
programs must not decide what the elevated engine loads. If a program has
something in the folder open, Windows does not let it be replaced, and
the start fails until that program closes or Windows restarts.

What fastdpi judges is the folder as it finds it. One that, top to
bottom, only SYSTEM, Administrators and TrustedInstaller own and can
change is used as it is, whoever assembled it, and the same program could
assemble one from folders and files elevated tools left in `%TEMP%`
before fastdpi first runs elevated. fastdpi keeps no record of the folder
it created (its file ID in an administrators-only registry key, say) to
tell the two apart: every data directory made without that record (by an
earlier version, by you for `--home`, or restored from a backup or copied
to another drive, which changes file IDs) would be of unknown origin, and
the only safe answer to that is quarantining all of it, your profiles,
lists and plugins included. If `%ProgramData%\fastdpi` exists before
fastdpi has ever run elevated on the PC and you did not create it, delete
it from an elevated terminal first.

### Quarantine

Any other file there may have been planted (say, a
`profiles\default.toml` that sends your DNS elsewhere), and so may
everything in a folder another account could change, however trusted the
file itself looks. It goes to a
`quarantine-<date>-<time>` folder in the data directory that only
administrators can open and fastdpi never loads. The start goes on without
it and says so on the console and, at error level, in the log;
`fastdpi status` and `fastdpi doctor` point at the folder until you delete
it. Review what is in it and copy back (from an elevated terminal) only
what you recognize.

A quarantine folder is never a data directory either. Your account can
list its name, so a program of yours could otherwise point the engine at
it, and every check would pass: administrators own it and only they can
change it. fastdpi refuses a data directory that is a quarantine folder or
lies in one, for every command, elevated or not (`fastdpi doctor` reports
it as a failure): `refusing to use X as the data directory: Y is a
quarantine folder ...`. That covers the
`quarantine-<date>-<time>` folders of a rebuild and the
`<name>.quarantine-<date>-<time>` names of what was moved aside from where
the data directory belongs, in any case, and the path as Windows resolves
it as well as the one given (a short `QUARAN~1` name hides the long one).
This check runs first, before the lockdown, so it resolves the path
without following anything: folder by folder from the root of the drive,
each opened by its name inside the one opened before it, and the long
names taken from those handles. A path that is, or goes through, a link,
or that is not on a local drive, is not resolved at all: everything that
reads or locks down the data directory with administrator rights refuses
it anyway (see [Another data directory](#another-data-directory)).

### Writes and deletes

Every file written to the data directory (profiles, plugins,
`config.toml`, and the learned state the engine saves every 30 seconds)
goes to a new file with a random name, which then replaces the old one
through checked handles. Deletes go through checked handles too: a link
that appears in the meantime is refused, never followed. The log is the
exception: the engine appends to `logs\fastdpi.log` in place and rotates
it by renaming. It opens the file only after checking that `logs` is a
plain folder that only administrators can change or read, and opens it
without following a link in its place, so nobody else can have put
anything there to write through.

### The start-failure record

When the engine that `on` starts in the background fails before it
answers, it records why in `daemon-error.json` at the top of the data
directory, for the `on` that waits for it, which shows it. The message
can name files and hosts, and every user can read the rest of that
folder, so the record is created readable by SYSTEM, administrators and
the account that ran `on` (the one the engine lets control it) only:
an elevated `on` reads it as an administrator, an unelevated one as that
account, and nobody else can open it. It never exists with the folder's
own permissions: the lockdown at the next elevated start deletes it first.
The log in `logs` (administrators only) has the same message.

Any user may have created the data directory before it was locked down
and put a `daemon-error.json` of their own in it, so `on` believes a
record only when it is read through a checked handle (no link on the
way) whose owner is SYSTEM, Administrators, TrustedInstaller or the
account running `on` (Windows gives the files of an elevated program to
Administrators, or, with UAC turned off, to its own account); no other
standard user can give a file to any of them, and programs of the
account running `on` could print anything to its console anyway. It
must also be newer than the start and, when `on` started the engine
itself and knows its process ID (an elevated `on`), name that process. Control characters in the message are shown escaped
(`\u{1b}`, `\n`), so it cannot move the cursor, recolor or rewrite the
terminal.

### Another data directory

`--home DIR` replaces the data directory with a folder you choose, and so
does `FASTDPI_HOME`, but only without administrator rights. Any program
running as you can set `FASTDPI_HOME` in your user environment, which
reaches the programs you elevate, and an unelevated program must not
decide what the elevated engine loads. So elevated commands, the daemon
and the service ignore the variable, say so (`ignoring FASTDPI_HOME=X:
with administrator rights fastdpi only takes the data directory from
--home on its command line ...`) and use `%ProgramData%\fastdpi`. Only
`--home` passes a folder to them. An elevated window that `run` or `auto`
opens gets the command line you typed, `--home` included, and the daemon
`on` starts gets your `--home`. With the folder only in `FASTDPI_HOME`,
those commands stop before they ask for rights (`` `fastdpi on` runs with
administrator rights, which do not take the data directory from
FASTDPI_HOME ``): name the folder with `--home` if you chose it, or
remove the variable. `service install` records a `--home` in the service
only when you gave one on its command line.

Elevated commands treat a folder chosen with `--home` like the default
one: they lock it
down (or rebuild it) before they use it, so afterwards even your own
account needs an elevated terminal to change it. They refuse it, without
changing anything, when it is reached through a junction or symbolic
link, when it holds anything besides fastdpi's own files,
when a folder above it lets other accounts delete or rename what is in it
(any folder in your user profile does), since they could then put another
folder in its place, or when the folder it would be in does not exist
yet: folders created for it would take whatever permissions the folder
above passes on (create it from an elevated terminal first). These
checks follow nothing: links are looked for first, from the root of the
drive down, and every check opens each folder by its name inside the one
opened before it, so a link that another account put on the way, or
swaps in while fastdpi looks, is refused before anything behind it is
looked at.

With administrator rights (elevated commands, the daemon and the
service) the folder must also be on a local drive: a network
(`\\server\share`) or device path, or a mapped network drive, is refused
by every command before anything there is opened (`refusing to use X as
the data directory with administrator rights: it is a network or device
path ...`), since even looking for links in it would make Windows sign
in to that computer with the administrator's (or the machine's)
credentials. Every command refuses a quarantine folder, or a folder in
one (see [Quarantine](#quarantine)).

## The driver

The engine loads `WinDivert.dll` and `WinDivert64.sys` only if they match
the pinned SHA-256 hashes and sit in a folder non-administrators cannot
change; copies next to the executable in a user folder are ignored.
It looks in the folder of `fastdpi.exe`, its `driver` subfolder and the
data directory's `driver` folder. `FASTDPI_WINDIVERT_DIR` adds a folder
only for programs without administrator rights: elevated commands, the
daemon and the service ignore it, with a warning (`ignoring
FASTDPI_WINDIVERT_DIR=...`), since any program running as you can set it
and it would choose the code the elevated engine loads.

The folder must be on a local drive. A network (`\\server\share`) or
device path, or a mapped network drive, is refused before anything there
is opened: even checking it for links would make Windows sign in to that
computer with the administrator's (or the machine's) credentials, and its
server could hand the hash check the genuine files and the loader other
ones. Each file is then opened folder by folder from the drive down, each
folder by name inside the one opened before it, without following any
link (a link on the way is refused), and with administrator rights each
folder and the file are judged by their handles. The files stay open,
without write or delete sharing, while WinDivert is in use, and the DLL
is loaded by the path the hashed file really has: nobody can change or
replace that file, and only administrators can change the folders on
that path, so the loader maps the very file that was hashed. `driver
install` and `driver remove` refuse such folders the same way.

WinDivert starts a driver service that is already registered, whatever
file it names, so the engine opens it only when that service names such a
file, checked the same way. A service another program registered is
refused (`fastdpi driver remove` clears it).

## Environment variables

Your user environment (`HKCU\Environment`) reaches every program you
elevate, and any program running as you can change it. So nothing an
elevated fastdpi does with your rights is decided by an environment
variable:

* `FASTDPI_HOME` and `FASTDPI_WINDIVERT_DIR` are ignored with
  administrator rights, with a warning; only `--home` on the command line
  chooses the data directory (see [Another data directory](#another-data-directory)
  and [The driver](#the-driver)).
* `FASTDPI_PIPE` only names another pipe in the protected prefix (see
  [Who controls the engine](#who-controls-the-engine)).
* `VISUAL` and `EDITOR` are not started with administrator rights
  (`profile edit` opens Notepad instead).
* `%ProgramData%` and the Windows folder come from the system's own
  definitions, never from `ProgramData`, `SystemDrive`, `SystemRoot` or
  `windir` in your environment, and `%ProgramFiles%` from Windows'
  known-folder API, not the `ProgramFiles` variable.

What is still read: `NO_COLOR` (only the colors of the output), and the
proxy variables (`HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`) for downloads and
DNS-over-HTTPS checks. A proxy only carries the TLS connection, which is
verified against the built-in roots, and a downloaded driver must still
match the pinned hashes (an update, its signature), so it can block those
requests but not change what they bring back.

The engine's own DNS-over-HTTPS requests (`[dns] mode = "doh"`, see
[profiles.md](profiles.md#dns-over-https)) read no proxy variable and
follow no redirect: they go straight to the addresses the profile gives,
never to one a lookup returned, and their certificates are checked
against the built-in roots for the URL's host. Their answers are trusted
as the redirect's upstream's are: like `upstream`, the `doh` servers are
part of the profile, which only administrators can change.

## Who controls the engine

Every user signed in to the PC can see `status`. Seeing which hosts the
engine handles (`logs`, and `learned` while it runs) and changing it
(`on`, `off` with or without `--unload`, `toggle`, `use`, `reload`,
`stop`, `learned --forget`) takes an elevated terminal or the account that
started it; `driver unload` always takes an elevated terminal.

Only SYSTEM and elevated administrators can create the control pipe,
`\\.\pipe\ProtectedPrefix\Administrators\fastdpi`, and every command
checks who serves it before it believes an answer. `FASTDPI_PIPE`, meant
for tests, renames it only for programs without administrator rights:
elevated ones and the service ignore it, with a warning, unless it names
another pipe in that protected prefix, so a value in your user
environment cannot have the engine serve a name another account may have
taken first. Authorized clients use a second pipe,
`...\fastdpi-authorized`, which Windows opens for nobody else, so other
users cannot lock them out by opening many connections; on the main pipe
each account may hold 4 at once.
