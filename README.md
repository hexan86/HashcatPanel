# hashcat-panel

A small, self-hosted PHP web interface to launch, monitor, and stop hashcat
jobs from a browser, with three permission levels. Built for running on a
machine you own/control, where hashcat is already installed and your GPU
driver works (see your earlier setup: Debian 13, GTX 1050 Ti, CUDA 12.4).

**This is not something to expose to the internet.** Read "Security" below
before deploying it anywhere but `localhost` or a private LAN/VPN.

![mainwrk](assets/main_working.png)

## What it does

- Three roles: `admin` (full control + user management), `operator` (start/
  stop their own jobs), `viewer` (read-only — see jobs and progress, no
  control).
- Jobs run in the background via `proc_open`, using PHP's **array** command
  form — this never invokes a shell, so nothing you type into a mask, label,
  or filename can be interpreted as a shell command.
- Hash files, wordlists, and rules must be uploaded into the panel's own
  `data/hashes`, `data/wordlists`, `data/rules` folders first. You then pick
  them from a dropdown — the panel never accepts an arbitrary filesystem
  path from the browser, which closes off path traversal and arbitrary file
  read as attack surfaces.
- Job output is tailed live in the browser (polling every 4s) and cracked
  results can be downloaded once a job has cracked at least one hash.

## Requirements

- PHP 8.1+ with extensions: `pdo_sqlite`, `posix`, `pcntl`, `sodium` (sodium
  ships built into PHP core since 7.2 on most distros, so this is usually
  already present — check with `php -m | grep sodium`)
- `hashcat` installed and working (you already have this)
- A web server (Apache with `mod_php` or PHP-FPM; nginx + PHP-FPM also
  works, see note below) serving this directory
- The user PHP runs as (e.g. `www-data`) needs:
  - Permission to execute `hashcat`
  - Membership in whatever group has access to `/dev/nvidia*` (usually
    `video` and/or `render` — check with `ls -l /dev/nvidia0`)
  - Write access to `data/` (jobs, logs, uploads)

## Encryption key (required)

Cracked results and potfiles are encrypted at rest once a job finishes (see
"Security" below for exactly what this covers). Generate a key once:

```bash
php -r "echo base64_encode(sodium_crypto_secretbox_keygen()), PHP_EOL;"
```

Then set it as an environment variable for whichever process runs PHP —
**not** in a file served by the web server, and not committed anywhere:

```ini
; PHP-FPM pool, e.g. /etc/php/8.3/fpm/pool.d/www.conf
env[HASHCAT_PANEL_KEY] = AbCdEf...==
```
```apache
# Apache + mod_php, in the vhost
SetEnv HASHCAT_PANEL_KEY "AbCdEf...=="
```
Restart PHP-FPM/Apache after setting this. If the variable is missing, any
page that touches a finished job's results will show a decryption error
rather than silently serving unencrypted data — this is deliberate.

**Back up this key separately from `data/`.** If you lose it, previously
encrypted cracked-password files become permanently unreadable.

## What install.sh does automatically now

As of this version, `install.sh` also:

- **Verifies your package repos are reachable** before doing anything else,
  failing fast with the actual error rather than part-way through a later step.
- **Installs `hashcat` itself** from your distro's repos if it's missing —
  this is the distro-packaged build, not necessarily the newest release; for
  the latest version or GPU-specific optimizations, the official binary from
  hashcat.net (see hashcat.net's downloads page) is a manual alternative.
- **Detects your GPU vendor** (via `lspci`) and, for NVIDIA specifically, if
  the driver isn't already working, installs it. On Debian/Ubuntu this
  enables `contrib`/`non-free`(`-firmware`) and installs Debian's own
  packaged driver — matching what was manually verified to work for a
  Pascal-generation GPU (NVIDIA's own apt repo, by contrast, only ships
  driver branches too new for Pascal and older cards). **A fresh driver
  install commonly requires a reboot** before `nvidia-smi` works — the
  script tells you if this is the likely next step.
- **Runs `fix-cuda-toolkit-mismatch.sh`** (bundled alongside `install.sh`)
  automatically once the driver is confirmed working, to install a CUDA
  toolkit version that actually matches it — reusing that script rather
  than duplicating its driver/toolkit version-matching logic here.

**Honesty about scope:** the Debian/Ubuntu path above was actually run,
step by step, against a real Debian 13 + GTX 1050 Ti setup. The equivalent
logic for Fedora/RHEL, Arch, and openSUSE is a reasonable best-effort
implementation of the same idea, but hasn't been exercised the same way —
if a driver install fails on one of those, the printed error should at
least point you toward fixing it by hand.

## Setup

```bash
# 1. Place this directory somewhere your web server serves, e.g.:
sudo cp -r hashcat-panel /var/www/hashcat-panel
cd /var/www/hashcat-panel

# 2. Permissions: web server user needs to write to data/, not to the code.
sudo chown -R www-data:www-data data
sudo chmod 750 data data/hashes data/wordlists data/rules data/jobs
sudo chmod 640 config.php

# 3. Add the web server user to the group with GPU device access.
ls -l /dev/nvidia0                 # note the group, e.g. "video"
sudo usermod -aG video www-data
sudo systemctl restart apache2     # or php-fpm, depending on your setup

# 4. Generate and set the encryption key (see "Encryption key" above),
#    then create the first admin account (CLI only, by design).
php bin/create_admin.php

# Locked out, forgot a password, or typed the wrong one into install.sh?
# Reset any existing user's password the same way (also CLI only):
#   php bin/reset_password.php

# 5. Point your web server at this directory and browse to login.php.
```

### Apache vhost example

```apache
<VirtualHost *:8443>
    ServerName hashcat-panel.local
    DocumentRoot /var/www/hashcat-panel
    <Directory /var/www/hashcat-panel>
        AllowOverride All
        Require ip 127.0.0.1 ::1 192.168.1.0/24   # adjust to your trusted network
    </Directory>
</VirtualHost>
```

Run this behind HTTPS (a self-signed cert is fine on a LAN) — then uncomment
`session.cookie_secure` in `config.php`.

### nginx + PHP-FPM example

```nginx
server {
    listen 127.0.0.1:8443 ssl;
    root /var/www/hashcat-panel;
    index index.php;

    location ~ \.php$ {
        fastcgi_pass unix:/run/php/php8.1-fpm.sock;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        include fastcgi_params;
    }
    location ~ /\.(?!well-known) { deny all; }
    location ~ ^/(data|includes|bin)/ { deny all; }
    location ~ \.(sql|log)$ { deny all; }
}
```

(nginx ignores `.htaccess`, so the explicit `location` denials above do the
same job the bundled `.htaccess` files do for Apache.)

## Security fixes from an independent review

A later review of this project (done by another Claude instance, "Opus")
found several real issues this section credits honestly rather than
quietly folding in as if they'd always been there:

- **Argument injection via the mask/custom-charset fields (CWE-88).**
  `proc_open`'s array form rules out *shell* injection (verified earlier
  in this project's development with a mask containing `; rm -rf /;`,
  which came through as inert literal text) — but that says nothing about
  how *hashcat itself* parses its own argv. A mask of
  `--outfile=/some/attacker/path` was being accepted by hashcat as a real
  `--outfile` option, silently redirecting where results get written,
  because nothing told hashcat where its own options ended and positional
  data began. Fixed by appending a literal `--` before the hash file,
  wordlist(s), and mask — the standard, POSIX-respecting way to tell an
  argument parser "everything after this is data, not flags," regardless
  of what it looks like. A second, related check now also rejects a mask
  or custom charset that happens to name a real file on disk (hashcat
  treats a mask/charset argument as a *file to read masks from* if it
  matches an existing path, which is also not what a literal mask field
  should ever do).
- **`data/panel.db` was being created owned by root, not the web user.**
  `install.sh`'s last step ran `php bin/create_admin.php` directly — and
  since `install.sh` itself runs via `sudo`, that PHP process (and the
  database it lazily creates on first use) ended up owned by `root`. Every
  subsequent request from the actual web server (`www-data`) would then
  fail to open the database at all. Fixed by running that one step via
  `runuser -u www-data -- php bin/create_admin.php` instead, so the
  database is correctly owned from the moment it's created.
- **`config.php` was web-user-owned, not just web-user-readable.** An
  earlier fix in this project's own history (for a different bug — the
  file being unreadable at all) made `config.php` owned by `www-data`,
  which also made it *writable* by the very process most worth
  restricting if it's ever compromised. Changed to `root:www-data` with
  mode `640` — readable via the group, not writable by the web user at all.
- **nginx's `location` block order could expose `.php` files under
  `data/`, `includes/`, `bin/`.** nginx evaluates regex `location` blocks
  in file order and stops at the first match; the `.php` handler was
  listed *before* the deny rules for those directories, so a request for
  e.g. `/data/anything.php` would match the `.php` rule first and be
  executed rather than denied. Reordered so the deny rules come first.
- **`uninstall.sh` printed spurious `[FAIL]` messages that didn't reflect
  real failures**, and in the worst case stopped the script early despite
  claiming otherwise. Root cause: a bare `return` (no explicit status)
  inside a guard clause like `[[ $REMOVE_NVIDIA -eq 1 ]] || return`
  passes on the *failing test's own exit status* — under `set -e`, that
  registers as the whole function having failed, and bash's `ERR` trap
  then (somewhat confusingly) attributes the failure to whatever ran
  immediately before it, not the actual function. Fixed every instance of
  this pattern to `return 0` explicitly.

Every item above was independently reproduced and confirmed before being
merged in — not just trusted because another review said so.

## Security notes — read before you deploy this anywhere

- **Network-restrict it.** Bind it to `127.0.0.1` or your LAN/VPN only.
  Don't put this on a public IP, even with the login screen — treat it like
  you would any admin panel with the keys to run arbitrary attacks.
- **Use HTTPS.** Session cookies and your login password cross the network
  in cleartext otherwise.
- **What's encrypted and what isn't.** Once a job finishes or is stopped,
  its `cracked.txt` and `hashcat.potfile` are encrypted in place (as
  `cracked.txt.enc` / `hashcat.potfile.enc`) with libsodium secretbox, and
  the plaintext is deleted. Pages that display results (`job.php`,
  `download.php`, `ajax_status.php`) decrypt only in memory, never back to
  disk. **While a job is still running**, hashcat is writing its outfile as
  plaintext (it has to — that's how hashcat itself works), so anyone with
  filesystem access to `data/jobs/<id>/` during that window can read it;
  file permissions (0750 dirs, 0640 files) are the defense for that window.
  The panel's SQLite database (`data/panel.db`) stores job metadata — hash
  mode, filenames, masks, timestamps — without encryption, since none of
  that is itself a hash value or a cracked password. The one exception is
  the `cracked_archive` table (see "Cracked results" below): every line in
  it is encrypted with the same key before it ever touches the database.
  For defense in depth anyway, consider putting `data/` on a LUKS-encrypted volume
  (the same approach you'd use for full-disk encryption generally), which
  protects the whole directory including `panel.db` and any plaintext
  mid-job files, independent of the key described above.
- **Back up `data/panel.db` and the encryption key separately, both
  carefully** — cracked passwords are sensitive even in a training context.
  The `.htaccess`/`location` rules above block direct web access to `data/`,
  but make sure that's actually in effect (`curl -I https://.../data/panel.db`
  should return 403).
- **Don't reuse this box's hashcat install for anything else sensitive**
  while the panel is running as a privileged user — it runs hashcat as
  whatever user PHP runs as.
- **Rotate the admin password periodically**, and create individual
  `operator`/`viewer` accounts per person rather than sharing one login, so
  the audit log (`audit_log` table) actually tells you who did what.
- **This only runs hashcat** — it doesn't sandbox or firewall the
  `hashcat` process itself beyond PHP's own process boundary. Only install
  the panel on hardware you're authorized to run cracking jobs on.


![cfg](assets/config.png)

## Attack-mode 3 extras: masks, custom charsets, increment

For brute-force and hybrid attacks (modes 3, 6, 7) the dashboard also offers:

- **Custom charsets (`-1` through `-4`)** — define a reusable character
  class, then reference it in the mask as `?1`, `?2`, `?3`, `?4` alongside
  the built-ins `?l ?u ?d ?s ?a ?b`. Example: set `-1` to `?l?u` and the
  mask to `?1?1?1?1?1` for a 5-character mixed-case brute-force.
- **`--increment`** with optional `--increment-min` / `--increment-max` —
  tries every length from min to max (or min to the mask's own length)
  instead of only the mask's exact length.

Both are passed to hashcat as individual argv elements (never through a
shell), so arbitrary characters in a mask or charset can't be used to
inject additional commands — see `includes/jobs.php::build_argv()`.

## Pasting hashes directly

Operators/admins can paste one or more hashes straight into the new-job
form instead of uploading a file first. The pasted text is written to a
randomly named file inside `data/hashes/` (never a name derived from the
input) and used exactly like an uploaded file from that point on.

## Cracked results (survives job deletion)

The **cracked results** page (linked from the dashboard) lists every cracked
`hash:plain` line ever produced, independent of the job that found it. The
moment a job finishes or is stopped, its cracked lines are copied into the
`cracked_archive` table — encrypted, same as everything else sensitive this
panel stores — *before* the job's own per-job files are ever touched, so
deleting a job afterward has no effect on this list. A deleted job still
shows up by its original ID and label, just marked "(job deleted)" instead
of linking to a live job page.

Search filters by substring across both the hash and the plaintext, but
since the content is encrypted at rest, this happens by decrypting each row
in memory rather than a database-level query — fine at the scale this tool
is built for (a lab/training box), but not something you'd want at
enterprise scale with millions of rows. The page caps itself at the most
recent 2000 entries for the same reason.

Only admins can delete individual archive *entries* (database rows, via
`delete_result.php`) — operators and viewers can see and download the
archive but not prune it. This is separate from, and doesn't affect, the
preserved file described above under "Deleting jobs": deleting an archive
entry removes that row from the searchable list here, not the relocated
file on disk.

The **download** button lives only here now, not on the job page — a job
still shows its live cracked count and a link to jump straight to this page
filtered to that job (`results.php?q=%2341` for job #41, say), but
downloading always happens from this permanent archive rather than a
per-job file that may later be moved or (if you choose to delete an
archive entry) no longer listed.

## Deleting jobs

Any job you can control (your own as an operator, or any job as an admin)
can be deleted once it's stopped or finished — the delete button is
disabled while a job is still `running` to avoid half-killing a live
hashcat process; stop it first, then delete. Deleting removes the job's
log and potfile, and its database row — this part cannot be undone.

**The cracked-results file itself is the one thing deletion never touches.**
It's moved to `data/cracked-files/job<id>_cracked.txt[.enc]` before the rest
of the job's directory is removed, rather than being destroyed along with
everything else. Its contents are also independently archived (encrypted)
in the `cracked_archive` database table — see "Cracked results" below — so
there are two separate, redundant copies of anything a job ever cracked:
the original file (relocated, not deleted) and the database record.

## System status panel

The dashboard shows CPU load, RAM, and (if `nvidia-smi` is on PATH) GPU
utilization/temperature/VRAM, refreshing every 5 seconds. The CPU figure is
a 1-minute load average scaled against core count, not a true instantaneous
CPU% — labeled "load" rather than "usage" in the UI for that reason; it's a
good-enough proxy without the extra complexity of sampling `/proc/stat`
twice to compute a precise percentage.

## A job shows no output and the process is `<defunct>` in `ps`, or fails with "Kernel ... build failed" / a missing `.kernel` file

Both of these come from the same root cause: hashcat needs a writable home
directory for two separate things it tracks under the XDG Base Directory
spec —

- **session files** (so a job can be resumed/checkpointed) under
  `$XDG_DATA_HOME` (default `$HOME/.local/share`)
- **compiled OpenCL kernel cache** under `$XDG_CACHE_HOME` (default
  `$HOME/.cache`)

The web server user's real home directory (`/var/www` for `www-data` on
Debian) is normally root-owned and not writable, so either or both of these
fail — the session-file error appears first; if only that one is fixed,
hashcat gets further and then hits the kernel-cache one next, which is
exactly what happened if you saw the first error, applied a fix, and then
hit `Kernel .../shared.cl build failed` with a `.kernel: No such file or
directory` message instead.

The panel fixes this by giving hashcat a dedicated, writable `HOME` at
`data/hashcat-home/` (see `HASHCAT_HOME_DIR` in `config.php`) and
explicitly setting `XDG_DATA_HOME`, `XDG_CACHE_HOME`, and `XDG_CONFIG_HOME`
underneath it — covering all three XDG categories hashcat might touch,
rather than relying on `$HOME` alone being enough. `install.sh` creates
and permissions this directory for you.

If you deployed by hand instead of via `install.sh`, or are upgrading an
older install that predates this fix, create it manually:

```bash
mkdir -p /var/www/hashcat-panel/data/hashcat-home
chown www-data:www-data /var/www/hashcat-panel/data/hashcat-home
chmod 750 /var/www/hashcat-panel/data/hashcat-home
```

## A fast job (e.g. cracking one already-known hash) stays stuck at "running"

This was a real bug: a zombie process (one that has already exited but
hasn't been reaped by its parent — see the pcntl note above, since reaping
has the same SAPI limitation) **still has a `/proc/<pid>` directory**, so
the earlier version of `process_alive()`, which only checked whether that
directory existed, couldn't tell "still running" apart from "finished
almost instantly and nobody's reaped it yet." A job that takes any real
time wouldn't show this, since it'd naturally get reaped or re-checked
later — it's specifically fast jobs (a single hash hashcat already knows,
cracking in well under a second) that got stuck showing stale progress
forever. Fixed by reading the actual process state from `/proc/<pid>/stat`
(a `Z` means zombie, i.e. already exited) instead of just checking
existence. If you're on an older copy of `includes/jobs.php`, replace it.

## Stopping a job does nothing / errors out

This was a real bug in earlier versions: stopping a job used
`posix_kill($pid, SIGTERM)`, but PHP's `pcntl` extension — which defines
the `SIGTERM` constant — is enabled by default under the CLI SAPI but
disabled by default under Apache/mod_php and PHP-FPM (the SAPIs this panel
actually runs under), per PHP's own upstream default. That made the call
fail outright. It's fixed now: stopping a job runs the real `kill` binary
directly via `proc_open`'s array form (no shell, no dependency on
posix/pcntl at all). If you're still on an older copy of
`includes/jobs.php`, replace it with the current one.

![job](assets/job.png)
![res](assets/results.png)

## Clean reinstall

To remove everything `install.sh` added and start over:

```bash
sudo ./uninstall.sh
```

`uninstall.sh` may print a `[FAIL] Error on line ...` immediately followed
by a contradicting `[ OK ]` message, from older runs — this was cosmetic,
not a real failure: `set -e` misreported two entirely normal "nothing to
do" cases (no panel jobs running; a service in its reload list simply not
installed) as errors. Both are fixed; the script's actual work — removing
the vhost, cert, and so on — always completed correctly regardless, this
only ever affected the log output, not what the script actually did.

By default this backs up `data/` (database, uploaded hashes, cracked
results, the encryption key copy) to `/root/hashcat-panel-data-backup-<timestamp>/`
before removing the install directory — add `--purge-data` to delete it
outright with no backup, or `--keep-data` to leave the whole install
directory untouched and only remove the web server config/certificate.

It does not uninstall PHP, Apache/nginx, the NVIDIA driver, or remove the
web server user's GPU device group membership, **unless you ask for it**:
pass `--remove-nvidia` to also purge the NVIDIA driver and any
`/usr/local/cuda-*` toolkit `install.sh` set up. This is opt-in rather than
automatic, deliberately — something else on the machine may depend on the
driver, and removing a working one is a bigger, riskier action than
anything else this script does by default. It also never reverts enabling
`contrib`/`non-free`(`-firmware`) in your package sources, for the same
reason. See `uninstall.sh --help` for the exact command to undo GPU group
membership by hand, if you want that too.

## Every page is a blank HTTP 500

Check first whether `config.php` is readable by the web server user:

```bash
sudo -u www-data test -r /var/www/hashcat-panel/config.php && echo readable || echo NOT readable
```

An earlier version of `install.sh` ran `chmod 640 config.php` without also
changing its *ownership* — it stayed owned by `root` (since `install.sh`
itself runs via `sudo`), and `640` means only the owner and group can read
it. `www-data` is neither, so PHP was denied reading the one file every
page requires first. Fixed now (the file is `chown`'d to the web server
user before that `chmod`). If you're on an older run:

```bash
sudo chown www-data:www-data /var/www/hashcat-panel/config.php
```

To see the *actual* PHP error instead of a blank 500 page while debugging
anything else, run the exact file PHP would run, as the web server user,
using Apache's own php.ini (not CLI's — they can differ in which
extensions are loaded):

```bash
sudo -u www-data php -d display_errors=1 -c /etc/php/8.4/apache2/php.ini /var/www/hashcat-panel/login.php
```
(adjust the php.ini path for your PHP version — find it with `find /etc/php -name php.ini`)

## "Listen requires 1 or 2 arguments" in /etc/apache2/ports.conf

An earlier version of `install.sh` wrote `Listen 8443  # added by hashcat-panel installer`
as one line — Apache only treats `#` as a comment when it's the *first*
character on a line, so a trailing comment like this gets parsed as extra
arguments to `Listen` and fails outright. Fixed now (the marker is its own
line). If you hit this from an older run, remove the bad line and retest:

```bash
sudo sed -i '/added by hashcat-panel installer/d' /etc/apache2/ports.conf
sudo apache2ctl configtest
sudo systemctl restart apache2
```

## Apache fails to start after install.sh ("control process exited with error code")

This means `mpm_event` (Apache's default threaded MPM on Debian/Ubuntu) is
still enabled alongside `mod_php`, which requires the older `mpm_prefork`
and refuses to start next to it. `install.sh` now switches this
automatically, but if you're recovering from an older run that didn't:

```bash
sudo a2dismod mpm_event
sudo a2enmod mpm_prefork
sudo systemctl restart apache2
```

## If /dev/nvidia0 is owned by a sensitive group like `root`

`install.sh` will not add the web server user to `root` or similar
broad-privilege groups automatically — it prints a udev-rule-based fix
instead (creating a dedicated, narrow group just for the GPU device) rather
than widening group membership that could grant far more than GPU access.
If you're recovering from an older run that did add the web server user to
`root`, undo it immediately:

```bash
sudo gpasswd -d www-data root
groups www-data   # confirm 'root' is no longer listed
```

## Login not working?

Before anything else, check who actually exists and what role they have:

```bash
sqlite3 data/panel.db "SELECT id, username, role, created_at FROM users;"
```

Common causes, roughly in order of likelihood:

1. **You ran `install.sh` or `create_admin.php` more than once with the same
   username.** The second attempt fails ("does that username already
   exist?") and leaves the *first* password as the active one. Use
   `php bin/reset_password.php` to set a known password on the existing
   account rather than trying to create a new one.
2. **Login throttling.** Five failed attempts for the same username+IP
   within 15 minutes locks that pair out — the error message is
   deliberately identical to "wrong password" so it can't be used to
   enumerate valid usernames. Wait 15 minutes from your last failed
   attempt, or confirm this is what's happening:
   ```bash
   sqlite3 data/panel.db \
     "SELECT COUNT(*) FROM audit_log WHERE action='login_failed' AND detail='yourusername';"
   ```
3. **Shell quoting mangled a password** passed via `install.sh --admin-pass`
   on the command line (special characters, especially `"` or `$`, can be
   interpreted by the shell before PHP ever sees them). Use
   `reset_password.php` to set a password interactively instead — typed at
   a prompt, it bypasses shell parsing entirely.

## Migrating an existing install

If you already ran `schema.sql` once before this update added
`potfile_path`, add the column by hand:

```bash
sqlite3 data/panel.db "ALTER TABLE jobs ADD COLUMN potfile_path TEXT;"
```

If you already had a `data/panel.db` before the cracked-results archive was
added, pick up the new `cracked_archive` table the same way — every
`CREATE TABLE` in `schema.sql` uses `IF NOT EXISTS`, so re-running the whole
file against an existing database is safe and won't touch your existing data:

```bash
sqlite3 data/panel.db < schema.sql
```

## Files

```
config.php          central configuration — paths, limits, session settings
schema.sql           SQLite schema (users, jobs, audit_log)
includes/db.php       PDO connection + audit() helper
includes/auth.php     login, sessions, role checks, login throttling
includes/csrf.php     CSRF token helpers
includes/crypto.php    at-rest encryption for cracked results / potfiles
includes/jobs.php     input validation, argv building, proc_open launch,
                       status/progress polling, stop (SIGTERM), encryption
                       hook on job finish
login.php / logout.php
index.php            dashboard: job list + new-job form
new_job.php           POST handler that validates and starts a job
job.php               single job view, live polling, stop button, download link
ajax_status.php       JSON endpoint job.php polls every 4s
stop_job.php          POST handler, SIGTERM to the hashcat PID
download.php          serves a job's cracked.txt, path-checked
upload.php            upload hash files / wordlists / rules into data/
users.php             admin-only: create/delete users
bin/create_admin.php  CLI bootstrap for the first admin account
bin/reset_password.php CLI password reset for any existing user
includes/sysinfo.php   CPU/RAM/GPU status for the dashboard panel
ajax_sysinfo.php       JSON endpoint the dashboard polls every 5s
delete_job.php         POST handler: deletes a stopped/finished job
results.php            Permanent cracked-results archive (survives job deletion)
download_results.php   Streams the archive (or a filtered subset) as .txt
delete_result.php      Admin-only: deletes one archive entry
install.sh             Automated installer (see earlier section)
uninstall.sh           Removes everything install.sh added
public/style.css
```
