<?php
declare(strict_types=1);
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/crypto.php';

/**
 * Resolve a user-supplied filename to a real path that is guaranteed to sit
 * inside one of our own whitelisted data directories. Rejects any attempt at
 * path traversal, absolute paths, or symlink escapes. Returns null if the
 * file doesn't resolve inside the allowed directory.
 */
function resolve_data_file(string $baseDir, string $filename): ?string {
    $filename = basename(trim($filename)); // strip any directory component
    if ($filename === '' || $filename === '.' || $filename === '..') return null;

    $candidate = $baseDir . '/' . $filename;
    $realBase  = realpath($baseDir);
    $realFile  = realpath($candidate);

    if ($realBase === false || $realFile === false) return null;
    if (strncmp($realFile, $realBase . DIRECTORY_SEPARATOR, strlen($realBase) + 1) !== 0) {
        return null; // escaped the base directory (e.g. via a symlink)
    }
    return $realFile;
}

function validate_hash_mode($v): ?int {
    if (!ctype_digit((string)$v)) return null;
    $n = (int)$v;
    return ($n >= 0 && $n <= 99999) ? $n : null;
}

function validate_attack_mode($v): ?int {
    $n = (int)$v;
    return in_array($n, ALLOWED_ATTACK_MODES, true) ? $n : null;
}

/**
 * A hashcat mask (?l?u?d?s?a + literal chars) is passed as a single argv
 * element via proc_open's array form, never through a shell, so it cannot
 * be used for command injection regardless of content. We still cap length
 * and strip control characters defensively.
 */
function sanitize_mask(string $mask): string {
    $mask = preg_replace('/[\x00-\x1F\x7F]/', '', $mask) ?? '';
    return substr($mask, 0, 256);
}

function sanitize_charset(string $cs): string {
    $cs = preg_replace('/[\x00-\x1F\x7F]/', '', $cs) ?? '';
    return substr($cs, 0, 64);
}

/**
 * True if $value, taken as a path (relative to $cwd if it doesn't start
 * with /), names a file that actually exists. Used to stop a mask or
 * custom charset from accidentally (or deliberately) being treated by
 * hashcat as a path to read masks/charset definitions FROM, rather than
 * literal text — hashcat follows that convention for its mask/charset
 * positional arguments when they happen to name a real file.
 */
function names_existing_path(string $value, string $cwd): bool {
    if ($value === '') return false;
    $path = $value[0] === '/' ? $value : $cwd . '/' . $value;
    return file_exists($path);
}

/**
 * An operator pasting hash(es) directly into the form (instead of uploading
 * a file first) gets written to its own file in HASH_DIR under a randomly
 * generated name — never anything derived from user input — so this can't
 * be abused to write to an arbitrary path either.
 */
function save_pasted_hashes(string $pasted): string {
    $pasted = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', '', trim($pasted)) ?? '';
    if ($pasted === '') throw new InvalidArgumentException('Pasted hash content is empty.');
    if (strlen($pasted) > 200000) throw new InvalidArgumentException('Pasted content is too large; upload it as a file instead.');

    $name = 'paste_' . bin2hex(random_bytes(8)) . '.txt';
    $dest = HASH_DIR . '/' . $name;
    if (file_put_contents($dest, $pasted . "\n") === false) {
        throw new RuntimeException('Could not save pasted hash content.');
    }
    chmod($dest, 0640);
    return $name;
}

/**
 * Build the hashcat argv array for a job. Returns [argv, outfile, potfile]
 * or throws InvalidArgumentException with a user-facing message.
 */
function build_argv(array $job): array {
    $mode   = validate_hash_mode($job['hash_mode']);
    $attack = validate_attack_mode($job['attack_mode']);
    if ($mode === null)   throw new InvalidArgumentException('Invalid hash mode.');
    if ($attack === null) throw new InvalidArgumentException('Invalid attack mode.');

    $hashFile = resolve_data_file(HASH_DIR, $job['hash_file']);
    if ($hashFile === null) throw new InvalidArgumentException('Hash file not found in the hashes directory.');

    $jobDir = JOBS_DIR . '/' . $job['id'];
    if (!is_dir($jobDir) && !mkdir($jobDir, 0750, true) && !is_dir($jobDir)) {
        throw new RuntimeException('Could not create job directory.');
    }

    $outfile  = $jobDir . '/cracked.txt';
    $potfile  = $jobDir . '/hashcat.potfile';
    $session  = 'panel_job_' . $job['id'];

    $argv = [
        HASHCAT_BIN,
        '-m', (string)$mode,
        '-a', (string)$attack,
        '-O',
        '--quiet',
        '--status', '--status-timer=10',
        '--potfile-path', $potfile,
        '--outfile', $outfile,
        '--session', $session,
    ];

    // Everything positional (hash file, wordlist(s), mask) is collected
    // here and appended after a literal '--' at the very end, instead of
    // being mixed inline into $argv as each case builds it. proc_open's
    // array form already rules out shell injection, but hashcat parses its
    // own argv independently of that: without '--' marking the end of
    // options, a mask of "--outfile=/some/path" would be accepted by
    // hashcat as a real --outfile option (CWE-88, argument injection),
    // silently redirecting where results get written — not a shell
    // problem at all, so the earlier shell-safety testing never caught it.
    $positional = [$hashFile];

    if (!empty($job['rules'])) {
        $rulesFile = resolve_data_file(RULES_DIR, $job['rules']);
        if ($rulesFile === null) throw new InvalidArgumentException('Rules file not found in the rules directory.');
        $argv[] = '-r';
        $argv[] = $rulesFile;
    }

    // Custom charsets (-1..-4) and --increment only apply to mask-driven
    // attacks (3 = pure brute-force, 6/7 = hybrid). A mask can then reference
    // a custom set as ?1 ?2 ?3 ?4 alongside the built-in ?l ?u ?d ?s ?a ?b.
    if (in_array($attack, [3, 6, 7], true)) {
        foreach ([1, 2, 3, 4] as $n) {
            $cs = sanitize_charset((string)($job["charset$n"] ?? ''));
            if ($cs !== '') {
                if (names_existing_path($cs, $jobDir)) {
                    throw new InvalidArgumentException("Custom charset $n must be a literal charset, not a file path.");
                }
                $argv[] = "-$n";
                $argv[] = $cs;
            }
        }
        if (!empty($job['increment'])) {
            $argv[] = '--increment';
            if (ctype_digit((string)($job['increment_min'] ?? ''))) {
                $argv[] = '--increment-min=' . (int)$job['increment_min'];
            }
            if (ctype_digit((string)($job['increment_max'] ?? ''))) {
                $argv[] = '--increment-max=' . (int)$job['increment_max'];
            }
        }
    }

    switch ($attack) {
        case 0: // straight
            $wl = resolve_data_file(WORDLIST_DIR, $job['wordlist'] ?? '');
            if ($wl === null) throw new InvalidArgumentException('Wordlist not found.');
            $positional[] = $wl;
            break;
        case 1: // combination
            $wl1 = resolve_data_file(WORDLIST_DIR, $job['wordlist'] ?? '');
            $wl2 = resolve_data_file(WORDLIST_DIR, $job['wordlist2'] ?? '');
            if ($wl1 === null || $wl2 === null) throw new InvalidArgumentException('Both wordlists are required for a combination attack.');
            $positional[] = $wl1;
            $positional[] = $wl2;
            break;
        case 3: // mask
            $mask = sanitize_mask($job['mask'] ?? '');
            if ($mask === '') throw new InvalidArgumentException('Mask is required for a brute-force attack.');
            $positional[] = $mask;
            break;
        case 6: // wordlist + mask
            $wl = resolve_data_file(WORDLIST_DIR, $job['wordlist'] ?? '');
            $mask = sanitize_mask($job['mask'] ?? '');
            if ($wl === null || $mask === '') throw new InvalidArgumentException('Wordlist and mask are both required.');
            $positional[] = $wl;
            $positional[] = $mask;
            break;
        case 7: // mask + wordlist
            $wl = resolve_data_file(WORDLIST_DIR, $job['wordlist'] ?? '');
            $mask = sanitize_mask($job['mask'] ?? '');
            if ($wl === null || $mask === '') throw new InvalidArgumentException('Wordlist and mask are both required.');
            $positional[] = $mask;
            $positional[] = $wl;
            break;
    }

    if (isset($mask) && names_existing_path($mask, $jobDir)) {
        throw new InvalidArgumentException('Mask must be a literal mask, not a file path.');
    }

    // '--' ends option parsing for hashcat itself: everything after it is
    // taken as literal positional data regardless of what it looks like,
    // closing the argument-injection gap described above.
    $argv = array_merge($argv, ['--'], $positional);
    return [$argv, $outfile, $potfile, $jobDir . '/output.log'];
}

/**
 * Launch a job in the background via proc_open (array form: no shell is
 * invoked, so nothing in user-supplied fields can break out as a shell
 * command). Returns the new job's row id.
 */
function start_job(int $userId, array $input): int {
    // "Paste hash(es)" mode: write the pasted content to its own randomly
    // named file in HASH_DIR, then proceed exactly as if that file had been
    // picked from the normal dropdown.
    if (($input['hash_source'] ?? 'file') === 'paste' && trim((string)($input['hash_paste'] ?? '')) !== '') {
        $input['hash_file'] = save_pasted_hashes((string)$input['hash_paste']);
    }

    $stmt = db()->prepare(
        'INSERT INTO jobs (user_id, label, hash_mode, attack_mode, hash_file, wordlist, wordlist2, mask, rules, status)
         VALUES (:u, :label, :mode, :attack, :hf, :wl, :wl2, :mask, :rules, :status)'
    );
    $stmt->execute([
        ':u'      => $userId,
        ':label'  => substr(trim($input['label'] ?? ''), 0, 120),
        ':mode'   => $input['hash_mode'] ?? '',
        ':attack' => $input['attack_mode'] ?? '',
        ':hf'     => $input['hash_file'] ?? '',
        ':wl'     => $input['wordlist'] ?? null,
        ':wl2'    => $input['wordlist2'] ?? null,
        ':mask'   => $input['mask'] ?? null,
        ':rules'  => $input['rules'] ?? null,
        ':status' => 'queued',
    ]);
    $jobId = (int)db()->lastInsertId();

    $job = $input;
    $job['id'] = $jobId;

    try {
        [$argv, $outfile, $potfile, $logFile] = build_argv($job);
    } catch (Throwable $e) {
        db()->prepare('UPDATE jobs SET status = :s WHERE id = :id')
            ->execute([':s' => 'error', ':id' => $jobId]);
        audit($userId, 'job_build_failed', $e->getMessage());
        throw $e;
    }

    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['file', $logFile, 'w'],
        2 => ['file', $logFile, 'a'],
    ];

    // Give hashcat a HOME it can actually write to (see HASHCAT_HOME_DIR in
    // config.php) — without this, hashcat fails instantly trying to create
    // $HOME/.local/share/hashcat/sessions/ under the web server's real,
    // usually read-only home directory. We copy the inherited environment
    // rather than replacing it outright, so PATH/LD_LIBRARY_PATH (needed to
    // find the GPU driver libraries) are preserved.
    if (!is_dir(HASHCAT_HOME_DIR)) {
        mkdir(HASHCAT_HOME_DIR, 0750, true);
    }
    $env = getenv();
    if (!is_array($env)) $env = [];
    $env['HOME'] = HASHCAT_HOME_DIR;
    // hashcat splits its profile directory by XDG category: session files
    // under XDG_DATA_HOME, but its compiled OpenCL kernel cache under
    // XDG_CACHE_HOME specifically — setting HOME alone isn't enough to
    // relocate both, so all three are pointed at our writable directory.
    $env['XDG_DATA_HOME'] = HASHCAT_HOME_DIR . '/.local/share';
    $env['XDG_CACHE_HOME'] = HASHCAT_HOME_DIR . '/.cache';
    $env['XDG_CONFIG_HOME'] = HASHCAT_HOME_DIR . '/.config';

    $process = proc_open($argv, $descriptors, $pipes, JOBS_DIR . '/' . $jobId, $env);
    if (!is_resource($process)) {
        db()->prepare('UPDATE jobs SET status = :s WHERE id = :id')
            ->execute([':s' => 'error', ':id' => $jobId]);
        throw new RuntimeException('Failed to start hashcat process.');
    }
    fclose($pipes[0]);
    $status = proc_get_status($process);
    $pid = $status['pid'];

    db()->prepare(
        'UPDATE jobs SET pid = :pid, status = :s, session_name = :sess,
                         outfile = :out, potfile_path = :pot, log_file = :log,
                         started_at = CURRENT_TIMESTAMP
         WHERE id = :id'
    )->execute([
        ':pid'  => $pid,
        ':s'    => 'running',
        ':sess' => 'panel_job_' . $jobId,
        ':out'  => $outfile,
        ':pot'  => $potfile,
        ':log'  => $logFile,
        ':id'   => $jobId,
    ]);

    // Detach: we don't keep the proc_open handle open past this request.
    // hashcat continues running independently; we track it by PID.
    audit($userId, 'job_started', "job #$jobId");
    return $jobId;
}

/**
 * Check whether a job's process is still running, reaping it if it has
 * exited. hashcat is launched via proc_open() and its resource handle is
 * deliberately not kept around (that's how the job survives past the end
 * of the HTTP request that started it) — but that means nothing else ever
 * calls waitpid() for it either, so a finished job sits as a <defunct>
 * (zombie) entry under the long-lived PHP-FPM/Apache worker until this
 * function reaps it. pcntl_waitpid with WNOHANG never blocks: it returns
 * immediately whether or not the process has exited.
 */
function process_alive(int $pid): bool {
    if ($pid <= 0) return false;
    // pcntl is present under PHP's CLI SAPI but, by upstream default, disabled
    // under Apache/mod_php and PHP-FPM (the SAPIs this panel actually runs
    // under) — so only use it opportunistically, and fall back to /proc,
    // which every Linux system this panel targets has.
    if (function_exists('pcntl_waitpid') && defined('WNOHANG')) {
        $res = @pcntl_waitpid($pid, $status, WNOHANG);
        if ($res > 0 || $res === -1) return false;
    }
    // A zombie process (already exited, just not yet reaped by its parent)
    // STILL has a /proc/<pid> entry — is_dir() alone can't tell it apart
    // from one that's genuinely still running, which is exactly how a job
    // that finishes in well under a second (a single already-cracked hash,
    // say) could get stuck showing "running" forever once pcntl isn't
    // available to reap it. Read the actual process state instead: a 'Z'
    // means it has already exited.
    $statPath = "/proc/$pid/stat";
    if (!is_file($statPath)) return false;
    $stat = @file_get_contents($statPath);
    if ($stat === false) return false;
    // Format is "pid (comm) state ...". comm can itself contain spaces or
    // parentheses, so find the LAST ')' rather than assuming a fixed offset.
    $lastParen = strrpos($stat, ')');
    if ($lastParen === false) return true; // unexpected format; assume alive rather than wrongly declare it dead
    $state = trim(substr($stat, $lastParen + 1))[0] ?? '';
    return $state !== 'Z';
}

/**
 * Send a signal to a process by executing the real `kill` binary via
 * proc_open's array form — never a shell, and no dependency on the posix/
 * pcntl extensions (which, per process_alive() above, may not be loaded
 * under this SAPI at all). Returns true if `kill` itself exited 0.
 */
function send_signal(int $pid, string $signal = 'TERM'): bool {
    if ($pid <= 0) return false;
    $descriptors = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $proc = @proc_open(['kill', '-' . $signal, (string)$pid], $descriptors, $pipes);
    if (!is_resource($proc)) return false;
    fclose($pipes[0]); fclose($pipes[1]); fclose($pipes[2]);
    return proc_close($proc) === 0;
}

function get_job(int $id): ?array {
    $stmt = db()->prepare('SELECT * FROM jobs WHERE id = :id');
    $stmt->execute([':id' => $id]);
    $job = $stmt->fetch(PDO::FETCH_ASSOC);
    return $job ?: null;
}

/**
 * Once a job is no longer running, encrypt its cracked-results and potfile
 * at rest (see includes/crypto.php) and delete the plaintext copies. Safe to
 * call more than once — encrypt_file_in_place only acts on a plaintext file
 * if one still exists.
 */
function finalize_job_files(array $job, int $actingUserId): void {
    // Archive cracked results BEFORE encrypting the outfile in place, while
    // it's still plain to read — this is what lets a deleted job's finds
    // stay visible on results.php afterward.
    try {
        persist_cracked_results($job);
    } catch (Throwable $e) {
        audit($actingUserId, 'archive_failed', "job #{$job['id']}: " . $e->getMessage());
    }
    try {
        if (!empty($job['outfile']) && is_file($job['outfile'])) {
            encrypt_file_in_place($job['outfile']);
        }
        if (!empty($job['potfile_path']) && is_file($job['potfile_path'])) {
            encrypt_file_in_place($job['potfile_path']);
        }
    } catch (Throwable $e) {
        // Don't block the status page over this — but make sure it's loud
        // in the audit log, since "results never got encrypted" matters.
        audit($actingUserId, 'encrypt_failed', "job #{$job['id']}: " . $e->getMessage());
    }
}

/**
 * Copy a job's cracked lines into cracked_archive, encrypted, so they
 * survive the job itself being deleted later. Safe to call more than once
 * on the same job — see the dedup guard comment inline.
 */
function persist_cracked_results(array $job): void {
    if (empty($job['outfile']) || !is_file($job['outfile'])) return;
    $content = (string)file_get_contents($job['outfile']);
    $lines = array_filter(explode("\n", $content), fn($l) => $l !== '');
    if (!$lines) return;

    // finalize_job_files() only runs once per job (on the running->finished
    // or running->stopped transition), so under normal operation this never
    // double-archives a job's lines. If it's ever called a second time for
    // the same job (e.g. a retried request), skip re-archiving entirely
    // rather than risk duplicate entries.
    $already = db()->prepare('SELECT COUNT(*) FROM cracked_archive WHERE job_id = :id');
    $already->execute([':id' => $job['id']]);
    if ((int)$already->fetchColumn() > 0) return;

    $stmt = db()->prepare(
        'INSERT INTO cracked_archive (job_id, job_label, hash_mode, line_enc) VALUES (:jid, :label, :mode, :line)'
    );
    foreach ($lines as $line) {
        $stmt->execute([
            ':jid'   => $job['id'],
            ':label' => $job['label'] ?? null,
            ':mode'  => $job['hash_mode'],
            ':line'  => encrypt_string($line),
        ]);
    }
}

/** Refresh a job's stored status if the underlying process has exited. */
function sync_job_status(array $job): array {
    if ($job['status'] === 'running' && !process_alive((int)$job['pid'])) {
        db()->prepare('UPDATE jobs SET status = :s, finished_at = CURRENT_TIMESTAMP WHERE id = :id')
            ->execute([':s' => 'finished', ':id' => $job['id']]);
        $job['status'] = 'finished';
        finalize_job_files($job, (int)$job['user_id']);
    }
    return $job;
}

/** Tail the last N lines of a job's log file. */
function tail_log(string $path, int $lines = 60): string {
    if (!is_file($path)) return '';
    $fileLines = @file($path, FILE_IGNORE_NEW_LINES);
    if ($fileLines === false) return '';
    return implode("\n", array_slice($fileLines, -$lines));
}

/**
 * Pull the two progress percentages hashcat prints in its periodic status
 * block: overall keyspace progress for the current job, and position within
 * the guess queue (relevant for multi-wordlist / multi-rule-file runs).
 * Returns [job_pct, queue_pct], each 0.0 if not found yet (e.g. job just
 * started and no status tick has printed).
 */
function parse_progress(string $log): array {
    $jobPct = 0.0;
    $queuePct = 0.0;
    if (preg_match_all('/Progress\.+:\s*[\d,]+\/[\d,]+\s*\(([\d.]+)%\)/', $log, $m) && $m[1]) {
        $jobPct = (float) end($m[1]);
    }
    if (preg_match_all('/Guess\.Queue\.+:\s*\d+\/\d+\s*\(([\d.]+)%\)/', $log, $m2) && $m2[1]) {
        $queuePct = (float) end($m2[1]);
    }
    return [$jobPct, $queuePct];
}

function cracked_count(string $outfile): int {
    $content = read_maybe_encrypted($outfile);
    if ($content === '') return 0;
    return count(array_filter(explode("\n", $content), fn($l) => $l !== ''));
}

/** Return up to $limit cracked result lines (e.g. "hash:plaintext"), newest last. */
function cracked_lines(string $outfile, int $limit = 1000): array {
    $content = read_maybe_encrypted($outfile);
    if ($content === '') return [];
    $lines = array_values(array_filter(explode("\n", $content), fn($l) => $l !== ''));
    return array_slice($lines, -$limit);
}

function stop_job(array $job, int $actingUserId): void {
    $pid = (int)$job['pid'];
    if ($pid > 0 && process_alive($pid)) {
        send_signal($pid, 'TERM'); // hashcat checkpoints and exits cleanly on SIGTERM
        usleep(500000); // give it a brief moment to flush outfile/potfile before we encrypt
    }
    db()->prepare('UPDATE jobs SET status = :s, finished_at = CURRENT_TIMESTAMP WHERE id = :id')
        ->execute([':s' => 'stopped', ':id' => $job['id']]);
    $job['status'] = 'stopped';
    finalize_job_files($job, $actingUserId);
    audit($actingUserId, 'job_stopped', "job #{$job['id']}");
}

/**
 * Permanently delete a job: its database row and its entire data/jobs/<id>/
 * directory (log, outfile, potfile — encrypted or not). Refuses while the
 * job is still running; stop it first.
 */
function delete_job(array $job): void {
    if ($job['status'] === 'running') {
        throw new RuntimeException('Stop the job before deleting it.');
    }

    // The cracked-results file itself is never deleted from the interface —
    // relocate it out of the job's directory (plaintext or .enc, whichever
    // exists) before removing everything else, rather than letting rrmdir()
    // destroy it along with the log and potfile. Its contents are also
    // archived independently in cracked_archive, but the original file is
    // kept too, intact, as a second, literal copy.
    if (!empty($job['outfile'])) {
        foreach ([$job['outfile'], $job['outfile'] . '.enc'] as $f) {
            if (is_file($f)) {
                if (!is_dir(PRESERVED_CRACKED_DIR)) mkdir(PRESERVED_CRACKED_DIR, 0750, true);
                $dest = PRESERVED_CRACKED_DIR . '/job' . (int)$job['id'] . '_' . basename($f);
                @rename($f, $dest);
            }
        }
    }

    $jobDir = JOBS_DIR . '/' . (int)$job['id'];
    $real = realpath($jobDir);
    $jobsBase = realpath(JOBS_DIR);
    if ($real !== false && $jobsBase !== false &&
        strncmp($real, $jobsBase . DIRECTORY_SEPARATOR, strlen($jobsBase) + 1) === 0) {
        rrmdir($real);
    }
    db()->prepare('DELETE FROM jobs WHERE id = :id')->execute([':id' => $job['id']]);
}

function rrmdir(string $dir): void {
    if (!is_dir($dir)) return;
    foreach (scandir($dir) ?: [] as $item) {
        if ($item === '.' || $item === '..') continue;
        $path = $dir . '/' . $item;
        is_dir($path) ? rrmdir($path) : @unlink($path);
    }
    @rmdir($dir);
}

function can_control_job(array $user, array $job): bool {
    if ($user['role'] === 'admin') return true;
    if ($user['role'] === 'operator' && (int)$job['user_id'] === (int)$user['id']) return true;
    return false;
}
