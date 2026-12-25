<?php
declare(strict_types=1);

// ---------------------------------------------------------------------------
// hashcat-panel configuration
// Adjust these for your environment, then chmod this file 640 (owner+group
// read only) so the hash of your DB path etc. isn't world-readable.
// ---------------------------------------------------------------------------

define('BASE_DIR', __DIR__);
define('DATA_DIR', BASE_DIR . '/data');
define('HASH_DIR', DATA_DIR . '/hashes');
define('WORDLIST_DIR', DATA_DIR . '/wordlists');
define('RULES_DIR', DATA_DIR . '/rules');
define('JOBS_DIR', DATA_DIR . '/jobs');
define('DB_PATH', DATA_DIR . '/panel.db');

// hashcat needs a writable $HOME to create its own session-tracking files
// under $HOME/.local/share/hashcat/sessions/. The web server user's real
// home directory (e.g. /var/www for www-data on Debian) is usually
// root-owned and not writable, so we give hashcat a dedicated one instead.
define('HASHCAT_HOME_DIR', DATA_DIR . '/hashcat-home');

// Where a job's cracked-results file is moved to when the job itself is
// deleted — the file is relocated here rather than ever being deleted,
// even though its contents are also independently archived in the
// cracked_archive database table (see results.php).
define('PRESERVED_CRACKED_DIR', DATA_DIR . '/cracked-files');

// Full path to the hashcat binary. Verify with `which hashcat`.
define('HASHCAT_BIN', '/usr/bin/hashcat');

// Max upload size accepted by upload.php, in bytes (also bounded by php.ini
// upload_max_filesize / post_max_size — raise those too if you need more).
define('MAX_UPLOAD_BYTES', 2 * 1024 * 1024 * 1024); // 2 GB

// Allowed file extensions per upload category.
define('ALLOWED_EXT', [
  'hashes'    => ['txt', 'hash', 'hc22000', 'hccapx', 'pmkid'],
  'wordlists' => ['txt', 'lst', 'dic'],
  'rules'     => ['rule'],
]);

// Attack modes hashcat supports that this panel exposes.
define('ALLOWED_ATTACK_MODES', [0, 1, 3, 6, 7]);

// Session hardening.
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_samesite', 'Strict');
ini_set('session.use_strict_mode', '1');
// Uncomment once you are serving this over HTTPS (you should be):
// ini_set('session.cookie_secure', '1');

define('SESSION_IDLE_TIMEOUT', 60 * 30); // 30 minutes

// Login throttling: max failed attempts within the window below before a
// temporary lockout for that username+IP pair.
define('LOGIN_MAX_ATTEMPTS', 5);
define('LOGIN_WINDOW_SECONDS', 15 * 60);

error_reporting(E_ALL);
ini_set('display_errors', '0'); // never show raw errors to the browser
ini_set('log_errors', '1');
ini_set('error_log', DATA_DIR . '/php-error.log');
