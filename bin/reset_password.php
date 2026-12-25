#!/usr/bin/env php
<?php
declare(strict_types=1);

// CLI-only, same reasoning as create_admin.php: resetting a password over
// the web would require either an unauthenticated endpoint or already being
// logged in — neither helps if you're locked out right now. Shell access to
// the server is the actual authentication factor here.
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    die("This script can only be run from the command line.\n");
}

require_once __DIR__ . '/../config.php';
require_once __DIR__ . '/../includes/db.php';

$interactive = posix_isatty(STDIN);

echo "hashcat-panel — reset a user's password\n";
echo "Username: ";
$username = trim((string)fgets(STDIN));

$stmt = db()->prepare('SELECT id, role FROM users WHERE username = :u');
$stmt->execute([':u' => $username]);
$user = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$user) {
    fwrite(STDERR, "No user named '$username' found. Existing users:\n");
    foreach (db()->query('SELECT username, role FROM users ORDER BY id') as $row) {
        fwrite(STDERR, "  - {$row['username']} ({$row['role']})\n");
    }
    exit(1);
}

echo "New password (min 10 chars" . ($interactive ? ', will not be echoed' : '') . "): ";
if ($interactive) system('stty -echo 2>/dev/null');
$password = trim((string)fgets(STDIN));
if ($interactive) system('stty echo 2>/dev/null');
echo "\n";

if (strlen($password) < 10) {
    fwrite(STDERR, "Password too short (minimum 10 characters). Nothing changed.\n");
    exit(1);
}

db()->prepare('UPDATE users SET password_hash = :p WHERE id = :id')
   ->execute([':p' => password_hash($password, PASSWORD_BCRYPT), ':id' => $user['id']]);

audit((int)$user['id'], 'password_reset_cli', $username);

echo "Password updated for '$username' ({$user['role']}).\n";
echo "If login was also refusing you due to the attempt-throttle lock, wait up to 15 minutes\n";
echo "from your last failed attempt, or see the README for how to inspect/clear the audit log.\n";
