#!/usr/bin/env php
<?php
declare(strict_types=1);

// Deliberately CLI-only: creating the first admin over the web would mean
// either an unauthenticated registration endpoint or a hardcoded default
// password, both worse than requiring shell access you already control.
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    die("This script can only be run from the command line.\n");
}

require_once __DIR__ . '/../config.php';
require_once __DIR__ . '/../includes/db.php';

$interactive = posix_isatty(STDIN);

echo "hashcat-panel — create an admin user\n";
echo "Username: ";
$username = trim((string)fgets(STDIN));

echo "Password (min 10 chars" . ($interactive ? ', will not be echoed' : '') . "): ";
if ($interactive) system('stty -echo 2>/dev/null');
$password = trim((string)fgets(STDIN));
if ($interactive) system('stty echo 2>/dev/null');
echo "\n";

if (!preg_match('/^[A-Za-z0-9_.-]{3,32}$/', $username)) {
    fwrite(STDERR, "Invalid username.\n");
    exit(1);
}
if (strlen($password) < 10) {
    fwrite(STDERR, "Password too short (minimum 10 characters).\n");
    exit(1);
}

try {
    db()->prepare('INSERT INTO users (username, password_hash, role) VALUES (:u, :p, :r)')
       ->execute([
           ':u' => $username,
           ':p' => password_hash($password, PASSWORD_BCRYPT),
           ':r' => 'admin',
       ]);
    echo "Admin user '$username' created.\n";
} catch (PDOException $e) {
    fwrite(STDERR, "Could not create user — does that username already exist?\n");
    exit(1);
}
