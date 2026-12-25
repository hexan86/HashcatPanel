<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/csrf.php';

start_secure_session();
$user = require_role(['admin']);

if ($_SERVER['REQUEST_METHOD'] !== 'POST') { header('Location: results.php'); exit; }
csrf_verify();

$id = (int)($_POST['id'] ?? 0);
db()->prepare('DELETE FROM cracked_archive WHERE id = :id')->execute([':id' => $id]);
audit((int)$user['id'], 'archive_entry_deleted', "entry #$id");

$q = (string)($_POST['q'] ?? '');
header('Location: results.php' . ($q !== '' ? '?q=' . urlencode($q) : ''));
exit;
