<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/crypto.php';

start_secure_session();
$user = require_login();

$search = trim((string)($_GET['q'] ?? ''));

$rows = db()->query('SELECT job_id, job_label, line_enc FROM cracked_archive ORDER BY id DESC')->fetchAll(PDO::FETCH_ASSOC);

$lines = [];
foreach ($rows as $r) {
    try {
        $line = decrypt_string($r['line_enc']);
    } catch (Throwable $e) {
        continue;
    }
    $haystack = $line . ' ' . ($r['job_label'] ?? '') . ' #' . $r['job_id'];
    if ($search !== '' && stripos($haystack, $search) === false) continue;
    $lines[] = $line;
}

audit((int)$user['id'], 'download_results_archive', $search !== '' ? "filtered: $search" : 'all');

$content = implode("\n", $lines) . "\n";
header('Content-Type: text/plain');
header('Content-Disposition: attachment; filename="cracked_archive.txt"');
header('Content-Length: ' . strlen($content));
echo $content;
