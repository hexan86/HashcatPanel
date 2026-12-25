<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/csrf.php';
require_once __DIR__ . '/includes/jobs.php';

start_secure_session();
$user = require_role(['admin', 'operator']);

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: index.php');
    exit;
}
csrf_verify();

try {
    $jobId = start_job((int)$user['id'], [
        'label'          => $_POST['label'] ?? '',
        'hash_mode'      => $_POST['hash_mode'] ?? '',
        'attack_mode'    => $_POST['attack_mode'] ?? '',
        'hash_source'    => $_POST['hash_source'] ?? 'file',
        'hash_file'      => $_POST['hash_file'] ?? '',
        'hash_paste'     => $_POST['hash_paste'] ?? '',
        'wordlist'       => $_POST['wordlist'] ?? '',
        'wordlist2'      => $_POST['wordlist2'] ?? '',
        'mask'           => $_POST['mask'] ?? '',
        'rules'          => $_POST['rules'] ?? '',
        'charset1'       => $_POST['charset1'] ?? '',
        'charset2'       => $_POST['charset2'] ?? '',
        'charset3'       => $_POST['charset3'] ?? '',
        'charset4'       => $_POST['charset4'] ?? '',
        'increment'      => $_POST['increment'] ?? '',
        'increment_min'  => $_POST['increment_min'] ?? '',
        'increment_max'  => $_POST['increment_max'] ?? '',
    ]);
    header('Location: job.php?id=' . $jobId);
    exit;
} catch (Throwable $e) {
    header('Location: index.php?err=' . urlencode($e->getMessage()));
    exit;
}
