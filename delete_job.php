<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/csrf.php';
require_once __DIR__ . '/includes/jobs.php';

start_secure_session();
$user = require_login();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') { header('Location: index.php'); exit; }
csrf_verify();

$id = (int)($_POST['id'] ?? 0);
$job = get_job($id);
if (!$job) { http_response_code(404); die('Job not found.'); }

if (!can_control_job($user, $job)) {
    http_response_code(403);
    die('You do not have permission to delete this job.');
}

$job = sync_job_status($job); // catch a job that finished since the page last loaded

try {
    delete_job($job);
    audit((int)$user['id'], 'job_deleted', "job #$id");
    header('Location: index.php?msg=' . urlencode("Job #$id deleted."));
} catch (Throwable $e) {
    header('Location: job.php?id=' . $id . '&err=' . urlencode($e->getMessage()));
}
exit;
