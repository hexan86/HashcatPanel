<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/jobs.php';

start_secure_session();
require_login(); // any logged-in role may poll status (read-only)

header('Content-Type: application/json');

$id = (int)($_GET['id'] ?? 0);
$job = get_job($id);
if (!$job) { http_response_code(404); echo json_encode(['error' => 'not found']); exit; }

$job = sync_job_status($job);

// Progress lines print roughly every --status-timer=10 seconds, so a wider
// window than the displayed 80-line tail avoids missing the latest one on
// long, chatty runs.
[$jobPct, $queuePct] = parse_progress(tail_log($job['log_file'] ?? '', 400));

$lines = cracked_lines($job['outfile'] ?? '', 500);

echo json_encode([
    'status'      => $job['status'],
    'tail'        => tail_log($job['log_file'] ?? '', 80),
    'cracked'     => count($lines),
    'cracked_txt' => implode("\n", $lines),
    'job_pct'     => $jobPct,
    'queue_pct'   => $queuePct,
]);
