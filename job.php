<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/csrf.php';
require_once __DIR__ . '/includes/jobs.php';

start_secure_session();
$user = require_login();

$id = (int)($_GET['id'] ?? 0);
$job = get_job($id);
if (!$job) { http_response_code(404); die('Job not found.'); }
$job = sync_job_status($job);

$canControl = can_control_job($user, $job);
$log = tail_log($job['log_file'] ?? '', 80);
[$jobPct, $queuePct] = parse_progress(tail_log($job['log_file'] ?? '', 400));
$cracked = cracked_count($job['outfile'] ?? '');
$crackedLines = cracked_lines($job['outfile'] ?? '', 500);
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>job #<?= (int)$job['id'] ?> — hashcat panel</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="public/style.css">
</head>
<body>
<header>
  <div class="brand"><a href="index.php" style="color:inherit;text-decoration:none;">hashcat panel</a></div>
  <nav><a href="index.php">&larr; back to jobs</a></nav>
</header>
<main>
  <div class="panel">
    <h2>Job #<?= (int)$job['id'] ?> — <?= htmlspecialchars($job['label'] ?: 'untitled', ENT_QUOTES) ?></h2>
    <p>
      Status: <span class="badge <?= htmlspecialchars($job['status'], ENT_QUOTES) ?>" id="statusBadge"><?= htmlspecialchars($job['status'], ENT_QUOTES) ?></span>
      &nbsp;·&nbsp; -m <?= (int)$job['hash_mode'] ?> &nbsp;·&nbsp; -a <?= (int)$job['attack_mode'] ?>
      &nbsp;·&nbsp; started <?= htmlspecialchars($job['started_at'] ?? '—', ENT_QUOTES) ?>
    </p>
    <p>Cracked so far: <strong id="crackedCount"><?= $cracked ?></strong></p>

    <div class="field">
      <label>Job progress</label>
      <progress id="progressJob" value="<?= $jobPct ?>" max="100" style="width:100%;"></progress>
      <p class="hint" id="progressJobText"><?= number_format($jobPct, 2) ?>%</p>
    </div>
    <div class="field">
      <label>Guess queue</label>
      <progress id="progressQueue" value="<?= $queuePct ?>" max="100" style="width:100%;"></progress>
      <p class="hint" id="progressQueueText"><?= number_format($queuePct, 2) ?>%</p>
    </div>

    <?php if (!empty($_GET['err'])): ?><div class="error"><?= htmlspecialchars($_GET['err'], ENT_QUOTES) ?></div><?php endif; ?>

    <?php if ($canControl && $job['status'] === 'running'): ?>
      <form method="post" action="stop_job.php" onsubmit="return confirm('Stop this job?');">
        <?= csrf_field() ?>
        <input type="hidden" name="id" value="<?= (int)$job['id'] ?>">
        <button type="submit" class="danger">Stop job</button>
      </form>
    <?php elseif ($canControl): ?>
      <form method="post" action="delete_job.php" onsubmit="return confirm('Delete this job and all its files? This cannot be undone.');">
        <?= csrf_field() ?>
        <input type="hidden" name="id" value="<?= (int)$job['id'] ?>">
        <button type="submit" class="danger">Delete job</button>
      </form>
    <?php endif; ?>

    <?php if ($cracked > 0): ?>
      <p style="margin-top:14px;">
        <?= $cracked ?> cracked so far —
        <a href="results.php?q=<?= urlencode('#' . $job['id']) ?>">view and download in Cracked results &rarr;</a>
      </p>
    <?php endif; ?>
  </div>

  <div class="panel">
    <h2>Output (last 80 lines)</h2>
    <pre class="log" id="logBox"><?= htmlspecialchars($log, ENT_QUOTES) ?></pre>
  </div>

  <div class="panel">
    <h2>Cracked passwords (clear text)</h2>
    <p class="notice">
      These are shown in the clear because anyone who can view this job can already download the same
      file via "download cracked.txt" above — hiding it here wouldn't add protection, just friction.
      At rest, this file is encrypted once the job finishes (see includes/crypto.php); it's only ever
      decrypted in memory to render this page.
    </p>
    <?php if ($crackedLines): ?>
      <pre class="log" id="crackedBox"><?= htmlspecialchars(implode("\n", $crackedLines), ENT_QUOTES) ?></pre>
    <?php else: ?>
      <p id="crackedBox" style="color:var(--sub);">Nothing cracked yet.</p>
    <?php endif; ?>
  </div>
</main>

<script>
async function poll() {
  try {
    const res = await fetch('ajax_status.php?id=<?= (int)$job['id'] ?>', {credentials: 'same-origin'});
    if (!res.ok) return;
    const data = await res.json();
    document.getElementById('logBox').textContent = data.tail;
    document.getElementById('logBox').scrollTop = document.getElementById('logBox').scrollHeight;
    document.getElementById('crackedCount').textContent = data.cracked;

    const crackedBox = document.getElementById('crackedBox');
    if (data.cracked_txt) { crackedBox.textContent = data.cracked_txt; }

    const pj = document.getElementById('progressJob');
    const pq = document.getElementById('progressQueue');
    pj.value = data.job_pct; pq.value = data.queue_pct;
    document.getElementById('progressJobText').textContent = data.job_pct.toFixed(2) + '%';
    document.getElementById('progressQueueText').textContent = data.queue_pct.toFixed(2) + '%';

    const badge = document.getElementById('statusBadge');
    badge.textContent = data.status;
    badge.className = 'badge ' + data.status;
    if (data.status === 'running') setTimeout(poll, 4000);
  } catch (e) { /* ignore transient errors, next poll will retry */ }
}
if (document.getElementById('statusBadge').textContent.trim() === 'running') {
  setTimeout(poll, 4000);
}
</script>
</body>
</html>
