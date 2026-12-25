<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/csrf.php';
require_once __DIR__ . '/includes/crypto.php';

start_secure_session();
$user = require_login();

$search = trim((string)($_GET['q'] ?? ''));

$rows = db()->query(
    "SELECT ca.*, (j.id IS NOT NULL) AS job_exists
     FROM cracked_archive ca
     LEFT JOIN jobs j ON j.id = ca.job_id
     ORDER BY ca.id DESC
     LIMIT 2000"
)->fetchAll(PDO::FETCH_ASSOC);

// Lines are encrypted at rest, so filtering by search term has to happen
// after decrypting in memory — the database itself can't search inside
// line_enc. Fine at the scale this tool is built for (see README).
$results = [];
foreach ($rows as $r) {
    try {
        $line = decrypt_string($r['line_enc']);
    } catch (Throwable $e) {
        $line = '(could not decrypt — wrong or rotated HASHCAT_PANEL_KEY?)';
    }
    // Matches the cracked line itself, the job's label, or "#<id>" — the
    // last of these is how job.php links here to show just one job's finds.
    $haystack = $line . ' ' . ($r['job_label'] ?? '') . ' #' . $r['job_id'];
    if ($search !== '' && stripos($haystack, $search) === false) continue;

    $hash = $line; $plain = '';
    $pos = strrpos($line, ':');
    if ($pos !== false) { $hash = substr($line, 0, $pos); $plain = substr($line, $pos + 1); }

    $results[] = [
        'id' => $r['id'], 'job_id' => $r['job_id'], 'job_label' => $r['job_label'],
        'job_exists' => (bool)$r['job_exists'], 'hash_mode' => $r['hash_mode'],
        'cracked_at' => $r['cracked_at'], 'hash' => $hash, 'plain' => $plain,
    ];
}
$truncated = count($rows) >= 2000;
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>cracked results — hashcat panel</title>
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
    <h2>Cracked results — all time</h2>
    <p class="notice">
      This list survives job deletion: every cracked line is copied here, encrypted, the moment a
      job finishes or is stopped — before its own per-job files are ever removed.
      <?php if ($truncated): ?>Showing the most recent 2000 entries; use search to narrow further.<?php endif; ?>
    </p>
    <form method="get" style="margin-bottom:16px;">
      <div class="field">
        <label for="q">Search (hash or plaintext)</label>
        <input id="q" name="q" value="<?= htmlspecialchars($search, ENT_QUOTES) ?>" placeholder="e.g. a known username, or part of a hash">
      </div>
      <button type="submit">Search</button>
      <a class="btn secondary" href="results.php" style="margin-left:6px;">Clear</a>
      <a class="btn secondary" href="download_results.php<?= $search !== '' ? '?q=' . urlencode($search) : '' ?>" style="margin-left:6px;">Download <?= $search !== '' ? 'filtered' : 'all' ?> as .txt</a>
    </form>

    <table>
      <thead><tr><th>Hash</th><th>Plaintext</th><th>Mode</th><th>From job</th><th>Cracked at</th><?php if ($user['role'] === 'admin'): ?><th></th><?php endif; ?></tr></thead>
      <tbody>
      <?php foreach ($results as $r): ?>
        <tr>
          <td style="font-family:monospace;word-break:break-all;max-width:260px;"><?= htmlspecialchars($r['hash'], ENT_QUOTES) ?></td>
          <td style="font-family:monospace;"><?= htmlspecialchars($r['plain'], ENT_QUOTES) ?></td>
          <td><?= (int)$r['hash_mode'] ?></td>
          <td>
            <?php if ($r['job_exists']): ?>
              <a href="job.php?id=<?= (int)$r['job_id'] ?>">#<?= (int)$r['job_id'] ?> <?= htmlspecialchars($r['job_label'] ?: '', ENT_QUOTES) ?></a>
            <?php else: ?>
              <span class="hint">#<?= (int)$r['job_id'] ?> <?= htmlspecialchars($r['job_label'] ?: '', ENT_QUOTES) ?> (job deleted)</span>
            <?php endif; ?>
          </td>
          <td><?= htmlspecialchars($r['cracked_at'], ENT_QUOTES) ?></td>
          <?php if ($user['role'] === 'admin'): ?>
          <td>
            <form method="post" action="delete_result.php" style="display:inline;" onsubmit="return confirm('Remove this entry from the archive? This cannot be undone.');">
              <?= csrf_field() ?>
              <input type="hidden" name="id" value="<?= (int)$r['id'] ?>">
              <input type="hidden" name="q" value="<?= htmlspecialchars($search, ENT_QUOTES) ?>">
              <button type="submit" class="danger" style="padding:4px 10px;font-size:.78rem;">delete</button>
            </form>
          </td>
          <?php endif; ?>
        </tr>
      <?php endforeach; ?>
      <?php if (!$results): ?><tr><td colspan="6" style="color:var(--sub);">No results<?= $search !== '' ? ' matching that search' : ' yet' ?>.</td></tr><?php endif; ?>
      </tbody>
    </table>
  </div>
</main>
</body>
</html>
