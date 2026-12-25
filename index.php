<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/csrf.php';
require_once __DIR__ . '/includes/jobs.php';
require_once __DIR__ . '/includes/sysinfo.php';

start_secure_session();
$user = require_login();

$sysStatus = get_system_status();

// Shared color-tier rule for every gauge in the system status panel:
// 0-15% light blue, 15-65% green, 65-<redCutoff>% yellow, >=redCutoff red.
// Temperature (in °C) is passed straight in as "value" against an assumed
// 0-100 scale with redCutoff=75, so "80°+ is red" for other metrics becomes
// "75°+ is red" specifically for temperature, per the stated exception —
// everything else uses the plain 80% cutoff.
function level_class(float $pct, float $redCutoff = 80): string {
    if ($pct < 15) return 'lvl-blue';
    if ($pct < 65) return 'lvl-green';
    if ($pct < $redCutoff) return 'lvl-yellow';
    return 'lvl-red';
}

// SVG stroke-dashoffset for a circular gauge: 0 = full ring, $circ = empty.
// $circ (the circle's circumference) must match the radius used in the
// matching <circle> element — both PHP (first render) and the JS poller
// compute this the same way, from the same radius, to stay in sync.
function gauge_offset(float $pct, float $circ): float {
    $pct = max(0, min(100, $pct));
    return $circ * (1 - $pct / 100);
}

// Pull job list: operators/viewers see everyone's jobs (read-only for
// viewers; operators can only control their own — enforced in job.php /
// stop_job.php, not here, since listing isn't a sensitive action).
$stmt = db()->query(
    "SELECT j.*, u.username FROM jobs j JOIN users u ON u.id = j.user_id
     ORDER BY j.id DESC LIMIT 50"
);
$jobs = $stmt->fetchAll(PDO::FETCH_ASSOC);

$hashFiles = array_diff(scandir(HASH_DIR) ?: [], ['.', '..']);
$wordlists = array_diff(scandir(WORDLIST_DIR) ?: [], ['.', '..']);
$rulesFiles = array_diff(scandir(RULES_DIR) ?: [], ['.', '..']);

$canCreate = in_array($user['role'], ['admin', 'operator'], true);

// A curated set of common modes, grouped for the dropdown. Hashcat has 300+
// modes in total; "Custom / other" below covers anything not listed here.
$HASH_MODE_GROUPS = [
  'Generic' => [[0,'MD5'],[100,'SHA1'],[1300,'SHA2-224'],[1400,'SHA2-256'],[1700,'SHA2-512'],
                [17400,'SHA3-256'],[10,'md5($pass.$salt)'],[20,'md5($salt.$pass)']],
  'Unix' => [[500,'md5crypt'],[1800,'sha512crypt'],[7400,'sha256crypt'],[3200,'bcrypt']],
  'Windows / AD' => [[1000,'NTLM'],[3000,'LM'],[5500,'NetNTLMv1'],[5600,'NetNTLMv2']],
  'Kerberos' => [[13100,'Kerberos 5 TGS-REP etype 23'],[18200,'Kerberos 5 AS-REP etype 23'],
                 [19600,'Kerberos 5 TGS-REP etype 17/18']],
  'Wi-Fi' => [[22000,'WPA-PBKDF2-PMKID+EAPOL'],[2500,'WPA-EAPOL-PBKDF2 (legacy)']],
  'Archives' => [[11600,'7-Zip'],[13600,'WinZip'],[12500,'RAR3-hp'],[13000,'RAR5']],
  'Documents' => [[9600,'Office 2013'],[9400,'Office 2007'],[10500,'PDF 1.4-1.6']],
  'Web app' => [[400,'phpBB3 / WordPress (phpass)'],[2611,'vBulletin < v3.8.5']],
  'Database' => [[112,'Oracle 11g/12c'],[1731,'MSSQL(2012+)']],
  'Full-disk encryption' => [[6211,'TrueCrypt / VeraCrypt'],[14600,'LUKS']],
];
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>hashcat panel</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="public/style.css">
</head>
<body>
<header>
  <div class="brand">hashcat panel</div>
  <nav>
    <span style="color:var(--sub);font-size:.85rem;">
      <?= htmlspecialchars($user['username'], ENT_QUOTES) ?> · <?= htmlspecialchars($user['role'], ENT_QUOTES) ?>
    </span>
    <?php if ($user['role'] === 'admin'): ?><a href="users.php">users</a><?php endif; ?>
    <?php if ($canCreate): ?><a href="upload.php">upload files</a><?php endif; ?>
    <a href="results.php">cracked results</a>
    <a href="logout.php">sign out</a>
  </nav>
</header>
<main>

<?php if (!empty($_GET['msg'])): ?><div class="notice"><?= htmlspecialchars($_GET['msg'], ENT_QUOTES) ?></div><?php endif; ?>

<div class="panel" id="sysPanel">
  <h2>System status</h2>
  <?php $gaugeCirc = 2 * M_PI * 52; ?>
  <div class="gauge-grid" id="gaugeGrid" data-circ="<?= $gaugeCirc ?>">

    <div class="gauge-card">
      <div class="gauge-card-accent <?= level_class($sysStatus['cpu_pct']) ?>" id="cpuAccent"></div>
      <div class="gauge-card-header">
        <span class="gauge-card-title">CPU</span>
        <span class="gauge-card-sub"><?= (int)$sysStatus['cores'] ?> cores</span>
      </div>
      <div class="gauge-card-body">
        <div class="gauge-wrap">
          <svg viewBox="0 0 120 120" class="gauge-svg">
            <circle class="gauge-track" cx="60" cy="60" r="52"></circle>
            <circle id="cpuArc" class="gauge-arc <?= level_class($sysStatus['cpu_pct']) ?>" cx="60" cy="60" r="52"
              style="stroke-dasharray:<?= $gaugeCirc ?>; stroke-dashoffset:<?= gauge_offset($sysStatus['cpu_pct'], $gaugeCirc) ?>;"></circle>
          </svg>
          <div class="gauge-center">
            <div class="gauge-value" id="cpuVal"><?= number_format($sysStatus['cpu_pct'], 0) ?></div>
            <div class="gauge-unit">% load</div>
          </div>
        </div>
        <div class="gauge-stats">
          <div class="gauge-stat"><span>Load (1m)</span><strong id="cpuLoadTxt"><?= number_format($sysStatus['load'][0], 2) ?></strong></div>
          <div class="gauge-stat"><span>Cores</span><strong><?= (int)$sysStatus['cores'] ?></strong></div>
        </div>
      </div>
    </div>

    <div class="gauge-card">
      <div class="gauge-card-accent <?= level_class($sysStatus['mem_pct'] ?? 0) ?>" id="ramAccent"></div>
      <div class="gauge-card-header">
        <span class="gauge-card-title">RAM</span>
        <span class="gauge-card-sub"><?= number_format($sysStatus['mem_total_mb'], 0) ?> MB</span>
      </div>
      <div class="gauge-card-body">
        <div class="gauge-wrap">
          <svg viewBox="0 0 120 120" class="gauge-svg">
            <circle class="gauge-track" cx="60" cy="60" r="52"></circle>
            <circle id="ramArc" class="gauge-arc <?= level_class($sysStatus['mem_pct'] ?? 0) ?>" cx="60" cy="60" r="52"
              style="stroke-dasharray:<?= $gaugeCirc ?>; stroke-dashoffset:<?= gauge_offset($sysStatus['mem_pct'] ?? 0, $gaugeCirc) ?>;"></circle>
          </svg>
          <div class="gauge-center">
            <div class="gauge-value" id="ramVal"><?= number_format($sysStatus['mem_pct'] ?? 0, 0) ?></div>
            <div class="gauge-unit">% used</div>
          </div>
        </div>
        <div class="gauge-stats">
          <div class="gauge-stat"><span>Used</span><strong id="ramUsedTxt"><?= number_format($sysStatus['mem_used_mb'], 0) ?> MB</strong></div>
          <div class="gauge-stat"><span>Free</span><strong id="ramFreeTxt"><?= number_format($sysStatus['mem_total_mb'] - $sysStatus['mem_used_mb'], 0) ?> MB</strong></div>
        </div>
      </div>
    </div>

    <?php foreach ($sysStatus['gpus'] as $i => $gpu): $vramPct = $gpu['mem_total'] > 0 ? $gpu['mem_used'] / $gpu['mem_total'] * 100 : 0; ?>
      <div class="gauge-card" data-gpu="<?= $i ?>">
        <div class="gauge-card-accent <?= level_class($gpu['util']) ?>"></div>
        <div class="gauge-card-header">
          <span class="gauge-card-title">GPU <?= $i ?></span>
          <span class="gauge-card-sub"><?= htmlspecialchars($gpu['name'], ENT_QUOTES) ?></span>
        </div>
        <div class="gauge-card-body">
          <div class="gauge-wrap">
            <svg viewBox="0 0 120 120" class="gauge-svg">
              <circle class="gauge-track" cx="60" cy="60" r="52"></circle>
              <circle class="gauge-arc <?= level_class($gpu['util']) ?>" cx="60" cy="60" r="52"
                style="stroke-dasharray:<?= $gaugeCirc ?>; stroke-dashoffset:<?= gauge_offset($gpu['util'], $gaugeCirc) ?>;"></circle>
            </svg>
            <div class="gauge-center">
              <div class="gauge-value"><?= number_format($gpu['util'], 0) ?></div>
              <div class="gauge-unit">% util</div>
            </div>
          </div>
          <div class="gauge-stats">
            <div class="gauge-stat"><span>VRAM</span><strong><?= number_format($gpu['mem_used'], 0) ?> / <?= number_format($gpu['mem_total'], 0) ?> MB</strong></div>
            <div class="gauge-stat"><span>Temp</span><strong class="<?= level_class($gpu['temp'], 75) ?>"><?= number_format($gpu['temp'], 0) ?>°C</strong></div>
          </div>
        </div>
      </div>
    <?php endforeach; ?>

    <?php if (!$sysStatus['gpus']): ?>
      <div class="gauge-card" data-gpu-none>
        <div class="gauge-card-header"><span class="gauge-card-title">GPU</span></div>
        <div class="gauge-card-body"><p class="hint">None detected.</p></div>
      </div>
    <?php endif; ?>

  </div>
</div>

<?php if ($canCreate): ?>
<div class="panel">
  <h2>New job</h2>
  <?php if (!empty($_GET['err'])): ?><div class="error"><?= htmlspecialchars($_GET['err'], ENT_QUOTES) ?></div><?php endif; ?>
  <form method="post" action="new_job.php" id="jobForm">
    <?= csrf_field() ?>
    <div class="field">
      <label for="label">Label</label>
      <input id="label" name="label" placeholder="e.g. assignment3-ntlm">
    </div>

    <div class="row3">
      <div class="field">
        <label for="hash_mode_select">Hash mode (-m)</label>
        <select id="hash_mode_select">
          <?php foreach ($HASH_MODE_GROUPS as $group => $modes): ?>
            <optgroup label="<?= htmlspecialchars($group, ENT_QUOTES) ?>">
              <?php foreach ($modes as [$num, $name]): ?>
                <option value="<?= $num ?>" <?= $num === 0 ? 'selected' : '' ?>><?= $num ?> — <?= htmlspecialchars($name, ENT_QUOTES) ?></option>
              <?php endforeach; ?>
            </optgroup>
          <?php endforeach; ?>
          <option value="__custom__">Custom / other (enter number)…</option>
        </select>
        <input id="hash_mode" name="hash_mode" value="0" style="margin-top:6px;display:none;" inputmode="numeric" placeholder="mode number">
      </div>
      <div class="field">
        <label for="attack_mode">Attack mode (-a)</label>
        <select id="attack_mode" name="attack_mode">
          <option value="0">0 — straight (wordlist)</option>
          <option value="1">1 — combination</option>
          <option value="3">3 — brute-force (mask)</option>
          <option value="6">6 — wordlist + mask</option>
          <option value="7">7 — mask + wordlist</option>
        </select>
      </div>
      <div class="field">
        <label>Hash source</label>
        <div class="toggles" style="margin-top:2px;">
          <label class="toggle"><input type="radio" name="hash_source" value="file" checked> existing file</label>
          <label class="toggle"><input type="radio" name="hash_source" value="paste"> paste hash(es)</label>
        </div>
      </div>
    </div>

    <div class="field" id="hashFileField">
      <label for="hash_file">Hash file</label>
      <select id="hash_file" name="hash_file">
        <?php foreach ($hashFiles as $f): ?>
          <option value="<?= htmlspecialchars($f, ENT_QUOTES) ?>"><?= htmlspecialchars($f, ENT_QUOTES) ?></option>
        <?php endforeach; ?>
      </select>
    </div>
    <div class="field" id="hashPasteField" style="display:none;">
      <label for="hash_paste">Paste hash(es) — one per line</label>
      <textarea id="hash_paste" name="hash_paste" rows="4" placeholder="5f4dcc3b5aa765d61d8327deb882cf99"></textarea>
      <p class="hint">Saved as a new file in the hashes folder, then used exactly like an upload.</p>
    </div>

    <div class="row2">
      <div class="field" id="wordlistField">
        <label id="wordlistLabel" for="wordlist">Wordlist</label>
        <select id="wordlist" name="wordlist">
          <option value="">—</option>
          <?php foreach ($wordlists as $f): ?>
            <option value="<?= htmlspecialchars($f, ENT_QUOTES) ?>"><?= htmlspecialchars($f, ENT_QUOTES) ?></option>
          <?php endforeach; ?>
        </select>
      </div>
      <div class="field" id="wordlist2Field" style="display:none;">
        <label for="wordlist2">Second wordlist (combination attack)</label>
        <select id="wordlist2" name="wordlist2">
          <option value="">—</option>
          <?php foreach ($wordlists as $f): ?>
            <option value="<?= htmlspecialchars($f, ENT_QUOTES) ?>"><?= htmlspecialchars($f, ENT_QUOTES) ?></option>
          <?php endforeach; ?>
        </select>
      </div>
      <div class="field" id="maskField" style="display:none;">
        <label for="mask">Mask</label>
        <input id="mask" name="mask" placeholder="?u?l?l?l?l?d?d?d or ?1?1?1?1?1 with a custom set">
      </div>
    </div>

    <div id="maskExtra" style="display:none;">
      <p class="hint" style="margin-top:0;">Custom charsets — reference as ?1 ?2 ?3 ?4 in the mask above, e.g. -1 <code>?l?u</code> then mask <code>?1?1?1?1?1</code>.</p>
      <div class="row3">
        <div class="field"><label for="charset1">-1</label><input id="charset1" name="charset1" placeholder="?l?u"></div>
        <div class="field"><label for="charset2">-2</label><input id="charset2" name="charset2"></div>
        <div class="field"><label for="charset3">-3</label><input id="charset3" name="charset3"></div>
      </div>
      <div class="row2">
        <div class="field"><label for="charset4">-4</label><input id="charset4" name="charset4"></div>
        <div class="field">
          <label>&nbsp;</label>
          <label class="toggle"><input type="checkbox" id="increment" name="increment" value="1"> --increment</label>
        </div>
      </div>
      <div class="row2" id="incrementRange" style="display:none;">
        <div class="field"><label for="increment_min">increment-min</label><input id="increment_min" name="increment_min" inputmode="numeric" placeholder="1"></div>
        <div class="field"><label for="increment_max">increment-max</label><input id="increment_max" name="increment_max" inputmode="numeric" placeholder="8"></div>
      </div>
    </div>

    <div class="field">
      <label for="rules">Rules file — optional</label>
      <select id="rules" name="rules">
        <option value="">—</option>
        <?php foreach ($rulesFiles as $f): ?>
          <option value="<?= htmlspecialchars($f, ENT_QUOTES) ?>"><?= htmlspecialchars($f, ENT_QUOTES) ?></option>
        <?php endforeach; ?>
      </select>
    </div>

    <button type="submit">Start job</button>
  </form>
  <p class="hint">Files must already exist in the hashes / wordlists / rules folders — upload them first on the "upload files" page, or paste hashes directly above.</p>
</div>

<script>
(function(){
  const attackSel = document.getElementById('attack_mode');
  const wordlistField = document.getElementById('wordlistField');
  const wordlist2Field = document.getElementById('wordlist2Field');
  const maskField = document.getElementById('maskField');
  const maskExtra = document.getElementById('maskExtra');
  const wordlistLabel = document.getElementById('wordlistLabel');
  const incrementCb = document.getElementById('increment');
  const incrementRange = document.getElementById('incrementRange');

  function updateAttackFields(){
    const a = attackSel.value;
    wordlist2Field.style.display = (a === '1') ? 'block' : 'none';
    maskField.style.display = ['3','6','7'].includes(a) ? 'block' : 'none';
    maskExtra.style.display = ['3','6','7'].includes(a) ? 'block' : 'none';
    // Mode 3 is pure mask: no wordlist slot needed at all.
    wordlistField.style.display = (a === '3') ? 'none' : 'block';
    wordlistLabel.textContent = (a === '1') ? 'First wordlist' : 'Wordlist';
  }
  attackSel.addEventListener('change', updateAttackFields);
  updateAttackFields();

  incrementCb.addEventListener('change', () => {
    incrementRange.style.display = incrementCb.checked ? 'grid' : 'none';
  });

  const modeSelect = document.getElementById('hash_mode_select');
  const modeInput = document.getElementById('hash_mode');
  function updateHashMode(){
    if (modeSelect.value === '__custom__') {
      modeInput.style.display = 'block';
      modeInput.value = '';
      modeInput.focus();
    } else {
      modeInput.style.display = 'none';
      modeInput.value = modeSelect.value;
    }
  }
  modeSelect.addEventListener('change', updateHashMode);
  updateHashMode();

  const hashFileField = document.getElementById('hashFileField');
  const hashPasteField = document.getElementById('hashPasteField');
  document.querySelectorAll('input[name="hash_source"]').forEach(r => {
    r.addEventListener('change', () => {
      const paste = document.querySelector('input[name="hash_source"]:checked').value === 'paste';
      hashFileField.style.display = paste ? 'none' : 'block';
      hashPasteField.style.display = paste ? 'block' : 'none';
      document.getElementById('hash_file').required = !paste;
    });
  });
})();
</script>
<?php endif; ?>

<div class="panel">
  <h2>Jobs</h2>
  <table>
    <thead><tr><th>#</th><th>Label</th><th>Owner</th><th>Mode</th><th>Attack</th><th>Status</th><th>Started</th><th></th><th></th></tr></thead>
    <tbody>
    <?php foreach ($jobs as $j): $mine = can_control_job($user, $j); ?>
      <tr>
        <td><?= (int)$j['id'] ?></td>
        <td><?= htmlspecialchars($j['label'] ?: '—', ENT_QUOTES) ?></td>
        <td><?= htmlspecialchars($j['username'], ENT_QUOTES) ?></td>
        <td><?= (int)$j['hash_mode'] ?></td>
        <td><?= (int)$j['attack_mode'] ?></td>
        <td><span class="badge <?= htmlspecialchars($j['status'], ENT_QUOTES) ?>"><?= htmlspecialchars($j['status'], ENT_QUOTES) ?></span></td>
        <td><?= htmlspecialchars($j['started_at'] ?? '—', ENT_QUOTES) ?></td>
        <td><a href="job.php?id=<?= (int)$j['id'] ?>">view</a></td>
        <td>
          <?php if ($mine && $j['status'] !== 'running'): ?>
          <form method="post" action="delete_job.php" style="display:inline;" onsubmit="return confirm('Delete job #<?= (int)$j['id'] ?> and all its files? This cannot be undone.');">
            <?= csrf_field() ?>
            <input type="hidden" name="id" value="<?= (int)$j['id'] ?>">
            <button type="submit" class="danger" style="padding:4px 10px;font-size:.78rem;">delete</button>
          </form>
          <?php elseif ($mine): ?>
            <span class="hint">stop to delete</span>
          <?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$jobs): ?><tr><td colspan="9" style="color:var(--sub);">No jobs yet.</td></tr><?php endif; ?>
    </tbody>
  </table>
</div>

</main>
<script>
function levelClass(pct, redCutoff = 80) {
  if (pct < 15) return 'lvl-blue';
  if (pct < 65) return 'lvl-green';
  if (pct < redCutoff) return 'lvl-yellow';
  return 'lvl-red';
}

const GAUGE_CIRC = parseFloat(document.getElementById('gaugeGrid').dataset.circ);
function gaugeOffset(pct) {
  pct = Math.max(0, Math.min(100, pct));
  return GAUGE_CIRC * (1 - pct / 100);
}
function setArc(arcEl, pct, redCutoff = 80) {
  arcEl.style.strokeDashoffset = gaugeOffset(pct);
  // SVG elements don't support plain .className assignment reliably across
  // browsers the way HTML elements do — setAttribute works for both.
  arcEl.setAttribute('class', 'gauge-arc ' + levelClass(pct, redCutoff));
}

function gpuCardHTML(g, i) {
  const vramPct = g.mem_total > 0 ? (g.mem_used / g.mem_total) * 100 : 0;
  return `
    <div class="gauge-card" data-gpu="${i}">
      <div class="gauge-card-accent ${levelClass(g.util)}"></div>
      <div class="gauge-card-header">
        <span class="gauge-card-title">GPU ${i}</span>
        <span class="gauge-card-sub">${g.name}</span>
      </div>
      <div class="gauge-card-body">
        <div class="gauge-wrap">
          <svg viewBox="0 0 120 120" class="gauge-svg">
            <circle class="gauge-track" cx="60" cy="60" r="52"></circle>
            <circle class="gauge-arc ${levelClass(g.util)}" cx="60" cy="60" r="52"
              style="stroke-dasharray:${GAUGE_CIRC}; stroke-dashoffset:${gaugeOffset(g.util)};"></circle>
          </svg>
          <div class="gauge-center"><div class="gauge-value">${Math.round(g.util)}</div><div class="gauge-unit">% util</div></div>
        </div>
        <div class="gauge-stats">
          <div class="gauge-stat"><span>VRAM</span><strong>${Math.round(g.mem_used)} / ${Math.round(g.mem_total)} MB</strong></div>
          <div class="gauge-stat"><span>Temp</span><strong class="${levelClass(g.temp, 75)}">${Math.round(g.temp)}\u00b0C</strong></div>
        </div>
      </div>
    </div>`;
}

async function pollSys() {
  try {
    const res = await fetch('ajax_sysinfo.php', {credentials: 'same-origin'});
    if (!res.ok) return;
    const d = await res.json();

    setArc(document.getElementById('cpuArc'), d.cpu_pct);
    document.getElementById('cpuAccent').className = 'gauge-card-accent ' + levelClass(d.cpu_pct);
    document.getElementById('cpuVal').textContent = Math.round(d.cpu_pct);
    document.getElementById('cpuLoadTxt').textContent = d.load[0].toFixed(2);

    const memPct = d.mem_pct || 0;
    setArc(document.getElementById('ramArc'), memPct);
    document.getElementById('ramAccent').className = 'gauge-card-accent ' + levelClass(memPct);
    document.getElementById('ramVal').textContent = Math.round(memPct);
    document.getElementById('ramUsedTxt').textContent = Math.round(d.mem_used_mb) + ' MB';
    document.getElementById('ramFreeTxt').textContent = Math.round(d.mem_total_mb - d.mem_used_mb) + ' MB';

    // GPU cards are rebuilt each poll (count/order could change) — leave
    // the CPU/RAM cards alone, only touch GPU ones.
    const grid = document.getElementById('gaugeGrid');
    grid.querySelectorAll('.gauge-card[data-gpu]').forEach(el => el.remove());
    const noneCard = grid.querySelector('.gauge-card[data-gpu-none]');
    if (d.gpus.length) {
      if (noneCard) noneCard.remove();
      d.gpus.forEach((g, i) => grid.insertAdjacentHTML('beforeend', gpuCardHTML(g, i)));
    } else if (!noneCard) {
      grid.insertAdjacentHTML('beforeend',
        '<div class="gauge-card" data-gpu-none><div class="gauge-card-header"><span class="gauge-card-title">GPU</span></div><div class="gauge-card-body"><p class="hint">None detected.</p></div></div>');
    }
  } catch (e) { /* ignore, next poll retries */ }
  setTimeout(pollSys, 5000);
}
setTimeout(pollSys, 5000);
</script>
</body>
</html>
