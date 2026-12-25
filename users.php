<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/csrf.php';

start_secure_session();
$admin = require_role(['admin']);

$error = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_verify();
    $action = (string)($_POST['action'] ?? '');

    if ($action === 'create') {
        $username = trim((string)($_POST['username'] ?? ''));
        $password = (string)($_POST['password'] ?? '');
        $role = (string)($_POST['role'] ?? 'viewer');

        if (!preg_match('/^[A-Za-z0-9_.-]{3,32}$/', $username)) {
            $error = 'Username must be 3-32 chars: letters, digits, _ . -';
        } elseif (strlen($password) < 10) {
            $error = 'Password must be at least 10 characters.';
        } elseif (!in_array($role, ['admin', 'operator', 'viewer'], true)) {
            $error = 'Invalid role.';
        } else {
            try {
                db()->prepare('INSERT INTO users (username, password_hash, role) VALUES (:u, :p, :r)')
                   ->execute([
                       ':u' => $username,
                       ':p' => password_hash($password, PASSWORD_BCRYPT),
                       ':r' => $role,
                   ]);
                audit((int)$admin['id'], 'user_created', $username);
                $success = "Created user $username ($role).";
            } catch (PDOException $e) {
                $error = 'Username already exists.';
            }
        }
    } elseif ($action === 'delete') {
        $targetId = (int)($_POST['user_id'] ?? 0);
        if ($targetId === (int)$admin['id']) {
            $error = "You can't delete your own account.";
        } else {
            db()->prepare('DELETE FROM users WHERE id = :id')->execute([':id' => $targetId]);
            audit((int)$admin['id'], 'user_deleted', (string)$targetId);
            $success = 'User deleted.';
        }
    }
}

$users = db()->query('SELECT id, username, role, created_at FROM users ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>users — hashcat panel</title>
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
    <h2>Add user</h2>
    <?php if ($error): ?><div class="error"><?= htmlspecialchars($error, ENT_QUOTES) ?></div><?php endif; ?>
    <?php if ($success): ?><div class="notice"><?= htmlspecialchars($success, ENT_QUOTES) ?></div><?php endif; ?>
    <form method="post">
      <?= csrf_field() ?>
      <input type="hidden" name="action" value="create">
      <div class="row3">
        <div class="field">
          <label for="username">Username</label>
          <input id="username" name="username" required>
        </div>
        <div class="field">
          <label for="password">Password</label>
          <input id="password" name="password" type="password" required minlength="10">
        </div>
        <div class="field">
          <label for="role">Role</label>
          <select id="role" name="role">
            <option value="viewer">viewer — read only</option>
            <option value="operator">operator — run/stop own jobs</option>
            <option value="admin">admin — full control</option>
          </select>
        </div>
      </div>
      <button type="submit">Create user</button>
    </form>
  </div>

  <div class="panel">
    <h2>Existing users</h2>
    <table>
      <thead><tr><th>#</th><th>Username</th><th>Role</th><th>Created</th><th></th></tr></thead>
      <tbody>
      <?php foreach ($users as $u): ?>
        <tr>
          <td><?= (int)$u['id'] ?></td>
          <td><?= htmlspecialchars($u['username'], ENT_QUOTES) ?></td>
          <td><?= htmlspecialchars($u['role'], ENT_QUOTES) ?></td>
          <td><?= htmlspecialchars($u['created_at'], ENT_QUOTES) ?></td>
          <td>
            <?php if ((int)$u['id'] !== (int)$admin['id']): ?>
            <form method="post" style="display:inline;" onsubmit="return confirm('Delete this user?');">
              <?= csrf_field() ?>
              <input type="hidden" name="action" value="delete">
              <input type="hidden" name="user_id" value="<?= (int)$u['id'] ?>">
              <button type="submit" class="danger" style="padding:4px 10px;font-size:.78rem;">delete</button>
            </form>
            <?php endif; ?>
          </td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
</main>
</body>
</html>
