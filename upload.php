<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/csrf.php';

start_secure_session();
$user = require_role(['admin', 'operator']);

$error = '';
$success = '';

function target_dir(string $category): ?string {
    return match ($category) {
        'hashes'    => HASH_DIR,
        'wordlists' => WORDLIST_DIR,
        'rules'     => RULES_DIR,
        default     => null,
    };
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_verify();
    $category = (string)($_POST['category'] ?? '');
    $dir = target_dir($category);

    if ($dir === null) {
        $error = 'Invalid category.';
    } elseif (empty($_FILES['file']) || $_FILES['file']['error'] !== UPLOAD_ERR_OK) {
        $error = 'Upload failed (check file size against your php.ini limits).';
    } else {
        $tmp = $_FILES['file']['tmp_name'];
        $origName = basename($_FILES['file']['name']);
        $size = (int)$_FILES['file']['size'];
        $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));

        $safeName = preg_replace('/[^A-Za-z0-9._-]/', '_', $origName) ?? '';
        $safeName = ltrim($safeName, '.'); // no dotfiles

        if ($safeName === '') {
            $error = 'Invalid filename.';
        } elseif ($size > MAX_UPLOAD_BYTES) {
            $error = 'File exceeds the configured maximum size.';
        } elseif (!in_array($ext, ALLOWED_EXT[$category] ?? [], true)) {
            $error = 'Extension .' . htmlspecialchars($ext, ENT_QUOTES) . ' is not allowed for ' . htmlspecialchars($category, ENT_QUOTES) . '.';
        } else {
            $dest = $dir . '/' . $safeName;
            if (file_exists($dest)) {
                $error = 'A file with that name already exists. Rename it and try again.';
            } elseif (!is_uploaded_file($tmp) || !move_uploaded_file($tmp, $dest)) {
                $error = 'Could not save the uploaded file.';
            } else {
                chmod($dest, 0640);
                audit((int)$user['id'], 'file_uploaded', "$category/$safeName");
                $success = "Uploaded $safeName to $category.";
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>upload files — hashcat panel</title>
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
    <h2>Upload a file</h2>
    <?php if ($error): ?><div class="error"><?= htmlspecialchars($error, ENT_QUOTES) ?></div><?php endif; ?>
    <?php if ($success): ?><div class="notice"><?= htmlspecialchars($success, ENT_QUOTES) ?></div><?php endif; ?>
    <form method="post" enctype="multipart/form-data">
      <?= csrf_field() ?>
      <div class="field">
        <label for="category">Category</label>
        <select id="category" name="category" required>
          <option value="hashes">hashes</option>
          <option value="wordlists">wordlists</option>
          <option value="rules">rules</option>
        </select>
      </div>
      <div class="field">
        <label for="file">File</label>
        <input id="file" name="file" type="file" required>
      </div>
      <button type="submit">Upload</button>
    </form>
    <p class="hint">
      Allowed extensions — hashes: txt, hash, hc22000, hccapx, pmkid ·
      wordlists: txt, lst, dic · rules: rule.
      Large wordlists may need higher upload_max_filesize / post_max_size in php.ini.
    </p>
  </div>
</main>
</body>
</html>
