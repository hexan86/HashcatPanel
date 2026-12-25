<?php
declare(strict_types=1);
require_once __DIR__ . '/db.php';

function start_secure_session(): void {
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    // Idle timeout.
    if (!empty($_SESSION['last_seen']) && (time() - $_SESSION['last_seen']) > SESSION_IDLE_TIMEOUT) {
        $_SESSION = [];
        session_destroy();
        session_start();
    }
    $_SESSION['last_seen'] = time();
}

function current_user(): ?array {
    if (empty($_SESSION['user_id'])) return null;
    static $cache = null;
    if ($cache !== null) return $cache;
    $stmt = db()->prepare('SELECT id, username, role FROM users WHERE id = :id');
    $stmt->execute([':id' => $_SESSION['user_id']]);
    $u = $stmt->fetch(PDO::FETCH_ASSOC);
    $cache = $u ?: null;
    return $cache;
}

function require_login(): array {
    $u = current_user();
    if (!$u) {
        header('Location: login.php');
        exit;
    }
    return $u;
}

function require_role(array $roles): array {
    $u = require_login();
    if (!in_array($u['role'], $roles, true)) {
        http_response_code(403);
        die('You do not have permission to do that.');
    }
    return $u;
}

function too_many_attempts(string $username): bool {
    $stmt = db()->prepare(
        "SELECT COUNT(*) FROM audit_log
         WHERE action = 'login_failed' AND detail = :u
           AND ip = :ip AND created_at >= datetime('now', :window)"
    );
    $stmt->execute([
        ':u'      => $username,
        ':ip'     => $_SERVER['REMOTE_ADDR'] ?? '',
        ':window' => '-' . LOGIN_WINDOW_SECONDS . ' seconds',
    ]);
    return (int)$stmt->fetchColumn() >= LOGIN_MAX_ATTEMPTS;
}

function attempt_login(string $username, string $password): ?array {
    if (too_many_attempts($username)) {
        return null;
    }
    $stmt = db()->prepare('SELECT * FROM users WHERE username = :u');
    $stmt->execute([':u' => $username]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$user || !password_verify($password, $user['password_hash'])) {
        audit(null, 'login_failed', $username);
        usleep(300000); // slow down brute forcing slightly
        return null;
    }

    session_regenerate_id(true);
    $_SESSION['user_id'] = (int)$user['id'];
    audit((int)$user['id'], 'login_ok', $username);
    unset($user['password_hash']);
    return $user;
}

function logout(): void {
    $u = current_user();
    if ($u) audit($u['id'], 'logout', $u['username']);
    $_SESSION = [];
    session_destroy();
}
