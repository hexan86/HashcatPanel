<?php
declare(strict_types=1);
require_once __DIR__ . '/../config.php';

function db(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        $isNew = !file_exists(DB_PATH);
        $pdo = new PDO('sqlite:' . DB_PATH);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->exec('PRAGMA foreign_keys = ON;');
        if ($isNew) {
            $schema = file_get_contents(BASE_DIR . '/schema.sql');
            $pdo->exec($schema);
            @chmod(DB_PATH, 0640);
        }
    }
    return $pdo;
}

function audit(?int $userId, string $action, string $detail = ''): void {
    $stmt = db()->prepare(
        'INSERT INTO audit_log (user_id, action, detail, ip) VALUES (:u, :a, :d, :ip)'
    );
    $stmt->execute([
        ':u'  => $userId,
        ':a'  => $action,
        ':d'  => $detail,
        ':ip' => $_SERVER['REMOTE_ADDR'] ?? 'cli',
    ]);
}
