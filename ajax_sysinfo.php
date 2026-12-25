<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/sysinfo.php';

start_secure_session();
require_login(); // any logged-in role may view system status

header('Content-Type: application/json');
echo json_encode(get_system_status());
