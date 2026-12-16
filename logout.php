<?php
declare(strict_types=1);

session_set_cookie_params([
    'lifetime' => 0, 'path' => '/', 'secure' => true,
    'httponly' => true, 'samesite' => 'Strict',
]);
session_start();

// الخروج عبر POST فقط مع رمز CSRF لمنع تسجيل الخروج عبر روابط خبيثة
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    exit('Method Not Allowed');
}

$sent = (string)($_POST['csrf_token'] ?? '');
if (empty($_SESSION['logout_token']) || !hash_equals($_SESSION['logout_token'], $sent)) {
    http_response_code(403);
    exit('Invalid CSRF token');
}

// تفريغ الجلسة وحذف الكوكي وتدميرها
$_SESSION = [];
if (ini_get('session.use_cookies')) {
    $p = session_get_cookie_params();
    setcookie(session_name(), '', [
        'expires'  => time() - 42000,
        'path'     => $p['path'],
        'domain'   => $p['domain'],
        'secure'   => $p['secure'],
        'httponly' => $p['httponly'],
        'samesite' => $p['samesite'] ?? 'Strict',
    ]);
}
session_destroy();

header('Location: /login.php?msg=logout');
exit;
