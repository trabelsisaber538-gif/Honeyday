<?php
declare(strict_types=1);

const SESSION_MAX_AGE = 3600;   // مدة قصوى للجلسة: ساعة
const IDLE_TIMEOUT    = 1800;   // انتهاء عند الخمول: 30 دقيقة

session_set_cookie_params([
    'lifetime' => 0, 'path' => '/', 'secure' => true,
    'httponly' => true, 'samesite' => 'Strict',
]);
session_start();

function requireLogin(): void
{
    $now = time();
    $ok = !empty($_SESSION['user_id'])
        && ($now - ($_SESSION['login_time'] ?? 0)) < SESSION_MAX_AGE
        && ($now - ($_SESSION['last_activity'] ?? $now)) < IDLE_TIMEOUT;

    if (!$ok) {
        $_SESSION = [];
        session_destroy();
        header('Location: /login.php');
        exit;
    }
    $_SESSION['last_activity'] = $now;
}

requireLogin();
header('Cache-Control: no-store');

$_SESSION['logout_token'] = $_SESSION['logout_token'] ?? bin2hex(random_bytes(32));
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>لوحة التحكم</title>
<style>
  body { font-family: system-ui, "Segoe UI", Tahoma, sans-serif; max-width: 640px; margin: 40px auto; padding: 0 16px; }
  button { padding: 10px 18px; border: 0; border-radius: 8px; background: #b91c1c; color: #fff; cursor: pointer; }
</style>
</head>
<body>
  <h1>مرحبًا، <?= htmlspecialchars($_SESSION['username'], ENT_QUOTES, 'UTF-8') ?></h1>
  <p>أنت مسجّل الدخول.</p>
  <form method="post" action="/logout.php">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['logout_token'], ENT_QUOTES, 'UTF-8') ?>">
    <button type="submit">تسجيل الخروج</button>
  </form>
</body>
</html>
