<?php
declare(strict_types=1);

session_set_cookie_params([
    'lifetime' => 0, 'path' => '/', 'secure' => true,
    'httponly' => true, 'samesite' => 'Strict',
]);
session_start();

// إن كان المستخدم مسجّلًا للدخول بالفعل
if (!empty($_SESSION['user_id'])) {
    header('Location: /dashboard.php');
    exit;
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$messages = [
    'invalid' => 'اسم المستخدم أو كلمة المرور غير صحيحة.',
    'locked'  => 'محاولات كثيرة فاشلة. حاول مرة أخرى بعد 15 دقيقة.',
    'logout'  => 'تم تسجيل الخروج بنجاح.',
];
$key = $_GET['error'] ?? ($_GET['msg'] ?? '');
$notice = $messages[$key] ?? '';
$isError = isset($_GET['error']);

header('X-Frame-Options: DENY');
header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'");
header('Cache-Control: no-store');
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>تسجيل الدخول</title>
<style>
  :root { --bg:#f4f5f7; --card:#fff; --text:#1a1a1a; --muted:#666; --accent:#2563eb; --err:#b91c1c; --ok:#15803d; --border:#d1d5db; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#111418; --card:#1b1f26; --text:#f1f1f1; --muted:#9aa0a6; --accent:#60a5fa; --err:#f87171; --ok:#4ade80; --border:#374151; }
  }
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         background:var(--bg); color:var(--text); font-family:system-ui, "Segoe UI", Tahoma, sans-serif; padding:16px; }
  .card { background:var(--card); width:100%; max-width:380px; padding:28px; border-radius:14px;
          box-shadow:0 4px 24px rgba(0,0,0,.08); }
  h1 { margin:0 0 20px; font-size:1.4rem; }
  label { display:block; margin:14px 0 6px; font-size:.9rem; color:var(--muted); }
  input { width:100%; padding:12px; border:1px solid var(--border); border-radius:8px;
          background:transparent; color:var(--text); font-size:1rem; }
  input:focus { outline:2px solid var(--accent); border-color:transparent; }
  button { width:100%; margin-top:22px; padding:12px; border:0; border-radius:8px;
           background:var(--accent); color:#fff; font-size:1rem; cursor:pointer; }
  .notice { padding:10px 12px; border-radius:8px; margin-bottom:8px; font-size:.9rem;
            border:1px solid currentColor; }
  .notice.err { color:var(--err); } .notice.ok { color:var(--ok); }
</style>
</head>
<body>
<main class="card">
  <h1>تسجيل الدخول</h1>
  <?php if ($notice): ?>
    <div class="notice <?= $isError ? 'err' : 'ok' ?>" role="alert"><?= htmlspecialchars($notice, ENT_QUOTES, 'UTF-8') ?></div>
  <?php endif; ?>
  <form method="post" action="/login_handler.php" autocomplete="on">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'], ENT_QUOTES, 'UTF-8') ?>">
    <label for="username">اسم المستخدم</label>
    <input id="username" name="username" type="text" maxlength="50" required autofocus autocomplete="username">
    <label for="password">كلمة المرور</label>
    <input id="password" name="password" type="password" maxlength="1024" required autocomplete="current-password">
    <button type="submit">دخول</button>
  </form>
</main>
</body>
</html>
