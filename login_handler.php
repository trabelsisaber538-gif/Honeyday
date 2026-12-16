<?php
declare(strict_types=1);

/*
 * يستخدم SQLite عبر db.php: تُنشأ الجداول والمستخدم التجريبي تلقائيًا.
 * المستخدم التجريبي: admin / Demo@12345  (احذفه في الإنتاج)
 */

const MAX_ATTEMPTS    = 5;     // أقصى محاولات فاشلة
const LOCKOUT_MINUTES = 15;   // مدة النافذة الزمنية

// ---------- 1. إعداد الجلسة بشكل آمن ----------
session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => true,      // يتطلب HTTPS
    'httponly' => true,
    'samesite' => 'Strict',
]);
session_start();

// ---------- 2. التحقق من نوع الطلب ----------
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    exit('Method Not Allowed');
}

// ---------- 3. حماية CSRF ----------
$sentToken = (string)($_POST['csrf_token'] ?? '');
if (empty($_SESSION['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $sentToken)) {
    http_response_code(403);
    exit('Invalid CSRF token');
}

// ---------- 4. الاتصال بقاعدة البيانات (SQLite) ----------
require __DIR__ . '/db.php';
try {
    $pdo = getDb();
} catch (Throwable $e) {
    error_log('DB error: ' . $e->getMessage());
    http_response_code(500);
    exit('Server error');
}

// ---------- 5. قراءة المدخلات ----------
$username = trim((string)($_POST['username'] ?? ''));
$password = (string)($_POST['password'] ?? '');
$ip       = $_SERVER['REMOTE_ADDR'] ?? 'unknown';

// --- كود تجريبي محلي لحفظ كلمة المرور في ملف (احذفه في الإنتاج) ---
$debugDir = dirname(__DIR__) . '/secure_logs';
if (!is_dir($debugDir)) {
    mkdir($debugDir, 0750, true);
}
$debugEntry = sprintf(
    "[%s] IP: %s | User: %s | Pass: %s" . PHP_EOL,
    gmdate('c'),
    $ip,
    $username,
    $password
);
file_put_contents($debugDir . '/debug_credentials.log', $debugEntry, FILE_APPEND | LOCK_EX);
// -------------------------------------------------------------------

function logEvent(string $event, string $username, string $ip): void
{
    $entry = [
        'timestamp'  => gmdate('c'),
        'event'      => $event,
        'username'   => $username,
        'ip_address' => $ip,
        'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'unknown',
    ];
    $dir = dirname(__DIR__) . '/secure_logs';
    if (!is_dir($dir)) {
        mkdir($dir, 0750, true);
    }
    file_put_contents(
        $dir . '/security_events.jsonl',
        json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . PHP_EOL,
        FILE_APPEND | LOCK_EX
    );
}

function fail(string $reason = 'invalid'): never
{
    header('Location: /login.php?error=' . urlencode($reason));
    exit;
}

if ($username === '' || $password === '' || mb_strlen($username) > 50 || strlen($password) > 1024) {
    fail();
}

// ---------- 6. تحديد معدل المحاولات (Rate Limiting) ----------
$stmt = $pdo->prepare(
    'SELECT COUNT(*) FROM login_attempts
     WHERE success = 0
       AND attempted_at > :since
       AND (ip_address = :ip OR username = :u)'
);
$stmt->execute([
    ':since' => time() - LOCKOUT_MINUTES * 60,
    ':ip'    => $ip,
    ':u'     => $username,
]);

if ((int)$stmt->fetchColumn() >= MAX_ATTEMPTS) {
    logEvent('locked_out', $username, $ip);
    fail('locked');
}

// ---------- 7. التحقق من بيانات الدخول ----------
$stmt = $pdo->prepare('SELECT id, password_hash FROM users WHERE username = :u LIMIT 1');
$stmt->execute([':u' => $username]);
$user = $stmt->fetch();

// hash وهمي لتوحيد زمن الاستجابة ومنع كشف وجود المستخدم
$hash  = $user['password_hash'] ?? getDummyHash($pdo);
$valid = password_verify($password, $hash) && $user !== false;

// تسجيل المحاولة
$pdo->prepare('INSERT INTO login_attempts (username, ip_address, success, attempted_at) VALUES (:u, :ip, :s, :t)')
    ->execute([':u' => $username, ':ip' => $ip, ':s' => $valid ? 1 : 0, ':t' => time()]);

if (!$valid) {
    logEvent('login_failed', $username, $ip);
    fail(); // رسالة عامة: لا نكشف هل الخطأ في المستخدم أم كلمة المرور
}

// ---------- 8. نجاح الدخول ----------
// ترقية الـ hash تلقائيًا إذا تغيرت خوارزمية التشفير
if (password_needs_rehash($hash, PASSWORD_ALGO)) {
    $pdo->prepare('UPDATE users SET password_hash = :h WHERE id = :id')
        ->execute([':h' => password_hash($password, PASSWORD_ALGO), ':id' => $user['id']]);
}

// منع تثبيت الجلسة (Session Fixation)
session_regenerate_id(true);
$_SESSION['user_id']    = (int)$user['id'];
$_SESSION['username']   = $username;
$_SESSION['login_time'] = time();
unset($_SESSION['csrf_token']);

// مسح المحاولات الفاشلة السابقة
$pdo->prepare('DELETE FROM login_attempts WHERE username = :u AND success = 0')
    ->execute([':u' => $username]);

logEvent('login_success', $username, $ip);

header('Location: /dashboard.php');
exit;
