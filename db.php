<?php
declare(strict_types=1);

// خوارزمية التشفير: Argon2id إن توفرت، وإلا الافتراضية
define('PASSWORD_ALGO', defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT);

function getDb(): PDO
{
    // ملف القاعدة خارج المجلد العام قدر الإمكان
    $dir = dirname(__DIR__) . '/secure_data';
    if (!is_dir($dir) && !@mkdir($dir, 0750, true)) {
        $dir = sys_get_temp_dir();
    }

    $pdo = new PDO('sqlite:' . $dir . '/app.sqlite', null, null, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $pdo->exec('PRAGMA journal_mode = WAL');

    // إنشاء الجداول تلقائيًا
    $pdo->exec('CREATE TABLE IF NOT EXISTS users (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        username      TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at    INTEGER NOT NULL
    )');
    $pdo->exec('CREATE TABLE IF NOT EXISTS login_attempts (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        username     TEXT NOT NULL,
        ip_address   TEXT NOT NULL,
        success      INTEGER NOT NULL,
        attempted_at INTEGER NOT NULL
    )');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_ip   ON login_attempts (ip_address, attempted_at)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_user ON login_attempts (username, attempted_at)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)');

    // مستخدم تجريبي عند أول تشغيل فقط (احذفه في الإنتاج)
    if ((int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn() === 0) {
        $pdo->prepare('INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)')
            ->execute(['admin', password_hash('Demo@12345', PASSWORD_ALGO), time()]);
    }

    return $pdo;
}

// hash وهمي يُولَّد مرة واحدة لتوحيد زمن التحقق
function getDummyHash(PDO $pdo): string
{
    $stmt = $pdo->prepare("SELECT v FROM meta WHERE k = 'dummy_hash'");
    $stmt->execute();
    $h = $stmt->fetchColumn();
    if ($h === false) {
        $h = password_hash(bin2hex(random_bytes(16)), PASSWORD_ALGO);
        $pdo->prepare("INSERT INTO meta (k, v) VALUES ('dummy_hash', ?)")->execute([$h]);
    }
    return (string)$h;
}
