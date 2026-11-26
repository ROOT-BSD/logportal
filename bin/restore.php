<?php
/**
 * LogPortal — відновлення з резервної копії (запускати на сервері від root).
 *
 *   sudo php /var/www/html/bin/restore.php <копія.zip>           # показати вміст
 *   sudo php /var/www/html/bin/restore.php <копія.zip> --apply   # відновити
 *
 * Пароль копії запитується інтерактивно (або змінна середовища LP_BACKUP_PASSWORD).
 * Відновлюються всі файли з копії: код, data/logportal.db, uploads/keys/, config.php.
 * Власник відновлених файлів — той самий, що й у каталогу data/ (зазвичай www-data).
 * Поточний стан перед відновленням зберігається в копію «перед оновленням», якщо задано пароль копій.
 */
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$file  = $argv[1] ?? '';
$apply = in_array('--apply', $argv, true);
if ($file === '' || !is_file($file)) {
    fwrite(STDERR, "Використання: php bin/restore.php <logportal-....zip> [--apply]\n");
    exit(2);
}

$pass = getenv('LP_BACKUP_PASSWORD') ?: '';
if ($pass === '') {
    fwrite(STDOUT, 'Пароль копії: ');
    @shell_exec('stty -echo 2>/dev/null');
    $pass = rtrim((string)fgets(STDIN), "\r\n");
    @shell_exec('stty echo 2>/dev/null');
    fwrite(STDOUT, "\n");
}

$zip = new ZipArchive();
if ($zip->open($file) !== true) { fwrite(STDERR, "Не вдалось відкрити архів\n"); exit(1); }
$zip->setPassword($pass);
$manifest = $zip->getFromName('logportal-backup.json');
if ($manifest === false) { fwrite(STDERR, "Невірний пароль або це не копія LogPortal\n"); exit(1); }
$m = json_decode($manifest, true) ?: [];
printf("Копія: %s\nВерсія: %s · створено %s на %s · тип %s\nФайлів коду: %d · SSH-ключів: %d · БД: %s\n",
    basename($file), $m['version'] ?? '?', $m['created'] ?? '?', $m['host'] ?? '?', $m['kind'] ?? '?',
    $m['files'] ?? 0, $m['keys'] ?? 0, $m['db'] ?? 'data/logportal.db');

$names = [];
for ($i = 0; $i < $zip->numFiles; $i++) {
    $n = (string)$zip->getNameIndex($i);
    if ($n === 'logportal-backup.json' || str_ends_with($n, '/')) continue;
    if (str_starts_with($n, '/') || str_contains($n, '\\') || preg_match('#(^|/)\.\.(/|$)#', $n)) {
        fwrite(STDERR, "Небезпечний шлях в архіві: $n\n"); exit(1);
    }
    $names[$i] = $n;
}
if (!$apply) {
    echo "\nЦе перегляд. Для відновлення додайте --apply\n";
    exit(0);
}

$root = realpath(__DIR__ . '/..');
$dataDir = "$root/data";
$uid = is_dir($dataDir) ? fileowner($dataDir) : 0;
$gid = is_dir($dataDir) ? filegroup($dataDir) : 0;

// Знімок поточного стану (якщо можливо)
try {
    require_once "$root/includes/maintenance.php";
    $pre = lpBackupCreate('preupdate', 'restore.php');
    echo $pre['ok'] ? "Поточний стан збережено: {$pre['name']}\n" : "Попередження: поточну копію не створено ({$pre['error']})\n";
    if ($pre['ok']) @chown(lpBackupDir() . '/' . $pre['name'], $uid);
} catch (\Throwable $e) {
    echo "Попередження: поточну копію не створено ({$e->getMessage()})\n";
}

$dbRel = $m['db'] ?? 'data/logportal.db';
foreach (['', '-wal', '-shm'] as $sfx) @unlink("$root/$dbRel$sfx");

$n = 0;
foreach ($names as $i => $rel) {
    $t = "$root/$rel";
    if (!is_dir(dirname($t))) mkdir(dirname($t), 0755, true);
    $c = $zip->getFromIndex($i);
    if ($c === false) { fwrite(STDERR, "Не вдалось прочитати $rel\n"); exit(1); }
    file_put_contents($t, $c);
    $private = str_starts_with($rel, 'data/') || str_starts_with($rel, 'uploads/') || $rel === 'config.php';
    chmod($t, str_starts_with($rel, 'uploads/keys/') ? 0600 : ($private ? 0640 : (str_ends_with($rel, '.sh') ? 0755 : 0644)));
    if ($private) { @chown($t, $uid); @chgrp($t, $gid); }
    $n++;
}
$zip->close();
if (function_exists('opcache_reset')) @opcache_reset();
echo "Відновлено файлів: $n. Перезапустіть PHP-FPM / Apache, якщо використовується OPcache.\n";
