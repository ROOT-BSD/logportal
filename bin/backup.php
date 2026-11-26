<?php
/**
 * LogPortal — резервна копія з командного рядка (для cron).
 *
 *   sudo -u www-data php /var/www/html/bin/backup.php
 *
 * Щоденно о 02:15 (crontab -u www-data -e):
 *   15 2 * * * php /var/www/html/bin/backup.php >/dev/null
 *
 * Пароль шифрування та кількість збережених копій — Адмін-панель → «Резервні копії».
 */
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require_once __DIR__ . '/../includes/maintenance.php';

$r = lpBackupCreate('auto', 'cron');
if ($r['ok']) {
    echo "OK: " . lpBackupDir() . "/{$r['name']} (" . lpFmtSize($r['size']) . ")\n";
    exit(0);
}
fwrite(STDERR, "ПОМИЛКА: {$r['error']}\n");
exit(1);
