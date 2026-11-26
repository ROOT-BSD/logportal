<?php
/* LogPortal — ssh.php */
require_once __DIR__ . '/db.php';

function sshConnect(array $srv): array {
    $host    = trim($srv['host']);
    $port    = (int)($srv['port'] ?? 22);
    $user    = trim($srv['ssh_user']);
    $type    = $srv['auth_type'];
    $pass    = $srv['ssh_password']   ? decrypt($srv['ssh_password'])   : '';
    $keyPath = trim($srv['key_path']  ?? '');
    $keyPass = $srv['key_passphrase'] ? decrypt($srv['key_passphrase']) : '';

    return extension_loaded('ssh2')
        ? _native($host, $port, $user, $type, $pass, $keyPath, $keyPass)
        : _shell ($host, $port, $user, $type, $pass, $keyPath, $keyPass);
}

/**
 * Виконати команду на Linux-сервері й повернути її stdout.
 *
 * Скрипти входу на сервері (.bashrc, /etc/bash.bashrc, /etc/profile.d/*) інколи друкують
 * банер навіть для неінтерактивних SSH-команд — напр. `clear; neofetch` (логотип Debian
 * «_,met$$$$$gg.» з послідовністю очищення екрана ESC[H ESC[2J). Цей вивід опинявся перед
 * результатом команди: у списку лог-файлів з'являлись «файли» з рядків логотипу, а
 * в аналіз потрапляло сміття. Тому перед командою друкується унікальний маркер,
 * і все, що вивелось до нього, відкидається.
 */
function sshExec(array $c, string $cmd): string {
    $mark = 'LP_OUT_' . bin2hex(random_bytes(6));
    $out  = _sshExecRaw($c, "printf '%s\\n' '$mark'; " . $cmd);
    return sshStripBanner($out, $mark);
}

/** Відкинути все до маркера (включно з рядком маркера). Без маркера — вивід без змін. */
function sshStripBanner(string $out, string $mark): string {
    $p = strpos($out, $mark . "\n");
    if ($p !== false) return substr($out, $p + strlen($mark) + 1);
    $p = strpos($out, $mark);
    return $p !== false ? ltrim(substr($out, $p + strlen($mark)), "\r\n") : $out;
}

/** Виконати команду, stdout пишеться у відкритий потік $dst (без накопичення в пам'яті). */
function _sshExecToStream(array $c, string $cmd, $dst): bool {
    if (!empty($c['conn'])) {
        $s = @ssh2_exec($c['conn'], $cmd);
        if (!$s) return false;
        $se = @ssh2_fetch_stream($s, SSH2_STREAM_STDERR);
        stream_set_blocking($s,  true);
        stream_set_blocking($se, true);
        stream_set_timeout($s,  300);
        stream_set_timeout($se, 300);
        stream_copy_to_stream($s, $dst);
        @stream_get_contents($se);
        fclose($se);
        fclose($s);
        return true;
    }
    if (!empty($c['shell'])) {
        [$full, $apf] = _shellCmdLine($c, $cmd, '2>/dev/null');   // stderr не змішується з двійковим потоком
        $p = popen($full, 'r');
        if ($p) { stream_copy_to_stream($p, $dst); pclose($p); }
        if ($apf) @unlink($apf);
        return (bool)$p;
    }
    return false;
}

function _sshExecRaw(array $c, string $cmd): string {
    if (!empty($c['conn'])) {
        $s = @ssh2_exec($c['conn'], $cmd);
        if (!$s) return '';
        // Для коректного читання великих файлів треба читати обидва потоки
        $se = @ssh2_fetch_stream($s, SSH2_STREAM_STDERR);
        stream_set_blocking($s,  true);
        stream_set_blocking($se, true);
        // Таймаут 5 хвилин для читання великих файлів
        stream_set_timeout($s,  300);
        stream_set_timeout($se, 300);
        $out = stream_get_contents($s);
        // Читаємо stderr щоб не блокувати буфер (але не включаємо в результат)
        @stream_get_contents($se);
        fclose($se);
        fclose($s);
        return (string)$out;
    }
    return !empty($c['shell']) ? _shellCmd($c, $cmd) : '';
}

/* ══════════════════════════════════════════════════════════
   Пошук і читання файлів — кожна операція одним SSH-викликом
   (раніше: окремий виклик stat / wc -c / which на кожен файл)
   ══════════════════════════════════════════════════════════ */

/**
 * Знайти файли за кількома запитами одним SSH-викликом.
 *
 * Кожен запит: ['dirs' => [...], 'depth' => 2, 'names' => ['mail*', ...] | [] (усі),
 *               'sort' => 'path' | 'path-desc' | 'mtime-desc', 'limit' => 150, 'tag' => 'std'].
 * Повертає [['path','name','dir','size','mtime','tag'], ...] без дублікатів, у порядку запитів.
 */
function sshFindFiles(array $c, array $queries): array {
    $sorts = ['path' => 'sort -k3V', 'path-desc' => 'sort -k3rV', 'mtime-desc' => 'sort -k2,2nr'];
    $script = '';
    foreach (array_values($queries) as $i => $q) {
        $dirs  = implode(' ', array_map('escapeshellarg', $q['dirs']));
        $names = '';
        if (!empty($q['names'])) {
            $names = '\\( ' . implode(' -o ', array_map(fn($n) => '-name ' . escapeshellarg($n), $q['names'])) . ' \\) ';
        }
        $sort  = $sorts[$q['sort'] ?? 'path'] ?? $sorts['path'];
        $limit = max(1, (int)($q['limit'] ?? 1000));
        $depth = max(1, (int)($q['depth'] ?? 2));
        // stat через -exec {} + — розмір і час для всіх файлів за один прохід (GNU і BusyBox)
        $script .= "echo '@@Q$i'; find $dirs -maxdepth $depth {$names}-type f -exec stat -c '%s %Y %n' {} + 2>/dev/null | $sort | head -n $limit; ";
    }
    $out = sshExec($c, $script);

    $files = []; $seen = []; $tag = '';
    $tags  = array_values(array_map(fn($q) => $q['tag'] ?? '', $queries));
    foreach (explode("\n", $out) as $line) {
        if (preg_match('/^@@Q(\d+)$/', $line, $m)) { $tag = $tags[(int)$m[1]] ?? ''; continue; }
        if (!preg_match('~^(\d+) (\d+) (/.*)$~', $line, $m)) continue;
        $path = $m[3];
        if (isset($seen[$path])) continue;
        $seen[$path] = true;
        $files[] = ['path' => $path, 'name' => basename($path), 'dir' => dirname($path),
                    'size' => (int)$m[1], 'mtime' => (int)$m[2], 'tag' => $tag];
    }
    return $files;
}

/**
 * Прочитати файли журналів одним SSH-викликом і повернути один текст (файли через порожній рядок).
 *
 * .gz розпаковуються на сервері; весь потік стискається `gzip -1` (якщо є) і розпаковується тут —
 * текстові логи передаються мережею в 5–10 разів менше. Файл більший за $tailOver байтів
 * читається лише останніми $tailLines рядками.
 *
 * Пам'ять: потік із сервера йде у тимчасовий файл, розпаковується шматками в інший файл
 * і завантажується в пам'ять один раз — пік ≈ розмір тексту. Роздільники файлів затираються
 * переводами рядка на місці (без копій); порожні рядки всі парсери пропускають.
 *
 * @return array{text:string, sizes:array<string,int>} sizes — байтів по файлу (0 — порожній/недоступний)
 */
function sshReadConcat(array $c, array $paths, int $tailOver = 0, int $tailLines = 2000000): array {
    $paths = array_values(array_unique(array_filter(array_map('trim', $paths), fn($p) => $p !== '')));
    $sep   = 'LPF' . bin2hex(random_bytes(5));
    $sizes = array_fill_keys($paths, 0);
    if (!$paths) return ['text' => '', 'sizes' => $sizes];

    // Команду ділимо на пакети: SSH-сервер / ext-ssh2 мовчки відкидають команди довші ~32 КБ
    $batches = []; $cur = []; $len = 0;
    foreach ($paths as $i => $p) {
        if ($cur && $len > 12000) { $batches[] = $cur; $cur = []; $len = 0; }
        $cur[$i] = $p;
        $len    += strlen($p) + 160;
    }
    if ($cur) $batches[] = $cur;

    // Потік із сервера → тимчасовий файл (стиснутий) → розпакування шматками → файл тексту.
    // У пам'ять текст завантажується один раз, цілим блоком: пік ≈ розмір журналу.
    $tmpZ = tempnam(sys_get_temp_dir(), 'lpz');
    $tmpT = tempnam(sys_get_temp_dir(), 'lpt');
    $ft   = fopen($tmpT, 'w+b');
    try {
        foreach ($batches as $batch) {
            $cmds = '';
            foreach ($batch as $i => $p) {
                $f = escapeshellarg($p);
                $cmds .= "printf '\\n%s\\n' '$sep:$i'; ";
                if (str_ends_with(strtolower($p), '.gz')) {
                    $cmds .= "gzip -dc $f 2>/dev/null; ";
                } elseif ($tailOver > 0) {
                    $cmds .= "if [ \"\$(wc -c < $f 2>/dev/null || echo 0)\" -gt $tailOver ]; then tail -n $tailLines $f; else cat $f; fi 2>/dev/null; ";
                } else {
                    $cmds .= "cat $f 2>/dev/null; ";
                }
            }
            $mark = 'LP_OUT_' . bin2hex(random_bytes(6));   // банер скриптів входу — до маркера (див. sshExec)
            $fz = fopen($tmpZ, 'w+b');
            _sshExecToStream($c, "printf '%s\\n' '$mark'; if command -v gzip >/dev/null 2>&1; then { $cmds} | gzip -1 -c; else { $cmds}; fi", $fz);

            rewind($fz);
            $head = (string)fread($fz, 65536);
            $mp   = strpos($head, $mark . "\n");
            $off  = $mp === false ? 0 : $mp + strlen($mark) + 1;
            fseek($fz, $off);
            $gz = fread($fz, 2) === "\x1f\x8b";
            fseek($fz, $off);
            if ($gz) {
                $z = inflate_init(ZLIB_ENCODING_GZIP);
                while (($chunk = fread($fz, 1048576)) !== false && $chunk !== '') {
                    $o = @inflate_add($z, $chunk, ZLIB_SYNC_FLUSH);
                    if ($o === false) break;
                    fwrite($ft, $o);
                }
                $o = @inflate_add($z, '', ZLIB_FINISH);
                if ($o !== false) fwrite($ft, $o);
            } else {
                stream_copy_to_stream($fz, $ft);
            }
            fclose($fz);
        }
        fclose($ft);
        $text = (string)file_get_contents($tmpT);
    } finally {
        @unlink($tmpZ);
        @unlink($tmpT);
    }

    // Розміри файлів за позиціями роздільників; роздільники → порожні рядки, на місці (без копій)
    preg_match_all('/\n' . $sep . ':(\d+)\n/', $text, $mm, PREG_OFFSET_CAPTURE);
    $n = count($mm[0]);
    for ($k = 0; $k < $n; $k++) {
        $pos  = $mm[0][$k][1];
        $mlen = strlen($mm[0][$k][0]);
        $end  = $k + 1 < $n ? $mm[0][$k + 1][1] : strlen($text);
        $i    = (int)$mm[1][$k][0];
        if (isset($paths[$i])) $sizes[$paths[$i]] = $end - $pos - $mlen;
        for ($j = 0; $j < $mlen; $j++) $text[$pos + $j] = "\n";
    }
    return ['text' => $text, 'sizes' => $sizes];
}

/** Шаблони імен файлів журналів, які показуються для вибору (Linux). */
const LP_LOG_NAMES = ['mail*', 'maillog*', '*access*', '*error*', 'nginx*', 'security*', '*mikrotik*', 'router*.log',
                      'syslog*', 'named*', 'query*', 'bind*'];

/** Журнали сервера для сторінки «Файли» — один SSH-виклик. */
function getLogFiles(array $c): array {
    $dirs = ['/var/log/nginx', '/var/log/apache2', '/var/log/httpd', '/usr/local/nginx/logs',
             '/var/log/named', '/var/log/bind', '/var/log', '/var/log/mikrotik', '/disk1/log', '/flash/log'];
    $q = [];
    foreach ($dirs as $d) $q[] = ['dirs' => [$d], 'depth' => 2, 'names' => LP_LOG_NAMES, 'sort' => 'path', 'limit' => 150, 'tag' => 'std'];
    // /opt/log/postfix/РРРР/ММ/ДД/файл — від найновішого року, щоб свіжі файли не обрізались лімітом
    $q[] = ['dirs' => ['/opt/log/postfix'], 'depth' => 5, 'names' => [], 'sort' => 'path-desc', 'limit' => 2000, 'tag' => 'postfix'];
    return _lpFileRows(sshFindFiles($c, $q));
}

/** Поштові журнали для «Пошук пошти» — один SSH-виклик. */
function getMailLogFiles(array $c): array {
    return _lpFileRows(sshFindFiles($c, [
        ['dirs' => ['/var/log'], 'depth' => 2, 'names' => ['mail*', 'maillog*'], 'sort' => 'path', 'limit' => 100],
        ['dirs' => ['/opt/log/postfix'], 'depth' => 5, 'names' => [], 'sort' => 'path-desc', 'limit' => 2000],
    ]));
}

/** Формат рядків списку, який очікують сторінки (без службових полів). */
function _lpFileRows(array $found): array {
    return array_map(fn($f) => ['path' => $f['path'], 'name' => $f['name'], 'size' => $f['size'], 'dir' => $f['dir'], 'mikrotik' => false], $found);
}


/* ══════════════════════════════════════════════════════════
   Mikrotik RouterOS SSH — окремі функції
   RouterOS не підтримує bash/find/cat/grep — тільки CLI
   ══════════════════════════════════════════════════════════ */

/**
 * Виконати команду в RouterOS CLI і повернути текст відповіді.
 * RouterOS SSH повертає pseudo-terminal output з ANSI-escape — очищаємо.
 */
function sshExecMikrotik(array $c, string $cmd): string {
    // RouterOS не підтримує bash: без 2>&1, без escapeshellarg, без pipe
    if (!empty($c['conn'])) {
        // ext-ssh2: передаємо команду без будь-яких bash-доповнень
        $s = @ssh2_exec($c['conn'], $cmd);
        if (!$s) return '';
        stream_set_blocking($s, true);
        $raw = (string)stream_get_contents($s);
        fclose($s);
    } elseif (!empty($c['shell'])) {
        // shell fallback через sshpass/ssh-keygen — команда як є, без лапок навколо
        $base = "-o StrictHostKeyChecking=no -o ConnectTimeout=15 -o LogLevel=ERROR -p {$c['port']}";
        if ($c['type'] === 'password') {
            $full = "{$c['sshpass']} -p " . escapeshellarg($c['pass'])
                  . " ssh $base " . escapeshellarg("{$c['user']}@{$c['host']}")
                  . " " . escapeshellarg($cmd) . " 2>/dev/null";
        } else {
            $pre = '';
            if (!empty($c['keyPass'])) {
                $apf = _askpass($c['keyPass']);
                if ($apf) $pre = "SSH_ASKPASS_REQUIRE=force SSH_ASKPASS=$apf setsid ";
            } else {
                $base .= " -o PasswordAuthentication=no -o PreferredAuthentications=publickey";
            }
            $full = "{$pre}ssh $base -i " . escapeshellarg($c['key'])
                  . ' ' . escapeshellarg("{$c['user']}@{$c['host']}")
                  . ' ' . escapeshellarg($cmd) . ' 2>/dev/null';
            if (!empty($apf)) @unlink($apf);
        }
        $raw = (string)shell_exec($full);
    } else {
        return '';
    }

    // Очищаємо псевдо-термінал RouterOS:
    // ANSI escape sequences
    $raw = preg_replace('/\x1B\[[0-9;]*[a-zA-Z]/', '', $raw);
    // Carriage returns
    $raw = str_replace("\r", "", $raw);
    return $raw;
}

/**
 * Перевірити чи сервер є Mikrotik
 */
function isMikrotik(array $srv): bool {
    return ($srv['device_type'] ?? 'linux') === 'mikrotik';
}

/**
 * Отримати список "топіків" логів Mikrotik та кількість записів
 * Команда: /log print count-only
 */
function getMikrotikLogInfo(array $conn): array {
    // Спочатку count-only
    $out   = sshExecMikrotik($conn, '/log print count-only');
    $total = (int)trim(preg_replace('/[^0-9]/', '', $out));
    // Якщо 0 — спробуємо просто /log print і рахуємо рядки
    if ($total === 0) {
        $raw   = sshExecMikrotik($conn, '/log print');
        $lines = array_filter(array_map('trim', explode("
", $raw)));
        $total = count($lines);
    }
    return ['total' => $total];
}

/**
 * Читає логи Mikrotik через /log print
 * RouterOS повертає рядки формату:
 *   "mar/09/2026 14:23:01 firewall,info forward: ..."
 *
 * @param array  $conn     SSH connection
 * @param int    $limit    Максимум рядків (RouterOS може мати обмеження ~1000 в пам'яті)
 * @param string $topics   Фільтр по topics: "firewall" | "dhcp" | "" (всі)
 * @param int    $days     Скільки днів брати (0 = все що є в буфері)
 */
function readMikrotikLog(array $conn, int $limit = 2000, string $topics = '', int $days = 0): string {
    $cmd = '/log print';
    if ($topics !== '') {
        $safe = preg_replace('/[^a-zA-Z0-9,_-]/', '', $topics);
        $cmd  = '/log print where topics~"' . $safe . '"';
    }
    $raw = sshExecMikrotik($conn, $cmd);
    return _mtClean($raw);
}

function _mtClean(string $raw): string {
    $out = [];
    foreach (explode("\n", $raw) as $line) {
        $lt = ltrim($line);
        if ($lt === '') continue;
        if (str_starts_with($lt, 'Flags:'))    continue;
        if (str_starts_with($lt, 'Columns:'))  continue;
        if (str_starts_with($lt, '# '))        continue;
        if (preg_match('/^[-=]{3,}/', $lt))    continue;
        if (preg_match('/^[A-Z] - /', $lt))    continue;
        $out[] = $line;
    }
    return implode("\n", $out);
}

/**
 * Отримати список файлів логів на Mikrotik (disk logging)
 * /file print — показує файли на flash/disk
 */
function getMikrotikLogFiles(array $conn): array {
    $out   = sshExecMikrotik($conn, '/file print');
    $files = [];

    // RouterOS /file print: колонка SIZE містить "0", "12345", "81.1KiB" тощо
    // Рядок файлу: " 0   log.0.txt   .txt file   0   2026-03-09 16:48:05"
    foreach (explode("\n", $out) as $line) {
        $line = trim($line);
        // Шукаємо рядки з .txt або .log файлами
        if (!preg_match('/\b(\S+\.(?:txt|log))\b/', $line, $m)) continue;
        $fname = $m[1];

        // Парсимо розмір: число (байти) або "12.5KiB" / "1.2MiB"
        $size = 0;
        if (preg_match('/\b(\d+\.?\d*)\s*(KiB|MiB|GiB|B)\b/i', $line, $sm)) {
            $num = (float)$sm[1];
            $unit = strtoupper($sm[2]);
            $size = (int)match($unit) {
                'KIB' => $num * 1024,
                'MIB' => $num * 1024 * 1024,
                'GIB' => $num * 1024 * 1024 * 1024,
                default => $num,
            };
        } elseif (preg_match('/\s(\d+)\s+\d{4}-/', $line, $sm)) {
            $size = (int)$sm[1];  // байти перед датою
        }

        // Пропускаємо порожні файли (size = 0)
        if ($size === 0) continue;

        $files[] = ['path' => $fname, 'name' => $fname, 'size' => $size, 'mikrotik' => true];
    }
    return $files;
}

/**
 * Читати конкретний файл логу з Mikrotik (/file print file=name.txt)
 */
function readMikrotikFile(array $conn, string $filename): string {
    $safe = preg_replace('/[^a-zA-Z0-9._-]/', '', $filename);
    // В RouterOS 7.x читання файлу: /file print file=name виводить вміст
    // Альтернатива: :put [/file get name contents]
    $raw = sshExecMikrotik($conn, ':put [/file get ' . $safe . ' contents]');
    if (empty(trim($raw))) {
        $raw = sshExecMikrotik($conn, '/file print file=' . $safe);
    }
    return $raw;
}

/* ── private ── */

function _native(string $host, int $port, string $user, string $type,
                 string $pass, string $keyPath, string $keyPass): array {
    $conn = @ssh2_connect($host, $port, ['hostkey'=>'ssh-rsa,ssh-ed25519,ecdsa-sha2-nistp256']);
    if (!$conn) return _fail("Не вдалось підключитись до $host:$port");

    if ($type === 'password') {
        return @ssh2_auth_password($conn, $user, $pass)
            ? ['success'=>true,'conn'=>$conn]
            : _fail("Невірний логін ($user) або пароль");
    }

    if (!is_readable($keyPath)) return _fail("Файл ключа недоступний: $keyPath");
    @chmod($keyPath, 0600);

    $pub = _pubKey($keyPath, $keyPass);
    if ($pub && @ssh2_auth_pubkey_file($conn, $user, $pub, $keyPath, $keyPass ?: null)) {
        if (str_starts_with($pub, sys_get_temp_dir())) @unlink($pub);
        return ['success'=>true,'conn'=>$conn];
    }
    if ($pub && str_starts_with($pub, sys_get_temp_dir())) @unlink($pub);
    // fallback
    return _shell($host, $port, $user, $type, $pass, $keyPath, $keyPass);
}

function _shell(string $host, int $port, string $user, string $type,
                string $pass, string $keyPath, string $keyPass): array {
    $base = "-o StrictHostKeyChecking=no -o ConnectTimeout=10 -o LogLevel=ERROR -p $port";

    if ($type === 'password') {
        $sp = trim((string)shell_exec('which sshpass 2>/dev/null'));
        if (!$sp) return _fail('Потрібен sshpass (apt install sshpass) або PHP ext-ssh2');
        $cmd = "$sp -p " . escapeshellarg($pass) . " ssh $base " . escapeshellarg("$user@$host") . " echo LPOK 2>&1";
        $data = ['type'=>'password','host'=>$host,'port'=>$port,'user'=>$user,'pass'=>$pass,'sshpass'=>$sp];
    } else {
        if (!is_readable($keyPath)) return _fail("Файл ключа не знайдено: $keyPath");
        @chmod($keyPath, 0600);
        $base .= " -o PasswordAuthentication=no -o PreferredAuthentications=publickey";
        $pre  = '';
        $apf  = null;
        if ($keyPass) {
            $apf = _askpass($keyPass);
            if ($apf) $pre = "SSH_ASKPASS_REQUIRE=force SSH_ASKPASS=$apf setsid ";
        }
        $cmd  = "{$pre}ssh $base -i " . escapeshellarg($keyPath) . ' ' . escapeshellarg("$user@$host") . " echo LPOK 2>&1";
        $data = ['type'=>'key','host'=>$host,'port'=>$port,'user'=>$user,'key'=>$keyPath,'keyPass'=>$keyPass];
    }

    $out = (string)shell_exec($cmd);
    if (isset($apf) && $apf) @unlink($apf);

    if (str_contains($out, 'LPOK')) return array_merge(['success'=>true,'shell'=>true], $data);
    return _fail(_sshErr($out));
}

/**
 * Командний рядок ssh/sshpass для shell-режиму.
 * @return array{0:string,1:?string} [рядок, тимчасовий askpass-файл — видалити після виконання]
 */
function _shellCmdLine(array $c, string $cmd, string $stderr = '2>&1'): array {
    $base = "-o StrictHostKeyChecking=no -o ConnectTimeout=15 -o LogLevel=ERROR -p {$c['port']}";
    $apf  = null;
    if ($c['type'] === 'password') {
        $full = "{$c['sshpass']} -p " . escapeshellarg($c['pass']) . " ssh $base "
              . escapeshellarg("{$c['user']}@{$c['host']}") . ' ' . escapeshellarg($cmd) . " $stderr";
    } else {
        $pre = '';
        if (!empty($c['keyPass'])) {
            $apf = _askpass($c['keyPass']);
            if ($apf) $pre = "SSH_ASKPASS_REQUIRE=force SSH_ASKPASS=$apf setsid ";
        } else {
            $base .= " -o PasswordAuthentication=no -o PreferredAuthentications=publickey";
        }
        $full = "{$pre}ssh $base -i " . escapeshellarg($c['key']) . ' '
              . escapeshellarg("{$c['user']}@{$c['host']}") . ' ' . escapeshellarg($cmd) . " $stderr";
    }
    return [$full, $apf ?: null];
}

function _shellCmd(array $c, string $cmd): string {
    [$full, $apf] = _shellCmdLine($c, $cmd);
    $out = (string)shell_exec($full);
    if ($apf) @unlink($apf);   // раніше файл видалявся до запуску ssh — ключі з фразою-паролем не працювали
    return $out;
}

function _pubKey(string $priv, string $pass): ?string {
    if (file_exists($pub = $priv . '.pub')) return $pub;
    $tmp = sys_get_temp_dir() . '/lp_pub_' . md5($priv . getmypid()) . '.pub';
    $cmd = $pass
        ? sprintf("ssh-keygen -y -P %s -f %s > %s 2>&1", escapeshellarg($pass), escapeshellarg($priv), escapeshellarg($tmp))
        : sprintf("ssh-keygen -y -P '' -f %s > %s 2>&1", escapeshellarg($priv), escapeshellarg($tmp));
    shell_exec($cmd);
    if (file_exists($tmp) && filesize($tmp) > 20) {
        $c = trim(file_get_contents($tmp));
        if (str_starts_with($c, 'ssh-') || str_starts_with($c, 'ecdsa-')) return $tmp;
    }
    @unlink($tmp);
    return null;
}

function _askpass(string $p): ?string {
    $f = tempnam(sys_get_temp_dir(), 'lp_ap_');
    if (!$f) return null;
    file_put_contents($f, "#!/bin/sh\nprintf '%s' " . escapeshellarg($p) . "\n");
    chmod($f, 0700);
    return $f;
}

function _sshErr(string $r): string {
    $l = strtolower($r);
    if (str_contains($l,'permission denied'))   return 'Відмовлено в доступі — невірний ключ або логін. ' . trim($r);
    if (str_contains($l,'connection refused'))  return "З'єднання відхилено — перевірте порт";
    if (str_contains($l,'timed out'))           return 'Час очікування вичерпано';
    if (str_contains($l,'no route'))            return 'Хост недоступний';
    if (str_contains($l,'invalid format'))      return 'Невірний формат ключа. Конвертуйте: ssh-keygen -p -f key -m PEM -N ""';
    if (str_contains($l,'bad permissions'))     return 'Права на ключ занадто широкі — виконайте chmod 600';
    if (str_contains($l,'could not resolve'))   return 'Не вдалось розпізнати хостнейм';
    return trim($r) ?: 'Невідома помилка SSH';
}

function _fail(string $e): array { return ['success'=>false,'error'=>$e]; }

/**
 * Визначити gateway за замовчуванням на Linux-сервері через SSH
 * Пробує кілька команд по черзі, повертає IP або порожній рядок
 */
function detectGateway(array $conn): string {
    // Спроба 1: ip route show default
    $out = sshExec($conn, "ip route show default 2>/dev/null | awk '/default/ {print $3; exit}'");
    $gw  = trim($out);
    if (preg_match('/^(\d{1,3}\.){3}\d{1,3}$/', $gw)) return $gw;

    // Спроба 2: ip route get 8.8.8.8
    $out = sshExec($conn, 'ip route get 8.8.8.8 2>/dev/null | awk \'{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}\'');
    $gw  = trim($out);
    if (preg_match('/^(\d{1,3}\.){3}\d{1,3}$/', $gw)) return $gw;

    // Спроба 3: route -n (старіші системи)
    $out = sshExec($conn, "route -n 2>/dev/null | awk '/^0\\.0\\.0\\.0/ {print $2; exit}'");
    $gw  = trim($out);
    if (preg_match('/^(\d{1,3}\.){3}\d{1,3}$/', $gw)) return $gw;

    // Спроба 4: netstat -rn
    $out = sshExec($conn, "netstat -rn 2>/dev/null | awk '/^0\\.0\\.0\\.0/ {print $2; exit}'");
    $gw  = trim($out);
    if (preg_match('/^(\d{1,3}\.){3}\d{1,3}$/', $gw)) return $gw;

    return '';
}
