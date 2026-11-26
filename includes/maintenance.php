<?php
/**
 * LogPortal — резервні копії та оновлення ПЗ (Адмін-панель → «Резервні копії» / «Оновлення»).
 *
 * Резервна копія — zip-архів, зашифрований AES-256 паролем з налаштувань
 * (відкривається 7-Zip / unzip з підтримкою AES). Містить повний знімок застосунку:
 * код, data/logportal.db (узгоджена копія через VACUUM INTO), uploads/keys/, config.php.
 * Розпакування копії поверх каталогу застосунку повертає його до стану на момент копії.
 *
 * Оновлення — zip-архів релізу + SHA-256. Перед заміною файлів: перевірка суми,
 * структури, версії, прав на запис і автоматична копія «перед оновленням».
 * Файли замінюються по одному (запис у тимчасовий файл + rename); при помилці
 * вже замінені файли повертаються з резервних. config.php, data/ та uploads/ не змінюються.
 */
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/version.php';

const LP_UPDATE_MAX_MB   = 50;
const LP_BACKUP_KEEP_DEF = 10;
/** Шляхи (відносно кореня застосунку), які оновлення ніколи не змінює і копія не бере з коду */
const LP_PROTECTED = ['config.php', 'data/', 'uploads/', '.git/'];

function lpRoot(): string { return realpath(__DIR__ . '/..'); }

function lpBackupDir(): string {
    $d = defined('BACKUP_DIR') ? BACKUP_DIR : dirname(DB_PATH) . '/backups';
    if (!is_dir($d)) @mkdir($d, 0750, true);
    return rtrim($d, '/');
}

function lpTmpDir(): string {
    $d = dirname(DB_PATH) . '/tmp';
    if (!is_dir($d)) @mkdir($d, 0750, true);
    return $d;
}

/* ── Налаштування (prepared-запити) ───────────────────────────────── */

function lpSetting(string $key, string $default = ''): string {
    $st = getDB()->prepare("SELECT value FROM settings WHERE key=?");
    $st->execute([$key]);
    $v = $st->fetchColumn();
    return ($v === false || $v === null) ? $default : (string)$v;
}

function lpSetSetting(string $key, string $value): void {
    getDB()->prepare("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)")->execute([$key, $value]);
}

function lpBackupPassword(): string {
    $enc = lpSetting('backup_password');
    return $enc === '' ? '' : (string)decrypt($enc);
}

function lpBackupKeep(): int {
    $k = (int)lpSetting('backup_keep', (string)LP_BACKUP_KEEP_DEF);
    return max(1, min(100, $k));
}

/* ── Журнал операцій ──────────────────────────────────────────────── */

function lpMaintLog(string $kind, string $by, bool $ok, string $version, string $message): void {
    $db = getDB();
    $db->exec("CREATE TABLE IF NOT EXISTS maintenance_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts DATETIME DEFAULT CURRENT_TIMESTAMP,
        kind TEXT NOT NULL, by_user TEXT, ok INTEGER NOT NULL, version TEXT, message TEXT)");
    $db->prepare("INSERT INTO maintenance_log(kind,by_user,ok,version,message) VALUES(?,?,?,?,?)")
       ->execute([$kind, $by, $ok ? 1 : 0, $version, mb_substr($message, 0, 2000)]);
}

/** @return list<array<string,mixed>> */
function lpMaintHistory(string $kind, int $limit = 15): array {
    $db = getDB();
    $exists = $db->query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='maintenance_log'")->fetchColumn();
    if (!$exists) return [];
    $st = $db->prepare("SELECT * FROM maintenance_log WHERE kind=? ORDER BY id DESC LIMIT ?");
    $st->execute([$kind, $limit]);
    return $st->fetchAll();
}

/* ── Обхід файлів застосунку ──────────────────────────────────────── */

function lpIsProtected(string $rel): bool {
    foreach (LP_PROTECTED as $p) {
        if ($rel === rtrim($p, '/') || str_starts_with($rel, $p)) return true;
    }
    return false;
}

/** Файли коду (без захищених шляхів), відносні шляхи. @return list<string> */
function lpCodeFiles(string $root): array {
    $out = [];
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::LEAVES_ONLY
    );
    foreach ($it as $f) {
        if (!$f->isFile() || $f->isLink()) continue;
        $rel = substr($f->getPathname(), strlen($root) + 1);
        $rel = str_replace('\\', '/', $rel);
        if (lpIsProtected($rel)) continue;
        $out[] = $rel;
    }
    sort($out);
    return $out;
}

/* ── Резервні копії ───────────────────────────────────────────────── */

const LP_BACKUP_RE = '/^logportal-\d{8}-\d{6}-(manual|auto|preupdate)\.zip$/';

/** @return list<array{name:string,size:int,mtime:int,kind:string}> */
function lpBackupList(): array {
    $out = [];
    foreach (glob(lpBackupDir() . '/logportal-*.zip') ?: [] as $p) {
        $n = basename($p);
        if (!preg_match(LP_BACKUP_RE, $n, $m)) continue;
        $out[] = ['name' => $n, 'size' => (int)filesize($p), 'mtime' => (int)filemtime($p), 'kind' => $m[1]];
    }
    usort($out, fn($a, $b) => strcmp($b['name'], $a['name']));
    return $out;
}

/** Повний шлях до копії за іменем або null (ім'я перевіряється за шаблоном — без path traversal). */
function lpBackupPath(string $name): ?string {
    if (!preg_match(LP_BACKUP_RE, $name)) return null;
    $p = lpBackupDir() . '/' . $name;
    return is_file($p) ? $p : null;
}

function lpBackupDelete(string $name): bool {
    $p = lpBackupPath($name);
    return $p !== null && @unlink($p);
}

/**
 * Створити резервну копію.
 * @param string $kind manual|auto|preupdate
 * @return array{ok:bool,name?:string,error?:string,size?:int}
 */
function lpBackupCreate(string $kind, string $by): array {
    try {
        $res = _lpBackupCreate($kind);
    } catch (\Throwable $e) {
        $res = ['ok' => false, 'error' => 'Внутрішня помилка: ' . $e->getMessage() . ' (' . basename($e->getFile()) . ':' . $e->getLine() . ')'];
    }
    lpMaintLog('backup', $by, $res['ok'], LP_VERSION,
        $res['ok'] ? ($res['name'] . ' (' . lpFmtSize($res['size']) . ')' . ($kind === 'preupdate' ? ' — перед оновленням' : ''))
                   : $res['error']);
    if ($res['ok']) lpBackupPrune();
    return $res;
}

function _lpBackupCreate(string $kind): array {
    if (!in_array($kind, ['manual', 'auto', 'preupdate'], true)) return ['ok' => false, 'error' => 'Невідомий тип копії'];
    if (($why = lpZipMissing()) !== null) return ['ok' => false, 'error' => $why];
    $pass = lpBackupPassword();
    if ($pass === '') return ['ok' => false, 'error' => 'Не задано пароль шифрування резервних копій'];

    $dir = lpBackupDir();
    if (!is_dir($dir) || !is_writable($dir)) return ['ok' => false, 'error' => "Каталог копій недоступний для запису: $dir"];

    $root = lpRoot();
    $name = 'logportal-' . date('Ymd-His') . "-$kind.zip";
    $dest = "$dir/$name";
    $part = "$dest.part";
    $dbCopy = lpTmpDir() . '/backup-' . bin2hex(random_bytes(6)) . '.db';

    try {
        // Узгоджена копія SQLite навіть під час запису (WAL)
        getDB()->exec("VACUUM INTO " . getDB()->quote($dbCopy));

        $zip = new ZipArchive();
        if ($zip->open($part, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
            throw new RuntimeException('Не вдалось створити архів');
        }
        $zip->setPassword($pass);
        $add = function (string $file, string $entry) use ($zip): void {
            if (!$zip->addFile($file, $entry)) throw new RuntimeException("Не вдалось додати $entry");
            $zip->setEncryptionName($entry, ZipArchive::EM_AES_256);
        };

        $files = lpCodeFiles($root);
        foreach ($files as $rel) $add("$root/$rel", $rel);

        $dbReal = realpath(DB_PATH) ?: DB_PATH;
        $relDb  = str_starts_with($dbReal, $root . '/') ? substr($dbReal, strlen($root) + 1) : 'data/logportal.db';
        $add($dbCopy, $relDb);
        if (is_file("$root/config.php")) $add("$root/config.php", 'config.php');
        $keyDir = rtrim(KEY_UPLOAD_DIR, '/');
        $keyCount = 0;
        if (is_dir($keyDir)) {
            foreach (scandir($keyDir) ?: [] as $k) {
                if ($k === '.' || $k === '..' || !is_file("$keyDir/$k")) continue;
                $add("$keyDir/$k", 'uploads/keys/' . $k);
                $keyCount++;
            }
        }
        $manifest = json_encode([
            'app' => 'logportal', 'version' => LP_VERSION, 'kind' => $kind,
            'created' => date('c'), 'host' => gethostname(),
            'files' => count($files), 'keys' => $keyCount, 'db' => $relDb,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
        $zip->addFromString('logportal-backup.json', $manifest);
        $zip->setEncryptionName('logportal-backup.json', ZipArchive::EM_AES_256);

        if (!$zip->close()) throw new RuntimeException('Помилка запису архіву: ' . $zip->getStatusString());
        @chmod($part, 0640);
        if (!rename($part, $dest)) throw new RuntimeException('Не вдалось зберегти архів');
        return ['ok' => true, 'name' => $name, 'size' => (int)filesize($dest)];
    } catch (\Throwable $e) {
        @unlink($part);
        return ['ok' => false, 'error' => $e->getMessage()];
    } finally {
        @unlink($dbCopy);
    }
}

/** Залишити останні N копій (manual/auto; «перед оновленням» — окремо, теж N). */
function lpBackupPrune(): void {
    $keep = lpBackupKeep();
    $byKind = [];
    foreach (lpBackupList() as $b) $byKind[$b['kind'] === 'preupdate' ? 'pre' : 'reg'][] = $b;
    foreach ($byKind as $list) {
        foreach (array_slice($list, $keep) as $old) @unlink(lpBackupDir() . '/' . $old['name']);
    }
}

/** Причина, чому ZIP недоступний, або null. Потрібне розширення php-zip з libzip ≥ 1.2 (AES). */
function lpZipMissing(): ?string {
    $pkg = 'php' . PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '-zip';
    if (!class_exists('ZipArchive')) {
        return "Не встановлено PHP-розширення zip. Виконайте на сервері: sudo apt install $pkg і перезапустіть Apache / PHP-FPM";
    }
    if (!defined('ZipArchive::EM_AES_256')) {
        return "PHP-розширення zip зібране без підтримки AES-256 (потрібна libzip ≥ 1.2): оновіть $pkg";
    }
    return null;
}

function lpFmtSize(int $b): string {
    if ($b >= 1048576) return number_format($b / 1048576, 1, ',', ' ') . ' МБ';
    return number_format($b / 1024, 0, ',', ' ') . ' КБ';
}

/* ── Оновлення ────────────────────────────────────────────────────── */

/** Версія з вмісту includes/version.php */
function lpParseVersion(string $php): ?string {
    return preg_match("/LP_VERSION['\"]\\s*,\\s*['\"](\\d+\\.\\d+\\.\\d+[\\w.-]*)['\"]/", $php, $m) ? $m[1] : null;
}

/** SHA-256 з файла .sha256 (формат sha256sum) або з тексту. */
function lpParseSha256(string $text): ?string {
    return preg_match('/\b([0-9a-fA-F]{64})\b/', $text, $m) ? strtolower($m[1]) : null;
}

function lpUploadError(int $code): string {
    return match ($code) {
        UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE => 'Файл більший за дозволений (upload_max_filesize / post_max_size у php.ini)',
        UPLOAD_ERR_PARTIAL  => 'Файл завантажено частково',
        UPLOAD_ERR_NO_FILE  => 'Файл не вибрано',
        UPLOAD_ERR_NO_TMP_DIR, UPLOAD_ERR_CANT_WRITE => 'Сервер не може зберегти завантажений файл',
        default => 'Помилка завантаження файла',
    };
}

/**
 * Перевірити архів релізу.
 * @return array{ok:bool,error?:string,version?:string,prefix?:string,entries?:list<array{i:int,rel:string}>}
 */
function lpUpdateInspect(string $zipPath): array {
    $zip = new ZipArchive();
    if ($zip->open($zipPath, ZipArchive::CHECKCONS) !== true) return ['ok' => false, 'error' => 'Файл не є коректним ZIP-архівом'];
    try {
        $names = [];
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $n = (string)$zip->getNameIndex($i);
            if ($n === '' || str_contains($n, "\0") || str_contains($n, '\\') || str_starts_with($n, '/')
                || preg_match('#(^|/)\.\.(/|$)#', $n)) {
                return ['ok' => false, 'error' => "Небезпечний шлях в архіві: $n"];
            }
            $opsys = 0; $attr = 0;
            if ($zip->getExternalAttributesIndex($i, $opsys, $attr) && $opsys === ZipArchive::OPSYS_UNIX
                && (($attr >> 16) & 0170000) === 0120000) {
                return ['ok' => false, 'error' => "Архів містить символьне посилання: $n"];
            }
            $names[$i] = $n;
        }
        // Корінь релізу: «logportal/…» (git archive --prefix) або файли прямо в корені
        $prefix = '';
        if (!in_array('index.php', $names, true)) {
            foreach ($names as $n) {
                if (preg_match('#^([^/]+/)index\.php$#', $n, $m)) { $prefix = $m[1]; break; }
            }
        }
        foreach (['index.php', 'admin.php', 'includes/layout.php', 'includes/version.php'] as $req) {
            if (!in_array($prefix . $req, $names, true)) {
                return ['ok' => false, 'error' => "Це не архів LogPortal: відсутній $req"];
            }
        }
        $ver = lpParseVersion((string)$zip->getFromName($prefix . 'includes/version.php'));
        if ($ver === null) return ['ok' => false, 'error' => 'Не вдалось визначити версію (includes/version.php)'];

        $entries = [];
        foreach ($names as $i => $n) {
            if ($prefix !== '' && !str_starts_with($n, $prefix)) continue;
            $rel = substr($n, strlen($prefix));
            if ($rel === '' || str_ends_with($rel, '/') || lpIsProtected($rel)) continue;
            $entries[] = ['i' => $i, 'rel' => $rel];
        }
        return ['ok' => true, 'version' => $ver, 'prefix' => $prefix, 'entries' => $entries];
    } finally {
        $zip->close();
    }
}

/**
 * Застосувати оновлення.
 * @return array{ok:bool,message:string}
 */
function lpUpdateApply(string $zipPath, string $expectedSha, bool $allowSame, string $by): array {
    if (($why = lpZipMissing()) !== null) {
        $res = ['ok' => false, 'message' => $why];
    } else {
        try {
            $res = _lpUpdateApply($zipPath, $expectedSha, $allowSame, $by);
        } catch (\Throwable $e) {
            $res = ['ok' => false, 'message' => 'Внутрішня помилка оновлення: ' . $e->getMessage() . ' (' . basename($e->getFile()) . ':' . $e->getLine() . ')'];
        }
    }
    lpMaintLog('update', $by, $res['ok'], $res['version'] ?? '', $res['message']);
    return $res;
}

function _lpUpdateApply(string $zipPath, string $expectedSha, bool $allowSame, string $by): array {
    $actual = hash_file('sha256', $zipPath);
    if (!hash_equals($expectedSha, (string)$actual)) {
        return ['ok' => false, 'message' => "Контрольна сума не збігається: очікувалось $expectedSha, отримано $actual"];
    }
    $info = lpUpdateInspect($zipPath);
    if (!$info['ok']) return ['ok' => false, 'message' => $info['error']];
    $new = $info['version'];
    $cmp = version_compare($new, LP_VERSION);
    if ($cmp <= 0 && !$allowSame) {
        return ['ok' => false, 'version' => $new, 'message' => $cmp === 0
            ? "Версія $new вже встановлена (позначте «перевстановити», щоб продовжити)"
            : "Архів містить старішу версію $new (встановлено " . LP_VERSION . ")"];
    }

    // Права на запис — перевіряємо все до того, як щось змінювати
    $root = lpRoot();
    $denied = [];
    foreach ($info['entries'] as $e) {
        $t = "$root/{$e['rel']}";
        $ok = is_file($t) ? is_writable($t) && is_writable(dirname($t)) : _lpCanCreate($t, $root);
        if (!$ok) $denied[] = $e['rel'];
    }
    if ($denied) {
        $user = function_exists('posix_geteuid') ? (posix_getpwuid(posix_geteuid())['name'] ?? 'www-data') : 'www-data';
        return ['ok' => false, 'version' => $new, 'message' =>
            'Немає прав на запис у каталог застосунку (' . count($denied) . ' файл(ів), напр. ' . $denied[0] . '). '
            . "Виконайте на сервері: sudo chown -R $user:$user $root"];
    }

    // Копія перед оновленням (обов'язково)
    $bk = lpBackupCreate('preupdate', $by);
    if (!$bk['ok']) return ['ok' => false, 'version' => $new, 'message' => 'Оновлення скасовано — не вдалось створити резервну копію: ' . $bk['error']];

    $zip = new ZipArchive();
    if ($zip->open($zipPath) !== true) return ['ok' => false, 'version' => $new, 'message' => 'Не вдалось відкрити архів'];
    $rollback = lpTmpDir() . '/rollback-' . bin2hex(random_bytes(6));
    @mkdir($rollback, 0700, true);
    $done = []; // rel => had_original
    $changed = 0; $added = 0;
    try {
        foreach ($info['entries'] as $e) {
            $rel = $e['rel'];
            $t = "$root/$rel";
            $content = $zip->getFromIndex($e['i']);
            if ($content === false) throw new RuntimeException("Не вдалось прочитати $rel з архіву");
            $had = is_file($t);
            if ($had && hash_equals((string)hash_file('sha256', $t), hash('sha256', $content))) continue; // без змін
            if ($had) {
                @mkdir(dirname("$rollback/$rel"), 0700, true);
                if (!copy($t, "$rollback/$rel")) throw new RuntimeException("Не вдалось зберегти $rel для відкату");
            } elseif (!is_dir(dirname($t)) && !@mkdir(dirname($t), 0755, true)) {
                throw new RuntimeException("Не вдалось створити каталог для $rel");
            }
            $tmp = "$t.lpnew";
            if (file_put_contents($tmp, $content) === false) throw new RuntimeException("Не вдалось записати $rel");
            @chmod($tmp, str_ends_with($rel, '.sh') ? 0755 : 0644);
            if (!rename($tmp, $t)) { @unlink($tmp); throw new RuntimeException("Не вдалось замінити $rel"); }
            $done[$rel] = $had;
            $had ? $changed++ : $added++;
        }
    } catch (\Throwable $ex) {
        // Відкат уже замінених файлів
        foreach ($done as $rel => $had) {
            $had ? @copy("$rollback/$rel", "$root/$rel") : @unlink("$root/$rel");
        }
        $zip->close();
        _lpRmTree($rollback);
        return ['ok' => false, 'version' => $new, 'message' => 'Оновлення не завершено, зміни скасовано: ' . $ex->getMessage()
            . ". Резервна копія: {$bk['name']}"];
    }
    $zip->close();
    _lpRmTree($rollback);
    if (function_exists('opcache_reset')) @opcache_reset();

    return ['ok' => true, 'version' => $new, 'message' =>
        'Встановлено версію ' . $new . ' (було ' . LP_VERSION . "): змінено $changed, додано $added файл(ів). Резервна копія: {$bk['name']}"];
}

function _lpCanCreate(string $path, string $root): bool {
    $d = dirname($path);
    while (!is_dir($d) && strlen($d) > strlen($root)) $d = dirname($d);
    return is_writable($d);
}

function _lpRmTree(string $dir): void {
    if (!is_dir($dir)) return;
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $f) $f->isDir() && !$f->isLink() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
    @rmdir($dir);
}
