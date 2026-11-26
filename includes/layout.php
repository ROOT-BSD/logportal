<?php
/* LogPortal — layout.php
   Спільні компоненти сторінок: header, nav, footer
*/

/**
 * Відправляє HTTP security headers для захисту від XSS, clickjacking, MIME-sniffing
 * Викликати на початку кожної сторінки до будь-якого виводу
 */
function sendSecurityHeaders(): void {
    // Захист від clickjacking
    header('X-Frame-Options: DENY');
    // Заборона MIME-sniffing
    header('X-Content-Type-Options: nosniff');
    // XSS-захист (старі браузери)
    header('X-XSS-Protection: 1; mode=block');
    // HTTPS only (якщо HTTPS)
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }
    // Referrer Policy
    header('Referrer-Policy: strict-origin-when-cross-origin');
    // Permissions Policy — вимикаємо непотрібні API
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()');
    // Content Security Policy
    // script-src: 'self' + 'unsafe-inline' потрібен для inline JS (theme toggle тощо)
    // Для повного захисту — перенести inline JS у зовнішні файли та прибрати 'unsafe-inline'
    header(
        "Content-Security-Policy: " .
        "default-src 'self'; " .
        "script-src 'self' 'unsafe-inline'; " .
        "style-src 'self' 'unsafe-inline'; " .
        "img-src 'self' data:; " .
        "font-src 'self'; " .
        "connect-src 'self'; " .
        "frame-ancestors 'none'; " .
        "base-uri 'self'; " .
        "form-action 'self';"
    );
}

/** Назва організації з налаштувань (Адмін → налаштування), для футера. */
require_once __DIR__ . '/version.php';

function orgName(): string {
    static $name = null;
    if ($name !== null) return $name;
    $name = 'УІТ НКРЕКП';
    try {
        $r = getDB()->query("SELECT value FROM settings WHERE key='org_name'");
        $v = $r ? $r->fetchColumn() : false;
        if ($v !== false && trim($v) !== '') $name = trim($v);
    } catch (\Throwable $e) {}
    return $name;
}

/**
 * Вигляд — як у ITSM System та VPN-GW: Bootstrap 5.3 (локально, css/bootstrap.min.css),
 * темне верхнє меню, світлий фон, container, футер «LogPortal vX».
 */
function renderNav(array $user, string $active = '', int $sid = 0): void {
    $sidQ  = $sid ? "?sid=$sid" : '';
    $items = [['servers', 'servers.php', 'Сервери']];
    if ($sid) {
        $items[] = ['logs', "logs.php$sidQ", 'Файли'];
        $items[] = ['mail', "mail_search.php$sidQ", 'Пошта'];
    }
    $items[] = ['threats',  "threats.php$sidQ",      'Загрози'];
    $items[] = ['vpn',      "vpn.php$sidQ",          'VPN'];
    $items[] = ['addrlist', "address_list.php$sidQ", 'Address List'];
    $items[] = ['add',      'server_add.php',        'Додати сервер'];
    if (($user['role'] ?? '') === 'admin') $items[] = ['admin', 'admin.php', 'Адмін-панель'];
    ?>
<nav class="navbar navbar-expand navbar-dark bg-dark">
    <div class="container flex-wrap">
        <a class="navbar-brand" href="servers.php">LogPortal</a>
        <ul class="navbar-nav me-auto flex-wrap">
<?php foreach ($items as [$key, $href, $label]): $on = $active === $key; ?>
            <li class="nav-item"><a class="nav-link<?= $on ? ' active' : '' ?>" href="<?= htmlspecialchars($href) ?>"<?= $on ? ' aria-current="page"' : '' ?>><?= htmlspecialchars($label) ?></a></li>
<?php endforeach; ?>
        </ul>
        <div class="d-flex align-items-center">
            <button type="button" class="btn btn-link text-light text-decoration-none p-0 me-3" id="themeToggle" onclick="toggleTheme()" title="Змінити тему" aria-label="Змінити тему"><span id="themeIcon">🌙</span></button>
            <span class="navbar-text text-light small me-3"><?= htmlspecialchars($user['username'] ?? '') ?> (<?= htmlspecialchars($user['role'] ?? '') ?>)</span>
            <a href="logout.php" class="btn btn-outline-light btn-sm">Вийти</a>
        </div>
    </div>
</nav>
<?php }

function renderFooter(): void { ?>
<footer class="text-center text-muted small py-3">LogPortal v<?= LP_VERSION ?> · <?= htmlspecialchars(orgName()) ?></footer>
<?php renderThemeScript(); }

/**
 * Тема: Bootstrap 5.3 data-bs-theme (light/dark), вибір зберігається в localStorage('lp_theme').
 * Ранній виклик у <head> кожної сторінки ставить атрибут до відмальовування (без мигання).
 */
function renderThemeScript(): void { ?>
<script>
function applyTheme(theme) {
  document.documentElement.setAttribute('data-bs-theme', theme);
  var icon = document.getElementById('themeIcon');
  if (icon) icon.textContent = theme === 'dark' ? '☀️' : '🌙';
  var label = document.getElementById('themeLabel');
  if (label) label.textContent = theme === 'dark' ? 'Світла тема' : 'Темна тема';
}
function toggleTheme() {
  var next = document.documentElement.getAttribute('data-bs-theme') === 'dark' ? 'light' : 'dark';
  try { localStorage.setItem('lp_theme', next); } catch (e) {}
  applyTheme(next);
}
(function () { var t = 'light'; try { t = localStorage.getItem('lp_theme') || 'light'; } catch (e) {} applyTheme(t); })();
</script>
<?php }
