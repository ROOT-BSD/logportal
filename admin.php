<?php
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/ssh.php';
require_once __DIR__ . '/includes/layout.php';
require_once __DIR__ . '/includes/maintenance.php';
requireAuth();
sendSecurityHeaders();
$user = currentUser();
if ($user['role'] !== 'admin') { header('Location: servers.php'); exit; }

$db  = getDB();
$msg = '';
$err = '';

// Повідомлення після перенаправлення (PRG) — резервні копії та оновлення
if (!empty($_SESSION['admin_flash'])) {
    [$fk, $ft] = $_SESSION['admin_flash'];
    unset($_SESSION['admin_flash']);
    if ($fk === 'ok') $msg = $ft; else $err = $ft;
}
function adminRedirect(string $tab, bool $ok, string $text): never {
    $_SESSION['admin_flash'] = [$ok ? 'ok' : 'err', $text];
    header('Location: admin.php?tab=' . rawurlencode($tab));
    exit;
}

// ── Завантаження резервної копії (GET, лише адміністратор) ──
if (isset($_GET['download_backup'])) {
    $bp = lpBackupPath((string)$_GET['download_backup']);
    if ($bp === null) { http_response_code(404); exit('Копію не знайдено'); }
    while (ob_get_level()) ob_end_clean();
    header('Content-Type: application/zip');
    header('Content-Disposition: attachment; filename="' . basename($bp) . '"');
    header('Content-Length: ' . filesize($bp));
    header('Cache-Control: no-store');
    readfile($bp);
    exit;
}

// ── Дії ──
$action = $_POST['action'] ?? '';
$tabs   = ['users', 'servers', 'create', 'backups', 'update'];
$activeTab = in_array($_GET['tab'] ?? '', $tabs, true) ? $_GET['tab'] : 'users';

// Усі POST-дії адмін-панелі — лише з CSRF-токеном сесії
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !csrfValid()) {
    $tooBig = empty($_POST) && (int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 0;
    $why = $tooBig
        ? 'Запит більший за post_max_size у php.ini (' . ini_get('post_max_size') . ') — збільште ліміт для завантаження архіву'
        : 'Сторінка застаріла (CSRF-токен). Оновіть сторінку та повторіть дію.';
    if (in_array($action, ['detect_gateway', 'save_gateway'], true)) {
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => $why]); exit;
    }
    $err = $why;
    $action = '';
    if ($tooBig) $activeTab = 'update';
}

// ── Резервні копії ──
if ($action === 'backup_create') {
    $r = lpBackupCreate('manual', $user['username']);
    adminRedirect('backups', $r['ok'], $r['ok'] ? "Резервну копію створено: {$r['name']} (" . lpFmtSize($r['size']) . ')' : 'Копію не створено: ' . $r['error']);
}
if ($action === 'backup_delete') {
    $name = (string)($_POST['name'] ?? '');
    $ok = lpBackupDelete($name);
    if ($ok) lpMaintLog('backup', $user['username'], true, LP_VERSION, "Видалено $name");
    adminRedirect('backups', $ok, $ok ? "Копію $name видалено" : 'Копію не знайдено');
}
if ($action === 'backup_settings') {
    $p1 = (string)($_POST['backup_password'] ?? '');
    $p2 = (string)($_POST['backup_password2'] ?? '');
    $keep = max(1, min(100, (int)($_POST['backup_keep'] ?? LP_BACKUP_KEEP_DEF)));
    if ($p1 !== '' || $p2 !== '') {
        if ($p1 !== $p2)        adminRedirect('backups', false, 'Паролі не збігаються');
        if (strlen($p1) < 10)   adminRedirect('backups', false, 'Пароль копій — мінімум 10 символів');
        lpSetSetting('backup_password', encrypt($p1));
    }
    lpSetSetting('backup_keep', (string)$keep);
    adminRedirect('backups', true, 'Налаштування резервних копій збережено');
}

// ── Оновлення ПЗ ──
if ($action === 'update_apply') {
    $f = $_FILES['archive'] ?? null;
    if (!$f || ($f['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
        adminRedirect('update', false, 'Архів: ' . lpUploadError((int)($f['error'] ?? UPLOAD_ERR_NO_FILE)));
    }
    if (strtolower(pathinfo((string)$f['name'], PATHINFO_EXTENSION)) !== 'zip') adminRedirect('update', false, 'Потрібен ZIP-архів релізу');
    if ($f['size'] > LP_UPDATE_MAX_MB * 1024 * 1024) adminRedirect('update', false, 'Архів більший за ' . LP_UPDATE_MAX_MB . ' МБ');
    $sha = null;
    $cf = $_FILES['checksum'] ?? null;
    if ($cf && ($cf['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK && $cf['size'] < 4096) {
        $sha = lpParseSha256((string)file_get_contents($cf['tmp_name']));
    }
    $sha ??= lpParseSha256((string)($_POST['sha256'] ?? ''));
    if ($sha === null) adminRedirect('update', false, 'Вкажіть SHA-256 архіву: файл .sha256 або 64 шістнадцяткові символи');

    @set_time_limit(300);
    $r = lpUpdateApply($f['tmp_name'], $sha, !empty($_POST['allow_same']), $user['username']);
    adminRedirect('update', $r['ok'], $r['message']);
}

if ($action === 'save_settings') {
    $smtpHost = trim($_POST['smtp_host'] ?? '');
    $smtpPort = trim($_POST['smtp_port'] ?? '25');
    $smtpUser = trim($_POST['smtp_user'] ?? '');
    $smtpPass = trim($_POST['smtp_pass'] ?? '');
    $smtpFrom = trim($_POST['smtp_from'] ?? '');
    $alertTo  = trim($_POST['alert_to']  ?? '');
    $orgName  = trim($_POST['org_name']  ?? '');
    $stmt = $db->prepare("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)");
    $stmt->execute(['smtp_host', $smtpHost]);
    $stmt->execute(['smtp_port', $smtpPort]);
    $stmt->execute(['smtp_user', $smtpUser]);
    if ($smtpPass !== '') $stmt->execute(['smtp_pass', encrypt($smtpPass)]);
    $stmt->execute(['smtp_from', $smtpFrom]);
    $stmt->execute(['alert_to',  $alertTo]);
    if ($orgName !== '') $stmt->execute(['org_name', $orgName]);
    $msg = 'Налаштування збережено';
}
$smtpHost = lpSetting('smtp_host');
$smtpPort = lpSetting('smtp_port') ?: '25';
$smtpUser = lpSetting('smtp_user');
$smtpPassEnc = lpSetting('smtp_pass');
$smtpFrom = lpSetting('smtp_from');
$alertTo  = lpSetting('alert_to');
$orgName  = lpSetting('org_name') ?: 'УІТ НКРЕКП';

if ($action === 'delete_user') {
    $uid = (int)($_POST['uid'] ?? 0);
    if ($uid === $user['id']) { $err = 'Не можна видалити свій власний акаунт'; }
    elseif ($uid < 1)         { $err = 'Невірний ID'; }
    else {
        $db->prepare("DELETE FROM users WHERE id=?")->execute([$uid]);
        $msg = 'Користувача видалено';
    }
}
elseif ($action === 'change_role') {
    $uid  = (int)($_POST['uid']  ?? 0);
    $role = $_POST['role'] ?? 'user';
    if (!in_array($role, ['admin','user'], true)) { $err = 'Невірна роль'; }
    elseif ($uid === $user['id'])                 { $err = 'Не можна змінити свою роль'; }
    else {
        $db->prepare("UPDATE users SET role=? WHERE id=?")->execute([$role, $uid]);
        $msg = 'Роль змінено';
    }
}
elseif ($action === 'reset_password') {
    $uid  = (int)($_POST['uid'] ?? 0);
    $newp = trim($_POST['new_password'] ?? '');
    if (strlen($newp) < 6) { $err = 'Пароль — мінімум 6 символів'; }
    else {
        $db->prepare("UPDATE users SET password=? WHERE id=?")->execute([password_hash($newp, PASSWORD_DEFAULT), $uid]);
        $msg = 'Пароль скинуто';
    }
}
elseif ($action === 'create_user') {
    $err = doRegister(
        trim($_POST['username']   ?? ''),
        trim($_POST['password']   ?? ''),
        trim($_POST['password2']  ?? ''),
        trim($_POST['email']      ?? '')
    );
    if (!$err) {
        // Якщо треба — виставляємо роль admin
        if (($_POST['role'] ?? 'user') === 'admin') {
            $newId = $db->lastInsertId();
            $db->prepare("UPDATE users SET role='admin' WHERE id=?")->execute([$newId]);
        }
        $msg = "Користувача «{$_POST['username']}» створено";
    }
} elseif ($action === 'delete_server') {
    $sid = (int)($_POST['sid'] ?? 0);
    $db->prepare("DELETE FROM servers WHERE id=?")->execute([$sid]);
    $msg = 'Сервер видалено';
} elseif ($action === 'clear_sessions') {
    $sid = (int)($_POST['sid'] ?? 0);
    if ($sid) $db->prepare("DELETE FROM log_sessions WHERE server_id=?")->execute([$sid]);
    else      $db->exec("DELETE FROM log_sessions");
    $msg = 'Сесії аналізу очищено';
} elseif ($action === 'detect_gateway') {
    // AJAX: визначити gateway для сервера
    header('Content-Type: application/json');
    $sid = (int)($_POST['sid'] ?? 0);
    if (!$sid) { echo json_encode(['ok'=>false,'error'=>'Не вказано сервер']); exit; }
    $srvRow = $db->prepare("SELECT * FROM servers WHERE id=?");
    $srvRow->execute([$sid]);
    $srvRow = $srvRow->fetch(PDO::FETCH_ASSOC);
    if (!$srvRow) { echo json_encode(['ok'=>false,'error'=>'Сервер не знайдено']); exit; }
    if (($srvRow['device_type'] ?? 'linux') !== 'linux') {
        echo json_encode(['ok'=>false,'error'=>'Gateway визначається тільки для Linux серверів']); exit;
    }
    $conn = sshConnect($srvRow);
    if (!$conn['success']) {
        echo json_encode(['ok'=>false,'error'=>'SSH: '.($conn['error'] ?? 'помилка підключення')]); exit;
    }
    $gw = detectGateway($conn);
    if ($gw === '') {
        echo json_encode(['ok'=>false,'error'=>'Не вдалось визначити gateway (команди ip route / route -n не повернули результат)']); exit;
    }
    $db->prepare("UPDATE servers SET gateway=? WHERE id=?")->execute([$gw, $sid]);
    echo json_encode(['ok'=>true,'gateway'=>$gw,'msg'=>"Gateway визначено: {$gw}"]); exit;
} elseif ($action === 'save_gateway') {
    // Зберегти gateway вручну
    header('Content-Type: application/json');
    $sid = (int)($_POST['sid'] ?? 0);
    $gw  = trim($_POST['gateway'] ?? '');
    if (!$sid) { echo json_encode(['ok'=>false,'error'=>'Не вказано сервер']); exit; }
    if ($gw !== '' && !preg_match('/^(\d{1,3}\.){3}\d{1,3}$/', $gw)) {
        echo json_encode(['ok'=>false,'error'=>'Невірний формат IP']); exit;
    }
    $db->prepare("UPDATE servers SET gateway=? WHERE id=?")->execute([$gw, $sid]);
    echo json_encode(['ok'=>true,'gateway'=>$gw,'msg'=>$gw ? "Gateway збережено: {$gw}" : 'Gateway очищено']); exit;
}

// ── Дані ──
$users   = $db->query("SELECT u.*,
    (SELECT COUNT(*) FROM servers s WHERE s.user_id=u.id) AS srv_count,
    (SELECT COUNT(*) FROM log_sessions ls JOIN servers s ON ls.server_id=s.id WHERE s.user_id=u.id) AS sess_count
    FROM users u ORDER BY u.created_at DESC")->fetchAll();

$servers = $db->query("SELECT s.*, u.username,
    (SELECT COUNT(*) FROM log_sessions ls WHERE ls.server_id=s.id) AS sess_count
    FROM servers s JOIN users u ON s.user_id=u.id ORDER BY s.created_at DESC")->fetchAll();

$stats = $db->query("
    SELECT
      (SELECT COUNT(*) FROM users) AS total_users,
      (SELECT COUNT(*) FROM users WHERE role='admin') AS admin_count,
      (SELECT COUNT(*) FROM servers) AS total_servers,
      (SELECT COUNT(*) FROM log_sessions) AS total_sessions,
      (SELECT COUNT(*) FROM servers WHERE status='online') AS online_servers,
      (SELECT MAX(analyzed_at) FROM log_sessions) AS last_analysis
")->fetch();
?>
<!DOCTYPE html>
<html lang="uk">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Адмінка — LogPortal</title>
<link rel="stylesheet" href="css/bootstrap.min.css">
<link rel="stylesheet" href="css/app.css">
<script>
(function(){var t=localStorage.getItem('lp_theme');if(t)document.documentElement.setAttribute('data-bs-theme',t);})();
</script>
</head>
<body class="bg-body-tertiary">
<div class="page-wrap">

<?php renderNav($user, 'admin'); ?>
<div class="breadcrumbs"><div class="container">
  <a href="servers.php">Головна</a><span class="bc-sep">›</span>
  <span class="bc-current">Адміністрування</span>
</div></div>

<main class="page-content"><div class="container">

<div class="page-title-block">
  <div class="page-title-text">
    <h1>⚙ Панель адміністратора</h1>
    <div class="subtitle">Управління користувачами, серверами та сесіями</div>
  </div>
</div>

<?php if ($msg): ?>
<div class="alert alert-success" style="margin-bottom:16px">
  <span class="alert-icon">✓</span> <?= htmlspecialchars($msg) ?>
</div>
<?php endif; ?>
<?php if ($err): ?>
<div class="alert alert-danger" style="margin-bottom:16px">
  <span class="alert-icon">✕</span> <?= htmlspecialchars($err) ?>
</div>
<?php endif; ?>

<!-- Статистика -->
<div class="stat-mini">
  <div class="stat-mini-card">
    <div class="stat-mini-val"><?= $stats['total_users'] ?></div>
    <div class="stat-mini-lbl">👤 Користувачів</div>
  </div>
  <div class="stat-mini-card" style="border-top-color:var(--orange-warn)">
    <div class="stat-mini-val"><?= $stats['admin_count'] ?></div>
    <div class="stat-mini-lbl">🔑 Адміністраторів</div>
  </div>
  <div class="stat-mini-card" style="border-top-color:var(--green-ok)">
    <div class="stat-mini-val"><?= $stats['total_servers'] ?></div>
    <div class="stat-mini-lbl">🖥 Серверів всього</div>
  </div>
  <div class="stat-mini-card" style="border-top-color:var(--green-ok)">
    <div class="stat-mini-val"><?= $stats['online_servers'] ?></div>
    <div class="stat-mini-lbl"><span class="online-dot"></span>Online зараз</div>
  </div>
  <div class="stat-mini-card" style="border-top-color:var(--orange-warn)">
    <div class="stat-mini-val"><?= $stats['total_sessions'] ?></div>
    <div class="stat-mini-lbl">📊 Аналізів всього</div>
  </div>
  <div class="stat-mini-card" style="border-top-color:var(--gray-mid)">
    <div class="stat-mini-val" style="font-size:1rem">
      <?= $stats['last_analysis'] ? date('d.m H:i', strtotime($stats['last_analysis'])) : '—' ?>
    </div>
    <div class="stat-mini-lbl">🕐 Останній аналіз</div>
  </div>
</div>

<!-- Вкладки -->
<?php $tabCls = fn(string $t) => $activeTab === $t ? ' active' : ''; ?>
<div class="admin-tabs">
  <div class="admin-tab<?= $tabCls('users') ?>" data-tab="users" onclick="switchTab('users')">👤 Користувачі (<?= count($users) ?>)</div>
  <div class="admin-tab<?= $tabCls('servers') ?>" data-tab="servers" onclick="switchTab('servers')">🖥 Сервери (<?= count($servers) ?>)</div>
  <div class="admin-tab<?= $tabCls('create') ?>" data-tab="create" onclick="switchTab('create')">➕ Новий користувач</div>
  <div class="admin-tab<?= $tabCls('backups') ?>" data-tab="backups" onclick="switchTab('backups')">💾 Резервні копії</div>
  <div class="admin-tab<?= $tabCls('update') ?>" data-tab="update" onclick="switchTab('update')">🔄 Оновлення</div>
</div>

<!-- TAB: Користувачі -->
<div class="tab-panel<?= $tabCls('users') ?>" id="tab-users">
  <div class="card">
    <div class="card-header">
      <div class="card-header-title">👤 Список користувачів</div>
    </div>
    <div class="card-body" style="padding:0;overflow-x:auto">
      <table class="table table-sm table-hover align-middle users-table">
        <thead>
          <tr>
            <th>#</th><th>Логін</th><th>Email</th><th>Роль</th>
            <th>Серверів</th><th>Аналізів</th>
            <th>Реєстрація</th><th>Останній вхід</th><th>Дії</th>
          </tr>
        </thead>
        <tbody>
        <?php foreach ($users as $u): ?>
        <tr>
          <td style="color:var(--gray-mid)"><?= $u['id'] ?></td>
          <td>
            <strong><?= htmlspecialchars($u['username']) ?></strong>
            <?php if ($u['id'] == $user['id']): ?>
              <span style="font-size:.7rem;color:var(--gray-light)">(ви)</span>
            <?php endif; ?>
          </td>
          <td style="color:var(--gray-mid)"><?= htmlspecialchars($u['email'] ?? '—') ?></td>
          <td><span class="role-badge role-<?= $u['role'] ?>"><?= $u['role'] ?></span></td>
          <td class="num"><?= $u['srv_count'] ?></td>
          <td class="num"><?= $u['sess_count'] ?></td>
          <td style="font-size:.76rem;color:var(--gray-mid)"><?= $u['created_at'] ? date('d.m.Y', strtotime($u['created_at'])) : '—' ?></td>
          <td style="font-size:.76rem;color:var(--gray-mid)"><?= $u['last_login'] ? date('d.m.Y H:i', strtotime($u['last_login'])) : 'Ніколи' ?></td>
          <td>
            <?php if ($u['id'] != $user['id']): ?>
            <div class="action-btns">
              <button class="btn btn-sm btn-outline-info"    onclick="openRoleModal(<?= $u['id'] ?>, '<?= $u['username'] ?>', '<?= $u['role'] ?>')">✏ Роль</button>
              <button class="btn btn-sm btn-outline-warning" onclick="openPassModal(<?= $u['id'] ?>, '<?= $u['username'] ?>')">🔑 Пароль</button>
              <button class="btn btn-sm btn-outline-danger"  onclick="openDelModal(<?= $u['id'] ?>, '<?= htmlspecialchars($u['username']) ?>', <?= $u['srv_count'] ?>)">✕ Видалити</button>
            </div>
            <?php else: ?>
              <span style="font-size:.75rem;color:var(--gray-light)">—</span>
            <?php endif; ?>
          </td>
        </tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>
  </div>
</div>

<!-- TAB: Сервери -->
<div class="tab-panel<?= $tabCls('servers') ?>" id="tab-servers">
  <div class="card">
    <div class="card-header">
      <div class="card-header-title">🖥 Усі сервери</div>
      <form method="POST" onsubmit="return confirm('Очистити ВСІ сесії аналізу?')"><?= csrfField() ?>
        <input type="hidden" name="action" value="clear_sessions">
        <button type="submit" class="btn btn-outline-primary btn-sm" style="color:var(--orange-warn)">🗑 Очистити всі сесії</button>
      </form>
    </div>
    <div class="card-body" style="padding:0;overflow-x:auto">
      <table class="table table-sm table-hover align-middle servers-table">
        <thead>
          <tr>
            <th>#</th><th>Назва</th><th>Хост</th><th>Порт</th>
            <th>Логін</th><th>Auth</th><th>Gateway</th><th>Власник</th>
            <th>Статус</th><th>Аналізів</th><th>Додано</th><th>Дії</th>
          </tr>
        </thead>
        <tbody>
        <?php foreach ($servers as $srv): ?>
        <tr>
          <td style="color:var(--gray-mid)"><?= $srv['id'] ?></td>
          <td><strong><?= htmlspecialchars($srv['name']) ?></strong></td>
          <td class="mono"><?= htmlspecialchars($srv['host']) ?></td>
          <td class="num"><?= $srv['port'] ?></td>
          <td class="mono"><?= htmlspecialchars($srv['ssh_user']) ?></td>
          <td>
            <span class="badge <?= $srv['auth_type']==='key' ? 'badge-info' : 'badge-3xx' ?>">
              <?= $srv['auth_type']==='key' ? '🔑 key' : '🔒 pass' ?>
            </span>
          </td>
          <td id="gw-cell-<?= $srv['id'] ?>" style="min-width:130px">
            <?php if (($srv['device_type']??'linux') === 'linux'): ?>
            <div style="display:flex;align-items:center;gap:4px;flex-wrap:wrap">
              <span id="gw-val-<?= $srv['id'] ?>" class="mono" style="font-size:.78rem;color:var(--blue-dark)">
                <?= htmlspecialchars($srv['gateway'] ?? '') ?: '<span style="color:var(--gray-mid)">—</span>' ?>
              </span>
              <button onclick="detectGw(<?= $srv['id'] ?>)"
                id="gw-btn-<?= $srv['id'] ?>"
                title="Визначити gateway через SSH"
                style="background:var(--blue-ultra);color:var(--blue-dark);border:1px solid var(--blue-light);border-radius:4px;padding:1px 6px;font-size:.7rem;cursor:pointer;white-space:nowrap">
                ⟳ SSH
              </button>
            </div>
            <?php else: ?>
            <span style="color:var(--gray-mid);font-size:.75rem">MikroTik</span>
            <?php endif; ?>
          </td>
          <td><?= htmlspecialchars($srv['username']) ?></td>
          <td>
            <span class="server-status status-<?= $srv['status'] ?>">
              <div class="status-dot"></div><?= $srv['status'] ?>
            </span>
          </td>
          <td class="num"><?= $srv['sess_count'] ?></td>
          <td style="font-size:.76rem;color:var(--gray-mid)"><?= $srv['created_at'] ? date('d.m.Y', strtotime($srv['created_at'])) : '—' ?></td>
          <td>
            <div class="action-btns">
              <?php if ($srv['sess_count'] > 0): ?>
              <form method="POST" style="display:inline" onsubmit="return confirm('Очистити сесії сервера?')"><?= csrfField() ?>
                <input type="hidden" name="action" value="clear_sessions">
                <input type="hidden" name="sid" value="<?= $srv['id'] ?>">
                <button type="submit" class="btn btn-sm btn-outline-warning">🗑 Сесії</button>
              </form>
              <?php endif; ?>
              <button class="btn btn-sm btn-outline-danger" onclick="openDelSrvModal(<?= $srv['id'] ?>, '<?= htmlspecialchars($srv['name']) ?>')">✕ Видалити</button>
            </div>
          </td>
        </tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>
  </div>
</div>

<!-- TAB: Новий користувач -->
<div class="tab-panel<?= $tabCls('create') ?>" id="tab-create">
  <div class="card" style="max-width:560px">
    <div class="card-header"><div class="card-header-title">➕ Створити користувача</div></div>
    <div class="card-body" style="padding:20px">
      <form method="POST"><?= csrfField() ?>
        <input type="hidden" name="action" value="create_user">
        <div class="create-form">
          <div>
            <label class="form-label">Логін *</label>
            <input type="text" name="username" class="form-control" required minlength="3" placeholder="login123">
          </div>
          <div>
            <label class="form-label">Email</label>
            <input type="email" name="email" class="form-control" placeholder="user@example.com">
          </div>
          <div>
            <label class="form-label">Пароль *</label>
            <input type="password" name="password" class="form-control" required minlength="6">
          </div>
          <div>
            <label class="form-label">Пароль ще раз *</label>
            <input type="password" name="password2" class="form-control" required minlength="6">
          </div>
          <div>
            <label class="form-label">Роль</label>
            <select name="role" class="form-control">
              <option value="user">user — звичайний</option>
              <option value="admin">admin — адміністратор</option>
            </select>
          </div>
          <div class="full" style="margin-top:8px">
            <button type="submit" class="btn btn-primary">➕ Створити</button>
          </div>
        </div>
      </form>
    </div>
  </div>
</div>

<?php
$backups   = lpBackupList();
$bkHist    = lpMaintHistory('backup');
$upHist    = lpMaintHistory('update');
$hasBkPass = lpBackupPassword() !== '';
$zipWhy    = lpZipMissing();
$appRoot   = lpRoot();
$codeWritable = is_writable($appRoot) && is_writable(__FILE__) && is_writable($appRoot . '/includes/layout.php');
$phpUser   = function_exists('posix_geteuid') ? (posix_getpwuid(posix_geteuid())['name'] ?? 'www-data') : 'www-data';
$kinds     = ['manual' => 'вручну', 'auto' => 'за розкладом', 'preupdate' => 'перед оновленням'];
$iniMb     = static function (string $v): int { $n = (int)$v; return match (strtolower(substr(trim($v), -1))) { 'g' => $n * 1024, 'k' => intdiv($n, 1024), 'm' => $n, default => intdiv($n, 1048576) }; };
$uploadMb  = min(LP_UPDATE_MAX_MB, $iniMb((string)ini_get('upload_max_filesize')), $iniMb((string)ini_get('post_max_size')));
?>
<!-- TAB: Резервні копії -->
<div class="tab-panel<?= $tabCls('backups') ?>" id="tab-backups">
<?php if ($zipWhy !== null): ?>
  <div class="alert alert-danger"><?= htmlspecialchars($zipWhy) ?></div>
<?php endif; ?>
<?php if (!$hasBkPass): ?>
  <div class="alert alert-warning">Не задано пароль шифрування — копії не створюються. Задайте його в блоці «Пароль і зберігання» нижче.</div>
<?php endif; ?>
  <div class="d-flex flex-wrap align-items-center gap-3 mb-4">
    <span class="text-muted">Зберігається <?= lpBackupKeep() ?> останніх копій кожного типу · каталог <code><?= htmlspecialchars(lpBackupDir()) ?></code></span>
    <form method="POST" class="m-0"><?= csrfField() ?>
      <input type="hidden" name="action" value="backup_create">
      <button type="submit" class="btn btn-primary btn-sm"<?= $hasBkPass && $zipWhy === null ? '' : ' disabled' ?>>Створити копію зараз</button>
    </form>
  </div>

  <div class="card mb-4">
    <div class="card-header">Збережені копії</div>
    <div class="card-body">
<?php if (!$backups): ?>
      <p class="text-muted mb-2">Копій ще немає.</p>
<?php else: ?>
      <div class="table-responsive">
      <table class="table table-sm align-middle">
        <thead><tr><th>Файл</th><th>Тип</th><th>Створено</th><th>Розмір</th><th></th></tr></thead>
        <tbody>
<?php foreach ($backups as $b): ?>
          <tr>
            <td><code><?= htmlspecialchars($b['name']) ?></code></td>
            <td><?= $kinds[$b['kind']] ?? '' ?></td>
            <td class="text-nowrap"><?= date('d.m.Y H:i', $b['mtime']) ?></td>
            <td class="text-nowrap"><?= lpFmtSize($b['size']) ?></td>
            <td class="text-end text-nowrap">
              <a href="admin.php?download_backup=<?= rawurlencode($b['name']) ?>" class="btn btn-outline-primary btn-sm">Завантажити</a>
              <form method="POST" class="d-inline" onsubmit="return confirm('Видалити копію <?= htmlspecialchars($b['name']) ?>?')"><?= csrfField() ?>
                <input type="hidden" name="action" value="backup_delete">
                <input type="hidden" name="name" value="<?= htmlspecialchars($b['name']) ?>">
                <button type="submit" class="btn btn-outline-danger btn-sm">Видалити</button>
              </form>
            </td>
          </tr>
<?php endforeach; ?>
        </tbody>
      </table>
      </div>
<?php endif; ?>
      <p class="form-text mb-0">Копія — ZIP, зашифрований AES-256 (відкривається 7-Zip). Містить код застосунку, базу даних
        (SSH-паролі в ній зашифровані ключем з <code>config.php</code>), SSH-ключі з <code>uploads/keys/</code> та <code>config.php</code>.
        Зберігайте завантажені копії поза сервером.</p>
    </div>
  </div>

  <div class="row">
    <div class="col-lg-6 mb-4">
      <div class="card h-100">
        <div class="card-header">Пароль і зберігання</div>
        <div class="card-body">
          <form method="POST" autocomplete="off"><?= csrfField() ?>
            <input type="hidden" name="action" value="backup_settings">
            <div class="row g-2 mb-3">
              <div class="col-sm-6">
                <label class="form-label" for="bk_pass">Пароль шифрування копій</label>
                <input type="password" id="bk_pass" name="backup_password" class="form-control" minlength="10" autocomplete="new-password"
                       placeholder="<?= $hasBkPass ? '•••••••• (не змінювати)' : 'мінімум 10 символів' ?>">
              </div>
              <div class="col-sm-6">
                <label class="form-label" for="bk_pass2">Повтор пароля</label>
                <input type="password" id="bk_pass2" name="backup_password2" class="form-control" autocomplete="new-password">
              </div>
            </div>
            <div class="mb-3">
              <label class="form-label" for="bk_keep">Скільки копій зберігати</label>
              <input type="number" id="bk_keep" name="backup_keep" class="form-control" style="max-width:120px" min="1" max="100" value="<?= lpBackupKeep() ?>">
            </div>
            <button type="submit" class="btn btn-primary">Зберегти</button>
          </form>
          <p class="form-text mt-3 mb-0">Без цього пароля копію не відкрити — збережіть його в менеджері паролів. Зміна пароля діє для нових копій.</p>
        </div>
      </div>
    </div>
    <div class="col-lg-6 mb-4">
      <div class="card h-100">
        <div class="card-header">Розклад і відновлення</div>
        <div class="card-body small">
          <p>Щоденна копія — через cron користувача <code><?= htmlspecialchars($phpUser) ?></code> (<code>sudo crontab -u <?= htmlspecialchars($phpUser) ?> -e</code>):</p>
          <pre class="bg-body-tertiary border rounded p-2">15 2 * * * php <?= htmlspecialchars($appRoot) ?>/bin/backup.php &gt;/dev/null</pre>
          <p>Відновлення виконується на сервері від root (так безпечніше, ніж через веб):</p>
          <pre class="bg-body-tertiary border rounded p-2">sudo php <?= htmlspecialchars($appRoot) ?>/bin/restore.php <?= htmlspecialchars(lpBackupDir()) ?>/&lt;файл&gt;.zip          # показати вміст
sudo php <?= htmlspecialchars($appRoot) ?>/bin/restore.php <?= htmlspecialchars(lpBackupDir()) ?>/&lt;файл&gt;.zip --apply  # відновити</pre>
          <p class="form-text mb-0">Копію, завантажену на інший комп’ютер, спершу скопіюйте на сервер (WinSCP / scp). Пароль копії запитується під час відновлення.</p>
        </div>
      </div>
    </div>
  </div>

<?php if ($bkHist): ?>
  <h5>Журнал копіювання</h5>
  <div class="table-responsive mb-4">
    <table class="table table-bordered table-sm">
      <thead><tr><th>Час</th><th>Хто</th><th>Стан</th><th>Результат</th></tr></thead>
      <tbody>
<?php foreach ($bkHist as $h): ?>
        <tr>
          <td class="text-nowrap"><?= date('d.m.Y H:i', strtotime($h['ts'] . ' UTC')) ?></td>
          <td><?= htmlspecialchars((string)$h['by_user']) ?></td>
          <td><span class="badge <?= $h['ok'] ? 'text-bg-success' : 'text-bg-danger' ?>"><?= $h['ok'] ? 'успішно' : 'помилка' ?></span></td>
          <td class="text-break"><?= htmlspecialchars((string)$h['message']) ?></td>
        </tr>
<?php endforeach; ?>
      </tbody>
    </table>
  </div>
<?php endif; ?>
</div>

<!-- TAB: Оновлення -->
<div class="tab-panel<?= $tabCls('update') ?>" id="tab-update">
  <p class="text-muted">Встановлена версія: <strong><?= htmlspecialchars(LP_VERSION) ?></strong> · PHP <?= PHP_VERSION ?></p>
<?php if ($zipWhy !== null): ?>
  <div class="alert alert-danger"><?= htmlspecialchars($zipWhy) ?></div>
<?php endif; ?>
<?php if (!$hasBkPass): ?>
  <div class="alert alert-warning">Перед оновленням автоматично створюється резервна копія — спершу <a href="admin.php?tab=backups" class="alert-link">задайте пароль шифрування копій</a>.</div>
<?php endif; ?>
<?php if (!$codeWritable): ?>
  <div class="alert alert-warning">Веб-сервер (<code><?= htmlspecialchars($phpUser) ?></code>) не має прав на запис у каталог застосунку — оновлення через веб неможливе. Виконайте на сервері:
    <pre class="mb-0 mt-2">sudo chown -R <?= htmlspecialchars($phpUser) ?>:<?= htmlspecialchars($phpUser) ?> <?= htmlspecialchars($appRoot) ?></pre>
  </div>
<?php endif; ?>
  <div class="row">
    <div class="col-lg-7 mb-4">
      <div class="card h-100">
        <div class="card-header">Завантажити нову версію</div>
        <div class="card-body">
          <ol class="small ps-3">
            <li class="mb-1">Отримайте архів релізу <code>logportal-X.Y.Z.zip</code> і файл контрольної суми <code>logportal-X.Y.Z.zip.sha256</code>.</li>
            <li class="mb-1">Завантажте обидва файли нижче. Портал перевірить SHA-256, структуру архіву і версію.</li>
            <li>Далі автоматично: резервна копія → заміна файлів. Якщо щось піде не так — уже замінені файли повертаються.</li>
          </ol>
          <form method="POST" enctype="multipart/form-data" onsubmit="return lpConfirmUpdate(this)"><?= csrfField() ?>
            <input type="hidden" name="action" value="update_apply">
            <div class="mb-3">
              <label for="up_archive" class="form-label">Архів релізу (.zip, до <?= $uploadMb ?> МБ)</label>
              <input id="up_archive" name="archive" type="file" accept=".zip" required class="form-control">
            </div>
            <div class="mb-3">
              <label for="up_checksum" class="form-label">Файл контрольної суми (.sha256)</label>
              <input id="up_checksum" name="checksum" type="file" accept=".sha256,.txt" class="form-control">
            </div>
            <div class="mb-3">
              <label for="up_sha" class="form-label">…або вставте SHA-256 вручну</label>
              <input id="up_sha" name="sha256" maxlength="200" placeholder="64 шістнадцяткові символи" spellcheck="false" class="form-control font-monospace">
            </div>
            <div class="form-check mb-3">
              <input class="form-check-input" type="checkbox" name="allow_same" value="1" id="up_allow_same">
              <label class="form-check-label small" for="up_allow_same">перевстановити ту саму (або старішу) версію</label>
            </div>
            <button type="submit" class="btn btn-primary" id="up_btn"<?= $hasBkPass && $codeWritable && $zipWhy === null ? '' : ' disabled' ?>>Перевірити й оновити</button>
          </form>
        </div>
      </div>
    </div>
    <div class="col-lg-5 mb-4">
      <div class="card h-100">
        <div class="card-header">Що варто знати</div>
        <div class="card-body small">
          <p>Не змінюються: <code>config.php</code>, <code>data/</code> (база, копії), <code>uploads/</code> (SSH-ключі).</p>
          <p>Файли, яких немає в новій версії, не видаляються.</p>
          <p>Створити архів і суму з репозиторію:</p>
          <pre class="bg-body-tertiary border rounded p-2">git archive --prefix=logportal/ -o logportal-X.Y.Z.zip HEAD
sha256sum logportal-X.Y.Z.zip &gt; logportal-X.Y.Z.zip.sha256</pre>
          <p class="mb-0">Відкат — відновлення копії «перед оновленням» (вкладка «Резервні копії»).</p>
        </div>
      </div>
    </div>
  </div>

<?php if ($upHist): ?>
  <h5>Історія оновлень</h5>
  <div class="table-responsive mb-4">
    <table class="table table-bordered table-sm">
      <thead><tr><th>Час</th><th>Версія</th><th>Хто</th><th>Стан</th><th>Результат</th></tr></thead>
      <tbody>
<?php foreach ($upHist as $h): ?>
        <tr>
          <td class="text-nowrap"><?= date('d.m.Y H:i', strtotime($h['ts'] . ' UTC')) ?></td>
          <td><?= htmlspecialchars((string)$h['version']) ?></td>
          <td><?= htmlspecialchars((string)$h['by_user']) ?></td>
          <td><span class="badge <?= $h['ok'] ? 'text-bg-success' : 'text-bg-danger' ?>"><?= $h['ok'] ? 'успішно' : 'помилка' ?></span></td>
          <td class="text-break"><?= htmlspecialchars((string)$h['message']) ?></td>
        </tr>
<?php endforeach; ?>
      </tbody>
    </table>
  </div>
<?php endif; ?>
</div>

<div id="settings-block"<?= in_array($activeTab, ['backups', 'update'], true) ? ' class="d-none"' : '' ?>>
  <!-- ── Email алерти ── -->
  <div class="section-header" style="margin-top:32px">
    <h2 class="section-title">📧 Email алерти та налаштування</h2>
  </div>
  <div class="card">
    <form method="POST"><?= csrfField() ?>
      <input type="hidden" name="action" value="save_settings">
      <div class="card-body" style="padding:16px 20px">

        <!-- Рядок 1: SMTP -->
        <div style="display:grid;grid-template-columns:2fr 1fr 1fr 1fr;gap:10px;margin-bottom:10px;align-items:end">
          <div>
            <label class="form-label" style="font-size:.75rem;margin-bottom:3px">SMTP сервер</label>
            <input type="text" name="smtp_host" class="form-control" style="font-size:.82rem"
              value="<?= htmlspecialchars($smtpHost) ?>" placeholder="mail.example.com">
          </div>
          <div>
            <label class="form-label" style="font-size:.75rem;margin-bottom:3px">Порт
              <span style="font-weight:400;color:var(--gray-mid)">25 · 465 · 587</span>
            </label>
            <input type="text" name="smtp_port" class="form-control" style="font-size:.82rem"
              value="<?= htmlspecialchars($smtpPort) ?>" placeholder="25">
          </div>
          <div>
            <label class="form-label" style="font-size:.75rem;margin-bottom:3px">Логін</label>
            <input type="text" name="smtp_user" class="form-control" style="font-size:.82rem"
              value="<?= htmlspecialchars($smtpUser) ?>" placeholder="user@example.com">
          </div>
          <div>
            <label class="form-label" style="font-size:.75rem;margin-bottom:3px">Пароль</label>
            <input type="password" name="smtp_pass" class="form-control" style="font-size:.82rem"
              value="" placeholder="<?= $smtpPassEnc ? '••••••••' : 'пароль' ?>">
          </div>
        </div>

        <!-- Рядок 2: From / To / Org -->
        <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px;margin-bottom:14px;align-items:end">
          <div>
            <label class="form-label" style="font-size:.75rem;margin-bottom:3px">Відправник (From)</label>
            <input type="email" name="smtp_from" class="form-control" style="font-size:.82rem"
              value="<?= htmlspecialchars($smtpFrom) ?>" placeholder="logportal@example.com">
          </div>
          <div>
            <label class="form-label" style="font-size:.75rem;margin-bottom:3px">Отримувач алертів (To)</label>
            <input type="email" name="alert_to" class="form-control" style="font-size:.82rem"
              value="<?= htmlspecialchars($alertTo) ?>" placeholder="admin@example.com">
          </div>
          <div>
            <label class="form-label" style="font-size:.75rem;margin-bottom:3px">Назва організації
              <span style="font-weight:400;color:var(--gray-mid)">(футер порталу)</span>
            </label>
            <input type="text" name="org_name" class="form-control" style="font-size:.82rem"
              value="<?= htmlspecialchars($orgName) ?>" placeholder="УІТ НКРЕКП">
          </div>
        </div>

        <!-- Кнопка + статус -->
        <div style="display:flex;align-items:center;gap:12px;padding-top:2px;border-top:1px solid var(--gray-border)">
          <button type="submit" class="btn btn-primary">💾 Зберегти</button>
          <?php if ($smtpHost && $alertTo): ?>
          <span style="font-size:.78rem;color:var(--green-ok)">✅ Email налаштовано → <?= htmlspecialchars($alertTo) ?></span>
          <?php else: ?>
          <span style="font-size:.78rem;color:var(--gray-mid)">⚠ Не налаштовано</span>
          <?php endif; ?>
        </div>

      </div>
    </form>
  </div>
</div>
</div></main>

<!-- ── Modal: Видалення користувача ── -->
<div class="mini-modal" id="delModal">
  <div class="mini-modal-box">
    <div class="mini-modal-title">🗑 Видалити користувача</div>
    <p style="font-size:.86rem;color:var(--gray-mid);margin:0 0 8px">
      Видалити <strong id="delName"></strong>?<br>
      <span id="delWarn" style="color:var(--red-err);font-size:.8rem"></span>
    </p>
    <p style="font-size:.78rem;color:var(--gray-light)">Всі його сервери та сесії аналізу також будуть видалені.</p>
    <form method="POST"><?= csrfField() ?>
      <input type="hidden" name="action" value="delete_user">
      <input type="hidden" name="uid" id="delUid">
      <div class="mini-modal-footer">
        <button type="button" class="btn btn-outline-primary btn-sm" onclick="closeModal('delModal')">Скасувати</button>
        <button type="submit" class="btn btn-sm btn-danger">Видалити</button>
      </div>
    </form>
  </div>
</div>

<!-- ── Modal: Зміна ролі ── -->
<div class="mini-modal" id="roleModal">
  <div class="mini-modal-box">
    <div class="mini-modal-title">✏ Змінити роль</div>
    <p style="font-size:.86rem;color:var(--gray-mid);margin:0 0 14px">
      Користувач: <strong id="roleName"></strong>
    </p>
    <form method="POST"><?= csrfField() ?>
      <input type="hidden" name="action" value="change_role">
      <input type="hidden" name="uid" id="roleUid">
      <div style="margin-bottom:16px">
        <label class="form-label">Нова роль</label>
        <select name="role" id="roleSelect" class="form-control">
          <option value="user">user — звичайний</option>
          <option value="admin">admin — адміністратор</option>
        </select>
      </div>
      <div class="mini-modal-footer">
        <button type="button" class="btn btn-outline-primary btn-sm" onclick="closeModal('roleModal')">Скасувати</button>
        <button type="submit" class="btn btn-primary btn-sm">✓ Зберегти</button>
      </div>
    </form>
  </div>
</div>

<!-- ── Modal: Скидання пароля ── -->
<div class="mini-modal" id="passModal">
  <div class="mini-modal-box">
    <div class="mini-modal-title">🔑 Скинути пароль</div>
    <p style="font-size:.86rem;color:var(--gray-mid);margin:0 0 14px">
      Користувач: <strong id="passName"></strong>
    </p>
    <form method="POST"><?= csrfField() ?>
      <input type="hidden" name="action" value="reset_password">
      <input type="hidden" name="uid" id="passUid">
      <div style="margin-bottom:16px">
        <label class="form-label">Новий пароль</label>
        <input type="password" name="new_password" id="newPassInput" class="form-control" minlength="6" required placeholder="мінімум 6 символів">
      </div>
      <div class="mini-modal-footer">
        <button type="button" class="btn btn-outline-primary btn-sm" onclick="closeModal('passModal')">Скасувати</button>
        <button type="submit" class="btn btn-primary btn-sm">🔑 Скинути</button>
      </div>
    </form>
  </div>
</div>

<!-- ── Modal: Видалення сервера ── -->
<div class="mini-modal" id="delSrvModal">
  <div class="mini-modal-box">
    <div class="mini-modal-title">🗑 Видалити сервер</div>
    <p style="font-size:.86rem;color:var(--gray-mid);margin:0 0 8px">
      Видалити сервер <strong id="delSrvName"></strong>?<br>
    </p>
    <p style="font-size:.78rem;color:var(--gray-light)">Всі сесії аналізу цього сервера також будуть видалені.</p>
    <form method="POST"><?= csrfField() ?>
      <input type="hidden" name="action" value="delete_server">
      <input type="hidden" name="sid" id="delSrvId">
      <div class="mini-modal-footer">
        <button type="button" class="btn btn-outline-primary btn-sm" onclick="closeModal('delSrvModal')">Скасувати</button>
        <button type="submit" class="btn btn-sm btn-danger">Видалити</button>
      </div>
    </form>
  </div>
</div>

<?php renderFooter(); ?>
</div>

<script>
// ── Вкладки ──
function switchTab(name) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === 'tab-' + name));
  document.querySelectorAll('.admin-tab').forEach(t => t.classList.toggle('active', t.dataset.tab === name));
  document.getElementById('settings-block').classList.toggle('d-none', name === 'backups' || name === 'update');
  try { history.replaceState(null, '', 'admin.php?tab=' + name); } catch (e) {}
}
const CSRF = <?= json_encode(csrfToken()) ?>;

// ── Модалки ──
function closeModal(id) { document.getElementById(id).classList.remove('open'); }
function openModal(id)  { document.getElementById(id).classList.add('open'); }

// Закриття кліком на фон
document.querySelectorAll('.mini-modal').forEach(m => {
  m.addEventListener('click', e => { if (e.target === m) m.classList.remove('open'); });
});

function openDelModal(uid, name, srvCount) {
  document.getElementById('delUid').value  = uid;
  document.getElementById('delName').textContent = name;
  document.getElementById('delWarn').textContent = srvCount > 0
    ? `⚠ У користувача ${srvCount} сервер(ів) — вони теж будуть видалені!` : '';
  openModal('delModal');
}
function openRoleModal(uid, name, role) {
  document.getElementById('roleUid').value    = uid;
  document.getElementById('roleName').textContent = name;
  document.getElementById('roleSelect').value = role;
  openModal('roleModal');
}
function openPassModal(uid, name) {
  document.getElementById('passUid').value    = uid;
  document.getElementById('passName').textContent = name;
  document.getElementById('newPassInput').value = '';
  openModal('passModal');
}
function openDelSrvModal(sid, name) {
  document.getElementById('delSrvId').value    = sid;
  document.getElementById('delSrvName').textContent = name;
  openModal('delSrvModal');
}

function lpConfirmUpdate(form) {
  var f = form.archive.files[0];
  if (!f) return false;
  if (!form.checksum.files.length && !/[0-9a-fA-F]{64}/.test(form.sha256.value)) {
    alert('Вкажіть SHA-256: файл .sha256 або 64 шістнадцяткові символи'); return false;
  }
  if (!confirm('Встановити оновлення з «' + f.name + '»?\nПеред заміною файлів буде створено резервну копію.')) return false;
  var b = document.getElementById('up_btn'); b.disabled = true; b.textContent = 'Оновлення виконується…';
  return true;
}

async function detectGw(sid) {
  const btn = document.getElementById('gw-btn-' + sid);
  const val = document.getElementById('gw-val-' + sid);
  if (!btn || !val) return;

  btn.disabled = true;
  btn.textContent = '⏳…';

  try {
    const fd = new FormData();
    fd.append('action', 'detect_gateway');
    fd.append('csrf', CSRF);
    fd.append('sid', sid);
    const r = await fetch('admin.php', { method:'POST', body:fd });
    const d = await r.json();

    if (d.ok) {
      val.innerHTML = `<span style="color:var(--green-ok);font-weight:600">${d.gateway}</span>`;
      btn.textContent = '✓';
      btn.style.background = 'var(--green-ok)';
      btn.style.color = '#fff';
      btn.style.borderColor = 'var(--green-ok)';
      setTimeout(() => {
        btn.textContent = '⟳ SSH';
        btn.style.background = '';
        btn.style.color = '';
        btn.style.borderColor = '';
        btn.disabled = false;
      }, 3000);
    } else {
      val.innerHTML = `<span style="color:var(--red-err);font-size:.7rem" title="${d.error}">Помилка</span>`;
      btn.textContent = '⟳ SSH';
      btn.disabled = false;
    }
  } catch(e) {
    btn.textContent = '⟳ SSH';
    btn.disabled = false;
  }
}
</script>
</body>
</html>
