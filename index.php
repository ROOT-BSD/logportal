<?php
/* ─────────────────────────────────────────────────────
   LogPortal — index.php
   Сторінка авторизації та реєстрації
   ───────────────────────────────────────────────────── */
require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/layout.php';
sendSecurityHeaders();

// Перевірка доступності БД
$dbError = '';
try {
    getDB();
} catch (Throwable $e) {
    $dbError = $e->getMessage();
}

// Якщо вже авторизований — перейти до серверів
if (!$dbError && isAuth()) {
    header('Location: servers.php');
    exit;
}

$error   = '';
$success = '';
$tab     = 'login';

// Читаємо org_name з БД
$orgName = 'УІТ НКРЕКП';
if (!$dbError) {
    try {
        $db = getDB();
        $st = $db->prepare("SELECT value FROM settings WHERE key='org_name'");
        $st->execute();
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if ($row && !empty($row['value'])) $orgName = $row['value'];
    } catch (Throwable $e) {}
}

if (!$dbError && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? 'login';

    if ($action === 'login') {
        $error = doLogin($_POST['username'] ?? '', $_POST['password'] ?? '');
        if (!$error) {
            // Якщо треба змінити пароль — залишаємось на index.php з формою зміни
            if (!empty($_SESSION['force_pw_change'])) {
                header('Location: index.php?force_pw=1');
            } else {
                header('Location: servers.php');
            }
            exit;
        }
        $tab = 'login';
    } elseif ($action === 'change_password') {
        // Примусова зміна пароля
        startSess();
        $uid    = (int)($_SESSION['uid'] ?? 0);
        $newPw  = $_POST['new_password']  ?? '';
        $newPw2 = $_POST['new_password2'] ?? '';
        if (!$uid) {
            $error = 'Сесія закінчилась. Увійдіть знову.';
            $tab = 'login';
        } elseif (strlen($newPw) < 8) {
            $error = 'Пароль — мінімум 8 символів';
            $tab = 'change_pw';
        } elseif ($newPw !== $newPw2) {
            $error = 'Паролі не збігаються';
            $tab = 'change_pw';
        } elseif (preg_match('/^[a-z0-9]+$/i', $newPw)) {
            $error = 'Пароль повинен містити літери та цифри або спецсимволи';
            $tab = 'change_pw';
        } else {
            getDB()->prepare("UPDATE users SET password=?, force_password_change=0 WHERE id=?")
                   ->execute([password_hash($newPw, PASSWORD_DEFAULT), $uid]);
            $_SESSION['force_pw_change'] = false;
            $success = 'Пароль успішно змінено!';
            header('Location: servers.php');
            exit;
        }
    } elseif ($action === 'register') {
        $error = doRegister(
            $_POST['username'] ?? '',
            $_POST['password'] ?? '',
            $_POST['password2'] ?? '',
            $_POST['email'] ?? ''
        );
        if (!$error) {
            $success = 'Реєстрацію успішно завершено. Тепер увійдіть.';
            $tab = 'login';
        } else {
            $tab = 'register';
        }
    }
}

// Визначаємо активну вкладку
if (isset($_GET['force_pw'])) $tab = 'change_pw';

?>
<!DOCTYPE html>
<html lang="uk">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Авторизація — LogPortal</title>
<link rel="stylesheet" href="css/bootstrap.min.css">
<link rel="stylesheet" href="css/app.css">
<script>
(function(){var t=localStorage.getItem('lp_theme');if(t)document.documentElement.setAttribute('data-bs-theme',t);})();
</script>
</head>
<body class="bg-body-tertiary d-flex flex-column min-vh-100">
<nav class="navbar navbar-dark bg-dark">
  <div class="container">
    <span class="navbar-brand">LogPortal</span>
    <span class="navbar-text text-light small d-none d-sm-inline">Портал аналізу серверних журналів</span>
  </div>
</nav>

<main class="container py-4 flex-grow-1">
  <div class="row justify-content-center">
    <div class="col-sm-10 col-md-7 col-lg-5 col-xl-4">

<?php if ($dbError): ?>
      <h3 class="mb-4 text-center">Помилка бази даних</h3>
      <div class="alert alert-danger">
        <strong>SQLite недоступна</strong><br>
        <small class="font-monospace text-break"><?= nl2br(htmlspecialchars($dbError)) ?></small>
      </div>
      <div class="alert alert-warning">
        <strong>Виправлення — виконайте на сервері від root:</strong>
        <pre class="bg-body-secondary p-2 rounded mt-2 mb-2 small">sudo bash fix_permissions.sh
# або вручну:
sudo mkdir -p /var/www/html/data
sudo chown www-data:www-data /var/www/html/data
sudo chmod 750 /var/www/html/data</pre>
        Потім оновіть сторінку.
      </div>
<?php else: ?>

<?php if ($tab === 'change_pw'): ?>
      <p class="text-muted small text-center mb-1">Перший вхід</p>
      <h3 class="mb-4 text-center">Зміна пароля</h3>
<?php else: ?>
      <h3 class="mb-4 text-center">Вхід у систему</h3>
<?php endif; ?>

<?php if (isset($_GET['expired'])): ?>
      <div class="alert alert-warning" role="status">Сесія завершена. Будь ласка, увійдіть знову.</div>
<?php endif; ?>
<?php if (isset($_GET['logout'])): ?>
      <div class="alert alert-success" role="status">Ви успішно вийшли з системи.</div>
<?php endif; ?>
<?php if ($error): ?>
      <div class="alert alert-danger" role="alert"><?= htmlspecialchars($error) ?></div>
<?php endif; ?>
<?php if ($success): ?>
      <div class="alert alert-success" role="status"><?= htmlspecialchars($success) ?></div>
<?php endif; ?>

<?php if ($tab === 'change_pw'): ?>
      <form method="POST" autocomplete="off" class="card p-4 shadow-sm">
        <input type="hidden" name="action" value="change_password">
        <p class="small text-muted">З міркувань безпеки встановіть власний пароль перед початком роботи.</p>
        <div class="mb-3">
          <label class="form-label" for="new_password">Новий пароль</label>
          <input type="password" id="new_password" name="new_password" class="form-control" autocomplete="new-password" required>
          <div class="form-text">Мінімум 8 символів, не лише літери або цифри.</div>
        </div>
        <div class="mb-3">
          <label class="form-label" for="new_password2">Повторіть пароль</label>
          <input type="password" id="new_password2" name="new_password2" class="form-control" autocomplete="new-password" required>
        </div>
        <button type="submit" class="btn btn-primary w-100">Встановити пароль</button>
      </form>
<?php else: ?>
      <div class="card shadow-sm">
        <div class="card-header">
          <ul class="nav nav-tabs card-header-tabs">
            <li class="nav-item"><button type="button" class="nav-link auth-tab<?= $tab === 'login' ? ' active' : '' ?>" onclick="switchTab('login')">Вхід</button></li>
            <li class="nav-item"><button type="button" class="nav-link auth-tab<?= $tab === 'register' ? ' active' : '' ?>" onclick="switchTab('register')">Реєстрація</button></li>
          </ul>
        </div>
        <div class="card-body p-4">
          <form method="POST" autocomplete="on" id="panel-login" class="auth-panel<?= $tab === 'login' ? ' active' : '' ?>">
            <input type="hidden" name="action" value="login">
            <div class="mb-3">
              <label class="form-label" for="login_username">Логін</label>
              <input type="text" id="login_username" name="username" class="form-control"
                     value="<?= htmlspecialchars($_POST['username'] ?? '') ?>" autocomplete="username" required autofocus>
            </div>
            <div class="mb-3">
              <label class="form-label" for="login_password">Пароль</label>
              <input type="password" id="login_password" name="password" class="form-control" autocomplete="current-password" required>
            </div>
            <button type="submit" class="btn btn-primary w-100">Увійти</button>
          </form>

          <form method="POST" autocomplete="off" id="panel-register" class="auth-panel<?= $tab === 'register' ? ' active' : '' ?>">
            <input type="hidden" name="action" value="register">
            <div class="mb-3">
              <label class="form-label" for="reg_username">Логін</label>
              <input type="text" id="reg_username" name="username" class="form-control" required>
              <div class="form-text">Мін. 3 символи: латинські літери, цифри та _</div>
            </div>
            <div class="mb-3">
              <label class="form-label" for="reg_email">Email</label>
              <input type="email" id="reg_email" name="email" class="form-control" placeholder="user@example.com">
            </div>
            <div class="row g-2 mb-3">
              <div class="col-sm-6">
                <label class="form-label" for="reg_password">Пароль</label>
                <input type="password" id="reg_password" name="password" class="form-control" required>
              </div>
              <div class="col-sm-6">
                <label class="form-label" for="reg_password2">Повтор</label>
                <input type="password" id="reg_password2" name="password2" class="form-control" required>
              </div>
            </div>
            <button type="submit" class="btn btn-primary w-100">Зареєструватись</button>
          </form>
        </div>
      </div>
      <p class="form-text text-center mt-3">За замовчуванням: <code>admin</code> / <code>admin123</code> — змініть після першого входу.</p>
<?php endif; /* change_pw */ ?>
<?php endif; /* dbError */ ?>

    </div>
  </div>
</main>

<footer class="text-center text-muted small py-3">
  LogPortal v<?= LP_VERSION ?> · <?= htmlspecialchars($orgName) ?>
  · <button type="button" class="btn btn-link btn-sm text-muted p-0 align-baseline" onclick="toggleTheme()"><span id="themeLabel">Темна тема</span></button>
</footer>

<script>
function switchTab(tab) {
  document.querySelectorAll('.auth-tab').forEach(function (t, i) {
    t.classList.toggle('active', (tab === 'login' && i === 0) || (tab === 'register' && i === 1));
  });
  document.getElementById('panel-login').classList.toggle('active', tab === 'login');
  document.getElementById('panel-register').classList.toggle('active', tab === 'register');
}
</script>
<?php renderThemeScript(); ?>
</body>
</html>
