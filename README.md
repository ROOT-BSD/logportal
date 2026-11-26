# LogPortal v2.3.3

Веб-портал моніторингу та аналізу серверних журналів з SSH-підключенням.

---

## Можливості

### 🔐 Авторизація та безпека
- Вхід / реєстрація з валідацією
- Ролі користувачів: `admin` / `user`
- Примусова зміна пароля при першому вході (адмін)
- Сесії: httponly cookie, server-side таймаут 1 год
- HTTP security headers: CSP, X-Frame-Options, X-Content-Type-Options, HSTS, Referrer-Policy
- Темна тема — перемикач, зберігається в localStorage

### 🖥 Сервери
- Підключення до **Linux** та **MikroTik RouterOS** серверів
- Методи автентифікації: пароль, SSH-ключ (RSA/Ed25519/ECDSA) + passphrase
- Прогрес-модал підключення з SSE (Server-Sent Events)
- Автовизначення **Gateway** через SSH (`ip route` / `route -n` / `netstat`)
- Статус online/offline з часом останньої перевірки
- Відображення типу пристрою: 🐧 Linux / 🔶 MikroTik

### 📋 Вибір лог-файлів
- Сканування файлів на сервері через SSH
- Групування по директоріях, розмір файлів
- Фільтрація по даті (від/до)
- Підтримка стиснених файлів `.gz`
- Іконки за типом: Nginx 🟢, Postfix ✉, BIND 🌐, MikroTik 🔶

### 📊 Аналіз логів

#### Nginx (combined format)
- Розподіл HTTP статусів: 2xx / 3xx / 4xx / 5xx
- Топ IP-адреси, URL, User-Agents, реферери
- Трафік по IP (bytes sent)
- Погодинна та денна активність
- Детальна таблиця помилок 4xx/5xx

#### Postfix
- Статистика: sent / deferred / bounced / expired
- Топ відправники та отримувачі
- Час доставки, розміри листів
- Декодування теми MIME (включно з `docflow:` prefix)
- Пошук листів з фільтрами (from/to/date/status)

#### BIND9
- Статистика DNS запитів по типах (A, AAAA, MX, TXT...)
- Топ клієнти та домени
- Виявлення аномалій: ANY-запити (DDoS amplification), NXDOMAIN, REFUSED
- DNS-сканери (>50 різних доменів з одного IP)
- Підтримка форматів: query log, syslog named, security log

#### MikroTik RouterOS
- Аналіз firewall правил (drop/accept статистика)
- VPN сесії: PPPoE, L2TP, OVPN — з тривалістю та IP
- DHCP leases
- Збереження VPN сесій в БД для хронології

### 🛡 Дашборд загроз
- **SSH компрометація** — IP з невдалими входами + подальшим успішним входом
- **SSH Brute-force** — топ атакуючих IP з кількістю спроб
- **SSH вдалі входи** — хронологія успішних автентифікацій
- **HTTP SQLi** — детектор SQL-ін'єкцій в URL/параметрах
- **HTTP XSS** — детектор XSS payload в запитах
- **HTTP Path Traversal** — детектор `../` атак
- **HTTP сканери** — автоматизовані сканери вразливостей
- **SMTP AUTH Brute-force** — атаки на поштовий сервер
- Вибір файлів для аналізу (HTTP logs + mail logs окремо)
- **Email HTML-звіт** — відправка повного звіту загроз на пошту

### 📬 Пошук листів Postfix
- Пошук по: відправнику, отримувачу, темі, Message-ID
- Фільтр по статусу: sent / deferred / bounced / expired
- Фільтр по даті
- Деталі кожного листа: relay, delay, причина відмови/затримки
- Сортування по всіх колонках
- Detail-panel з повною інформацією

### 🌐 VPN сесії MikroTik
- Перегляд активних та завершених VPN сесій
- Протоколи: PPPoE, L2TP, SSTP, OVPN, PPTP
- Хронологія: час підключення, відключення, тривалість
- Статистика по користувачах та IP
- Погодинний та денний графік активності
- Експорт CSV
- Email-звіт

### 📋 MikroTik Address List
- Перегляд всіх IP-списків Firewall RouterOS
- Фільтрація по назві списку, пошук по IP та коментарю
- Додавання IP/CIDR:
  - **static** — постійний запис
  - **dynamic** — з таймаутом (за замовчуванням `10d 00:00:00`)
- Видалення записів (включно з dynamic)
- Підтримка назв списків з пробілами (`port scanners`)
- Підтримка коментарів `;;;` з RouterOS
- Підтримка обох форматів дати: `mar/18/2026` та `2026-03-18`
- Після операції — автооновлення з активним фільтром

### ⚙ Адміністрування
- Управління користувачами (створення, зміна ролі/пароля, видалення)
- Перегляд та видалення серверів
- Визначення Gateway для серверів через SSH (AJAX, без перезавантаження)
- Налаштування SMTP для email-звітів
- Назва організації (відображається у футері)
- Очищення сесій аналізу
- **Резервні копії** — ZIP з шифруванням AES-256 (код, БД, SSH-ключі, `config.php`), завантаження й видалення через веб, автоматичне зберігання N останніх, щоденна копія через cron (`bin/backup.php`), відновлення з консолі (`bin/restore.php`)
- **Оновлення ПЗ** — завантаження архіву релізу + SHA-256; перевірка суми, структури й версії, автоматична копія перед оновленням, відкат при збої; `config.php`, `data/`, `uploads/` не змінюються

### Резервні копії та оновлення — налаштування сервера

```bash
# 0. Розширення ZIP (обов'язково):
sudo apt install php8.4-zip && sudo systemctl restart apache2   # або php8.4-fpm

# 1. Ліміт завантаження архіву (~5 МБ). Для PHP-FPM діє .user.ini з архіву;
#    для Apache mod_php — у /etc/php/8.x/apache2/php.ini:
upload_max_filesize = 64M
post_max_size = 64M

# 2. Оновлення через веб змінює файли застосунку — веб-сервер має право запису:
sudo chown -R www-data:www-data /var/www/html

# 3. Щоденна резервна копія о 02:15:
sudo crontab -u www-data -e
15 2 * * * php /var/www/html/bin/backup.php >/dev/null

# 4. Відновлення (від root):
sudo php /var/www/html/bin/restore.php /var/www/html/data/backups/<файл>.zip          # перегляд
sudo php /var/www/html/bin/restore.php /var/www/html/data/backups/<файл>.zip --apply  # відновити

# Архів релізу та сума з репозиторію:
git archive --prefix=logportal/ -o logportal-X.Y.Z.zip HEAD
sha256sum logportal-X.Y.Z.zip > logportal-X.Y.Z.zip.sha256
```

---

## Технологічний стек

| Компонент | Версія | Призначення |
|---|---|---|
| PHP | 8.2+ | Backend |
| SQLite | 3.x | База даних |
| ext-ssh2 | 1.3+ | SSH-підключення (primary) |
| sshpass | 1.09+ | SSH fallback |
| HTML5/CSS3 | — | Інтерфейс |
| JavaScript | ES2020 | AJAX, SSE, UI |

---

## Структура проєкту

```
logportal/
├── index.php              # Авторизація + примусова зміна пароля
├── servers.php            # Список серверів + Connection Modal (SSE)
├── server_add.php         # Додавання / редагування сервера
├── logs.php               # Вибір лог-файлів
├── analyze.php            # Аналіз: Nginx / Postfix / BIND / MikroTik
├── threats.php            # Дашборд загроз + email HTML-звіт
├── mail_search.php        # Пошук листів Postfix
├── vpn.php                # VPN сесії MikroTik + CSV/email
├── address_list.php       # MikroTik Firewall Address List
├── admin.php              # Адмін-панель
├── api.php                # AJAX / SSE endpoint
├── logout.php             # Вихід із системи
├── config.example.php     # Шаблон конфігурації
├── setup.sh               # Скрипт розгортання
├── fix_permissions.sh     # Виправлення прав файлів
├── .user.ini              # Ліміти завантаження для PHP-FPM (оновлення ПЗ)
│
├── bin/
│   ├── backup.php         # Резервна копія з консолі / cron
│   └── restore.php        # Відновлення з копії (від root)
│
├── css/
│   ├── bootstrap.min.css  # Bootstrap 5.3.3 (локально, як у VPN-GW)
│   └── app.css            # Стилі LogPortal поверх Bootstrap (світла/темна тема)
│
├── includes/
│   ├── db.php             # SQLite, AES-256-CBC encrypt/decrypt, міграції
│   ├── auth.php           # Сесії, login, реєстрація, force_password_change, CSRF
│   ├── layout.php         # renderNav/Footer, тема, sendSecurityHeaders
│   ├── version.php        # LP_VERSION
│   ├── maintenance.php    # Резервні копії, оновлення ПЗ, журнал операцій
│   ├── ssh.php            # sshConnect, sshExec, sshExecMikrotik, detectGateway
│   ├── nginx_parser.php   # parseNginxLog, fmtBytes, statusBadge
│   ├── postfix_parser.php # parsePostfixLog, _pfDecodeSubject, detectLogType
│   ├── bind_parser.php    # parseBindLog
│   ├── mikrotik_parser.php# parseMikrotikLog
│   └── filters.php        # filterByDate
│
├── data/                  # SQLite БД (auto-created, захищена .htaccess)
└── uploads/keys/          # SSH ключі користувачів (chmod 600, .htaccess)
```

---

## Встановлення

### Вимоги
```bash
sudo apt install php8.2 php8.2-sqlite3 php8.2-mbstring php8.2-openssl
sudo apt install php8.2-ssh2   # або: sudo pecl install ssh2
sudo apt install sshpass        # fallback для SSH
```

### Кроки
```bash
# 1. Розпакувати
unzip LogPortal_v2.1.0.zip -d /var/www/html/logportal
cd /var/www/html/logportal

# 2. Налаштування (генерує унікальний ENCRYPT_KEY)
chmod +x setup.sh && sudo ./setup.sh

# 3. Права
sudo chown -R www-data:www-data .
```

### Apache конфіг
```apache
<VirtualHost *:443>
    DocumentRoot /var/www/html/logportal
    <Directory /var/www/html/logportal>
        AllowOverride All
        Require all granted
    </Directory>
</VirtualHost>
```

### Nginx конфіг
```nginx
server {
    listen 443 ssl;
    root /var/www/html/logportal;
    index index.php;
    location ~ \.php$ {
        fastcgi_pass unix:/run/php/php8.2-fpm.sock;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;
    }
    location ~ ^/(data|uploads/keys|config\.php) { deny all; }
}
```

---

## Конфігурація

Скопіюйте `config.example.php` → `config.php` і встановіть:

```php
define('ENCRYPT_KEY', 'ВАШ_УНІКАЛЬНИЙ_32_СИМВОЛИ'); // AES-256-CBC ключ
define('APP_TIMEZONE', 'Europe/Kyiv');
```

> `config.php` не включається в Git (`.gitignore`).  
> `setup.sh` генерує його автоматично з унікальним ключем.

---

## Схема БД

| Таблиця | Призначення |
|---|---|
| `users` | Користувачі (id, username, password, role, force_password_change) |
| `servers` | Сервери (host, port, ssh_user, auth_type, device_type, gateway) |
| `settings` | Налаштування SMTP, org_name |
| `log_sessions` | Історія аналізів |
| `vpn_sessions` | VPN сесії MikroTik |

---

## Безпека

| Аспект | Реалізація |
|---|---|
| Паролі SSH | AES-256-CBC шифрування в SQLite |
| SSH ключі | chmod 0600, поза public root |
| SQLite БД | Поза public root, .htaccess deny |
| Сесії | httponly cookie, 1 год таймаут |
| SQL | PDO Prepared Statements |
| XSS | htmlspecialchars() + CSP header |
| Clickjacking | X-Frame-Options: DENY |
| MIME sniff | X-Content-Type-Options: nosniff |
| API | Allowlist для параметра action |
| Адмін-панель | CSRF-токен сесії для всіх POST-дій |
| Резервні копії | ZIP AES-256, пароль у БД зашифровано ENCRYPT_KEY, каталог `data/backups/` |
| Оновлення | Обов'язкова SHA-256, перевірка шляхів і символьних посилань в архіві |

---

## Дані за замовчуванням

```
Логін:  admin
Пароль: admin123
```

> ⚠️ При першому вході система примусово вимагає зміну пароля!

---

## Changelog

### v2.3.3 (25.11.2026)
**«Пошук пошти» — журнали будь-якого розміру без періоду** (раніше: відмова для журналів понад 100 МБ)
- розбір шматками по 16 МБ (`postfixMessagesChunked()`): частини листа з сусідніх шматків зливаються за QID,
  фільтр застосовується після злиття — результат ідентичний повному розбору
- на сторінку передаються 30 000 найновіших листів (раніше — усі: на великих журналах сотні МБ JSON);
  банер показує, скільки листів у журналі
- кнопка «Шукати в усьому журналі» (або Enter у полі «Від» / «Кому»): адреси шукаються на сервері
  в усіх вибраних файлах, а не лише серед показаних листів
- журнал 180 МБ (531 тис. листів) — ~13 с, 295 МБ (857 тис.) — ~23 с

### v2.3.2 (25.11.2026)
- «Повний аналіз» великого журналу (напр. `maillog-*.gz`, ~300 МБ після розпакування) завершувався HTTP 500:
  потік із сервера тепер іде у тимчасовий файл, розпаковується шматками і завантажується в пам'ять один раз —
  пік читання ≈ розмір журналу (295 МБ → 299 МБ замість >512 МБ); результати аналізу ті самі
- ліміт пам'яті аналізу та аналізу загроз — 1 ГБ (журнал 295 МБ / 856 тис. листів: пік ≈ 440 МБ, ~14 с)
- shell-режим (ssh/sshpass): ключі з фразою-паролем не працювали для команд — тимчасовий askpass-файл
  видалявся до запуску ssh

### v2.3.1 (25.11.2026)
**Великі журнали** (напр. `/var/log/maillog` на сотні МБ) — раніше аналіз завершувався HTTP 500
(`Allowed memory size exhausted`), у 2.3.0 — ще на етапі читання:
- `sshReadConcat()`: файли читаються в один текст, роздільники стираються на місці — без копій
  (пік ≈ розмір журналу, а не 3–4×)
- `parsePostfixLog(..., withMessages: false)` для сторінки аналізу: замість масиву з 11 полів на лист
  зберігається лише затримка — пам'ять розбору 180 МБ журналу: +622 МБ → +23 МБ; агрегати ідентичні
- журнал 180 МБ / 531 тис. листів аналізується з лімітом 512 МБ (пік 395 МБ), ~9 с
- «Пошук пошти»: ліміт пам'яті 1 ГБ (раніше — типові 128 МБ); без періоду понад 100 МБ — підказка вказати дати
- аналіз загроз (`api.php`): ліміт пам'яті 512 МБ, як в аналізі

### v2.3.0 (25.11.2026)
**Швидкодія** — кожна операція з файлами виконується одним SSH-викликом замість виклику на кожен файл
(`sshFindFiles()` / `sshReadFiles()` у `includes/ssh.php`):
- список журналів (252 файли): 13 с → 0,1 с (ext-ssh2), 59 с → 0,25 с (ssh/sshpass)
- читання 241 поштового журналу: 24 с → 0,6 с (ext-ssh2), 108 с → 1 с (ssh/sshpass)
- потік журналів стискається на сервері (`gzip -1`) — мережею передається в 5–10 разів менше
- парсер Nginx: час розбирається раз на хвилину, а не для кожного рядка (−15%)

**Виправлено**
- «Пошук пошти» з фільтром дат завершувався HTTP 500 (`$hintYear` використовувався до визначення)
- лічильник «Знайдені лог-файли» показував 0 після вікна підключення

**Прибрано**
- діагностичну дію API `peek_file` (читала довільні файли на сервері, у т.ч. через `sudo`)
- дублікат пошуку файлів у `api.php` (тепер спільна `getLogFiles()`), невикористані функції,
  CSS-класи, порожні `renderGovStrip()`/`renderHeader()`, PDF-копію документації (−4,8 МБ архіву)

### v2.2.1 (25.11.2026)
- Виправлено «кракозябри» у списку лог-файлів: банер скриптів входу на сервері (напр. `clear; neofetch` у `.bashrc`)
  потрапляв у вивід SSH-команд. Тепер перед командою друкується маркер, і все до нього відкидається;
  у списку файлів приймаються лише абсолютні шляхи
- Виправлено визначення gateway через `ip route get` (PHP підставляв змінну `$i` в awk-вираз)
- Оновлення/копії: без розширення php-zip показується зрозуміле повідомлення замість HTTP 500; непередбачені помилки виводяться на сторінці й у журналі

### v2.2.0 (25.11.2026)
- Єдиний вигляд з ITSM System та VPN-GW: Bootstrap 5.3 (локально) + `css/app.css`, темне верхнє меню, темна тема через `data-bs-theme`
- Адмін-панель: вкладки «Резервні копії» та «Оновлення» (zip + SHA-256), журнал операцій
- `bin/backup.php` (cron) та `bin/restore.php` (відновлення з консолі)
- CSRF-захист POST-дій адмін-панелі; налаштування читаються prepared-запитами
- Версія в `includes/version.php`

### v2.1.0 (14.04.2026)
- Заморожена стабільна версія
- Підняття версії з 2.0.1

### v2.0.1 (18.03.2026)
- MikroTik Address List — управління Firewall IP-списками
- Gateway автовизначення через SSH
- Примусова зміна пароля при першому вході
- Security headers: CSP, X-Frame-Options, HSTS та інші
- Allowlist валідація api.php action параметру
- Декодування теми `docflow:` в листах Postfix
- Bootstrap 5.3 (`css/bootstrap.min.css`) + `css/app.css` — єдиний вигляд з ITSM System та VPN-GW
- Email HTML-звіти загроз

### v2.0.0 (10.03.2026)
- Дашборд загроз із file picker
- BIND9 парсер
- MikroTik VPN сесії в БД
- Темна тема
