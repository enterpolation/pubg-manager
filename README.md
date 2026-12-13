# PUBG Manager (share edition)

Менеджер Steam-аккаунтов с тёмным GUI: переключение аккаунтов в Steam,
вход по логину/паролю, SDA maFile (Steam Guard коды и подтверждения трейдов),
метки бана/прогрева.

## Токены: что принимает клиент, а что нет

Steam-клиент логинится **только client-токеном** — refresh-токеном, у которого
в `aud` есть `"client"` (такой выдаёт вход по логину/паролю, `website_id="Client"`).

В maFile лежит **токен веб-сессии** (`aud=[web,renew,derive]`). Клиент его не
принимает, а обменять «веб → client» по WebAPI нельзя: `GenerateAccessTokenForApp`
требует аутентифицированного CM-подключения и на обычный HTTP-запрос отвечает
`63 (AccountLogonDenied)` / `15 (AccessDenied)` **независимо от того, жив токен
или нет**. Поэтому менеджер не «проверяет» токен этим методом (это давало
ложные «токен мёртв»), а смотрит `aud` и `exp` и отдаёт вердикт клиенту.

Отсюда практика:

```powershell
python manager.py check ИМЯ      # client: да/нет (+ aud, exp, срок)
python manager.py login --name ИМЯ   # один вход по паролю -> client-токен с этого IP
python manager.py switch ИМЯ     # инъекция client-токена + контроль автологина
```

`login` берёт код Steam Guard из maFile (`shared_secret`) — вводить руками
ничего не нужно, пароль спрашивается один раз.

### Что ответил клиент — видно в логах

`switch` после запуска Steam читает `logs\console_log.txt` и печатает вердикт CM:

* `LogonFailure Invalid Password` — клиент отправил токен, Steam его не принял.
  В `logs\connection_log.txt` видно, почему: логон как `[U:1:0]` — клиент не нашёл
  SteamID аккаунта в справочнике `Accounts` (`config.vdf`, менеджер пишет его сам);
  логон как `[U:1:<id>]` — токен отозван/не тот IP. Нужен `login`.
* `LogonFailure Access Denied` — токен отозван. Клиент отзывает токен после каждого
  неудачного автологина, так что повторять переключение с тем же токеном нет смысла:
  нужен новый `login`.
* `LogonFailure RateLimitExceeded` / `Invalid Password` после серии попыток —
  **Steam ограничил вход с этого IP** (`EResult 84/87`); внешне это выглядит как
  «неверный пароль». Подождите 15–30 минут, не запуская вход, и повторите.
* `need two-factor code` — Steam просит код Guard: возьмите `code ИМЯ`, либо
  `login` (он подставит код из maFile сам).

### Как не терять токены

1. Не нажимайте **«Выйти»** в Steam — это отзывает refresh-токен.
2. Менеджер гасит клиент штатно (`steam.exe -shutdown`) и только потом пишет
   `local.vdf`, затем перечитывает запись и проверяет расшифровку.
3. После входа `switch`/`sync` забирает из `local.vdf` токен, который записал
   сам клиент (device-bound), и сохраняет в `accounts.json`.
4. Токен привязан к IP выдачи (`ip_subject`): чужой токен локально не заработает,
   лечится одним входом по паролю.
## Установка

1. Python 3.10+ (при установке отметить «Add to PATH»): https://python.org
2. Зависимости:
   ```powershell
   pip install -r requirements.txt
   ```
3. Запуск: **start.bat** или `python app.py`

Важно: запускать от того же пользователя Windows, под которым работает Steam
(DPAPI-шифрование токенов привязано к пользователю).

## Возможности

- **Добавить аккаунт**: по refresh-токену, по логину/паролю (Guard-код из maFile
  автоматически), из SDA maFile целиком, пачкой из папки (`add-dir`).
- **Импорт из Steam**: подтянуть уже залогиненные на этом ПК аккаунты
  (чтение local.vdf, ничего не меняется).
- **Переключить Steam**: проверка, что токен client-типа → инъекция
  (local.vdf ConnectCache + loginusers.vdf + автологин) → перезапуск Steam →
  контроль по логам, что клиент реально вошёл, а не показал окно входа.
  Если токен мёртв — Steam не трогается, предлагается вход по паролю.
- **Синхронизация токенов**: если Steam сам ротировал токен (ручной вход,
  перезапуск клиента), менеджер забирает свежий из `local.vdf`, чтобы следующее
  переключение не просило пароль (`sync` при старте и перед каждым switch).
- **Привязка maFile**: Steam Guard коды (окно с автообновлением),
  подтверждения трейдов/маркета (принять/отклонить).
- **Метки бана**: 24ч / 72ч / произвольный срок, состояние
  `active → shadow → ready` считается само.
- **Удаление**: из менеджера и/или из Steam (с резервной копией .bak).

## Меню

Файл / Аккаунты / Steam / Guard / Справка. Двойной клик по аккаунту — свойства
(токен скрыт, можно показать/скопировать/проверить в Steam), ПКМ — контекстное
меню. Горячие клавиши: Ctrl+N добавить, Ctrl+S переключить, Ctrl+K код Guard,
Del удалить.

Если при переключении токен мёртв, менеджер предлагает: войти по паролю
(Guard-код из maFile) и продолжить, переключить принудительно или отменить.

## CLI (то же самое из консоли)

```powershell
python manager.py list
python manager.py add --name X --token ey...
python manager.py add --mafile F.maFile
python manager.py add-dir C:\Users\USER\Downloads    # все *.maFile из папки
python manager.py login --name X [--password P] [--mafile F.maFile]
python manager.py login-token X                      # пригоден ли токен для клиента
python manager.py import-steam
python manager.py bind X --mafile F.maFile
python manager.py switch X [--no-launch] [--dry-run] [--force] [--no-check] [--wait 30] [--password P]
python manager.py sync            # забрать свежие токены из local.vdf
python manager.py check X         # client-токен? aud/exp (без сети)
python manager.py refresh X       # подскажет, как перевыпустить (вход по паролю)
python manager.py doctor [--offline]
python manager.py code X
python manager.py conf X [--accept-all]
python manager.py ban X --hours 24 [--at 2026-11-15T00:54]
python manager.py unban X
python manager.py remove X [--keep-steam] [--dry-run]
python selftest.py [--live]       # 26 оффлайн-тестов (+ live проверка токенов)
```

`switch` возвращает: `0` — Steam вошёл автоматически, `2` — токен к клиенту не годится
(Steam не дёргали), `3` — клиент показал окно входа, `4` — не дождались ответа.

## Данные

- `accounts.json` — аккаунты (имя, SteamID, токен, источник токена, maFile, бан)
- `mafiles/` — копии привязанных maFile (формат SDA)

## Как устроена инъекция (проверено на файлах Steam)

- `local.vdf` → `ConnectCache`: ключ `crc32(account_name.lower())` в hex + `"1"`,
  значение — DPAPI-блоб (`CryptProtectData`, entropy = логин) с refresh-токеном.
  Схема проверена обратным разбором блобов, которые пишет сам Steam
  (`selftest.py::test_steam_written_blob_decrypts`).
- `loginusers.vdf`: `AccountName`, `PersonaName`, `RememberPassword=1`,
  `AutoLogin=1`, `timestamp` — ключи как в файле, который пишет Steam. Файл без корня
  `users` Steam не читает, поэтому инъекция при необходимости собирает его заново.
- `config.vdf` → `Software\Valve\Steam\Accounts` → `<логин>` → `SteamID`: справочник
  «имя аккаунта → SteamID». При автологине по токену клиент берёт SteamID из него, а не
  из токена: без записи логон уходит как `[U:1:0]`, CM отвечает `Invalid Password`, и
  клиент отзывает токен. Это и была причина «пароль просят при действующем токене».
- `HKCU\Software\Valve\Steam`: `AutoLoginUser`, `RememberPassword=1`.
- Steam гасится до записи (`steam.exe -shutdown` + ожидание), затем запись
  перечитывается и расшифровывается обратно — иначе клиент перезапишет файл.

## Repo

Standalone extraction from the hypervision monorepo. Secrets (`accounts.json`,
`mafiles/`) are never committed and are excluded by `.gitignore`.
