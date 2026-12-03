# PUBG Manager (share edition)

Менеджер Steam-аккаунтов с тёмным GUI: переключение аккаунтов в Steam,
вход по логину/паролю, SDA maFile (Steam Guard коды и подтверждения трейдов).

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
  автоматически или вручную), из SDA maFile целиком.
- **Импорт из Steam**: подтянуть уже залогиненные на этом ПК аккаунты
  (чтение local.vdf, ничего не меняется).
- **Переключить Steam**: инъекция токена + автологин + перезапуск Steam.
- **Привязка maFile**: Steam Guard коды (окно с автообновлением),
  подтверждения трейдов/маркета (принять/отклонить).
- **Удаление**: из менеджера и/или из Steam (с резервной копией .bak).

## Меню

Файл / Аккаунты / Steam / Guard / Справка. Двойной клик по аккаунту — свойства
(токен скрыт, можно показать/скопировать), ПКМ — контекстное меню.
Горячие клавиши: Ctrl+N добавить, Ctrl+S переключить, Ctrl+K код Guard, Del удалить.

## CLI (то же самое из консоли)

```powershell
python manager.py list
python manager.py add --name X --token ey...
python manager.py login --name X --password P [--mafile F.maFile]
python manager.py add --mafile F.maFile
python manager.py import-steam
python manager.py bind X --mafile F.maFile
python manager.py switch X [--no-launch] [--dry-run]
python manager.py code X
python manager.py conf X [--accept-all]
python manager.py remove X [--keep-steam] [--dry-run]
```

## Данные

- `accounts.json` — аккаунты (имя, SteamID, токен, привязанный maFile)
- `mafiles/` — копии привязанных maFile (формат SDA)
- Токены Steam привязаны к IP выдачи: если аккаунт добавлен по чужому токену
  и Steam не логинится — используйте «Добавить по логину/паролю» (свежий токен
  с IP этого ПК).

## Repo

Standalone extraction from the hypervision monorepo. Secrets (`accounts.json`,
`mafiles/`) are never committed and are excluded by `.gitignore`.