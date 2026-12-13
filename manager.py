#!/usr/bin/env python3
"""
manager.py - stripped-down staem account manager (pubg_manager).

Store: accounts.json next to this script; bound SDA maFiles live in mafiles/.

Commands:
  list                          show accounts (token aud/exp, ban state)
  add --name N --token ey...    add account by refresh-token JWT
  add --mafile F.maFile         add account straight from an SDA maFile (auto-bind)
  add-dir DIR                   добавить все *.maFile из папки (например Downloads)
  import F.json                 import staem extract.py output (accounts.json)
  import-steam                  импорт уже залогиненных аккаунтов из Steam (чтение)
  bind NAME --mafile F          attach an SDA maFile to an existing account
  unbind NAME                   detach maFile (deletes the local copy)
  remove NAME                   delete account: store + maFile + Steam state
                                (--keep-steam = store only, --dry-run)
  login --name N [--password P] вход по логину/паролю -> свежий токен с IP этого ПК
                                (maFile для Guard-кода находится автоматически)
  login-token NAME              проверить/использовать сохранённый токен без пароля
  switch NAME                   inject into Steam & restart (+контроль автологина)
  sync                          подтянуть актуальные токены из local.vdf
  check NAME                    проверить токен в Steam (EResult + причина)
  refresh NAME                  перевыпустить клиентский токен (ротация) и сохранить
  doctor [--offline]            полная диагностика: токены, maFile, Steam, логи
  code NAME                     Steam Guard login code from bound maFile
  conf NAME [--accept-all]      list / accept trade & market confirmations
  ban / unban NAME              метка бана (для планирования прогрева аккаунтов)

Must run as the Windows user Steam runs under (DPAPI is user-bound).
"""
import os, re, sys, json, time, zlib, base64, shutil, glob, argparse, subprocess, ctypes
import ctypes.wintypes as wt
from datetime import datetime, timedelta

import requests

import steamguard as sg
import steam_login
import steamtokens as st
from steam_login import LoginError

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
STORE = os.path.join(HERE, "accounts.json")
MAFILES = os.path.join(HERE, "mafiles")

JWT_RE = re.compile(r"^ey[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+$")
STEAM_PROCS = ["steam.exe", "steamservice.exe", "steamwebhelper.exe",
               "steamerrorreporter.exe", "streaming_client.exe"]


# ---------- JWT ----------
def jwt_payload(token: str) -> dict:
    return st.payload(token)


def jwt_sub(token: str) -> str:
    return st.steamid_of(token)


# ---------- DPAPI (CryptProtectData, entropy = account name) ----------
# Схема проверена на блобах, которые пишет сам Steam в local.vdf ConnectCache:
# ключ = crc32(account_name.lower()) hex + "1", entropy = account_name (UTF-8),
# внутри - refresh-токен JWT. Поэтому inject_localvdf совместим с клиентом.
class _Blob(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("pb", ctypes.POINTER(ctypes.c_char))]

def _mkblob(b: bytes) -> _Blob:
    buf = ctypes.create_string_buffer(b, len(b))
    return _Blob(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))

def dpapi_encrypt(data: bytes, entropy: bytes,
                  description: str = "BObfuscateBuffer",
                  flags: int = 0x10) -> bytes:
    # 0x10 = CRYPTPROTECT_AUDIT, description = "BObfuscateBuffer" - ровно так
    # пишет ConnectCache сам Steam (проверено разбором его блобов, см. selftest).
    out = _Blob()
    inb, ent = _mkblob(data), _mkblob(entropy)
    descr = ctypes.c_wchar_p(description) if description else None
    if not ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(inb), descr, ctypes.byref(ent), None, None, flags,
            ctypes.byref(out)):
        raise ctypes.WinError()
    res = ctypes.string_at(out.pb, out.cb)
    ctypes.windll.kernel32.LocalFree(out.pb)
    return res

def dpapi_decrypt(data: bytes, entropy: bytes) -> bytes:
    out = _Blob()
    inb, ent = _mkblob(data), _mkblob(entropy)
    if not ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(inb), None, ctypes.byref(ent), None, None, 0, ctypes.byref(out)):
        raise ctypes.WinError()
    res = ctypes.string_at(out.pb, out.cb)
    ctypes.windll.kernel32.LocalFree(out.pb)
    return res


# ---------- Steam paths / helpers ----------
def connectcache_key(name: str) -> str:
    return format(zlib.crc32(name.lower().encode()) & 0xffffffff, "x") + "1"

def find_steam_path() -> str:
    import winreg
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for sub in (r"Software\Valve\Steam", r"SOFTWARE\WOW6432Node\Valve\Steam"):
            try:
                k = winreg.OpenKey(hive, sub)
                val, _ = winreg.QueryValueEx(k, "SteamPath")
                if val:
                    return val.replace("/", "\\")
            except OSError:
                continue
    return r"C:\Program Files (x86)\Steam"

def steam_paths(args):
    steam_dir = getattr(args, "steam_dir", None) or find_steam_path()
    loginusers = getattr(args, "loginusers", None) or os.path.join(steam_dir, "config", "loginusers.vdf")
    localvdf = getattr(args, "local_vdf", None) or os.path.join(os.environ["LOCALAPPDATA"], "Steam", "local.vdf")
    return steam_dir, loginusers, localvdf

def steam_logs(steam_dir: str) -> str:
    return os.path.join(steam_dir, "logs")

def config_vdf_path(steam_dir: str, args=None) -> str:
    return getattr(args, "config", None) or os.path.join(steam_dir, "config", "config.vdf")

def backup(path: str):
    if os.path.exists(path):
        b = path + ".bak"
        if not os.path.exists(b):
            shutil.copy2(path, b)
            print(f"    backup -> {b}")


# ---------- store ----------
def load_store() -> list:
    if not os.path.exists(STORE):
        return []
    try:
        data = json.load(open(STORE, encoding="utf-8"))
    except ValueError:
        return []
    return data if isinstance(data, list) else []

def save_store(records: list):
    tmp = STORE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2, ensure_ascii=False)
    os.replace(tmp, STORE)

def find_rec(records: list, name: str) -> dict:
    name = name.lower()
    rec = next((r for r in records if r["name"].lower() == name), None)
    if not rec:
        sys.exit(f"[!] no account {name!r} in store (see: list)")
    return rec

def mafile_path(rec: dict) -> str:
    rel = rec.get("mafile")
    if not rel:
        sys.exit(f"[!] {rec['name']}: no maFile bound (use: bind {rec['name']} --mafile ...)")
    p = rel if os.path.isabs(rel) else os.path.join(HERE, rel)
    if not os.path.exists(p):
        sys.exit(f"[!] maFile missing: {p}")
    return p


def resolve_mafile(name: str, rec: dict = None, hint: str = None) -> str | None:
    """
    Ищет maFile для логина: явный путь -> привязанный к аккаунту -> поиск по
    имени (mafiles/, папка проекта, Downloads). Нужен, чтобы Guard-код
    вводился автоматически, а не руками.
    """
    if hint and os.path.exists(hint):
        return hint
    if rec and rec.get("mafile"):
        p = rec["mafile"] if os.path.isabs(rec["mafile"]) else os.path.join(HERE, rec["mafile"])
        if os.path.exists(p):
            return p
    return sg.find_mafile(name, extra_dirs=[MAFILES, HERE])


# ---------- токены ----------
def check_token(rec: dict, save: bool = False) -> dict:
    """
    Проверка токена БЕЗ сети: годится ли он для клиента Steam.

    Важно: GenerateAccessTokenForApp по WebAPI в принципе не работает для таких
    токенов (нужен аутентифицированный CM-коннект) и отвечает 63/15 независимо
    от того, жив токен или нет. Поэтому единственный честный критерий -
    aud содержит "client": токены веб-сессии (aud web/renew/derive) клиент
    не принимает, а client-токен принимает (реальный вердикт даст сам клиент,
    его ответ менеджер читает из logs\\console_log.txt).
    """
    tok = rec.get("token") or ""
    try:
        st.payload(tok)          # валидация JWT (audiences() глотает ошибку)
        aud = st.audiences(tok)
    except st.TokenError as e:
        return {"ok": False, "reason": "bad", "aud": [], "eresult": None,
                "hint": f"токен не разбирается ({e})"}
    if st.is_expired(tok):
        return {"ok": False, "reason": "expired", "aud": aud, "eresult": None,
                "hint": "срок токена истёк - нужен вход по паролю (login)"}
    if "client" not in aud:
        return {"ok": False, "reason": "web-only", "aud": aud, "eresult": None,
                "hint": ("это токен веб-сессии (aud без client): клиент Steam его не примет. "
                         "Нужен вход по логину/паролю - он выдаёт client-токен "
                         f"(python manager.py login --name {rec['name']})")}
    return {"ok": True, "reason": "client", "aud": aud, "eresult": None, "hint": ""}


def token_ok(rec: dict, log=print) -> bool:
    res = check_token(rec)
    if res["ok"]:
        log(f"[+] токен {rec['name']} клиентский (aud={res['aud']}) - можно инжектить")
        return True
    log(f"[!] токен {rec['name']}: {res['hint']}")
    return False


def harvest_localvdf(records: list, localvdf: str, log=print, quiet=False) -> list:
    """
    Забирает из local.vdf токены, которые Steam записал после успешного входа
    (в т.ч. ручного). Лекарство от «токен вроде живой, а пароль просят»:
    клиент после логина ротирует токен, и копия в store устаревает.
    """
    cache = read_connectcache(localvdf)
    if not cache:
        return []
    changed = []
    for rec in records:
        blob = cache.get(connectcache_key(rec["name"]))
        if not blob:
            continue
        try:
            tok = dpapi_decrypt(bytes.fromhex(blob), rec["name"].encode()).decode()
        except Exception:
            continue
        if not tok or tok == rec.get("token"):
            continue
        sid = st.steamid_of(tok)
        if sid and rec.get("steamid") and sid != rec["steamid"]:
            if not quiet:
                log(f"[!] {rec['name']}: в local.vdf токен другого SteamID ({sid}), пропуск")
            continue
        old_exp = st.expires_at(rec.get("token")) or 0
        new_exp = st.expires_at(tok) or 0
        if new_exp >= old_exp:
            rec["token"] = tok
            rec["token_source"] = "local.vdf"
            changed.append(rec["name"])
            if not quiet:
                log(f"[+] {rec['name']}: токен обновлён из local.vdf ({st.describe(tok)})")
    return changed


# ---------- импорт уже залогиненных аккаунтов из Steam (только чтение) ----------
def read_loginusers(path: str) -> list:
    if not os.path.exists(path):
        return []
    text = open(path, encoding="utf-8", errors="replace").read()
    out = []
    for m in re.finditer(r'"(7656119\d{10})"\s*\{([^{}]*)\}', text):
        sid, body = m.group(1), m.group(2)
        def field(k):
            mm = re.search(r'"' + k + r'"\s*"([^"]*)"', body)
            return mm.group(1) if mm else ""
        out.append({"steamid": sid, "name": field("AccountName"),
                    "persona": field("PersonaName")})
    return out

def read_connectcache(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    text = open(path, encoding="utf-8", errors="replace").read()
    cc = text.find('"ConnectCache"')
    if cc == -1:
        return {}
    brace = text.find("{", cc)
    depth, end = 0, brace
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                end = i
                break
    seg = text[brace:end]
    return {m.group(1): m.group(2)
            for m in re.finditer(r'"([0-9a-fA-F]+)"\s+"([0-9a-fA-F]+)"', seg)}

def extract_steam_accounts(loginusers: str, localvdf: str) -> list:
    """Достаёт refresh-токены уже залогиненных аккаунтов из local.vdf (DPAPI).
    Ничего не пишет и не удаляет."""
    cache = read_connectcache(localvdf)
    out = []
    for a in read_loginusers(loginusers):
        name = (a["name"] or "").lower()
        if not name:
            continue
        hexval = cache.get(connectcache_key(name))
        if not hexval:
            print(f"[=] {name}: нет токена в ConnectCache (пароль не сохранён в Steam)")
            continue
        try:
            token = dpapi_decrypt(bytes.fromhex(hexval), name.encode()).decode()
            rec = _new_record(name, token, a["persona"] or name)   # steamid из sub JWT
            rec["source"] = "steam"
            out.append(rec)
            print(f"[+] {name} ({rec['steamid']}) — токен расшифрован из local.vdf")
        except Exception as e:
            print(f"[!] {name}: {e}")
    return out

def cmd_import_steam(args):
    steam_dir, lu, lv = steam_paths(args)
    print(f"loginusers.vdf : {lu}\nlocal.vdf      : {lv}\n(только чтение, ничего не меняем)")
    found = extract_steam_accounts(lu, lv)
    records = load_store()
    known = {r["name"] for r in records}
    n = 0
    for rec in found:
        if rec["name"] in known:
            print(f"[=] пропуск {rec['name']} (уже в сторе)")
            continue
        records.append(rec)
        known.add(rec["name"])
        n += 1
    save_store(records)
    print(f"[+] добавлено {n} аккаунт(ов) из Steam, всего в сторе: {len(records)}")


# ---------- loginusers.vdf ----------
def login_block(steamid: str, name: str, persona: str) -> str:
    # Ключи как в файле, который пишет сам Steam (см. loginusers.vdf.bak):
    # AutoLogin / timestamp (именно в таком регистре), RememberPassword=1.
    ts = int(time.time())
    return (
        f'\t"{steamid}"\n\t{{\n'
        f'\t\t"AccountName"\t\t"{name}"\n'
        f'\t\t"PersonaName"\t\t"{persona}"\n'
        f'\t\t"RememberPassword"\t\t"1"\n'
        f'\t\t"WantsOfflineMode"\t\t"0"\n'
        f'\t\t"SkipOfflineModeWarning"\t\t"0"\n'
        f'\t\t"AutoLogin"\t\t"1"\n'
        f'\t\t"MostRecent"\t\t"1"\n'
        f'\t\t"timestamp"\t\t"{ts}"\n'
        f'\t}}\n'
    )

def inject_loginusers(path: str, steamid: str, name: str, persona: str, dry: bool):
    text = open(path, encoding="utf-8", errors="replace").read() if os.path.exists(path) else '"users"\n{\n}\n'
    text = re.sub(r'\t?"' + re.escape(steamid) + r'"\s*\{.*?\}\n?', "", text, flags=re.S)
    text = re.sub(r'("MostRecent"\s*")1(")', r'\g<1>0\g<2>', text)
    block = login_block(steamid, name, persona)
    idx = text.rfind("}")
    text = text[:idx] + block + text[idx:] if idx != -1 else '"users"\n{\n' + block + "}\n"
    if not text.lstrip().startswith('"users"'):
        # Без корня "users" Steam файл не читает (уносит в loginusers.vdf.error) и не видит
        # ни одного аккаунта -> сразу окно входа. Собираем заново из уцелевших блоков.
        text = '"users"\n{\n' + "".join(re.findall(r'\t?"\d{17}"\s*\{[^{}]*\}', text, flags=re.S)) + "}\n"
    print(f"  loginusers.vdf: add {name} ({steamid}), reset others' MostRecent")
    if not dry:
        backup(path)
        open(path, "w", encoding="utf-8").write(text)

def remove_loginusers(path: str, steamid: str, dry: bool):
    if not os.path.exists(path):
        return
    text = open(path, encoding="utf-8", errors="replace").read()
    new = re.sub(r'\t?"' + re.escape(steamid) + r'"\s*\{.*?\}\n?', "", text, flags=re.S)
    if new != text:
        print(f"  loginusers.vdf: drop block {steamid}")
        if not dry:
            backup(path)
            open(path, "w", encoding="utf-8").write(new)


# ---------- config.vdf Accounts ----------
# Справочник "имя аккаунта -> SteamID". При автологине по токену клиент берёт SteamID
# аккаунта из него, а не из токена: без записи логон уходит как [U:1:0], CM отвечает
# Invalid Password, и клиент после этого отзывает токен. Проверено на клиенте
# 1794536281: с записью логон уходит как [U:1:<accountid>], как при родном входе.
def accounts_block(name: str, steamid: str, indent: str, nl: str) -> str:
    i = indent + "\t"
    return f'{nl}{i}"{name}"{nl}{i}{{{nl}{i}\t"SteamID"\t\t"{steamid}"{nl}{i}}}'


def _accounts_section(text: str):
    """(start, end, indent) тела секции Accounts: между её '{' и закрывающей '}'."""
    m = re.search(r'^([ \t]*)"Accounts"\n\1\{', text, flags=re.M)
    if not m:
        return None
    indent = m.group(1)
    return m.end(), text.index("\n" + indent + "}", m.end()), indent


def _account_entry_re(name: str) -> "re.Pattern":
    return re.compile(r'\n[ \t]*"' + re.escape(name) + r'"\n[ \t]*\{[^{}]*\}')


def inject_accounts(path: str, name: str, steamid: str, dry: bool):
    """Добавляет/обновляет Accounts -> <name> -> SteamID в config.vdf."""
    if not os.path.exists(path):
        text = ('"InstallConfigStore"\n{\n\t"Software"\n\t{\n\t\t"Valve"\n\t\t{\n\t\t\t"Steam"\n'
                '\t\t\t{\n\t\t\t}\n\t\t}\n\t}\n}\n')
        action = "create config.vdf"
    else:
        text = open(path, encoding="utf-8", errors="replace", newline="").read()
        action = "update config.vdf Accounts"
    nl = "\r\n" if "\r\n" in text else "\n"
    text = text.replace("\r\n", "\n")
    if not _accounts_section(text):
        m = re.search(r'^\t\t\t"Steam"\n\t\t\t\{\n', text, flags=re.M)
        if not m:
            raise RuntimeError(f"config.vdf: не найден раздел Software\\Valve\\Steam ({path})")
        text = text[:m.end()] + '\t\t\t\t"Accounts"\n\t\t\t\t{\n\t\t\t\t}\n' + text[m.end():]
    start, end, indent = _accounts_section(text)
    body = _account_entry_re(name).sub("", text[start:end])      # прежняя запись этого аккаунта
    text = text[:start] + accounts_block(name, steamid, indent, "\n") + body + text[end:]
    print(f"  {action}: {name} -> SteamID {steamid}")
    if not dry:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        backup(path)
        open(path, "w", encoding="utf-8", newline="").write(text.replace("\n", nl))


def remove_accounts(path: str, name: str, dry: bool):
    if not os.path.exists(path):
        return
    raw = open(path, encoding="utf-8", errors="replace", newline="").read()
    nl = "\r\n" if "\r\n" in raw else "\n"
    text = raw.replace("\r\n", "\n")
    sec = _accounts_section(text)
    if not sec:
        return
    start, end, _ = sec
    new = text[:start] + _account_entry_re(name).sub("", text[start:end]) + text[end:]
    if new != text:
        print(f"  config.vdf: drop Accounts entry {name}")
        if not dry:
            backup(path)
            open(path, "w", encoding="utf-8", newline="").write(new.replace("\n", nl))


# ---------- local.vdf ConnectCache ----------
def localvdf_skeleton(key: str, val: str) -> str:
    return ('"MachineUserConfigStore"\n{\n\t"Software"\n\t{\n\t\t"Valve"\n\t\t{\n'
            '\t\t\t"Steam"\n\t\t\t{\n\t\t\t\t"ConnectCache"\n\t\t\t\t{\n'
            f'\t\t\t\t\t"{key}"\t\t"{val}"\n'
            '\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n}\n')

def _insert_connectcache(text: str, key: str, val_hex: str) -> str:
    text = re.sub(r'\s*"' + re.escape(key) + r'"\s+"[0-9a-fA-F]+"', "", text)
    cc = text.find('"ConnectCache"')
    if cc == -1:
        return localvdf_skeleton(key, val_hex)
    brace = text.find("{", cc)
    if brace == -1:
        return localvdf_skeleton(key, val_hex)
    return text[:brace + 1] + f'\n\t\t\t\t\t"{key}"\t\t"{val_hex}"' + text[brace + 1:]

def inject_localvdf(path: str, name: str, token: str, dry: bool) -> bool:
    key = connectcache_key(name)
    blob = dpapi_encrypt(token.encode(), name.encode())
    assert dpapi_decrypt(blob, name.encode()).decode(errors="replace") == token, "round-trip failed!"
    if not os.path.exists(path):
        text, action = localvdf_skeleton(key, blob.hex()), "create local.vdf"
    else:
        text = open(path, encoding="utf-8", errors="replace").read()
        text = _insert_connectcache(text, key, blob.hex())
        action = "update local.vdf ConnectCache"
    print(f"  {action}: key={key}  blob={len(blob)}B  (round-trip verified)")
    if not dry:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        backup(path)
        open(path, "w", encoding="utf-8").write(text)
        # контрольное чтение с диска: Steam должен суметь расшифровать именно это
        cache = read_connectcache(path)
        back = cache.get(key)
        if not back:
            raise RuntimeError("local.vdf записан, но ключ не найден при перечитывании")
        tok = dpapi_decrypt(bytes.fromhex(back), name.encode()).decode(errors="replace")
        if tok != token:
            raise RuntimeError("local.vdf записан, но токен не совпал при перечитывании")
        print("  проверка записи: ключ на месте, токен расшифровывается")
    return True

def remove_localvdf(path: str, name: str, dry: bool):
    if not os.path.exists(path):
        return
    key = connectcache_key(name)
    text = open(path, encoding="utf-8", errors="replace").read()
    new = re.sub(r'\s*"' + re.escape(key) + r'"\s+"[0-9a-fA-F]+"', "", text)
    if new != text:
        print(f"  local.vdf: drop ConnectCache key={key}")
        if not dry:
            backup(path)
            open(path, "w", encoding="utf-8").write(new)


# ---------- registry / processes ----------
def set_autologin(name: str, dry: bool):
    print(f"  registry: AutoLoginUser = {name}")
    if dry:
        return
    import winreg
    k = winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam")
    winreg.SetValueEx(k, "AutoLoginUser", 0, winreg.REG_SZ, name)
    winreg.SetValueEx(k, "RememberPassword", 0, winreg.REG_DWORD, 1)

def clear_autologin_if(name: str, dry: bool):
    import winreg
    try:
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", 0,
                           winreg.KEY_READ | winreg.KEY_SET_VALUE)
        cur, _ = winreg.QueryValueEx(k, "AutoLoginUser")
    except OSError:
        return
    if cur.lower() == name.lower():
        print("  registry: clear AutoLoginUser (was this account)")
        if not dry:
            winreg.SetValueEx(k, "AutoLoginUser", 0, winreg.REG_SZ, "")

def get_autologin() -> str:
    import winreg
    try:
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam")
        val, _ = winreg.QueryValueEx(k, "AutoLoginUser")
        return str(val or "")
    except OSError:
        return ""

def _tasklist(name: str) -> list:
    try:
        out = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {name}", "/NH"],
                             capture_output=True, text=True, timeout=20).stdout
    except Exception:
        return []
    return [ln for ln in out.splitlines() if name.lower() in ln.lower()]

def steam_running() -> bool:
    return bool(_tasklist("steam.exe"))

def _wait_proc_gone(name: str, timeout: int) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not _tasklist(name):
            return True
        time.sleep(0.5)
    return not _tasklist(name)

def kill_steam(dry: bool, steam_dir: str = None):
    """Аккуратно гасит Steam ДО инъекции: иначе клиент перезапишет local.vdf."""
    print("  kill Steam processes")
    if dry:
        return
    exe = os.path.join(steam_dir or find_steam_path(), "steam.exe")
    if steam_running() and os.path.exists(exe):
        try:
            subprocess.run([exe, "-shutdown"], capture_output=True, timeout=30)
        except Exception:
            pass
        if _wait_proc_gone("steam.exe", 25):
            print("    steam.exe завершился штатно")
    if steam_running():
        for p in ("steam.exe", "steamwebhelper.exe", "steamerrorreporter.exe",
                  "streaming_client.exe"):
            subprocess.run(["taskkill", "/F", "/IM", p], capture_output=True)
        _wait_proc_gone("steam.exe", 15)
    time.sleep(1)
    for p in STEAM_PROCS:
        if _tasklist(p):
            print(f"    [!] ещё работает: {p}")

def launch_steam(steam_dir: str, dry: bool):
    exe = os.path.join(steam_dir, "steam.exe")
    print(f"  launch {exe}")
    if not dry and os.path.exists(exe):
        subprocess.Popen([exe])

# ---------- чтение логов Steam ----------
def _log_since(path: str, since: float) -> list:
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()[-400:]
    except OSError:
        return []
    out = []
    for ln in lines:
        m = re.match(r"\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\s*(.*)", ln.strip())
        if not m:
            continue
        try:
            ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").timestamp()
        except ValueError:
            continue
        if ts >= since:
            out.append((ts, m.group(2)))
    return out


def watch_steam_login(steam_dir: str, since: float, timeout: int = 30, log=print) -> dict:
    """
    Чем кончился автологин клиента по токену:
      ok / credentials (Steam показал окно входа) / failed / timeout.
    Смотрим steamui_login.txt и connection_log.txt; текст ответа CM -
    в console_log.txt (см. cm_logon_error).
    """
    ui_log = os.path.join(steam_logs(steam_dir), "steamui_login.txt")
    conn_log = os.path.join(steam_logs(steam_dir), "connection_log.txt")
    deadline = time.time() + timeout
    saw_creds_at = None
    last_fail = ""
    while time.time() < deadline:
        for _ts, msg in _log_since(ui_log, since):
            low = msg.lower()
            if "setloginstate: success" in low or "logon success" in low:
                return {"state": "ok", "detail": msg}
            if "waitingforcredentials" in low:
                saw_creds_at = saw_creds_at or time.time()
            if "logon failure" in low:
                last_fail = msg
        for _ts, msg in _log_since(conn_log, since):
            if "recvmsgclientlogonresponse" in msg.lower() and "failure" in msg.lower():
                last_fail = msg
        if saw_creds_at and time.time() - saw_creds_at > 4:
            return {"state": "credentials", "detail": "Steam открыл окно входа (токен не принят)"}
        if last_fail and time.time() - since > 12:
            return {"state": "failed", "detail": last_fail}
        time.sleep(1)
    if saw_creds_at:
        return {"state": "credentials", "detail": "Steam открыл окно входа (токен не принят)"}
    if last_fail:
        return {"state": "failed", "detail": last_fail}
    return {"state": "timeout", "detail": f"за {timeout} с в логах Steam нет результата логина"}


def cleanup_after_failed_login(steam_dir: str, name: str, log=print) -> None:
    """
    Гасит клиент после неудачного автологина.

    Если оставить Steam на окне входа, он ретраит логин каждые ~60 секунд, а
    каждый ретрай продлевает rate limit - из-за этого Steam потом отвечает
    'Invalid Password' даже на верные данные. Поэтому после неудачи клиент
    останавливается и автологин снимается.
    """
    kill_steam(False, steam_dir)
    clear_autologin_if(name, False)
    log("[i] Steam остановлен, чтобы автоповтор не продлевал rate limit")


# ---------- диагностика ответа Steam на логин клиента ----------
def cm_logon_error(steam_dir: str, since: float) -> str:
    """Последняя строка 'LogonFailure ...' из console_log.txt клиента."""
    p = os.path.join(steam_logs(steam_dir), "console_log.txt")
    for _ts, msg in reversed(_log_since(p, since)):
        if msg.strip().lower().startswith("logonfailure"):
            return msg.strip()
    return ""


def logon_failure_hint(text: str) -> str:
    t = (text or "").lower()
    if "ratelimit" in t or "rate limit" in t or "throttle" in t or "too many" in t:
        return ("Steam ограничил попытки входа с этого IP (rate limit). Подождите 15-30 минут, "
                "не запуская вход, и повторите: троттлинг выглядит как 'Invalid Password'.")
    if "invalid password" in t:
        return ("Steam не принял токен. Проверьте, что токен создан с этого IP и не отозван "
                "(кнопка 'Выйти' в Steam отзывает токен), либо войдите паролем: "
                "login --name <логин>.")
    if "access denied" in t:
        return ("Steam отклонил токен: он отозван. Клиент отзывает токен после каждого неудачного "
                "автологина, поэтому повторять переключение с тем же токеном бессмысленно - "
                "нужен новый вход по паролю: login --name <логин>.")
    if "two-factor" in t or "steam guard" in t:
        return ("Steam требует код Steam Guard: возьмите код в менеджере (code <логин>) "
                "и введите в окно Steam; вход по паролю делает это автоматически.")
    if "no connection" in t or "timeout" in t:
        return ("Нет ответа от CM (сеть/VPN/файрвол). Проверьте доступ к Steam и системное время.")
    if "banned" in t or "suspended" in t:
        return "Аккаунт забанен/заморожен (EResult Banned/Suspended)."
    return ""


# ---------- ban state ----------
BAN_DEFAULT_HOURS = 24
SHADOW_BAN_HOURS = 168

def ban_status(rec: dict) -> tuple:
    ba = rec.get("banned_at")
    if not ba:
        return "none", "-"
    try:
        start = datetime.fromisoformat(ba)
    except ValueError:
        return "none", "-"
    hours = int(rec["ban_hours"]) if rec.get("ban_hours") is not None else BAN_DEFAULT_HOURS
    comp_end = start + timedelta(hours=hours)
    shadow_end = comp_end + timedelta(hours=SHADOW_BAN_HOURS)
    now = datetime.now()
    if now < comp_end:
        rem = int((comp_end - now).total_seconds())
        return "active", f"{rem // 3600}h {(rem % 3600) // 60}m left"
    if now < shadow_end:
        rem = int((shadow_end - now).total_seconds())
        return "shadow", f"shadow {rem // 3600}h {(rem % 3600) // 60}m"
    over = int((now - shadow_end).total_seconds())
    return "ready", f"ready ({over // 3600}h ago)"


def cmd_ban(args):
    records = load_store()
    rec = find_rec(records, args.name)
    if args.at:
        try:
            when = datetime.fromisoformat(args.at)
        except ValueError:
            sys.exit(f"[!] --at must be ISO (YYYY-MM-DDTHH:MM or YYYY-MM-DD HH:MM): {args.at!r}")
    else:
        when = datetime.now()
    rec["banned_at"] = when.isoformat(timespec="seconds")
    rec["ban_hours"] = int(args.hours)
    save_store(records)
    _, msg = ban_status(rec)
    print(f"[+] {rec['name']}: banned at {rec['banned_at']} ({args.hours}h) -> {msg}")


def cmd_unban(args):
    records = load_store()
    rec = find_rec(records, args.name)
    had = rec.pop("banned_at", None)
    rec.pop("ban_hours", None)
    save_store(records)
    print(f"[+] {rec['name']}: ban marker cleared" if had else f"[=] {rec['name']}: no ban marker")


# ---------- commands ----------
def _token_brief(rec: dict) -> str:
    try:
        aud = "client" if st.is_client_token(rec["token"]) else "web"
        exp = st.expires_at(rec["token"])
        if not exp:
            return aud
        days = int((exp - time.time()) // 86400)
        return f"{aud} {days}d" if days >= 0 else f"{aud} expired"
    except Exception:
        return "?"


def cmd_list(args):
    records = load_store()
    if not records:
        print("(store empty - use: add / import)")
        return
    print(f"{'NAME':<22} {'STEAMID':<18} {'MAFILE':<7} {'BAN':<17} {'TOKEN':<13} {'SRC':<9} ADDED")
    for r in records:
        _, bmsg = ban_status(r)
        print(f"{r['name']:<22} {r.get('steamid',''):<18} "
              f"{'yes' if r.get('mafile') else '-':<7} {bmsg:<17} "
              f"{_token_brief(r):<13} {r.get('token_source','-'):<9} {r.get('added','')}")
    print(f"\n{len(records)} account(s)  ->  {STORE}")

def _new_record(name: str, token: str, persona: str = None, steamid: str = None) -> dict:
    name = name.lower()
    if not re.fullmatch(r"[a-z0-9_]{2,32}", name):
        sys.exit(f"[!] bad account name: {name!r}")
    if not JWT_RE.match(token):
        sys.exit("[!] token is not a JWT (ey...header.payload.sig)")
    sid = steamid or jwt_sub(token)
    if not re.fullmatch(r"7656119\d{10}", sid or ""):
        sys.exit(f"[!] bad SteamID64 from token sub: {sid!r}")
    return {"name": name, "steamid": sid, "persona": persona or name,
            "token": token, "mafile": None, "token_source": "manual",
            "added": datetime.now().isoformat(timespec="seconds")}

def _bind_mafile(rec: dict, src: str) -> str:
    ma = sg.load_mafile(src)
    if not ma.get("shared_secret"):
        sys.exit("[!] not an SDA maFile (no shared_secret)")
    ma_name = (ma.get("account_name") or "").lower()
    ma_sid = str((ma.get("Session") or {}).get("SteamID") or "")
    if ma_name and ma_name != rec["name"] and ma_sid != rec["steamid"]:
        sys.exit(f"[!] maFile belongs to {ma_name or ma_sid}, not {rec['name']} ({rec['steamid']})")
    os.makedirs(MAFILES, exist_ok=True)
    dst = os.path.join(MAFILES, rec["name"] + ".maFile")
    same = False
    try:
        same = os.path.exists(dst) and os.path.samefile(src, dst)
    except OSError:
        same = False
    if not same:
        shutil.copy2(src, dst)
    rec["mafile"] = os.path.relpath(dst, HERE).replace("\\", "/")
    print(f"[+] bound maFile -> {rec['mafile']}")
    return dst

def cmd_add(args):
    records = load_store()
    src_mafile = None
    if args.mafile:
        ma = sg.load_mafile(args.mafile)
        sess = ma.get("Session") or {}
        token = args.token or sess.get("RefreshToken")
        name = args.name or ma.get("account_name")
        if not token or not name:
            sys.exit("[!] maFile has no Session.RefreshToken/account_name - pass --name/--token")
        rec = _new_record(name, token, args.persona, sess.get("SteamID"))
        src_mafile = args.mafile
    else:
        if not args.name or not args.token:
            sys.exit("[!] provide --name and --token (or --mafile)")
        rec = _new_record(args.name, args.token, args.persona, args.steamid)
        found = resolve_mafile(rec["name"])
        if found:
            print(f"[i] найден maFile для {rec['name']}: {found}")
            src_mafile = found
    if any(r["name"] == rec["name"] for r in records):
        sys.exit(f"[!] {rec['name']} already in store (remove it first)")
    records.append(rec)
    if src_mafile:
        _bind_mafile(rec, src_mafile)
    save_store(records)
    print(f"[+] added {rec['name']} ({rec['steamid']})  {st.describe(rec['token'])}")
    if not st.is_client_token(rec["token"]):
        print("[i] токен веб-сессии (aud без client). Клиент Steam обычно обменивает его сам, "
              f"но если просит пароль - выполните: refresh {rec['name']}")

def cmd_add_dir(args):
    """Импорт всех maFile из папки (обычно Downloads) одной командой."""
    folder = os.path.abspath(os.path.expanduser(args.dir))
    if not os.path.isdir(folder):
        sys.exit(f"[!] нет папки {folder}")
    paths = sorted(set(glob.glob(os.path.join(folder, "*.maFile")) +
                       glob.glob(os.path.join(folder, "*.mafile"))))
    if not paths:
        sys.exit(f"[!] в {folder} нет *.maFile")
    records = load_store()
    known = {r["name"] for r in records}
    added, skipped = 0, 0
    for p in paths:
        try:
            ma = sg.load_mafile(p)
        except Exception as e:
            print(f"[!] {os.path.basename(p)}: не читается ({e})")
            continue
        sess = ma.get("Session") or {}
        token, name = sess.get("RefreshToken"), (ma.get("account_name") or "").lower()
        if not token or not name:
            print(f"[=] {os.path.basename(p)}: нет Session.RefreshToken/account_name - пропуск")
            skipped += 1
            continue
        if name in known:
            print(f"[=] {name}: уже в сторе")
            skipped += 1
            continue
        rec = _new_record(name, token, None, sess.get("SteamID"))
        _bind_mafile(rec, p)
        records.append(rec)
        known.add(name)
        added += 1
        print(f"[+] {rec['name']} ({rec['steamid']})  {st.describe(rec['token'])}")
    save_store(records)
    print(f"\n[+] добавлено: {added}, пропущено: {skipped}, всего в сторе: {len(records)}")
    print("[i] дальше: doctor (диагностика) или switch <логин>; если токен мёртв - "
          "login --name <логин>, Guard-код возьмётся из maFile")

def cmd_import(args):
    data = json.load(open(args.json, encoding="utf-8"))
    data = data if isinstance(data, list) else [data]
    records = load_store()
    known = {r["name"] for r in records}
    n = 0
    for d in data:
        rec = _new_record(d["name"], d["token"], d.get("persona"), d.get("steamid"))
        if rec["name"] in known:
            print(f"[=] skip {rec['name']} (already in store)")
            continue
        records.append(rec)
        known.add(rec["name"])
        n += 1
        print(f"[+] imported {rec['name']} ({rec['steamid']})")
    save_store(records)
    print(f"[+] {n} new account(s), store: {STORE}")

def _login_and_store(name: str, password: str, mafile_path: str | None,
                     ask_code, persona: str = None, log=print) -> tuple:
    ma = sg.load_mafile(mafile_path) if mafile_path else None
    res = steam_login.login_with_password(name, password, ma, ask_code=ask_code, log=log)
    records = load_store()
    rec = next((r for r in records if r["name"] == res["name"]), None)
    existed = rec is not None
    if rec:
        rec["token"], rec["steamid"] = res["token"], res["steamid"]
        rec["token_source"] = "password-login"
    else:
        rec = _new_record(res["name"], res["token"], persona, res["steamid"])
        rec["token_source"] = "password-login"
        records.append(rec)
    if mafile_path:
        _bind_mafile(rec, mafile_path)
    save_store(records)
    return rec, existed

def cmd_login(args):
    import getpass
    name = args.name.strip().lower()
    records = load_store()
    rec = next((r for r in records if r["name"] == name), None)
    mpath = resolve_mafile(name, rec, hint=args.mafile)
    if mpath:
        print(f"[i] maFile для Guard-кода: {mpath}")
    else:
        print("[!] maFile не найден: код Steam Guard придётся вводить вручную")
    pwd = args.password or getpass.getpass(f"password for {name}: ")
    rec, existed = _login_and_store(name, pwd, mpath, ask_code=input, log=print)
    print(f"[+] {'токен обновлён' if existed else 'добавлен'}: {rec['name']} ({rec['steamid']})")
    print(f"    новый токен: {st.describe(rec['token'])}")
    print("[i] теперь: switch / code / conf — пароль больше не нужен, пока токен жив")
    return 0

def cmd_login_token(args):
    records = load_store()
    rec = find_rec(records, args.name)
    res = check_token(rec)
    if not res["ok"]:
        print(f"[!] {rec['name']}: {res['hint']}")
        return 2
    print(f"[+] {rec['name']} ({rec['steamid']}): токен клиентский "
          f"(aud={res['aud']}), можно переключаться без пароля")
    return 0


def cmd_bind(args):
    records = load_store()
    rec = find_rec(records, args.name)
    _bind_mafile(rec, args.mafile)
    save_store(records)

def cmd_unbind(args):
    records = load_store()
    rec = find_rec(records, args.name)
    if rec.get("mafile"):
        p = os.path.join(HERE, rec["mafile"])
        if os.path.exists(p):
            os.remove(p)
        rec["mafile"] = None
        save_store(records)
        print(f"[+] unbound {rec['name']} (local maFile copy deleted)")
    else:
        print(f"[=] {rec['name']} has no maFile")

def cmd_remove(args):
    records = load_store()
    rec = find_rec(records, args.name)
    steam_dir, loginusers, localvdf = steam_paths(args)
    print(f"== removing {rec['name']} ({rec['steamid']}) ==")
    if not args.keep_steam:
        remove_loginusers(loginusers, rec["steamid"], args.dry_run)
        remove_accounts(config_vdf_path(steam_dir, args), rec["name"], args.dry_run)
        remove_localvdf(localvdf, rec["name"], args.dry_run)
        clear_autologin_if(rec["name"], args.dry_run)
    if rec.get("mafile"):
        p = os.path.join(HERE, rec["mafile"])
        print(f"  delete {p}")
        if not args.dry_run and os.path.exists(p):
            os.remove(p)
    records = [r for r in records if r["name"] != rec["name"]]
    if not args.dry_run:
        save_store(records)
    print("[+] removed" + ("  (dry-run: nothing written)" if args.dry_run else ""))

def cmd_switch(args):
    records = load_store()
    rec = find_rec(records, args.name)
    steam_dir, loginusers, localvdf = steam_paths(args)
    print(f"Steam dir : {steam_dir}\nlocal.vdf : {localvdf}")

    # 0) забрать самый свежий токен из local.vdf (мог остаться после ручного входа)
    if harvest_localvdf(records, localvdf):
        save_store(records)

    # 1) проверить токен ДО того, как гасить Steam: иначе пользователь получит
    #    окно "пароль + Steam Guard" и не поймёт, что токен уже мёртв.
    #
    #    EResult 15 (AccessDenied)  - токен точно мёртв: чужой IP / отозван.
    #    EResult 63 (AccountLogonDenied) - Steam не отдаёт по токену access-токен
    #      через API (хочет Guard), НО клиент такой токен принимает и сам
    #      записывает в local.vdf свой (device-bound) токен. Поэтому 63 не повод
    #      отказываться: инжектим и смотрим результат по логам.
    if not args.no_check:
        res = check_token(rec)
        if not res["ok"]:
            msg = f"токен {rec['name']} не годится для клиента: {res['hint']}"
            pwd = getattr(args, "password", None)
            if pwd and res.get("reason") == "web-only":
                print(f"[!] {msg}\n[i] делаю вход по паролю (client-токен с IP этого ПК)…")
                mpath = resolve_mafile(rec["name"], rec)
                rec, _ = _login_and_store(rec["name"], pwd, mpath,
                                          ask_code=input, log=print)
                records = load_store()
                rec = find_rec(records, rec["name"])
                res = check_token(rec)
            if not res["ok"]:
                if args.force:
                    print(f"[!] {msg} (продолжаю из-за --force)")
                else:
                    print(f"[!] {msg}")
                    print(f"[i] вход по паролю: python manager.py login --name {rec['name']}")
                    print(f"[i] или сразу: switch {rec['name']} --password <пароль>")
                    return 2
        else:
            print(f"[+] токен клиентский, steamid={rec['steamid']}")

    if not args.no_launch and not args.dry_run:
        kill_steam(False, steam_dir)

    print(f"\n== injecting {rec['name']} ({rec['steamid']}) ==")
    inject_loginusers(loginusers, rec["steamid"], rec["name"],
                      rec.get("persona") or rec["name"], args.dry_run)
    inject_accounts(config_vdf_path(steam_dir, args), rec["name"], rec["steamid"], args.dry_run)
    inject_localvdf(localvdf, rec["name"], rec["token"], args.dry_run)
    set_autologin(rec["name"], args.dry_run)
    if args.no_launch:
        print("\nDone. (Steam not launched)")
        return 0

    since = int(time.time())
    launch_steam(steam_dir, args.dry_run)
    if args.dry_run:
        print("\nDone.  (dry-run: nothing written)")
        return 0
    if args.wait:
        print(f"\n[i] ждём результат автологина (до {args.wait} с)…")
        out = watch_steam_login(steam_dir, since, args.wait)
        state = out["state"]
        # клиент мог записать свой (device-bound) токен - забираем в store,
        # тогда следующее переключение пройдёт уже без окна входа
        records2 = load_store()
        if harvest_localvdf(records2, localvdf, quiet=True):
            save_store(records2)
            print("[+] токен, который записал Steam после входа, сохранён в store")
        if state == "ok":
            print(f"[+] Steam вошёл в аккаунт автоматически ({out['detail']})")
            return 0
        cleanup_after_failed_login(steam_dir, rec["name"], log=print)
        cm_err = cm_logon_error(steam_dir, since)
        if cm_err:
            print(f"[i] ответ Steam: {cm_err}")
            hint = logon_failure_hint(cm_err)
            if hint:
                print(f"[i] {hint}")
        if state == "credentials":
            print(f"[!] Steam показал окно входа: {out['detail']}")
            if "invalid password" not in (cm_err or "").lower():
                print("[i] если это окно с кодом Steam Guard - код можно взять в менеджере "
                      f"(python manager.py code {rec['name']}) и ввести в окно")
            return 3
        if state == "failed":
            print(f"[!] логин не удался: {out['detail']}")
            if not cm_err:
                print("[i] Смотрите logs\\console_log.txt и logs\\connection_log.txt")
            return 3
        print(f"[=] {out['detail']}")
        return 4
    print("\nDone.")
    return 0

def cmd_code(args):
    rec = find_rec(load_store(), args.name)
    ma = sg.load_mafile(mafile_path(rec))
    print(f"{sg.steam_code(ma['shared_secret'])}  ({sg.code_seconds_left()}s left)  [{rec['name']}]")

def _save_rotated(rec: dict, new_token: str):
    if not new_token or new_token == rec.get("token"):
        return
    rec["token"] = new_token
    rec["token_source"] = "rotated"
    records = load_store()
    for i, r in enumerate(records):
        if r["name"] == rec["name"]:
            records[i] = rec
            break
    save_store(records)

def cmd_conf(args):
    rec = find_rec(load_store(), args.name)
    ma = sg.load_mafile(mafile_path(rec))
    if not ma.get("identity_secret"):
        sys.exit("[!] maFile has no identity_secret")
    try:
        confs = sg.list_confirmations(ma, rec["token"],
                                      on_new_token=lambda t: _save_rotated(rec, t))
    except sg.ConfirmationError as e:
        print(f"[!] нет доступа к подтверждениям: {e}")
        return 2
    if not confs:
        print("[=] no pending confirmations")
        return 0
    for c in confs:
        print(f"  id={c['id']}  creator={c.get('creator_id','')}  "
              f"{c.get('headline','')}  {c.get('summary',[''])}")
    targets = confs if args.accept_all else \
        [c for c in confs if args.accept and c["id"] in args.accept]
    for c in targets:
        ok = sg.respond_confirmation(ma, c["id"], c["nonce"], True, rec["token"],
                                     on_new_token=lambda t: _save_rotated(rec, t))
        print(f"  [{'+' if ok else '!'}] accept {c['id']}")
    return 0

def cmd_sync(args):
    records = load_store()
    _, _, lv = steam_paths(args)
    changed = harvest_localvdf(records, lv)
    if changed:
        save_store(records)
        print(f"[+] синхронизировано токенов: {len(changed)} ({', '.join(changed)})")
    else:
        print("[=] в local.vdf нет токенов новее, чем в store")
    if records:
        print()
        cmd_list(args)
    return 0

def cmd_check(args):
    records = load_store()
    rec = find_rec(records, args.name)
    res = check_token(rec)
    print(f"{rec['name']} ({rec['steamid']})")
    print(f"  токен  : {st.describe(rec['token'])}")
    print(f"  client : {'да' if res['ok'] else 'нет'} ({res.get('reason')})")
    _, bmsg = ban_status(rec)
    print(f"  бан    : {bmsg}")
    if not res["ok"]:
        print(f"  {res['hint']}")
        print("[i] реальный вердикт по client-токену даёт только клиент: "
              f"switch {rec['name']} и смотрите logs\\console_log.txt")
    return 0 if res["ok"] else 2


def cmd_refresh(args):
    # Перевыпуск токена делается только входом по паролю: Steam выдаёт новый
    # client-токен. Обменять/обновить токен по WebAPI нельзя (нужен CM).
    records = load_store()
    rec = find_rec(records, args.name)
    res = check_token(rec)
    print(f"[i] {rec['name']}: {st.describe(rec['token'])}")
    if res["ok"]:
        print("[=] токен уже клиентский, перевыпускать нечего")
        return 0
    print(f"[i] {res['hint']}")
    print(f"[i] перевыпуск: python manager.py login --name {rec['name']} "
          "(пароль + Guard из maFile)")
    return 2


def cmd_doctor(args):
    records = load_store()
    steam_dir, loginusers, localvdf = steam_paths(args)
    print("== Steam ==")
    print(f"  path       : {steam_dir}")
    print(f"  running    : {steam_running()}")
    print(f"  AutoLogin  : {get_autologin() or '(не задан)'}")
    print(f"  local.vdf  : {localvdf}{'' if os.path.exists(localvdf) else ' (нет)'}")
    cache = read_connectcache(localvdf)
    print(f"  ConnectCache: {len(cache)} записей")
    users = read_loginusers(loginusers)
    print(f"  loginusers : {len(users)} аккаунт(ов)"
          + (f" -> {', '.join(u['name'] for u in users if u['name'])}" if users else ""))
    print(f"  LOGS       : {steam_logs(steam_dir)}")

    print("\n== accounts ==")
    if not records:
        print("  (store empty)")
        return 0
    for r in records:
        _, bmsg = ban_status(r)
        print(f"\n {r['name']} ({r.get('steamid','?')})  src={r.get('token_source','-')}  ban={bmsg}")
        try:
            print(f"  token   : {st.describe(r['token'])}")
        except st.TokenError as e:
            print(f"  token   : битый ({e})")
        key = connectcache_key(r["name"])
        print(f"  cache   : key={key} " + ("(есть в local.vdf)" if key in cache else "(нет)"))
        mp = resolve_mafile(r["name"], r)
        print(f"  maFile  : {mp or 'не найден (Guard-код придётся вводить вручную)'}")
        if mp:
            try:
                ma = sg.load_mafile(mp)
                print(f"  guard   : shared_secret={'да' if ma.get('shared_secret') else 'НЕТ'}, "
                      f"identity_secret={'да' if ma.get('identity_secret') else 'НЕТ'}")
            except Exception as e:
                print(f"  guard   : ошибка чтения maFile: {e}")
        res = check_token(r)
        print(f"  client  : {'да' if res['ok'] else 'НЕТ (' + str(res.get('reason')) + ')'}"
              + ("" if res["ok"] else f" - {res['hint']}"))
    print("\n[i] Если у аккаунта 'steam: EResult 15/63' — токен мёртв (чужой IP или "
          "'Выйти' в Steam). Лечится одним входом по паролю: login --name <логин>. "
          "После этого switch работает без пароля, а sync подтянет ротированный токен.")
    return 0


# ---------- main ----------
def main():
    ap = argparse.ArgumentParser(description="pubg_manager - Steam account manager (staem core)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="show accounts")

    p = sub.add_parser("add", help="add account by token or maFile")
    p.add_argument("--name"); p.add_argument("--token")
    p.add_argument("--steamid"); p.add_argument("--persona")
    p.add_argument("--mafile", help="SDA maFile (fills name/token, auto-binds)")

    p = sub.add_parser("add-dir", help="добавить все *.maFile из папки (например Downloads)")
    p.add_argument("dir")

    p = sub.add_parser("login", help="вход по логину/паролю -> свежий токен с IP этого ПК")
    p.add_argument("--name", required=True)
    p.add_argument("--password")
    p.add_argument("--mafile", help="SDA maFile для авто Guard-кода (иначе ищется сам)")

    p = sub.add_parser("import", help="import staem extract.py JSON")
    p.add_argument("json")

    p = sub.add_parser("import-steam", help="импорт уже залогиненных аккаунтов из Steam (чтение)")
    p.add_argument("--steam-dir"); p.add_argument("--local-vdf"); p.add_argument("--loginusers")

    p = sub.add_parser("bind", help="attach SDA maFile to account")
    p.add_argument("name"); p.add_argument("--mafile", required=True)

    p = sub.add_parser("unbind", help="detach maFile")
    p.add_argument("name")

    p = sub.add_parser("remove", help="delete account (+ Steam state)")
    p.add_argument("name")
    p.add_argument("--keep-steam", action="store_true", help="only remove from store")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--steam-dir"); p.add_argument("--local-vdf"); p.add_argument("--loginusers")
    p.add_argument("--config")

    p = sub.add_parser("switch", help="inject account into Steam & restart")
    p.add_argument("name")
    p.add_argument("--no-launch", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--no-check", action="store_true", help="не проверять токен в Steam API")
    p.add_argument("--force", action="store_true", help="инжектить даже мёртвый токен")
    p.add_argument("--password", help="одноразовый вход по паролю, если токен мёртв")
    p.add_argument("--wait", type=int, default=30, help="сколько секунд ждать автологин (0=не ждать)")
    p.add_argument("--steam-dir"); p.add_argument("--local-vdf"); p.add_argument("--loginusers")
    p.add_argument("--config", help="путь к config.vdf (по умолчанию <Steam>/config/config.vdf)")

    p = sub.add_parser("login-token", help="validate/use stored refresh token without password")
    p.add_argument("name")

    p = sub.add_parser("code", help="Steam Guard code")
    p.add_argument("name")

    p = sub.add_parser("conf", aliases=["confirmations"], help="list/accept confirmations")
    p.add_argument("name")
    p.add_argument("--accept-all", action="store_true")
    p.add_argument("--accept", nargs="+", metavar="ID")

    p = sub.add_parser("sync", help="подтянуть свежие токены из local.vdf")
    p.add_argument("--local-vdf"); p.add_argument("--steam-dir"); p.add_argument("--loginusers")

    p = sub.add_parser("check", help="проверить токен аккаунта в Steam API")
    p.add_argument("name")

    p = sub.add_parser("refresh", help="перевыпустить токен (ротация) и сохранить")
    p.add_argument("name")

    p = sub.add_parser("doctor", help="диагностика: токены, maFile, Steam, логи")
    p.add_argument("--offline", action="store_true", help="без запросов к Steam API")
    p.add_argument("--steam-dir"); p.add_argument("--local-vdf"); p.add_argument("--loginusers")

    p = sub.add_parser("ban", help=f"mark account as banned (default {BAN_DEFAULT_HOURS}h)")
    p.add_argument("name")
    p.add_argument("--hours", type=int, default=BAN_DEFAULT_HOURS)
    p.add_argument("--at", help="ISO ban-start time (default: now), e.g. 2026-11-15T00:54")

    p = sub.add_parser("unban", help="clear ban marker")
    p.add_argument("name")

    args = ap.parse_args()
    cmds = {"list": cmd_list, "add": cmd_add, "add-dir": cmd_add_dir,
            "login": cmd_login, "login-token": cmd_login_token,
            "import": cmd_import, "import-steam": cmd_import_steam, "sync": cmd_sync,
            "bind": cmd_bind, "unbind": cmd_unbind, "remove": cmd_remove,
            "switch": cmd_switch, "code": cmd_code,
            "conf": cmd_conf, "confirmations": cmd_conf,
            "check": cmd_check, "refresh": cmd_refresh, "doctor": cmd_doctor,
            "ban": cmd_ban, "unban": cmd_unban}
    # Ошибки входа/сети - это нормальный сценарий (неверный пароль, rate limit,
    # мёртвый токен), поэтому печатаем причину и код возврата, без трейсбека.
    try:
        rc = cmds[args.cmd](args)
    except LoginError as e:
        print(f"[!] вход не выполнен: {e}")
        rc = 2
    except (sg.ConfirmationError, st.TokenError) as e:
        print(f"[!] {e}")
        rc = 2
    except requests.RequestException as e:
        print(f"[!] сеть недоступна: {type(e).__name__}: {e}")
        print("[i] проверьте интернет/прокси; Steam API должен быть доступен напрямую")
        rc = 3
    except KeyboardInterrupt:
        print("\n[!] прервано пользователем")
        rc = 130
    sys.exit(rc or 0)

if __name__ == "__main__":
    main()
