#!/usr/bin/env python3
"""
manager.py - stripped-down staem account manager (pubg_manager).

Store: accounts.json next to this script; bound SDA maFiles live in mafiles/.

Commands:
  list                          show accounts
  add --name N --token ey...    add account by refresh-token JWT
  add --mafile F.maFile         add account straight from an SDA maFile (auto-bind)
  import F.json                 import staem extract.py output (accounts.json)
  bind NAME --mafile F          attach an SDA maFile to an existing account
  unbind NAME                   detach maFile (deletes the local copy)
  remove NAME                   delete account: store + maFile + Steam state
                                (--keep-steam = store only, --dry-run)
  switch NAME                   inject into Steam & restart (like staem switch.py)
  code NAME                     Steam Guard login code from bound maFile
  conf NAME [--accept-all]      list / accept trade & market confirmations

Must run as the Windows user Steam runs under (DPAPI is user-bound).
"""
import os, re, sys, json, time, zlib, base64, shutil, argparse, subprocess, ctypes
import ctypes.wintypes as wt
from datetime import datetime, timedelta

import steamguard as sg
import steam_login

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
    part = token.split(".")[1]
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part))


def jwt_sub(token: str) -> str:
    return str(jwt_payload(token).get("sub", ""))


# ---------- DPAPI (CryptProtectData, entropy = account name) ----------
class _Blob(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("pb", ctypes.POINTER(ctypes.c_char))]

def _mkblob(b: bytes) -> _Blob:
    buf = ctypes.create_string_buffer(b, len(b))
    return _Blob(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))

def dpapi_encrypt(data: bytes, entropy: bytes) -> bytes:
    out = _Blob()
    inb, ent = _mkblob(data), _mkblob(entropy)
    if not ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(inb), None, ctypes.byref(ent), None, None, 0, ctypes.byref(out)):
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
    return json.load(open(STORE, encoding="utf-8"))

def save_store(records: list):
    json.dump(records, open(STORE, "w", encoding="utf-8"), indent=2, ensure_ascii=False)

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


# ---------- local.vdf ConnectCache ----------
def localvdf_skeleton(key: str, val: str) -> str:
    return ('"MachineUserConfigStore"\n{\n\t"Software"\n\t{\n\t\t"Valve"\n\t\t{\n'
            '\t\t\t"Steam"\n\t\t\t{\n\t\t\t\t"ConnectCache"\n\t\t\t\t{\n'
            f'\t\t\t\t\t"{key}"\t\t"{val}"\n'
            '\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n}\n')

def inject_localvdf(path: str, name: str, token: str, dry: bool):
    key = connectcache_key(name)
    blob = dpapi_encrypt(token.encode(), name.encode())
    assert dpapi_decrypt(blob, name.encode()).decode(errors="replace") == token, "round-trip failed!"
    if not os.path.exists(path):
        text, action = localvdf_skeleton(key, blob.hex()), "create local.vdf"
    else:
        text = open(path, encoding="utf-8", errors="replace").read()
        text = re.sub(r'\s*"' + re.escape(key) + r'"\s+"[0-9a-fA-F]+"', "", text)
        cc = text.find('"ConnectCache"')
        if cc == -1:
            text = localvdf_skeleton(key, blob.hex())
        else:
            brace = text.find("{", cc)
            text = text[:brace + 1] + f'\n\t\t\t\t\t"{key}"\t\t"{blob.hex()}"' + text[brace + 1:]
        action = "update local.vdf ConnectCache"
    print(f"  {action}: key={key}  blob={len(blob)}B  (round-trip verified)")
    if not dry:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        backup(path)
        open(path, "w", encoding="utf-8").write(text)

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

def kill_steam(dry: bool):
    print("  kill Steam processes")
    if dry:
        return
    for p in STEAM_PROCS:
        subprocess.run(["taskkill", "/F", "/IM", p], capture_output=True)
    time.sleep(2)

def launch_steam(steam_dir: str, dry: bool):
    exe = os.path.join(steam_dir, "steam.exe")
    print(f"  launch {exe}")
    if not dry and os.path.exists(exe):
        subprocess.Popen([exe])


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
def cmd_list(args):
    records = load_store()
    if not records:
        print("(store empty - use: add / import)")
        return
    print(f"{'NAME':<22} {'STEAMID':<18} {'MAFILE':<7} {'BAN':<17} {'TOKEN EXP':<12} ADDED")
    for r in records:
        try:
            exp = datetime.fromtimestamp(jwt_payload(r["token"])["exp"]).strftime("%Y-%m-%d")
        except Exception:
            exp = "?"
        _, bmsg = ban_status(r)
        print(f"{r['name']:<22} {r.get('steamid',''):<18} "
              f"{'yes' if r.get('mafile') else '-':<7} {bmsg:<17} {exp:<12} {r.get('added','')}")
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
            "token": token, "mafile": None,
            "added": datetime.now().isoformat(timespec="seconds")}

def _bind_mafile(rec: dict, src: str):
    ma = sg.load_mafile(src)
    if not ma.get("shared_secret"):
        sys.exit("[!] not an SDA maFile (no shared_secret)")
    ma_name = (ma.get("account_name") or "").lower()
    ma_sid = str((ma.get("Session") or {}).get("SteamID") or "")
    if ma_name and ma_name != rec["name"] and ma_sid != rec["steamid"]:
        sys.exit(f"[!] maFile belongs to {ma_name or ma_sid}, not {rec['name']} ({rec['steamid']})")
    os.makedirs(MAFILES, exist_ok=True)
    dst = os.path.join(MAFILES, rec["name"] + ".maFile")
    if not (os.path.exists(dst) and os.path.samefile(src, dst)):
        shutil.copy2(src, dst)
    rec["mafile"] = os.path.relpath(dst, HERE).replace("\\", "/")
    print(f"[+] bound maFile -> {rec['mafile']}")

def cmd_add(args):
    records = load_store()
    if args.mafile:
        ma = sg.load_mafile(args.mafile)
        sess = ma.get("Session") or {}
        token = args.token or sess.get("RefreshToken")
        name = args.name or ma.get("account_name")
        if not token or not name:
            sys.exit("[!] maFile has no Session.RefreshToken/account_name - pass --name/--token")
        rec = _new_record(name, token, args.persona, sess.get("SteamID"))
    else:
        if not args.name or not args.token:
            sys.exit("[!] provide --name and --token (or --mafile)")
        rec = _new_record(args.name, args.token, args.persona, args.steamid)
    if any(r["name"] == rec["name"] for r in records):
        sys.exit(f"[!] {rec['name']} already in store (remove it first)")
    records.append(rec)
    if args.mafile:
        _bind_mafile(rec, args.mafile)
    save_store(records)
    print(f"[+] added {rec['name']} ({rec['steamid']})")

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

def cmd_login(args):
    import getpass
    pwd = args.password or getpass.getpass(f"password for {args.name}: ")
    ma = sg.load_mafile(args.mafile) if args.mafile else None
    res = steam_login.login_with_password(args.name, pwd, ma, ask_code=input)
    records = load_store()
    rec = next((r for r in records if r["name"] == res["name"]), None)
    if rec:
        rec["token"], rec["steamid"] = res["token"], res["steamid"]
        print(f"[+] обновлён токен {rec['name']} (свежий, с IP этого ПК)")
    else:
        rec = _new_record(res["name"], res["token"], None, res["steamid"])
        records.append(rec)
        print(f"[+] добавлен {rec['name']} ({rec['steamid']})")
    if args.mafile:
        _bind_mafile(rec, args.mafile)
    save_store(records)
    print("[i] теперь: switch / code / conf, API-данные должны запрашиваться без AccessDenied")

def cmd_login_token(args):
    rec = find_rec(load_store(), args.name)
    res = steam_login.login_with_token(rec["token"], rec.get("steamid"))
    print(f"[+] {rec['name']} ({res['steamid']}): токен валиден, вход без пароля и Guard")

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
    if not args.no_launch and not args.dry_run:
        kill_steam(False)
    print(f"\n== injecting {rec['name']} ({rec['steamid']}) ==")
    inject_loginusers(loginusers, rec["steamid"], rec["name"], rec.get("persona") or rec["name"], args.dry_run)
    inject_localvdf(localvdf, rec["name"], rec["token"], args.dry_run)
    set_autologin(rec["name"], args.dry_run)
    if not args.no_launch:
        launch_steam(steam_dir, args.dry_run)
    print("\nDone." + ("  (dry-run: nothing written)" if args.dry_run else ""))

def cmd_code(args):
    rec = find_rec(load_store(), args.name)
    ma = sg.load_mafile(mafile_path(rec))
    print(f"{sg.steam_code(ma['shared_secret'])}  ({sg.code_seconds_left()}s left)  [{rec['name']}]")

def cmd_conf(args):
    rec = find_rec(load_store(), args.name)
    ma = sg.load_mafile(mafile_path(rec))
    if not ma.get("identity_secret"):
        sys.exit("[!] maFile has no identity_secret")
    confs = sg.list_confirmations(ma, rec["token"])
    if not confs:
        print("[=] no pending confirmations")
        return
    for c in confs:
        print(f"  id={c['id']}  creator={c.get('creator_id','')}  "
              f"{c.get('headline','')}  {c.get('summary',[''])}")
    targets = confs if args.accept_all else \
        [c for c in confs if args.accept and c["id"] in args.accept]
    for c in targets:
        ok = sg.respond_confirmation(ma, c["id"], c["nonce"], True, rec["token"])
        print(f"  [{'+' if ok else '!'}] accept {c['id']}")


# ---------- main ----------
def main():
    ap = argparse.ArgumentParser(description="pubg_manager - Steam account manager (staem core)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="show accounts")

    p = sub.add_parser("add", help="add account by token or maFile")
    p.add_argument("--name"); p.add_argument("--token")
    p.add_argument("--steamid"); p.add_argument("--persona")
    p.add_argument("--mafile", help="SDA maFile (fills name/token, auto-binds)")

    p = sub.add_parser("login", help="вход по логину/паролю -> свежий токен с IP этого ПК")
    p.add_argument("--name", required=True)
    p.add_argument("--password")
    p.add_argument("--mafile", help="SDA maFile для авто Guard-кода")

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

    p = sub.add_parser("switch", help="inject account into Steam & restart")
    p.add_argument("name")
    p.add_argument("--no-launch", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--password", help="password for one-time re-login if token is IP-bound")
    p.add_argument("--steam-dir"); p.add_argument("--local-vdf"); p.add_argument("--loginusers")

    p = sub.add_parser("login-token", help="validate/use stored refresh token without password")
    p.add_argument("name")

    p = sub.add_parser("code", help="Steam Guard code")
    p.add_argument("name")

    p = sub.add_parser("conf", aliases=["confirmations"], help="list/accept confirmations")
    p.add_argument("name")
    p.add_argument("--accept-all", action="store_true")
    p.add_argument("--accept", nargs="+", metavar="ID")

    p = sub.add_parser("ban", help=f"mark account as banned (default {BAN_DEFAULT_HOURS}h)")
    p.add_argument("name")
    p.add_argument("--hours", type=int, default=BAN_DEFAULT_HOURS)
    p.add_argument("--at", help="ISO ban-start time (default: now), e.g. 2026-11-15T00:54")

    p = sub.add_parser("unban", help="clear ban marker")
    p.add_argument("name")

    args = ap.parse_args()
    {"list": cmd_list, "add": cmd_add, "login": cmd_login, "login-token": cmd_login_token,
     "import": cmd_import, "import-steam": cmd_import_steam,
     "bind": cmd_bind, "unbind": cmd_unbind, "remove": cmd_remove, "switch": cmd_switch,
     "code": cmd_code, "conf": cmd_conf, "confirmations": cmd_conf,
     "ban": cmd_ban, "unban": cmd_unban}[args.cmd](args)

if __name__ == "__main__":
    main()
