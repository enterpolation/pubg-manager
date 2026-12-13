#!/usr/bin/env python3
"""
steamguard.py - Steam Guard helpers for SDA maFiles.

  * TOTP login codes from shared_secret (Steam's custom 5-char alphabet)
  * trade/market confirmations from identity_secret (list / accept / deny)
  * поиск maFile по логину (bound/mafiles/Downloads)

maFile format = Steam Desktop Authenticator JSON:
  shared_secret, identity_secret, device_id, account_name,
  Session: { SessionID, SteamLoginSecure, RefreshToken, SteamID, ... }

Cookie-часть важна: maFile часто приходит со «старой» веб-сессией
(steamLoginSecure протух/привязан к чужому IP). Поэтому cookies собираются
в два шага: сначала как есть, при отказе - refresh-token ->
GenerateAccessTokenForApp -> jwt/finalizelogin (nonce = jti).
"""
import base64, glob, hashlib, hmac, json, os, struct, time, uuid
import requests

import steamtokens

STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY"
CONF_URL = "https://steamcommunity.com/mobileconf/getlist"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"


class ConfirmationError(Exception):
    pass


def load_mafile(path: str) -> dict:
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


def find_mafile(name: str, extra_dirs=None) -> str | None:
    """
    Ищет maFile по логину в типичных местах: рядом со скриптом, mafiles/,
    Downloads, рабочий стол, cwd. Возвращает первый найденный путь.
    """
    name = (name or "").strip().lower()
    if not name:
        return None
    here = os.path.dirname(os.path.abspath(__file__))
    dirs = [os.path.join(here, "mafiles"), here,
            os.path.join(os.path.expanduser("~"), "Downloads"),
            os.path.join(os.path.expanduser("~"), "Desktop"),
            os.getcwd()]
    dirs += [d for d in (extra_dirs or []) if d]
    seen = set()
    for d in dirs:
        d = os.path.abspath(d)
        if d in seen or not os.path.isdir(d):
            continue
        seen.add(d)
        # 1) имя файла = логин.maFile
        for pat in (f"{name}.maFile", f"{name}.mafile", "*.maFile"):
            for p in sorted(glob.glob(os.path.join(d, pat))):
                try:
                    ma = load_mafile(p)
                except Exception:
                    continue
                if (ma.get("account_name") or "").lower() == name:
                    return p
    return None


# ---------- login codes ----------
def steam_code(shared_secret: str, timestamp: int = None) -> str:
    """Current Steam Guard code (same algorithm as SDA / steamguard)."""
    key = base64.b64decode(shared_secret)
    t = int(timestamp if timestamp is not None else time.time())
    mac = hmac.new(key, struct.pack(">Q", t // 30), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    num = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    out = ""
    for _ in range(5):
        out += STEAM_ALPHABET[num % len(STEAM_ALPHABET)]
        num //= len(STEAM_ALPHABET)
    return out


def code_seconds_left(timestamp: int = None) -> int:
    return 30 - int(timestamp if timestamp is not None else time.time()) % 30


def wait_next_code(shared_secret: str, min_left: int = 2) -> str:
    """Дожидается нового окна TOTP и отдаёт свежий код."""
    left = code_seconds_left()
    if left < min_left:
        time.sleep(left + 1)
    return steam_code(shared_secret)


# ---------- confirmations ----------
def _conf_key(identity_secret: str, timestamp: int, tag: str) -> str:
    key = base64.b64decode(identity_secret)
    data = struct.pack(">Q", timestamp) + tag.encode()
    return base64.b64encode(hmac.new(key, data, hashlib.sha1).digest()).decode()


def _steamid(ma: dict, refresh_token: str = None) -> str:
    sid = str((ma.get("Session") or {}).get("SteamID") or ma.get("steamid") or "")
    if not sid and refresh_token:
        sid = steamtokens.steamid_of(refresh_token)
    return sid


def _session_cookies(ma: dict) -> dict | None:
    """Cookies прямо из maFile (если сессия ещё жива)."""
    s = ma.get("Session") or {}
    if not s.get("SteamLoginSecure"):
        return None
    return {"steamLoginSecure": s["SteamLoginSecure"],
            "sessionid": s.get("SessionID") or uuid.uuid4().hex[:24]}


def _derived_cookies(ma: dict, refresh_token: str = None) -> tuple:
    """
    Cookies из refresh-токена (работает и когда Session.SteamLoginSecure мёртв).
    Возвращает (cookies, актуальный refresh-токен - Steam его ротирует).
    """
    rt = refresh_token or (ma.get("Session") or {}).get("RefreshToken")
    sid = _steamid(ma, rt)
    if not rt or not sid:
        raise ConfirmationError("maFile has no Session.SteamLoginSecure and no refresh token")
    res = steamtokens.web_cookies_from_refresh(rt, sid, uuid.uuid4().hex[:24])
    return res["cookies"], res["refresh_token"]


def _conf_request(ma: dict, cookies: dict, tag: str, extra: dict = None) -> dict:
    steamid = _steamid(ma)
    ts = int(time.time())
    params = {
        "p": ma.get("device_id", ""),
        "a": steamid,
        "k": _conf_key(ma["identity_secret"], ts, tag),
        "t": ts,
        "m": "android",
        "tag": tag,
    }
    if extra:
        params.update(extra)
    r = requests.get(CONF_URL, params=params, cookies=cookies,
                     headers={"User-Agent": UA}, timeout=20)
    r.raise_for_status()
    return r.json()


def _conf_call(ma: dict, tag: str, extra: dict = None,
               refresh_token: str = None, on_new_token=None) -> dict:
    """
    Один запрос к mobileconf: сначала cookies из maFile, при отказе -
    cookies, собранные из refresh-токена.
    """
    errors = []
    ck = _session_cookies(ma)
    if ck:
        try:
            j = _conf_request(ma, ck, tag, extra)
            if j.get("success"):
                return j
            errors.append(f"maFile session: {j.get('message') or j}")
        except requests.RequestException as e:
            errors.append(f"maFile session: {e}")
    try:
        ck, new_rt = _derived_cookies(ma, refresh_token)
        j = _conf_request(ma, ck, tag, extra)
        if j.get("success"):
            if on_new_token and new_rt and new_rt != refresh_token:
                on_new_token(new_rt)
            # держим свежие cookies в maFile-объекте для следующих вызовов
            ma.setdefault("Session", {})["SteamLoginSecure"] = ck["steamLoginSecure"]
            ma["Session"]["SessionID"] = ck["sessionid"]
            return j
        errors.append(f"derived session: {j.get('message') or j}")
    except (ConfirmationError, steamtokens.TokenError) as e:
        errors.append(f"derived session: {e}")
    except requests.RequestException as e:
        errors.append(f"derived session: {e}")
    raise ConfirmationError("; ".join(errors) or "confirmations request failed")


def list_confirmations(ma: dict, refresh_token: str = None, on_new_token=None) -> list:
    if not ma.get("identity_secret"):
        raise ConfirmationError("maFile has no identity_secret")
    j = _conf_call(ma, "conf", refresh_token=refresh_token, on_new_token=on_new_token)
    return j.get("conf", [])


def respond_confirmation(ma: dict, conf_id: str, nonce: str, accept: bool,
                         refresh_token: str = None, on_new_token=None) -> bool:
    if not ma.get("identity_secret"):
        raise ConfirmationError("maFile has no identity_secret")
    j = _conf_call(ma, "allow",
                   {"op": "accept" if accept else "cancel", "cid": conf_id, "ck": nonce},
                   refresh_token=refresh_token, on_new_token=on_new_token)
    return bool(j.get("success"))
