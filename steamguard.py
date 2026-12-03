#!/usr/bin/env python3
"""
steamguard.py - Steam Guard helpers for SDA maFiles (no external deps beyond requests).

  * TOTP login codes from shared_secret (Steam's custom 5-char alphabet)
  * trade/market confirmations from identity_secret (list / accept / deny)

maFile format = Steam Desktop Authenticator JSON:
  shared_secret, identity_secret, device_id, account_name,
  Session: { SessionID, SteamLoginSecure, RefreshToken, SteamID, ... }
"""
import base64, hashlib, hmac, json, struct, time, uuid
import requests

STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY"
CONF_URL = "https://steamcommunity.com/mobileconf/getlist"


def load_mafile(path: str) -> dict:
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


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


# ---------- confirmations ----------
def _conf_key(identity_secret: str, timestamp: int, tag: str) -> str:
    key = base64.b64decode(identity_secret)
    data = struct.pack(">Q", timestamp) + tag.encode()
    return base64.b64encode(hmac.new(key, data, hashlib.sha1).digest()).decode()


def _web_cookies(ma: dict, refresh_token: str = None) -> dict:
    """steamLoginSecure + sessionid: from maFile Session, else derive from refresh token."""
    sess = ma.get("Session") or {}
    if sess.get("SteamLoginSecure"):
        return {"steamLoginSecure": sess["SteamLoginSecure"],
                "sessionid": sess.get("SessionID") or uuid.uuid4().hex[:24]}
    if not refresh_token:
        raise ValueError("maFile has no Session.SteamLoginSecure and no refresh token to derive one")
    sid = uuid.uuid4().hex[:24]
    r = requests.post("https://login.steampowered.com/jwt/finalizelogin",
                      data={"refresh_token": refresh_token, "sessionid": sid}, timeout=20)
    r.raise_for_status()
    for ti in r.json().get("transfer_info", []):
        if "steamcommunity.com" in ti.get("url", ""):
            return {"steamLoginSecure": ti["params"]["steamLoginSecure"], "sessionid": sid}
    raise ValueError("finalizelogin returned no steamcommunity transfer_info")


def _conf_request(ma: dict, cookies: dict, tag: str, extra: dict = None) -> dict:
    steamid = str((ma.get("Session") or {}).get("SteamID") or ma.get("steamid", ""))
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
                     headers={"User-Agent": "Mozilla/5.0"}, timeout=20)
    r.raise_for_status()
    return r.json()


def list_confirmations(ma: dict, refresh_token: str = None) -> list:
    cookies = _web_cookies(ma, refresh_token)
    j = _conf_request(ma, cookies, "conf")
    if not j.get("success"):
        raise ValueError(f"getlist failed: {j}")
    return j.get("conf", [])


def respond_confirmation(ma: dict, conf_id: str, nonce: str, accept: bool,
                         refresh_token: str = None) -> bool:
    cookies = _web_cookies(ma, refresh_token)
    j = _conf_request(ma, cookies, "allow",
                      {"op": "accept" if accept else "cancel", "cid": conf_id, "ck": nonce})
    return bool(j.get("success"))
