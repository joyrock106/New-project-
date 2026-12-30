#!/usr/bin/env python3
"""
tataplay_dl.py — Tata Play (DTH / Binge) catch-up & live ripper
CLI + tkinter GUI, updated for the current Tata Play Binge mobile API flow.

What it does
------------
  * OTP login (guest device register -> generateOTP -> validateOTP -> subscriber -> create/update user)
  * Channel list (live channel catalog)
  * EPG / catch-up program list for any channel & date (last ~7 days)
  * Resolves the catch-up / live MPD URL (AES-128-ECB decrypted, bpaita -> bpaicatchupta,
    hdntl token pickup from the Akamai edge)
  * Extracts PSSH from the MPD (or init segment / default_KID)
  * Widevine license request via pywidevine + a .wvd (CDM) -> content keys
  * Downloads + decrypts with N_m3u8DL-RE (preferred) or ffmpeg

Install
-------
    pip install requests pywidevine

Usage (CLI)
-----------
    python tataplay_dl.py login  --mobile 9xxxxxxxxx
    python tataplay_dl.py verify --mobile 9xxxxxxxxx --otp 123456
    python tataplay_dl.py channels --search star
    python tataplay_dl.py epg   --channel 161 --date 2026-12-29
    python tataplay_dl.py url   --id 1234567890
    python tataplay_dl.py grab  --id 1234567890 -o show.mp4 --wvd device.wvd
    python tataplay_dl.py gui

State (device id / anonymous id / session token) is stored in tataplay_state.json
next to this script.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
from datetime import datetime, timedelta
import urllib.parse

try:
    import requests
except ImportError:
    print("Missing dependency. Run: pip install requests pywidevine")
    raise

HERE = os.path.dirname(os.path.abspath(__file__))
STATE_PATH = os.path.join(HERE, "tataplay_state.json")

BINGE = "https://tb.tapi.videoready.tv/binge-mobile-services"
TM = "https://tm.tapi.videoready.tv/content-detail"
TB = "https://tb.tapi.videoready.tv/content-detail"

API_UA = "okhttp/3.10"
WEB_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36")
AES_KEY = b"aesEncryptionKey"

WV_SYSTEM_ID = bytes.fromhex("edef8ba979d64acea3c827dcd51d21ed")
PR_SYSTEM_ID = bytes.fromhex("9a04f07998404286ab92e65be0885f95")
LICENSE_WORKER = "https://tp.drmlive-01.workers.dev?id={id}"
ORIGIN_WORKER = "https://tp.drmlive-01.workers.dev/origin"


# --------------------------------------------------------------------------- #
# small utils
# --------------------------------------------------------------------------- #

def _aes128_ecb_decrypt(data: bytes, key: bytes) -> bytes:
    """AES-128-ECB decrypt, no padding removal (pure python fallback ok)."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        c = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return c.update(data) + c.finalize()
    except Exception:
        pass
    try:
        from Crypto.Cipher import AES
        return AES.new(key, AES.MODE_ECB).decrypt(data)
    except Exception as e:
        raise RuntimeError("Need `cryptography` or `pycryptodome` for URL decryption") from e


def decrypt_play_url(enc: str) -> str:
    """Tata encrypts the play URL: base64(aes-128-ecb(url))."""
    clean = enc.split("#", 1)[0].strip()
    raw = base64.b64decode(clean + "=" * (-len(clean) % 4))
    out = _aes128_ecb_decrypt(raw, AES_KEY)
    txt = out.decode("utf-8", "ignore")
    # strip pkcs7 padding bytes if any
    txt = txt.rstrip("\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10")
    return txt.strip()


def looks_like_url(s: str) -> bool:
    return bool(re.match(r"^https?://", s or ""))


def _find_list_with_keys(obj, keys=("id",), want_title=("title", "name")):
    """Recursively locate the first list of dicts that looks like a channel/program list."""
    if isinstance(obj, list):
        if obj and isinstance(obj[0], dict):
            k0 = obj[0]
            if any(k in k0 for k in keys) and any(k in k0 for k in want_title):
                return obj
        for it in obj:
            r = _find_list_with_keys(it, keys, want_title)
            if r:
                return r
    elif isinstance(obj, dict):
        for v in obj.values():
            r = _find_list_with_keys(v, keys, want_title)
            if r:
                return r
    return None


# --------------------------------------------------------------------------- #
# client
# --------------------------------------------------------------------------- #

class TataPlay:
    def __init__(self, state_path: str = STATE_PATH):
        self.state_path = state_path
        self.state = self._load()

    # ---- state ---------------------------------------------------------- #
    def _load(self) -> dict:
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def _save(self):
        try:
            with open(self.state_path, "w", encoding="utf-8") as f:
                json.dump(self.state, f, indent=2)
            os.chmod(self.state_path, 0o600)
        except Exception:
            pass

    @property
    def token(self):
        return self.state.get("userAuthenticateToken") or ""

    @property
    def subscriber_id(self):
        return str(self.state.get("subscriberId") or "")

    @property
    def mobile(self):
        return self.state.get("mobile") or ""

    # ---- headers -------------------------------------------------------- #
    def _binge_headers(self, mobile=None, token=None, device_token=None, json_body=False):
        h = {
            "accept": "application/json, text/plain, */*",
            "anonymousid": self.state.get("anonymousId", ""),
            "deviceid": self.state.get("deviceId", ""),
            "origin": "https://www.tataplaybinge.com",
            "referer": "https://www.tataplaybinge.com/",
            "user-agent": API_UA,
        }
        if mobile:
            h["mobilenumber"] = mobile
        if token:
            h["authorization"] = f"bearer {token}"
        if device_token:
            h["devicetoken"] = device_token
            h["device"] = "WEB"
            h["devicename"] = "Web"
            h["platform"] = "WEB"
        if json_body:
            h["content-type"] = "application/json"
        return h

    def _web_headers(self, extra=None):
        h = {
            "accept": "application/json, text/plain, */*",
            "origin": "https://watch.tataplay.com",
            "referer": "https://watch.tataplay.com/",
            "platform": "web",
            "user-agent": WEB_UA,
        }
        if self.token:
            h["authorization"] = f"Bearer {self.token}"
        if self.subscriber_id:
            h["subscriberid"] = self.subscriber_id
        if extra:
            h.update(extra)
        return h

    # ---- device / login ------------------------------------------------- #
    def ensure_device(self):
        if self.state.get("deviceId") and self.state.get("anonymousId"):
            return
        device_id = f"{int(time.time()*1000)}{os.getpid()%1000}"
        if len(device_id) < 10:
            device_id = str(time.time_ns())[:16]
        h = {
            "accept": "application/json, text/plain, */*",
            "authorization": "bearer undefined",
            "content-length": "0",
            "referer": "https://www.tataplaybinge.com/",
            "deviceid": device_id,
            "origin": "https://www.tataplaybinge.com",
            "user-agent": API_UA,
            "Expect": "",
        }
        r = requests.post(f"{BINGE}/pub/api/v1/user/guest/register",
                          headers=h, timeout=30)
        data = r.json()
        anon = ((data or {}).get("data") or {}).get("anonymousId")
        if not anon:
            raise RuntimeError(f"guest register failed: {r.status_code} {r.text[:200]}")
        self.state["deviceId"] = device_id
        self.state["anonymousId"] = anon
        self._save()

    def send_otp(self, mobile: str) -> str:
        mobile = re.sub(r"\D", "", mobile)[-10:]
        if not re.match(r"^[6-9]\d{9}$", mobile):
            raise ValueError("Enter a 10-digit Indian mobile number")
        self.ensure_device()
        h = {
            "accept": "application/json, text/plain, */*",
            "anonymousid": self.state["anonymousId"],
            "content-length": "0",
            "deviceid": self.state["deviceId"],
            "mobilenumber": mobile,
            "newotpflow": "4DOTP",
            "origin": "https://www.tataplaybinge.com",
            "platform": "BINGE_ANYWHERE",
            "referer": "https://www.tataplaybinge.com/",
            "user-agent": API_UA,
        }
        r = requests.post(f"{BINGE}/pub/api/v1/user/authentication/generateOTP",
                          headers=h, timeout=30)
        try:
            data = r.json()
        except Exception:
            data = {}
        self.state["mobile"] = mobile
        self._save()
        return data.get("message") or ("OTP sent" if r.ok else f"HTTP {r.status_code}")

    def verify_otp(self, mobile: str, otp: str) -> str:
        mobile = re.sub(r"\D", "", mobile)[-10:]
        self.ensure_device()
        anon = self.state["anonymousId"]
        dev = self.state["deviceId"]

        # 1) validate OTP
        h = {
            "accept": "application/json, text/plain, */*",
            "anonymousid": anon,
            "content-type": "application/json",
            "deviceid": dev,
            "origin": "https://www.tataplaybinge.com",
            "platform": "BINGE_ANYWHERE",
            "referer": "https://www.tataplaybinge.com/",
            "user-agent": API_UA,
        }
        r = requests.post(f"{BINGE}/pub/api/v1/user/authentication/validateOTP",
                          headers=h, json={"mobileNumber": mobile, "otp": otp}, timeout=30)
        data = r.json()
        d = data.get("data") or {}
        token = d.get("userAuthenticateToken")
        device_token = d.get("deviceAuthenticateToken")
        if not token:
            raise RuntimeError(data.get("message") or f"OTP validation failed ({r.status_code})")

        # 2) subscriber details
        h2 = {
            "accept": "application/json, text/plain, */*",
            "anonymousid": anon,
            "authorization": f"bearer {token}",
            "devicetype": "WEB",
            "mobilenumber": mobile,
            "origin": "https://www.tataplaybinge.com",
            "platform": "BINGE_ANYWHERE",
            "referer": "https://www.tataplaybinge.com/",
            "user-agent": API_UA,
        }
        r2 = requests.get(f"{BINGE}/api/v4/subscriber/details", headers=h2, timeout=30)
        try:
            sub = (r2.json() or {}).get("data", {}).get("accountDetails", [{}])[0]
        except Exception:
            sub = {}
        dth = sub.get("dthStatus") or ""

        # 3) create / update binge user
        if not dth:
            url = f"{BINGE}/api/v3/create/new/user"
            body = {
                "dthStatus": "Non DTH User", "subscriberId": mobile, "login": "OTP",
                "mobileNumber": mobile, "isPastBingeUser": False,
                "eulaChecked": True, "packageId": "",
            }
        elif dth == "DTH Without Binge":
            url = f"{BINGE}/api/v3/create/new/user"
            body = {
                "dthStatus": "DTH Without Binge",
                "subscriberId": sub.get("subscriberId") or "",
                "login": "OTP", "mobileNumber": mobile, "baId": None,
                "isPastBingeUser": False, "eulaChecked": True,
                "packageId": "", "referenceId": None,
            }
        else:
            url = f"{BINGE}/api/v3/update/exist/user"
            body = {
                "dthStatus": dth,
                "subscriberId": sub.get("subscriberId") or "",
                "bingeSubscriberId": sub.get("bingeSubscriberId") or "",
                "baId": sub.get("baId") or "",
                "login": "OTP", "mobileNumber": mobile,
                "payment_return_url": "https://www.tataplaybinge.com/subscription-transaction/status",
                "eulaChecked": True, "packageId": "",
            }
        h3 = self._binge_headers(mobile=mobile, token=token,
                                 device_token=device_token, json_body=True)
        r3 = requests.post(url, headers=h3, json=body, timeout=30)
        try:
            login = r3.json()
        except Exception:
            login = {}
        ld = login.get("data") or {}
        self.state.update({
            "mobile": mobile,
            "userAuthenticateToken": ld.get("userAuthenticateToken") or token,
            "deviceAuthenticateToken": ld.get("deviceAuthenticateToken") or device_token,
            "subscriberId": str(ld.get("subscriberId") or sub.get("subscriberId") or mobile),
            "dthStatus": dth,
            "login": login,
        })
        self._save()
        return f"Login OK — subscriberId {self.state['subscriberId']} ({dth or 'Non DTH'})"

    # ---- catalog -------------------------------------------------------- #
    def channels(self):
        """Return the channel catalog (list of dicts with id / title)."""
        candidates = [
            (f"{TB}/pub/api/v6/channels?platform=WEB", self._web_headers()),
            (f"{TB}/pub/api/v6/channels", self._web_headers()),
            (f"{TM}/pub/api/v1/channels?platform=WEB", self._web_headers()),
            (ORIGIN_WORKER, {"user-agent": WEB_UA}),
        ]
        last_err = None
        for url, h in candidates:
            try:
                r = requests.get(url, headers=h, timeout=25)
                if not r.ok:
                    last_err = f"{url} -> HTTP {r.status_code}"
                    continue
                data = r.json()
                lst = _find_list_with_keys(data)
                if lst:
                    return lst
                last_err = f"{url} -> no channel list in payload"
            except Exception as e:
                last_err = f"{url} -> {e}"
        raise RuntimeError(f"Could not load channel list ({last_err})")

    @staticmethod
    def _channel_id(ch: dict) -> str:
        for k in ("id", "channelId", "channel_id"):
            if ch.get(k) not in (None, ""):
                return str(ch[k])
        return ""

    @staticmethod
    def _channel_title(ch: dict) -> str:
        for k in ("title", "name", "channelName", "channel_name"):
            if ch.get(k):
                return str(ch[k])
        return "?"

    def schedule(self, channel_id: str, date: str):
        """EPG for one channel on a date (YYYY-MM-DD). Items flagged catchup=true are rippable."""
        url = f"{TM}/pub/api/v2/channels/schedule?date={date}"
        h = self._web_headers({"content-type": "application/json"})
        h["platform"] = "web"
        r = requests.post(url, headers=h, json={"id": str(channel_id)}, timeout=30)
        if not r.ok:
            raise RuntimeError(f"schedule failed: HTTP {r.status_code} {r.text[:200]}")
        data = r.json()
        epg = (((data or {}).get("data") or {}).get("epg")) or _find_list_with_keys(data)
        return epg or []

    def program_detail(self, content_id: str) -> dict:
        """Full detail incl. encrypted/plain play URL for one catch-up program."""
        url = f"{TM}/pub/api/v1/catchupEpg/{content_id}/?platform=WEB"
        r = requests.get(url, headers=self._web_headers(), timeout=30)
        if not r.ok:
            raise RuntimeError(f"catchupEpg failed: HTTP {r.status_code} {r.text[:200]}")
        return r.json()

    # ---- play url ------------------------------------------------------- #
    def resolve_mpd(self, content_id: str):
        """Return (mpd_url, headers) for a catch-up content id."""
        detail = self.program_detail(content_id)
        data = (detail.get("data") or {})
        det = data.get("detail") or data
        enc = (det.get("dashWidewinePlayUrl") or det.get("dashPlayreadyPlayUrl")
               or det.get("dashPlayUrl") or det.get("playUrl"))
        if not enc:
            raise RuntimeError("No play URL in program detail")
        play = enc if looks_like_url(enc) else decrypt_play_url(enc)
        play = play.replace("bpaita", "bpaicatchupta").replace("manifest", "Manifest")

        headers = {"user-agent": WEB_UA, "accept": "*/*"}
        hdntl = None
        loc = None
        try:
            r = requests.get(play, headers=headers, allow_redirects=False, timeout=30)
            hdntl = r.headers.get("hdntl") or r.headers.get("Hdntl")
            sc = r.headers.get("set-cookie", "")
            if not hdntl and "hdntl=" in sc:
                m = re.search(r"hdntl=([^;]+)", sc)
                if m:
                    hdntl = m.group(1)
            if r.status_code in (301, 302, 303, 307, 308):
                loc = r.headers.get("location")
        except Exception:
            pass

        if hdntl:
            base = play.split("?", 1)[0]
            mpd = base + "?" + (hdntl if hdntl.startswith("hdntl=") else "hdntl=" + hdntl)
        elif loc:
            mpd = loc
        else:
            mpd = play

        mpd_headers = {
            "user-agent": WEB_UA,
            "referer": "https://watch.tataplay.com/",
            "origin": "https://watch.tataplay.com",
        }
        return mpd, mpd_headers


# --------------------------------------------------------------------------- #
# MPD / PSSH / Widevine
# --------------------------------------------------------------------------- #

def fetch_mpd(mpd_url: str, headers: dict) -> str:
    r = requests.get(mpd_url, headers=headers, timeout=40)
    r.raise_for_status()
    return r.text


def build_wv_pssh(kid_hex: str) -> str:
    """Build a version-1 Widevine PSSH box from a bare KID (hex, dashes ok)."""
    kid = bytes.fromhex(kid_hex.replace("-", ""))
    body = b"\x01\x00\x00\x00" + WV_SYSTEM_ID + struct.pack(">I", 1) + kid + struct.pack(">I", 0)
    size = 8 + len(body)
    return base64.b64encode(struct.pack(">I", size) + b"pssh" + body).decode()


def pssh_from_mpd(mpd_text: str):
    """Return dict(kid=..., pssh=...) from MPD ContentProtection (or None)."""
    kid = None
    wv = None
    pr = None
    for m in re.finditer(r"<(?:\w+:)?ContentProtection\b[^>]*>", mpd_text):
        tag = m.group(0)
        mk = re.search(r'default_KID="([0-9a-fA-F-]+)"', tag)
        if mk and not kid:
            kid = mk.group(1)
        low = tag.lower()
        seg = mpd_text[m.end(): m.end() + 1200]
        mp = re.search(r"<(?:\w+:)?pssh[^>]*>(.*?)</(?:\w+:)?pssh>", seg, re.S)
        if mp:
            val = re.sub(r"\s+", "", mp.group(1))
            if "edef8ba9" in low and not wv:
                wv = val
            elif "9a04f079" in low and not pr:
                pr = val
    if not wv and kid:
        wv = build_wv_pssh(kid)
    return {"kid": kid, "pssh": wv, "pr_pssh": pr}


def pssh_from_init_segment(mpd_text: str, mpd_url: str, headers: dict):
    """Fallback: download the first init segment and scan for pssh boxes."""
    try:
        m = re.search(r'initialization="([^"]+)"', mpd_text)
        rep = re.search(r'<Representation[^>]*id="([^"]+)"', mpd_text)
        if not m:
            return None
        init_path = m.group(1)
        rid = rep.group(1) if rep else "1"
        init_path = init_path.replace("$RepresentationID$", rid)
        base = mpd_url.rsplit("/", 1)[0] + "/"
        url = init_path if looks_like_url(init_path) else base + init_path.lstrip("/")
        r = requests.get(url, headers=headers, timeout=30)
        blob = r.content
        pos = 0
        found = {}
        while True:
            p = blob.find(b"pssh", pos)
            if p < 0:
                break
            size = struct.unpack(">I", blob[p - 4:p])[0]
            box = blob[p - 4: p - 4 + size]
            if len(box) >= 28:
                sysid = box[12:28]
                found[sysid] = base64.b64encode(box).decode()
            pos = p + 4
        if WV_SYSTEM_ID in found:
            return found[WV_SYSTEM_ID]
        if PR_SYSTEM_ID in found:
            return found[PR_SYSTEM_ID]
    except Exception:
        return None
    return None


def widevine_keys(pssh_b64: str, license_url: str, wvd_path: str, extra_headers=None):
    """Ask the license server for keys using a .wvd CDM. Returns ['kid:key', ...]."""
    try:
        from pywidevine.cdm import Cdm
        from pywidevine.device import Device
        from pywidevine.pssh import PSSH
    except ImportError:
        raise RuntimeError("pip install pywidevine (and you need a device.wvd / CDM)")
    device = Device.load(wvd_path)
    cdm = Cdm.from_device(device)
    sid = cdm.open()
    try:
        challenge = cdm.get_license_challenge(sid, PSSH(pssh_b64))
        h = {"user-agent": WEB_UA, "content-type": "application/octet-stream"}
        if extra_headers:
            h.update(extra_headers)
        r = requests.post(license_url, data=challenge, headers=h, timeout=40)
        if not r.ok:
            raise RuntimeError(f"license request failed: HTTP {r.status_code} {r.text[:200]}")
        cdm.parse_license(sid, r.content)
        keys = []
        for k in cdm.get_keys(sid):
            if k.type == "CONTENT":
                keys.append(f"{k.kid.hex}:{k.key.hex()}")
        if not keys:
            raise RuntimeError("License server returned no CONTENT keys")
        return keys
    finally:
        try:
            cdm.close(sid)
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# download
# --------------------------------------------------------------------------- #

def download_via_nm3u8dl(mpd_url: str, headers: dict, keys, out_path: str, log=print):
    exe = shutil.which("N_m3u8DL-RE")
    if not exe:
        return False
    cmd = [exe, mpd_url, "--save-dir", os.path.dirname(os.path.abspath(out_path)) or ".",
           "--save-name", os.path.splitext(os.path.basename(out_path))[0],
           "--auto-select", "--mux-after-done", "format=mp4",
           "-H", f"User-Agent: {headers.get('user-agent', WEB_UA)}",
           "-H", f"Referer: {headers.get('referer', 'https://watch.tataplay.com/')}",
           "-H", f"Origin: {headers.get('origin', 'https://watch.tataplay.com')}"]
    for k in keys or []:
        cmd += ["--key", k]
    log("Running N_m3u8DL-RE ...")
    p = subprocess.run(cmd)
    return p.returncode == 0


def download_via_ffmpeg(mpd_url: str, headers: dict, keys, out_path: str, log=print):
    exe = shutil.which("ffmpeg")
    if not exe:
        raise RuntimeError("Neither N_m3u8DL-RE nor ffmpeg found on PATH")
    hdr = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    cmd = [exe, "-y", "-headers", hdr, "-i", mpd_url, "-c", "copy"]
    if keys:
        cmd += ["-decryption_key", keys[0].split(":")[1]]
    cmd += [out_path]
    log("Running ffmpeg ...")
    p = subprocess.run(cmd)
    return p.returncode == 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def cmd_login(args):
    c = TataPlay()
    print(c.send_otp(args.mobile))


def cmd_verify(args):
    c = TataPlay()
    print(c.verify_otp(args.mobile or c.mobile, args.otp))


def cmd_channels(args):
    c = TataPlay()
    chs = c.channels()
    q = (args.search or "").lower()
    n = 0
    for ch in chs:
        title = c._channel_title(ch)
        cid = c._channel_id(ch)
        if q and q not in title.lower() and q not in cid:
            continue
        print(f"{cid:>10}  {title}")
        n += 1
    print(f"-- {n} channel(s)")


def cmd_epg(args):
    c = TataPlay()
    date = args.date or datetime.now().strftime("%Y-%m-%d")
    epg = c.schedule(args.channel, date)
    for p in epg:
        st = p.get("startTime")
        try:
            st = datetime.fromtimestamp(int(st) / 1000).strftime("%H:%M")
        except Exception:
            pass
        flag = "CATCHUP" if p.get("catchup") else str(p.get("epgState") or "")
        print(f"{p.get('id')}  {st}  [{flag}]  {p.get('title')}")


def cmd_url(args):
    c = TataPlay()
    mpd, h = c.resolve_mpd(args.id)
    print(mpd)
    txt = fetch_mpd(mpd, h)
    info = pssh_from_mpd(txt)
    if not info.get("pssh"):
        info["pssh"] = pssh_from_init_segment(txt, mpd, h)
    print("KID   :", info.get("kid"))
    print("PSSH  :", info.get("pssh"))
    print("LICENSE:", args.license or LICENSE_WORKER.format(id=args.id))


def cmd_grab(args):
    c = TataPlay()
    mpd, h = c.resolve_mpd(args.id)
    print("MPD:", mpd)
    txt = fetch_mpd(mpd, h)
    info = pssh_from_mpd(txt)
    pssh = info.get("pssh") or pssh_from_init_segment(txt, mpd, h)
    license_url = args.license or LICENSE_WORKER.format(id=args.id)
    keys = []
    if pssh and args.wvd:
        print("Getting Widevine keys ...")
        keys = widevine_keys(pssh, license_url, args.wvd)
        print("Keys:", ", ".join(keys))
    elif pssh:
        print("No --wvd given: downloading without decryption (manifest only).")
    out = args.out or f"tataplay_{args.id}.mp4"
    if keys and download_via_nm3u8dl(mpd, h, keys, out, log=print):
        print("Done:", out)
        return
    download_via_ffmpeg(mpd, h, keys, out, log=print)
    print("Done:", out)


# --------------------------------------------------------------------------- #
# GUI
# --------------------------------------------------------------------------- #

def run_gui():
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog

    root = tk.Tk()
    root.title("Tata Play Catch-up Ripper")
    root.geometry("820x620")
    c = TataPlay()
    state = {"channels": [], "epg": []}

    top = ttk.Frame(root, padding=8)
    top.pack(fill="x")
    ttk.Label(top, text="Mobile").grid(row=0, column=0, sticky="w")
    e_mobile = ttk.Entry(top, width=14)
    e_mobile.grid(row=0, column=1, padx=4)
    e_mobile.insert(0, c.mobile)
    b_send = ttk.Button(top, text="Send OTP", command=lambda: _send())
    b_send.grid(row=0, column=2, padx=2)
    e_otp = ttk.Entry(top, width=8)
    e_otp.grid(row=0, column=3, padx=4)
    b_verify = ttk.Button(top, text="Verify", command=lambda: _verify())
    b_verify.grid(row=0, column=4, padx=2)
    lbl_login = ttk.Label(top, text="logged in" if c.token else "not logged in")
    lbl_login.grid(row=0, column=5, padx=8)

    mid = ttk.Frame(root, padding=8)
    mid.pack(fill="both", expand=True)
    ttk.Label(mid, text="Search channel").grid(row=0, column=0, sticky="w")
    e_search = ttk.Entry(mid, width=24)
    e_search.grid(row=0, column=1, padx=4)
    b_search = ttk.Button(mid, text="Load channels", command=lambda: _load_channels())
    b_search.grid(row=0, column=2, padx=2)
    ttk.Label(mid, text="Date").grid(row=0, column=3, padx=(12, 0))
    cb_date = ttk.Combobox(mid, width=12, values=[(datetime.now() - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(8)])
    cb_date.grid(row=0, column=4, padx=4)
    cb_date.set(datetime.now().strftime("%Y-%m-%d"))

    lb_ch = tk.Listbox(mid, height=14, width=40)
    lb_ch.grid(row=1, column=0, columnspan=2, pady=6, sticky="nsew")
    lb_epg = tk.Listbox(mid, height=14, width=50)
    lb_epg.grid(row=1, column=2, columnspan=3, pady=6, sticky="nsew")
    mid.rowconfigure(1, weight=1)
    mid.columnconfigure(1, weight=1)

    bottom = ttk.Frame(root, padding=8)
    bottom.pack(fill="x")
    ttk.Label(bottom, text="device.wvd").grid(row=0, column=0)
    e_wvd = ttk.Entry(bottom, width=40)
    e_wvd.grid(row=0, column=1, padx=4)
    ttk.Button(bottom, text="Browse", command=lambda: e_wvd.insert(0, filedialog.askopenfilename(filetypes=[("Widevine device", "*.wvd"), ("All", "*.*")]))).grid(row=0, column=2)
    log = tk.Text(root, height=10)
    log.pack(fill="both", expand=False, padx=8, pady=6)

    def L(msg):
        log.insert("end", str(msg) + "\n")
        log.see("end")
        root.update_idletasks()

    def _send():
        try:
            L(c.send_otp(e_mobile.get()))
            L("OTP sent.")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _verify():
        try:
            L(c.verify_otp(e_mobile.get(), e_otp.get().strip()))
            lbl_login.config(text="logged in")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _load_channels():
        try:
            chs = c.channels()
            state["channels"] = chs
            lb_ch.delete(0, "end")
            q = e_search.get().lower()
            for ch in chs:
                t = c._channel_title(ch)
                if q and q not in t.lower():
                    continue
                lb_ch.insert("end", f"{c._channel_id(ch)}  {t}")
            L(f"Loaded {len(chs)} channels")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _on_channel(_evt=None):
        sel = lb_ch.curselection()
        if not sel:
            return
        cid = lb_ch.get(sel[0]).split()[0]
        try:
            epg = c.schedule(cid, cb_date.get())
            state["epg"] = epg
            lb_epg.delete(0, "end")
            for p in epg:
                tag = "CATCHUP" if p.get("catchup") else (p.get("epgState") or "")
                lb_epg.insert("end", f"{p.get('id')}  [{tag}]  {p.get('title')}")
        except Exception as e:
            L(f"EPG error: {e}")

    def _grab():
        sel = lb_epg.curselection()
        if not sel:
            messagebox.showinfo("Pick a program", "Select a catch-up program first")
            return
        cid = lb_epg.get(sel[0]).split()[0]
        out = filedialog.asksaveasfilename(defaultextension=".mp4",
                                           initialfile=f"tataplay_{cid}.mp4")
        if not out:
            return
        try:
            mpd, h = c.resolve_mpd(cid)
            L("MPD: " + mpd)
            txt = fetch_mpd(mpd, h)
            info = pssh_from_mpd(txt)
            pssh = info.get("pssh") or pssh_from_init_segment(txt, mpd, h)
            keys = []
            if pssh and e_wvd.get().strip():
                L("Requesting Widevine license ...")
                keys = widevine_keys(pssh, LICENSE_WORKER.format(id=cid), e_wvd.get().strip())
                L("Keys: " + ", ".join(keys))
            if keys and download_via_nm3u8dl(mpd, h, keys, out, log=L):
                L("Saved: " + out)
                return
            download_via_ffmpeg(mpd, h, keys, out, log=L)
            L("Saved: " + out)
        except Exception as e:
            L("ERROR: " + str(e))

    lb_ch.bind("<<ListboxSelect>>", _on_channel)
    cb_date.bind("<<ComboboxSelected>>", _on_channel)

    btns = ttk.Frame(root, padding=8)
    btns.pack(fill="x")
    ttk.Button(btns, text="Search EPG (load channels)", command=_load_channels).pack(side="left")
    ttk.Button(btns, text="Download selected", command=_grab).pack(side="left", padx=6)

    root.mainloop()


# --------------------------------------------------------------------------- #

def main(argv=None):
    ap = argparse.ArgumentParser(description="Tata Play DTH catch-up / live ripper")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("login"); p.add_argument("--mobile", required=True); p.set_defaults(fn=cmd_login)
    p = sub.add_parser("verify"); p.add_argument("--mobile"); p.add_argument("--otp", required=True); p.set_defaults(fn=cmd_verify)
    p = sub.add_parser("channels"); p.add_argument("--search", default=""); p.set_defaults(fn=cmd_channels)
    p = sub.add_parser("epg"); p.add_argument("--channel", required=True); p.add_argument("--date", default=""); p.set_defaults(fn=cmd_epg)
    p = sub.add_parser("url"); p.add_argument("--id", required=True); p.add_argument("--license", default=""); p.set_defaults(fn=cmd_url)
    p = sub.add_parser("grab"); p.add_argument("--id", required=True); p.add_argument("-o", "--out", default="")
    p.add_argument("--wvd", default=""); p.add_argument("--license", default=""); p.set_defaults(fn=cmd_grab)
    p = sub.add_parser("gui"); p.set_defaults(fn=lambda a: run_gui())

    args = ap.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
