import os
import json
import smtplib
import urllib.request
import urllib.error
import base64
import hashlib
import hmac
import secrets
import time
from email.message import EmailMessage
from datetime import datetime, date, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

from pymongo import MongoClient
from bson import ObjectId

MONGO_URI = os.environ.get("MONGO_URI", "")
client = MongoClient(MONGO_URI)
db = client["employee_tracker"]
cars = db["cars"]
plates = db["plates"]
fines = db["fines"]
photos = db["fine_photos"]
users = db["car_users"]
sessions = db["car_sessions"]
audit = db["car_audit"]

MAX_PHOTO_BYTES = 2_000_000
PHOTO_TYPES = {"image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp"}

FINE_FIELDS = ["date", "car", "plate", "violation_no", "driver", "amount"]


def clean_fine(doc, show_by=False):
    out = {f: str(doc.get(f, "")) for f in FINE_FIELDS}
    if show_by:
        out["last"] = doc.get("last") or {}
    out["id"] = str(doc["_id"])
    out["photos"] = photos.count_documents({"fine_id": out["id"]})
    return out

FIELDS = ["make", "model", "plate", "year", "color", "serial",
          "insurance_expiry", "inspection_expiry", "reg_expiry",
          "owner", "status"]


# ---------- owner-only "sold cars" section ----------
# OWNER_PASSWORD (set on Render) unlocks the sold-cars list and sale prices.
# Sold cars are never sent by /api/cars, only by /api/sold to a logged-in owner.
OWNER_PASSWORD = os.environ.get("OWNER_PASSWORD", "").strip()
OWNER_COOKIE = "ct_owner"
OWNER_SECONDS = 12 * 3600
OWNER_MAX_FAILS = 5
OWNER_LOCK_SECONDS = 300
_owner_fail = {"n": 0, "until": 0.0}
SALE_FIELDS = ["date", "price", "buyer", "note"]


def _owner_sig(exp):
    return hmac.new(OWNER_PASSWORD.encode("utf-8"), ("owner|%d" % exp).encode("utf-8"),
                    hashlib.sha256).hexdigest()


def owner_token():
    exp = int(time.time()) + OWNER_SECONDS
    return "%d.%s" % (exp, _owner_sig(exp))


def is_owner(cookie_header):
    if not OWNER_PASSWORD or not cookie_header:
        return False
    for part in cookie_header.split(";"):
        key, _, val = part.strip().partition("=")
        if key != OWNER_COOKIE:
            continue
        try:
            exp_s, sig = val.split(".", 1)
            exp = int(exp_s)
        except ValueError:
            return False
        return exp > time.time() and hmac.compare_digest(sig, _owner_sig(exp))
    return False


def check_owner_password(given):
    """Return None when correct, else (http code, error). Shared by login and edit unlock."""
    if not OWNER_PASSWORD:
        return 503, "not configured"
    if time.time() < _owner_fail["until"]:
        return 429, "locked"
    if not hmac.compare_digest(str(given).encode("utf-8"), OWNER_PASSWORD.encode("utf-8")):
        _owner_fail["n"] += 1
        if _owner_fail["n"] >= OWNER_MAX_FAILS:
            _owner_fail["n"] = 0
            _owner_fail["until"] = time.time() + OWNER_LOCK_SECONDS
        return 401, "wrong password"
    _owner_fail["n"] = 0
    return None


# ---------- users, edit unlock and activity log ----------
# Users are managed by the owner. Sessions are random tokens (only their hash is
# stored), never signed with OWNER_PASSWORD, so a user's cookie reveals nothing about it.
USER_COOKIE = "ct_user"
USER_SECONDS = 7 * 86400
EDIT_COOKIE = "ct_edit"
EDIT_SECONDS = 30 * 60      # time allowed to finish one edit after the password
MIN_USER_PASSWORD = 6
OWNER_ACTOR = "@owner"      # user names may not start with "@"
_user_fail = {}


def user_key(name):
    return " ".join(str(name).split()).casefold()


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 200_000)
    return salt, digest.hex()


def cookie_value(cookie_header, name):
    for part in (cookie_header or "").split(";"):
        key, _, val = part.strip().partition("=")
        if key == name:
            return val
    return ""


def set_cookie(name, value, seconds):
    return ("Set-Cookie", "%s=%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Strict"
            % (name, value, seconds))


def _token_id(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_session(kind, seconds, user_id=""):
    sessions.delete_many({"exp": {"$lt": time.time()}})
    token = secrets.token_urlsafe(32)
    sessions.insert_one({"_id": _token_id(token), "kind": kind, "user": user_id,
                         "exp": time.time() + seconds})
    return token


def find_session(kind, token):
    if not token:
        return None
    return sessions.find_one({"_id": _token_id(token), "kind": kind,
                              "exp": {"$gt": time.time()}})


def car_label(doc):
    return ("%s %s — %s" % (doc.get("make", ""), doc.get("model", ""), doc.get("plate", ""))).strip()


def fine_label(doc):
    return " — ".join(x for x in (str(doc.get(f, "")) for f in ("violation_no", "car", "plate")) if x)


def diff(old, new, fields):
    return [[f, str(old.get(f, "") or ""), str(new.get(f, "") or "")] for f in fields
            if str(old.get(f, "") or "") != str(new.get(f, "") or "")]


def clean_audit(doc):
    return {k: doc.get(k, "") for k in ("at", "by", "action", "label", "doc", "changes")}


def clean_sale(body):
    out = {f: str(body.get(f, "")).strip()[:300] for f in SALE_FIELDS}
    try:
        out["price"] = float(out["price"].replace(",", "") or 0)
    except ValueError:
        out["price"] = 0.0
    return out


def clean_sold(doc):
    out = {f: doc.get(f, "") for f in FIELDS}
    out["sale"] = doc.get("sale") or {}
    out["id"] = str(doc["_id"])
    return out


def is_sold_id(car_id):
    try:
        doc = cars.find_one({"_id": ObjectId(car_id)}, {"status": 1})
    except Exception:
        return False
    return bool(doc) and doc.get("status") == "sold"


def clean(doc, show_by=False):
    out = {f: doc.get(f, "") for f in FIELDS}
    if out["status"] not in ("active", "stored"):
        out["status"] = "active"
    rens = doc.get("renewals") or []
    rens = sorted(rens, key=lambda r: str(r.get("done", "")), reverse=True)
    if show_by:
        out["last"] = doc.get("last") or {}
    else:
        rens = [{k: v for k, v in x.items() if k != "by"} for x in rens]
    out["renewals"] = rens
    out["id"] = str(doc["_id"])
    return out


DOC_FIELD = {"insurance": "insurance_expiry",
             "inspection": "inspection_expiry",
             "registration": "reg_expiry"}


SMTP_USER = os.environ.get("SMTP_USER", "").strip()
SMTP_PASS = os.environ.get("SMTP_PASS", "").strip()
MAIL_TO = os.environ.get("MAIL_TO", "").strip()
BREVO_KEY = os.environ.get("BREVO_KEY", "").strip()
ALERT_DAYS = int(os.environ.get("ALERT_DAYS", "30"))

DOC_AR = {"insurance_expiry": "التأمين",
          "inspection_expiry": "الفحص الدوري",
          "reg_expiry": "الاستمارة"}


def collect_alerts(limit_days=None):
    """Return list of (car, field, days_left) needing attention."""
    if limit_days is None:
        limit_days = ALERT_DAYS
    today = date.today()
    out = []
    for doc in cars.find():
        if doc.get("status") in ("stored", "sold"):
            continue
        for f in DOC_AR:
            val = str(doc.get(f, "")).strip()
            if not val:
                continue
            try:
                d = datetime.strptime(val, "%Y-%m-%d").date()
            except ValueError:
                continue
            n = (d - today).days
            if n <= limit_days:
                out.append((doc, f, n))
    out.sort(key=lambda x: x[2])
    return out


def build_email_html(items):
    today = date.today().strftime("%Y-%m-%d")
    rows = []
    for doc, f, n in items:
        if n < 0:
            state, col = "منتهية منذ %d يوم" % (-n), "#c0392b"
        elif n == 0:
            state, col = "تنتهي اليوم", "#c0392b"
        else:
            state, col = "متبقي %d يوم" % n, "#b7791f"
        rows.append(
            "<tr>"
            "<td style='padding:8px;border-bottom:1px solid #eee'>%s %s</td>"
            "<td style='padding:8px;border-bottom:1px solid #eee'><b>%s</b></td>"
            "<td style='padding:8px;border-bottom:1px solid #eee'>%s</td>"
            "<td style='padding:8px;border-bottom:1px solid #eee'>%s</td>"
            "<td style='padding:8px;border-bottom:1px solid #eee;color:%s'><b>%s</b></td>"
            "</tr>" % (doc.get("make", ""), doc.get("model", ""), doc.get("plate", ""),
                       DOC_AR[f], doc.get(f, ""), col, state))
    return (
        "<div dir='rtl' style=\"font-family:Tahoma,Arial,sans-serif;color:#222\">"
        "<h2 style='color:#c0392b'>تنبيه وثائق السيارات</h2>"
        "<p>تقرير يوم %s — عدد الوثائق التي تحتاج متابعة: <b>%d</b></p>"
        "<table style='border-collapse:collapse;width:100%%;font-size:14px'>"
        "<tr style='background:#f4f4f4'>"
        "<th style='padding:8px;text-align:right'>السيارة</th>"
        "<th style='padding:8px;text-align:right'>اللوحة</th>"
        "<th style='padding:8px;text-align:right'>الوثيقة</th>"
        "<th style='padding:8px;text-align:right'>تاريخ الانتهاء</th>"
        "<th style='padding:8px;text-align:right'>الحالة</th></tr>"
        "%s</table>"
        "<p style='margin-top:16px;font-size:13px;color:#666'>"
        "أُرسل تلقائياً من نظام متابعة السيارات</p></div>"
        % (today, len(items), "".join(rows)))


def _recipients():
    return [a.strip() for a in MAIL_TO.replace(";", ",").split(",") if a.strip()]


def _send_via_brevo(subject, html, to_list):
    print("[email] trying Brevo, key length:", len(BREVO_KEY), flush=True)
    payload = {
        "sender": {"name": "Car Tracker", "email": SMTP_USER},
        "to": [{"email": a} for a in to_list],
        "subject": subject,
        "htmlContent": html,
    }
    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=json.dumps(payload).encode("utf-8"),
        headers={"api-key": BREVO_KEY,
                 "Content-Type": "application/json",
                 "accept": "application/json"},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            r.read()
        return True, ""
    except urllib.error.HTTPError as e:
        msg = "Brevo HTTP %s: %s" % (e.code, e.read().decode("utf-8", "replace")[:300])
        print("[email]", msg, flush=True)
        return False, msg
    except Exception as e:
        msg = "Brevo connection error: %r" % (e,)
        print("[email]", msg, flush=True)
        return False, msg


def _send_via_smtp(subject, html, to_list):
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_USER
    msg["To"] = ", ".join(to_list)
    msg.set_content("تقرير وثائق السيارات — افتح الرسالة بصيغة HTML.")
    msg.add_alternative(html, subtype="html")
    try:
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=30) as srv:
            srv.starttls()
            srv.login(SMTP_USER, SMTP_PASS)
            srv.send_message(msg)
        return True, ""
    except Exception as e:
        return False, str(e)


def send_digest():
    to_list = _recipients()
    if not (SMTP_USER and to_list):
        return {"sent": False, "reason": "email not configured"}
    if not (BREVO_KEY or SMTP_PASS):
        return {"sent": False, "reason": "email not configured"}
    items = collect_alerts()
    if not items:
        return {"sent": False, "reason": "nothing to report"}
    subject = "تنبيه وثائق السيارات — %d وثيقة تحتاج متابعة" % len(items)
    html = build_email_html(items)

    brevo_err = "BREVO_KEY is empty" if not BREVO_KEY else None
    if BREVO_KEY:
        ok, brevo_err = _send_via_brevo(subject, html, to_list)
        if ok:
            return {"sent": True, "count": len(items), "to": to_list, "via": "brevo"}
    if not SMTP_PASS:
        return {"sent": False, "reason": "brevo failed: %s" % brevo_err}
    ok, smtp_err = _send_via_smtp(subject, html, to_list)
    if ok:
        return {"sent": True, "count": len(items), "to": to_list, "via": "smtp"}
    return {"sent": False,
            "reason": "brevo failed: %s | gmail failed: %s" % (brevo_err, smtp_err),
            "brevo_error": brevo_err, "gmail_error": smtp_err,
            "key_len": len(BREVO_KEY), "key_head": BREVO_KEY[:8]}


HTML = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Car Tracker</title>
<style>
:root{--bg:#0f172a;--card:#1e293b;--line:#334155;--txt:#e2e8f0;--mut:#94a3b8;--acc:#38bdf8;
--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444}
*{box-sizing:border-box}
body{margin:0;font-family:"Segoe UI",Tahoma,Arial,sans-serif;background:var(--bg);color:var(--txt)}
header{background:var(--card);padding:14px 18px;display:flex;align-items:center;gap:12px;
flex-wrap:wrap;border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5}
h1{font-size:19px;margin:0;flex:1}
button{cursor:pointer;border:none;border-radius:8px;padding:9px 14px;font-size:14px;
font-family:inherit;background:var(--line);color:var(--txt)}
button.primary{background:var(--acc);color:#06283d;font-weight:700}
button.danger{background:#7f1d1d;color:#fecaca}
.wrap{padding:16px;max-width:1400px;margin:0 auto}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:16px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.stat b{display:block;font-size:26px;margin-bottom:2px}
.stat.click{cursor:pointer;transition:.15s}
.stat.click:hover{border-color:var(--acc);transform:translateY(-2px)}
.stat.sel{border-color:var(--acc);background:#20344a}
.stat small{display:block;margin-top:6px;font-size:12px;color:var(--bad)}
.banner{background:var(--card);border:1px solid var(--acc);border-radius:10px;
padding:9px 13px;margin-bottom:12px;display:none;align-items:center;gap:10px;font-size:13.5px}
.banner.on{display:flex}
.sechead{font-size:13px;color:var(--mut);margin:0 0 8px}

.stat span{color:var(--mut);font-size:13px}
.tools{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}
input,select{background:var(--card);border:1px solid var(--line);color:var(--txt);
border-radius:8px;padding:9px 11px;font-size:14px;font-family:inherit}
#q{flex:1;min-width:180px}
table{width:100%;border-collapse:collapse;background:var(--card);border-radius:10px;overflow:hidden}
th,td{padding:9px 10px;text-align:start;font-size:13.5px;border-bottom:1px solid var(--line);
white-space:nowrap}
th{background:#172033;color:var(--mut);font-weight:600;cursor:pointer;user-select:none}
tr:hover td{background:#243044}
.tbl{overflow-x:auto}
.pill{display:inline-block;padding:3px 8px;border-radius:6px;font-size:12.5px;font-weight:600}
.g{background:rgba(34,197,94,.15);color:var(--ok)}
.y{background:rgba(245,158,11,.15);color:var(--warn)}
.r{background:rgba(239,68,68,.15);color:var(--bad)}
.n{background:#334155;color:var(--mut)}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.65);display:none;
align-items:flex-start;justify-content:center;padding:24px;overflow:auto;z-index:20}
.modal.on{display:flex}
.box{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px;
width:100%;max-width:560px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:14px 0}
.fld label{display:block;font-size:12.5px;color:var(--mut);margin-bottom:5px}
.fld input{width:100%}
table.mini{width:100%;border-collapse:collapse;margin-bottom:14px;background:#172033;border-radius:8px;overflow:hidden}
table.mini th,table.mini td{padding:6px 8px;font-size:12.5px;border-bottom:1px solid var(--line);text-align:start}
table.mini th{color:var(--mut);font-weight:600}
.thumbs{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}
.thumb{position:relative;width:86px;height:86px;border-radius:8px;overflow:hidden;
border:1px solid var(--line);background:#0b1220}
.thumb img{width:100%;height:100%;object-fit:cover;cursor:pointer;display:block}
.thumb button{position:absolute;top:2px;inset-inline-end:2px;padding:1px 6px;font-size:11px;
background:rgba(127,29,29,.9);color:#fecaca;border-radius:5px;line-height:1.5}
.lightbox{position:fixed;inset:0;background:rgba(0,0,0,.9);display:none;align-items:center;
justify-content:center;z-index:40;padding:20px}
.lightbox.on{display:flex}
.lightbox img{max-width:100%;max-height:100%;object-fit:contain;border-radius:8px}
.row-actions{display:flex;gap:6px}
.row-actions button{padding:5px 10px;font-size:12.5px}
@media(max-width:600px){.grid{grid-template-columns:1fr}h1{font-size:16px}}
</style>
</head>
<body>
<header>
  <h1 id="ttl"></h1>
  <span id="carBtns" style="display:contents">
    <button onclick="openForm()" class="primary" id="bAdd"></button>
    <button onclick="openWallet()" id="bWallet"></button>
    <button onclick="printAll()" id="bPrint"></button>
    <button onclick="testMail()" id="bMail"></button>
    <button onclick="ownerBtn()" id="bOwner">&#128274;</button>
  </span>
  <span id="soldBtns" style="display:none">
    <button onclick="printSold()" id="bPrintSold"></button>
    <button onclick="doLogout()" id="bLogout"></button>
  </span>
  <span id="fineBtns" style="display:none">
    <button onclick="openFine()" class="primary" id="bAddFine"></button>
    <button onclick="printFines()" id="bPrintFines"></button>
  </span>
  <span id="adminBtns" style="display:none">
    <button onclick="openUsers()" id="bUsers"></button>
    <button onclick="openLog()" id="bLog"></button>
  </span>
  <button onclick="switchView()" id="bView"></button>
  <button onclick="userBtn()" id="bUser"></button>
  <button onclick="toggleLang()" id="bLang"></button>
</header>

<div class="wrap" id="carsView">
  <p class="sechead" id="fleetTtl"></p>
  <div class="stats" id="fleet"></div>
  <p class="sechead" id="dashTtl"></p>
  <div class="stats" id="stats"></div>
  <div class="banner" id="pbanner" style="border-color:var(--ok)">
    <span id="pbannerTxt"></span>
  </div>
  <div class="banner" id="banner">
    <span id="bannerTxt"></span>
    <button onclick="clearFocus()" id="bClear"></button>
  </div>
  <div class="tools">
    <input id="q" oninput="render()">
    <select id="filt" onchange="render()"></select>
    <select id="own" onchange="render()"></select>
  </div>
  <div class="tbl"><table><thead><tr id="head"></tr></thead><tbody id="body"></tbody></table></div>
</div>

<div class="wrap" id="finesView" style="display:none">
  <p class="sechead" id="finesTtl"></p>
  <div class="stats" id="fstats"></div>
  <div class="tools">
    <input id="fq" oninput="renderFines()">
    <select id="fdrv" onchange="renderFines()"></select>
    <select id="fyr" onchange="renderFines()"></select>
  </div>
  <div class="tbl"><table><thead><tr id="fhead"></tr></thead><tbody id="fbody"></tbody></table></div>
</div>

<div class="wrap" id="soldView" style="display:none">
  <p class="sechead" id="soldTtl"></p>
  <div class="stats" id="sstats"></div>
  <div class="tools">
    <input id="sq" oninput="renderSold()" style="flex:1;min-width:180px">
    <select id="syr" onchange="renderSold()"></select>
  </div>
  <div class="tbl"><table><thead><tr id="shead"></tr></thead><tbody id="sbody"></tbody></table></div>
</div>

<div class="modal" id="omodal" style="z-index:30">
  <div class="box" style="max-width:380px">
    <h2 id="oTitle" style="margin:0 0 12px;font-size:18px"></h2>
    <div class="fld"><label id="oLbl"></label>
      <input id="oPw" type="password" autocomplete="current-password" style="width:100%"></div>
    <p id="oMsg" style="color:var(--bad);font-size:13px;min-height:18px;margin:8px 0"></p>
    <div style="display:flex;gap:8px;justify-content:flex-end">
      <button onclick="closeLogin()" id="oCancel"></button>
      <button onclick="doLogin()" class="primary" id="oLogin"></button>
    </div>
  </div>
</div>

<div class="modal" id="umodal" style="z-index:30">
  <div class="box" style="max-width:380px">
    <h2 id="uTitle" style="margin:0 0 6px;font-size:18px"></h2>
    <p id="uHint" class="sechead"></p>
    <div class="fld"><label id="uNameLbl" for="uName"></label>
      <input id="uName" type="text" autocomplete="username"></div>
    <div class="fld" style="margin-top:10px"><label id="uPwLbl" for="uPw"></label>
      <input id="uPw" type="password" autocomplete="current-password"></div>
    <p id="uMsg" style="color:var(--bad);font-size:13px;min-height:18px;margin:8px 0"></p>
    <div style="display:flex;gap:8px;justify-content:flex-end">
      <button onclick="closeUser(false)" id="uCancel"></button>
      <button onclick="doUserLogin()" class="primary" id="uLogin"></button>
    </div>
  </div>
</div>

<div class="modal" id="amodal">
  <div class="box" style="max-width:480px">
    <h2 id="aTitle" style="margin:0 0 12px;font-size:18px"></h2>
    <div class="grid">
      <div class="fld"><label id="aNameLbl" for="aName"></label><input id="aName" type="text" autocomplete="off"></div>
      <div class="fld"><label id="aPwLbl" for="aPw"></label><input id="aPw" type="password" autocomplete="new-password"></div>
    </div>
    <button onclick="addUser()" class="primary" id="aAdd" style="margin-bottom:14px"></button>
    <div id="aList"></div>
    <div style="display:flex;justify-content:flex-end;margin-top:12px">
      <button onclick="amodal.classList.remove('on')" id="aClose"></button>
    </div>
  </div>
</div>

<div class="modal" id="hmodal">
  <div class="box" style="max-width:820px">
    <h2 id="hTitle" style="margin:0 0 12px;font-size:18px"></h2>
    <div class="tools"><input id="hq" oninput="drawLog()" style="flex:1;min-width:160px">
      <select id="hwho" onchange="drawLog()"></select></div>
    <div class="tbl" id="hList"></div>
    <div style="display:flex;justify-content:flex-end;margin-top:12px">
      <button onclick="hmodal.classList.remove('on')" id="hClose"></button>
    </div>
  </div>
</div>

<div class="modal" id="smodal">
  <div class="box" style="max-width:460px">
    <h2 id="sTitle" style="margin:0;font-size:18px"></h2>
    <p id="sCar" style="color:var(--mut);font-size:13.5px;margin:6px 0 0"></p>
    <div class="grid" id="sGrid"></div>
    <div style="display:flex;gap:8px;justify-content:flex-end">
      <button onclick="closeSale()" id="sCancel"></button>
      <button onclick="saveSale()" class="primary" id="sSave"></button>
    </div>
  </div>
</div>

<div class="lightbox" id="lbox" onclick="closeBox()"><img id="lboxImg" alt=""></div>

<div class="modal" id="fmodal">
  <div class="box" style="max-width:520px">
    <h2 id="fTitle2" style="margin:0;font-size:18px"></h2>
    <div class="grid" id="fGrid"></div>
    <div style="display:flex;gap:8px;justify-content:flex-end">
      <button onclick="closeFine()" id="fCancel"></button>
      <button onclick="saveFine()" class="primary" id="fSave"></button>
    </div>
  </div>
</div>

<div class="modal" id="wmodal">
  <div class="box" style="max-width:460px">
    <h2 id="wTitle" style="margin:0 0 12px;font-size:18px"></h2>
    <div style="display:flex;gap:8px;margin-bottom:14px">
      <input id="wInput" style="flex:1">
      <button onclick="addPlate()" class="primary" id="wAdd"></button>
    </div>
    <div id="wList"></div>
    <div style="display:flex;justify-content:flex-end;margin-top:12px">
      <button onclick="closeWallet()" id="wClose"></button>
    </div>
  </div>
</div>

<div class="modal" id="rmodal">
  <div class="box" style="max-width:460px">
    <h2 id="rTitle" style="margin:0;font-size:18px"></h2>
    <p id="rCar" style="color:var(--mut);font-size:13.5px;margin:6px 0 0"></p>
    <div class="grid" id="rGrid"></div>
    <div style="display:flex;gap:8px;justify-content:flex-end">
      <button onclick="closeRen()" id="rCancel"></button>
      <button onclick="saveRen()" class="primary" id="rSave"></button>
    </div>
  </div>
</div>

<div class="modal" id="modal">
  <div class="box">
    <h2 id="fTitle" style="margin:0;font-size:18px"></h2>
    <div class="grid" id="formGrid"></div>
    <div id="renBox"></div>
    <div style="display:flex;gap:8px;justify-content:flex-end">
      <button onclick="closeForm()" id="bCancel"></button>
      <button onclick="save()" class="primary" id="bSave"></button>
    </div>
  </div>
</div>

<script>
const T = {
 ar:{dir:"rtl",userLogin:"دخول المستخدم",userHint:"سجّل دخولك عشان ينحفظ اسمك مع أي تغيير",
   userName:"اسم المستخدم",userPw:"كلمة المرور",wrongUser:"الاسم أو كلمة المرور غير صحيحة",
   confirmOut:"تسجيل خروج؟",editTtl:"كلمة مرور التعديل",noOwnerPw:"أضف OWNER_PASSWORD في إعدادات Render أولاً",
   lastCol:"آخر تغيير",history:"السجل",by:"بواسطة",when:"الوقت",what:"العملية",item:"العنصر",
   details:"التفاصيل",ownerName:"المالك",noHist:"لا يوجد تغييرات مسجلة",activity:"سجل التغييرات",
   allUsers:"كل المستخدمين",histSearch:"بحث في السجل...",users:"المستخدمين",addUser:"إضافة مستخدم",
   noUsers:"لا يوجد مستخدمين، أضف أول مستخدم",newPw:"تغيير كلمة المرور",askPw:"كلمة المرور الجديدة للمستخدم",
   disable:"إيقاف",enable:"تفعيل",disabled:"موقوف",dupUser:"اسم المستخدم موجود مسبقاً",
   badUser:"اكتب اسم المستخدم (بدون @ في أوله)",shortPw:"كلمة المرور لازم تكون 6 خانات على الأقل",
   act:{car_add:"إضافة سيارة",car_edit:"تعديل سيارة",car_delete:"حذف سيارة",
     renew_add:"تسجيل تجديد",renew_delete:"حذف تجديد",fine_add:"إضافة مخالفة",
     fine_edit:"تعديل مخالفة",fine_delete:"حذف مخالفة",photo_add:"إضافة صورة",photo_delete:"حذف صورة",
     plate_add:"إضافة لوحة",plate_delete:"حذف لوحة",sale_add:"بيع سيارة",sale_edit:"تعديل بيع",
     sale_restore:"إلغاء بيع",user_add:"إضافة مستخدم",user_password:"تغيير كلمة مرور",
     user_on:"تفعيل مستخدم",user_off:"إيقاف مستخدم"},
   title:"نظام متابعة السيارات",add:"+ إضافة سيارة",lang:"English",
   search:"بحث بالنوع أو اللوحة أو الرقم التسلسلي...",
   all:"كل السيارات",exp:"منتهية",soon:"تنتهي خلال 30 يوم",soon60:"تنتهي خلال 60 يوم",
   stored:"السيارات المخزنة",allOwners:"كل الملاك",
   dTitle:"ينتهي خلال 30 يوم",fleetTtl:"ملخص الأسطول",
   allCars:"إجمالي السيارات",activeCars:"السيارات النشطة",
   storedCars:"السيارات المخزنة",ownerCount:"عدد الملاك",insurance:"التأمين",inspection:"الفحص الدوري",
   registration:"الاستمارة",carUnit:"سيارة",overdue:"منتهية",clear:"إلغاء التحديد",
   showing:"يعرض:",allGood:"لا يوجد شيء ينتهي قريباً ✅",
   photos:"الصور",addPhoto:"إضافة صور",noPhotos:"لا توجد صور",
   photoHint:"تُضغط الصور تلقائياً قبل الحفظ",uploading:"جاري الرفع...",
   confirmPhoto:"حذف هذه الصورة؟",photoBig:"الصورة كبيرة جداً",
   photoBad:"الملف ليس صورة",viewPhotos:"عرض الصور",savingFirst:"يتم حفظ المخالفة أولاً...",
   fines:"المخالفات",backCars:"السيارات",finesTtl:"سجل المخالفات المرورية",
   addFine:"+ إضافة مخالفة",newFine:"مخالفة جديدة",editFine:"تعديل المخالفة",
   fDate:"تاريخ المخالفة",fCar:"السيارة",fPlate:"اللوحة",fNo:"رقم المخالفة",
   fDriver:"السائق",fAmount:"المبلغ (ريال)",pickCar:"— اختر من السيارات —",
   manual:"— إدخال يدوي —",fSearch:"بحث برقم المخالفة أو السائق أو اللوحة...",
   allDrivers:"كل السائقين",allYears:"كل السنوات",
   fCount:"عدد المخالفات",fTotal:"إجمالي المبالغ",fYear:"مخالفات هذه السنة",
   fYearAmt:"مبالغ هذه السنة",fDrivers:"عدد السائقين",
   noFines:"لا توجد مخالفات مسجلة",confirmFine:"حذف هذه المخالفة؟",
   repFines:"تقرير المخالفات المرورية",printFines:"طباعة المخالفات",
   topDriver:"الأكثر مخالفات",byDriver:"حسب السائق",byCar:"حسب السيارة",
   wallet:"محفظة اللوحات",walletTtl:"محفظة اللوحات الرقمية",
   addPlate:"إضافة لوحة",platePH:"اكتب رقم اللوحة",
   noPlates:"لا توجد لوحات مسجلة",dupPlate:"هذه اللوحة مسجلة مسبقاً",
   plateOnCar:"هذه اللوحة مركّبة على سيارة",
   found:"هذه اللوحة في محفظة اللوحات الرقمية — غير مركّبة على سيارة",
   confirmPlate:"حذف هذه اللوحة من المحفظة؟",close:"إغلاق",
   renew:"تسجيل تجديد",renewTtl:"تسجيل عملية تجديد",docKind:"نوع الوثيقة",
   doneDate:"تاريخ التجديد",newExp:"تاريخ الانتهاء الجديد",expiry:"تاريخ الانتهاء",amount:"المبلغ (ريال)",
   note:"ملاحظة",log:"سجل التجديدات",noLog:"لا يوجد تجديدات مسجلة",
   totalSpent:"إجمالي المصروف",sar:"ريال",print1:"طباعة",printAll:"طباعة التقرير",
   repTtl:"تقرير السيارات",repCar:"تقرير سيارة",repDate:"تاريخ التقرير",
   repCount:"عدد السيارات",carInfo:"بيانات السيارة",docs:"الوثائق",
   grand:"إجمالي مصاريف التجديد",delRen:"حذف",confirmRen:"حذف هذه العملية؟",
   mail:"إرسال تجريبي",mailOk:n=>"تم إرسال الإيميل ("+n+" وثيقة)",
   mailNo:"لا يوجد شيء يستدعي التنبيه حالياً",
   mailCfg:"الإيميل غير مُعد في Render",mailErr:"فشل الإرسال: ",
   total:"السيارات النشطة",expired:"وثائق منتهية",due:"تنتهي خلال 30 يوم",valid:"سليمة",
   cols:{make:"النوع",model:"الموديل",year:"سنة الصنع",plate:"اللوحة",color:"اللون",
     serial:"الرقم التسلسلي",insurance_expiry:"انتهاء التأمين",
     inspection_expiry:"انتهاء الفحص",reg_expiry:"انتهاء الاستمارة",
     owner:"المالك",status:"الحالة",actions:"إجراءات"},
   active:"نشطة",storedOne:"مخزنة",storedNote:"مخزنة",
   edit:"تعديل",del:"حذف",save:"حفظ",cancel:"إلغاء",
   newCar:"سيارة جديدة",editCar:"تعديل بيانات السيارة",
   confirm:"هل تريد حذف هذه السيارة؟",none:"غير مسجل",
   d:n=>"متبقي "+n+" يوم",od:n=>"منتهي منذ "+n+" يوم",today:"ينتهي اليوم",empty:"لا توجد نتائج",
   sold:"السيارات المباعة",ownerLogin:"دخول المالك",ownerPw:"كلمة مرور المالك",login:"دخول",
   logout:"خروج من المباعة",wrongPw:"كلمة المرور غير صحيحة",locked:"محاولات كثيرة، حاول بعد 5 دقائق",
   notCfg:"قسم السيارات المباعة غير مُفعّل — أضف OWNER_PASSWORD في إعدادات Render",
   sell:"بيع",sellTtl:"تسجيل بيع السيارة",editSale:"تعديل بيانات البيع",saleDate:"تاريخ البيع",
   salePrice:"سعر البيع (ريال)",buyer:"المشتري",soldCount:"عدد السيارات المباعة",
   soldTotal:"إجمالي مبالغ البيع",soldYear:"مبيعات هذه السنة",noSold:"لا توجد سيارات مباعة",
   restore:"إرجاع للنشطة",confirmRestore:"إرجاع هذه السيارة إلى السيارات النشطة؟ سيتم حذف بيانات البيع.",
   printSold:"طباعة المبيعات",repSold:"تقرير السيارات المباعة",needSale:"أدخل تاريخ البيع وسعر البيع",
   soldSearch:"بحث بالنوع أو اللوحة أو المشتري...",sellHint:"بعد البيع تختفي السيارة من السيارات النشطة وتظهر فقط في السيارات المباعة.",
   saveFail:"تعذّر الحفظ، حاول مرة أخرى"},
 en:{dir:"ltr",userLogin:"User login",userHint:"Log in so your name is saved with every change",
   userName:"User name",userPw:"Password",wrongUser:"Wrong name or password",
   confirmOut:"Log out?",editTtl:"Edit password",noOwnerPw:"Add OWNER_PASSWORD in Render settings first",
   lastCol:"Last change",history:"History",by:"By",when:"Time",what:"Action",item:"Item",
   details:"Details",ownerName:"Owner",noHist:"No changes recorded",activity:"Activity log",
   allUsers:"All users",histSearch:"Search the log...",users:"Users",addUser:"Add user",
   noUsers:"No users yet, add the first one",newPw:"Change password",askPw:"New password for",
   disable:"Disable",enable:"Enable",disabled:"Disabled",dupUser:"This user name already exists",
   badUser:"Enter a user name (not starting with @)",shortPw:"Password must be at least 6 characters",
   act:{car_add:"Car added",car_edit:"Car edited",car_delete:"Car deleted",
     renew_add:"Renewal logged",renew_delete:"Renewal deleted",fine_add:"Fine added",
     fine_edit:"Fine edited",fine_delete:"Fine deleted",photo_add:"Photo added",photo_delete:"Photo deleted",
     plate_add:"Plate added",plate_delete:"Plate deleted",sale_add:"Car sold",sale_edit:"Sale edited",
     sale_restore:"Sale undone",user_add:"User added",user_password:"Password changed",
     user_on:"User enabled",user_off:"User disabled"},
   title:"Car Tracker",add:"+ Add Car",lang:"عربي",
   search:"Search by make, plate or serial...",
   all:"All cars",exp:"Expired",soon:"Expiring in 30 days",soon60:"Expiring in 60 days",
   stored:"Stored cars",allOwners:"All owners",
   dTitle:"Expiring in 30 days",fleetTtl:"Fleet summary",
   allCars:"Total cars",activeCars:"Active cars",
   storedCars:"Stored cars",ownerCount:"Owners",insurance:"Insurance",inspection:"Inspection",
   registration:"Registration",carUnit:"cars",overdue:"expired",clear:"Clear",
   showing:"Showing:",allGood:"Nothing expiring soon ✅",
   photos:"Photos",addPhoto:"Add photos",noPhotos:"No photos",
   photoHint:"Photos are compressed automatically before saving",uploading:"Uploading...",
   confirmPhoto:"Delete this photo?",photoBig:"Image too large",
   photoBad:"Not an image file",viewPhotos:"View photos",savingFirst:"Saving the fine first...",
   fines:"Fines",backCars:"Cars",finesTtl:"Traffic fines history",
   addFine:"+ Add fine",newFine:"New fine",editFine:"Edit fine",
   fDate:"Fine date",fCar:"Car",fPlate:"Plate",fNo:"Violation no.",
   fDriver:"Driver",fAmount:"Amount (SAR)",pickCar:"— pick from cars —",
   manual:"— manual entry —",fSearch:"Search by violation no., driver or plate...",
   allDrivers:"All drivers",allYears:"All years",
   fCount:"Fines",fTotal:"Total amount",fYear:"Fines this year",
   fYearAmt:"Amount this year",fDrivers:"Drivers",
   noFines:"No fines recorded",confirmFine:"Delete this fine?",
   repFines:"Traffic fines report",printFines:"Print fines",
   topDriver:"Most fines",byDriver:"By driver",byCar:"By car",
   wallet:"Plate wallet",walletTtl:"Digital plate wallet",
   addPlate:"Add plate",platePH:"Enter plate number",
   noPlates:"No plates saved",dupPlate:"This plate is already saved",
   plateOnCar:"This plate is already on a car",
   found:"This plate is in the digital plate wallet — not on any car",
   confirmPlate:"Remove this plate from the wallet?",close:"Close",
   renew:"Log renewal",renewTtl:"Log a renewal",docKind:"Document",
   doneDate:"Renewal date",newExp:"New expiry date",expiry:"Expiry date",amount:"Amount (SAR)",
   note:"Note",log:"Renewal history",noLog:"No renewals logged",
   totalSpent:"Total spent",sar:"SAR",print1:"Print",printAll:"Print report",
   repTtl:"Fleet report",repCar:"Car report",repDate:"Report date",
   repCount:"Cars",carInfo:"Car details",docs:"Documents",
   grand:"Total renewal cost",delRen:"Delete",confirmRen:"Delete this entry?",
   mail:"Send test email",mailOk:n=>"Email sent ("+n+" documents)",
   mailNo:"Nothing to report right now",
   mailCfg:"Email not configured in Render",mailErr:"Send failed: ",
   total:"Active cars",expired:"Expired docs",due:"Due in 30 days",valid:"All valid",
   cols:{make:"Make",model:"Model",year:"Year",plate:"Plate",color:"Color",
     serial:"Serial No.",insurance_expiry:"Insurance",
     inspection_expiry:"Inspection",reg_expiry:"Registration",
     owner:"Owner",status:"Status",actions:"Actions"},
   active:"Active",storedOne:"Stored",storedNote:"Stored",
   edit:"Edit",del:"Delete",save:"Save",cancel:"Cancel",
   newCar:"New car",editCar:"Edit car",
   confirm:"Delete this car?",none:"Not set",
   d:n=>n+" days left",od:n=>n+" days overdue",today:"Expires today",empty:"No results",
   sold:"Sold cars",ownerLogin:"Owner login",ownerPw:"Owner password",login:"Log in",
   logout:"Leave sold cars",wrongPw:"Wrong password",locked:"Too many attempts, try again in 5 minutes",
   notCfg:"Sold cars is not enabled — add OWNER_PASSWORD in Render settings",
   sell:"Sell",sellTtl:"Record car sale",editSale:"Edit sale",saleDate:"Sale date",
   salePrice:"Sale price (SAR)",buyer:"Buyer",soldCount:"Cars sold",
   soldTotal:"Total sales",soldYear:"Sales this year",noSold:"No sold cars",
   restore:"Back to active",confirmRestore:"Move this car back to active cars? The sale details will be removed.",
   printSold:"Print sales",repSold:"Sold cars report",needSale:"Enter the sale date and sale price",
   soldSearch:"Search by make, plate or buyer...",sellHint:"After the sale the car disappears from active cars and only shows under sold cars.",
   saveFail:"Could not save, please try again"}
};
const F=["make","model","plate","year","color","serial","insurance_expiry","inspection_expiry","reg_expiry","owner"];
const FORMF=F.concat(["status"]);
const DATES=["insurance_expiry","inspection_expiry","reg_expiry"];
let lang=localStorage.getItem("lang")||"ar", data=[], editing=null, sortBy=null, sortDir=1;
let focusDoc=null, renFor=null, lastRows=[], plates=[];
let isOwner=false, ownerCfg=true, me="";
let view="cars", fineList=[], editingFine=null, lastFines=[];
const FCOLS=["date","car","plate","violation_no","driver","amount"];
const FLBL={date:"fDate",car:"fCar",plate:"fPlate",violation_no:"fNo",
            driver:"fDriver",amount:"fAmount"};
const DOCLBL={insurance_expiry:"insurance",inspection_expiry:"inspection",reg_expiry:"registration"};
const t=()=>T[lang];

function days(s){if(!s)return null;const a=new Date(s+"T00:00:00"),b=new Date();
 b.setHours(0,0,0,0);return Math.round((a-b)/864e5);}
function cell(s){const n=days(s);
 if(n===null)return '<span class="pill n">'+t().none+'</span>';
 const c=n<0?"r":n<=30?"y":"g";
 const lab=n<0?t().od(-n):n===0?t().today:t().d(n);
 return '<span class="pill '+c+'">'+s+'<br>'+lab+'</span>';}
function worst(c){let m=null;for(const f of DATES){const n=days(c[f]);
 if(n!==null&&(m===null||n<m))m=n;}return m;}

function toggleLang(){lang=lang==="ar"?"en":"ar";localStorage.setItem("lang",lang);paint();}

function paint(){
 document.documentElement.lang=lang;document.documentElement.dir=t().dir;
 ttl.textContent=t().title;bAdd.textContent=t().add;bLang.textContent=t().lang;
 bSave.textContent=t().save;bCancel.textContent=t().cancel;
 dashTtl.textContent=t().dTitle;fleetTtl.textContent=t().fleetTtl;
 bClear.textContent=t().clear;
 bMail.textContent=t().mail;bPrint.textContent=t().printAll;
 bWallet.textContent=t().wallet;
 bAddFine.textContent=t().addFine;bPrintFines.textContent=t().printFines;
 finesTtl.textContent=t().finesTtl;fSave.textContent=t().save;
 fCancel.textContent=t().cancel;fq.placeholder=t().fSearch;
 bView.textContent=view==="cars"?t().fines:t().backCars;
 ttl.textContent=view==="cars"?t().title:view==="fines"?t().finesTtl:t().sold;
 bOwner.textContent=isOwner?"🔓 "+t().sold:"🔒";bOwner.title=t().sold;
 bUser.textContent="👤 "+(me||t().userLogin);
 adminBtns.style.display=isOwner?"contents":"none";
 bUsers.textContent=t().users;bLog.textContent=t().activity;
 bPrintSold.textContent=t().printSold;bLogout.textContent=t().logout;
 soldTtl.textContent=t().sold;sq.placeholder=t().soldSearch;
 shead.innerHTML=SCOLS.map(f=>'<th>'+t().cols[f]+'</th>').join('')+'<th>'+t().saleDate+'</th><th>'+
   t().salePrice+'</th><th>'+t().buyer+'</th><th>'+t().note+'</th><th>'+t().cols.actions+'</th>';
 fhead.innerHTML=FCOLS.map(f=>'<th onclick="fsort(\''+f+'\')">'+t()[FLBL[f]]+
   '</th>').join('')+'<th>'+t().photos+'</th>'+(seesBy()?'<th>'+t().lastCol+'</th>':'')+'<th>'+t().cols.actions+'</th>';
 q.placeholder=t().search;
 const fv=filt.value||'all';
 filt.innerHTML=['all','exp','soon','soon60','stored'].map(k=>
   '<option value="'+k+'">'+t()[k]+'</option>').join('');
 filt.value=fv;
 owners();
 head.innerHTML=F.map(f=>'<th onclick="sort(\''+f+'\')">'+t().cols[f]+'</th>').join('')
   +(seesBy()?'<th>'+t().lastCol+'</th>':'')+'<th>'+t().cols.actions+'</th>';
 render();renderFines();renderSold();
}

function setView(v){
 view=v;
 carsView.style.display=v==="cars"?"":"none";
 finesView.style.display=v==="fines"?"":"none";
 soldView.style.display=v==="sold"?"":"none";
 carBtns.style.display=v==="cars"?"contents":"none";
 fineBtns.style.display=v==="fines"?"contents":"none";
 soldBtns.style.display=v==="sold"?"contents":"none";
 bView.textContent=v==="cars"?t().fines:t().backCars;
 ttl.textContent=v==="cars"?t().title:v==="fines"?t().finesTtl:t().sold;
 if(v==="fines")renderFines();
 if(v==="sold")loadSold().then(renderSold);
}
function switchView(){setView(view==="cars"?"fines":"cars");}

function setFocus(f){focusDoc=(focusDoc===f?null:f);render();}
function clearFocus(){focusDoc=null;render();}

function owners(){
 const ov=own.value||"";
 const list=[...new Set(data.map(c=>c.owner).filter(Boolean))].sort((a,b)=>a.localeCompare(b,"ar"));
 own.innerHTML='<option value="">'+t().allOwners+'</option>'+
   list.map(o=>'<option value="'+o+'">'+o+'</option>').join('');
 own.value=list.includes(ov)?ov:"";
}

function render(){
 const term=q.value.trim().toLowerCase(), mode=filt.value, ow=own.value;
 let rows=data.filter(c=>{
   if(term&&!F.map(f=>c[f]).join(" ").toLowerCase().includes(term))return false;
   if(ow&&c.owner!==ow)return false;
   const isStored=c.status==="stored";
   if(mode==="stored")return isStored;
   if(isStored)return false;
   if(focusDoc){const n=days(c[focusDoc]);return n!==null&&n<=30;}
   const w=worst(c);
   if(mode==="exp")return w!==null&&w<0;
   if(mode==="soon")return w!==null&&w>=0&&w<=30;
   if(mode==="soon60")return w!==null&&w>=0&&w<=60;
   return true;});
 if(sortBy)rows.sort((a,b)=>String(a[sortBy]).localeCompare(String(b[sortBy]),"ar",{numeric:true})*sortDir);
 else if(focusDoc)rows.sort((a,b)=>{const x=days(a[focusDoc]),y=days(b[focusDoc]);
   return (x===null?9e9:x)-(y===null?9e9:y);});
 else rows.sort((a,b)=>{const x=worst(a),y=worst(b);
   return (x===null?9e9:x)-(y===null?9e9:y);});

 const scope=ow?data.filter(c=>c.owner===ow):data;
 const act=scope.filter(c=>c.status!=="stored");
 const sto=scope.length-act.length;
 const nOwners=new Set(data.map(c=>c.owner).filter(Boolean)).size;
 fleet.innerHTML=[[t().allCars,scope.length,"var(--acc)"],
   [t().activeCars,act.length,"var(--ok)"],
   [t().storedCars,sto,"var(--mut)"],
   [t().ownerCount,nOwners,"var(--acc)"]]
   .map(x=>'<div class="stat"><b style="color:'+x[2]+'">'+x[1]+
   '</b><span>'+x[0]+'</span></div>').join('');

 stats.innerHTML=DATES.map(f=>{
   let soon=0,od=0;
   act.forEach(c=>{const n=days(c[f]);if(n===null)return;
     if(n<0)od++;else if(n<=30)soon++;});
   const col=soon>0?"var(--warn)":"var(--ok)";
   return '<div class="stat click'+(focusDoc===f?' sel':'')+'" onclick="setFocus(\''+f+'\')">'+
     '<b style="color:'+col+'">'+soon+'</b><span>'+t()[DOCLBL[f]]+'</span>'+
     (od?'<small>'+od+' '+t().overdue+'</small>':'')+'</div>';}).join('')+
   '<div class="stat"><b style="color:var(--acc)">'+act.length+'</b><span>'+t().total+'</span></div>';

 if(focusDoc){banner.classList.add("on");
   bannerTxt.textContent=t().showing+" "+t()[DOCLBL[focusDoc]];}
 else banner.classList.remove("on");

 const tq=norm(term);
 const hit=tq?plates.filter(p=>norm(p.plate).includes(tq)):[];
 if(hit.length){pbanner.classList.add("on");
   pbannerTxt.textContent=hit.map(p=>p.plate).join("، ")+" — "+t().found;}
 else pbanner.classList.remove("on");

 lastRows=rows;
 body.innerHTML=rows.length?rows.map(c=>'<tr>'+F.map(f=>
   '<td>'+(DATES.includes(f)?cell(c[f]):(c[f]||"—"))+
   (f==="make"&&c.status==="stored"?' <span class="pill n">'+t().storedNote+'</span>':'')+
   '</td>').join('')+lastCell(c)+
   '<td><div class="row-actions">'+
   (seesBy()?'<button onclick="openHist(\''+c.id+'\')">'+t().history+'</button>':'')+
   '<button onclick="openRen(\''+c.id+'\')">'+t().renew+'</button>'+
   (isOwner?'<button onclick="openSale(\''+c.id+'\',false)">'+t().sell+'</button>':'')+
   '<button onclick="printCar(\''+c.id+'\')">'+t().print1+'</button>'+
   '<button onclick="openForm(\''+c.id+'\')">'+t().edit+
   '</button><button class="danger" onclick="del(\''+c.id+'\')">'+t().del+
   '</button></div></td></tr>').join(''):
   '<tr><td colspan="12" style="text-align:center;color:var(--mut);padding:26px">'+t().empty+'</td></tr>';
}
function sort(f){sortDir=sortBy===f?-sortDir:1;sortBy=f;render();}

async function openForm(id){
 if(!(await needUser())||(id&&!(await needEdit())))return;
 editing=id||null;
 const c=id?data.find(x=>x.id===id):{};
 fTitle.textContent=id?t().editCar:t().newCar;
 const st=c.status==="stored"?"stored":"active";
 formGrid.innerHTML=F.map(f=>'<div class="fld"><label>'+t().cols[f]+'</label>'+
   '<input id="i_'+f+'" type="'+(DATES.includes(f)?"date":"text")+'" value="'+(c[f]||"")+'"></div>').join('')+
   '<div class="fld"><label>'+t().cols.status+'</label><select id="i_status" style="width:100%">'+
   '<option value="active"'+(st==="active"?" selected":"")+'>'+t().active+'</option>'+
   '<option value="stored"'+(st==="stored"?" selected":"")+'>'+t().storedOne+'</option>'+
   '</select></div>';
 renBox.innerHTML=id?renTable(c):"";
 modal.classList.add("on");
}
function money(n){return (Number(n)||0).toLocaleString("en-US",{maximumFractionDigits:2});}
function num(v){const n=Number(String(v).replace(/,/g,""));return isNaN(n)?0:n;}

function renTable(c){
 const r=c.renewals||[];
 if(!r.length)return '<p class="sechead">'+t().log+'</p><p style="color:var(--mut);font-size:13px">'+t().noLog+'</p>';
 let tot=0;r.forEach(x=>tot+=Number(x.amount)||0);
 return '<p class="sechead">'+t().log+'</p><table class="mini"><tr><th>'+t().doneDate+
   '</th><th>'+t().docKind+'</th><th>'+t().newExp+'</th><th>'+t().amount+'</th><th>'+t().note+'</th><th>'+t().by+'</th><th></th></tr>'+
   r.map((x,i)=>'<tr><td>'+(x.done||"—")+'</td><td>'+t()[x.kind]+'</td><td>'+(x.new_expiry||"—")+
   '</td><td>'+money(x.amount)+'</td><td>'+(x.note||"—")+'</td><td>'+esc(who(x.by))+
   '</td><td><button class="danger" style="padding:3px 8px;font-size:12px" onclick="delRen(\''+c.id+'\','+i+')">'+
   t().delRen+'</button></td></tr>').join('')+
   '<tr><td colspan="3"><b>'+t().totalSpent+'</b></td><td colspan="4"><b>'+money(tot)+' '+t().sar+'</b></td></tr></table>';
}

async function openRen(id){
 if(!(await needUser()))return;
 renFor=id;const c=data.find(x=>x.id===id);
 rTitle.textContent=t().renewTtl;
 rCar.textContent=(c.make||"")+" "+(c.model||"")+" — "+(c.plate||"");
 const today=new Date().toISOString().slice(0,10);
 rGrid.innerHTML=
  '<div class="fld"><label>'+t().docKind+'</label><select id="r_kind" style="width:100%">'+
  ['insurance','inspection','registration'].map(k=>'<option value="'+k+'">'+t()[k]+'</option>').join('')+
  '</select></div>'+
  '<div class="fld"><label>'+t().doneDate+'</label><input id="r_done" type="date" value="'+today+'"></div>'+
  '<div class="fld"><label>'+t().newExp+'</label><input id="r_exp" type="date"></div>'+
  '<div class="fld"><label>'+t().amount+'</label><input id="r_amt" type="number" min="0" step="any"></div>'+
  '<div class="fld" style="grid-column:1/-1"><label>'+t().note+'</label><input id="r_note" type="text"></div>';
 rSave.textContent=t().save;rCancel.textContent=t().cancel;
 rmodal.classList.add("on");
}
function closeRen(){rmodal.classList.remove("on");renFor=null;}
async function saveRen(){
 const p={kind:r_kind.value,done:r_done.value,new_expiry:r_exp.value,
   amount:r_amt.value,note:r_note.value.trim()};
 if(!(await send("/api/cars/"+renFor+"/renew","POST",p)))return;
 closeRen();await load();
}
async function delRen(id,i){
 if(!confirm(t().confirmRen))return;
 if(!(await send("/api/cars/"+id+"/renew/"+i,"DELETE")))return;
 await load();
 const c=data.find(x=>x.id===id);if(c&&modal.classList.contains("on"))renBox.innerHTML=renTable(c);
}

function closeForm(){modal.classList.remove("on");}
async function save(){
 const p={};FORMF.forEach(f=>p[f]=document.getElementById("i_"+f).value.trim());
 if(!(await send("/api/cars"+(editing?"/"+editing:""),editing?"PUT":"POST",p)))return;
 closeForm();load();
}
async function del(id){if(!confirm(t().confirm))return;
 if(await send("/api/cars/"+id,"DELETE"))load();}
function norm(s){return String(s||"").replace(/\s+/g," ").trim().toLowerCase();}

async function loadPlates(){
 try{plates=await (await fetch("/api/plates")).json();}catch(e){plates=[];}
}

function openWallet(){
 wTitle.textContent=t().walletTtl;wAdd.textContent=t().addPlate;
 wClose.textContent=t().close;wInput.placeholder=t().platePH;
 wInput.value="";drawWallet();wmodal.classList.add("on");
}
function closeWallet(){wmodal.classList.remove("on");}

function drawWallet(){
 if(!plates.length){wList.innerHTML='<p style="color:var(--mut);font-size:13px">'+t().noPlates+'</p>';return;}
 wList.innerHTML='<table class="mini">'+plates.map(p=>
  '<tr><td style="font-size:14px">'+p.plate+'</td>'+
  '<td style="text-align:end"><button class="danger" style="padding:3px 9px;font-size:12px" '+
  'onclick="delPlate(\''+p.id+'\')">'+t().del+'</button></td></tr>').join('')+'</table>';
}

async function addPlate(){
 const v=wInput.value.trim();if(!v)return;
 const onCar=data.find(c=>norm(c.plate)===norm(v));
 if(onCar){alert(t().plateOnCar+": "+onCar.make+" "+onCar.model);return;}
 const r=await send("/api/plates","POST",{plate:v},[409]);
 if(!r)return;
 if(r.status===409){alert(t().dupPlate);return;}
 wInput.value="";await loadPlates();drawWallet();render();
}

async function delPlate(id){
 if(!confirm(t().confirmPlate))return;
 if(!(await send("/api/plates/"+id,"DELETE")))return;
 await loadPlates();drawWallet();render();
}

function docRow(c,f){
 const n=days(c[f]);
 const lab=n===null?t().none:n<0?t().od(-n):n===0?t().today:t().d(n);
 const col=n===null?"#777":n<0?"#c0392b":n<=30?"#b7791f":"#1e8449";
 return '<tr><td>'+t()[DOCLBL[f]]+'</td><td>'+(c[f]||"—")+
   '</td><td style="color:'+col+'"><b>'+lab+'</b></td></tr>';
}

function carBlock(c){
 const r=c.renewals||[];let tot=0;r.forEach(x=>tot+=Number(x.amount)||0);
 return '<div class="pc"><h3>'+(c.make||"")+' '+(c.model||"")+' — '+(c.plate||"")+'</h3>'+
  '<table class="p"><tr><th>'+t().cols.year+'</th><td>'+(c.year||"—")+'</td>'+
  '<th>'+t().cols.color+'</th><td>'+(c.color||"—")+'</td></tr>'+
  '<tr><th>'+t().cols.serial+'</th><td>'+(c.serial||"—")+'</td>'+
  '<th>'+t().cols.owner+'</th><td>'+(c.owner||"—")+'</td></tr>'+
  '<tr><th>'+t().cols.status+'</th><td colspan="3">'+
  (c.status==="stored"?t().storedOne:t().active)+'</td></tr></table>'+
  '<table class="p"><tr><th>'+t().docs+'</th><th>'+t().expiry+'</th><th></th></tr>'+
  DATES.map(f=>docRow(c,f)).join('')+'</table>'+
  (r.length?'<table class="p"><tr><th>'+t().doneDate+'</th><th>'+t().docKind+
   '</th><th>'+t().newExp+'</th><th>'+t().amount+'</th><th>'+t().note+'</th></tr>'+
   r.map(x=>'<tr><td>'+(x.done||"—")+'</td><td>'+t()[x.kind]+'</td><td>'+
   (x.new_expiry||"—")+'</td><td>'+money(x.amount)+'</td><td>'+(x.note||"—")+'</td></tr>').join('')+
   '<tr><td colspan="3"><b>'+t().totalSpent+'</b></td><td colspan="2"><b>'+
   money(tot)+' '+t().sar+'</b></td></tr></table>'
   :'<p class="mut">'+t().noLog+'</p>')+'</div>';
}

function openPrint(title,sub,bodyHtml){
 const w=window.open("","_blank");
 if(!w){alert("Popup blocked");return;}
 w.document.write('<!DOCTYPE html><html lang="'+lang+'" dir="'+t().dir+
  '"><head><meta charset="utf-8"><title>'+title+'</title><style>'+
  'body{font-family:Tahoma,Arial,sans-serif;color:#222;margin:24px}'+
  'h1{font-size:20px;margin:0 0 4px}h3{font-size:15px;margin:0 0 8px;color:#1a5276}'+
  '.sub{color:#666;font-size:13px;margin:0 0 18px}'+
  'table.p{border-collapse:collapse;width:100%;font-size:13px;margin-bottom:10px}'+
  'table.p th,table.p td{border:1px solid #ddd;padding:6px 8px;text-align:start}'+
  'table.p th{background:#f4f4f4;font-weight:600}'+
  '.pc{border:1px solid #ccc;border-radius:6px;padding:14px;margin-bottom:16px;page-break-inside:avoid}'+
  '.mut{color:#888;font-size:13px}.tot{font-size:15px;margin-top:14px}'+
  '@media print{button{display:none}}</style></head><body>'+
  '<h1>'+title+'</h1><p class="sub">'+sub+'</p>'+bodyHtml+
  '<button onclick="window.print()" style="padding:8px 16px;font-size:14px">'+
  t().print1+'</button></body></html>');
 w.document.close();
}

function printCar(id){
 const c=data.find(x=>x.id===id);if(!c)return;
 openPrint(t().repCar,t().repDate+": "+new Date().toISOString().slice(0,10),carBlock(c));
}

function printAll(){
 const rows=lastRows;
 if(!rows.length){alert(t().empty);return;}
 let tot=0;rows.forEach(c=>(c.renewals||[]).forEach(x=>tot+=Number(x.amount)||0));
 const bits=[];
 if(own.value)bits.push(t().cols.owner+": "+own.value);
 bits.push(t()[filt.value]);
 if(focusDoc)bits.push(t()[DOCLBL[focusDoc]]);
 if(q.value.trim())bits.push('"'+q.value.trim()+'"');
 const sub=t().repDate+": "+new Date().toISOString().slice(0,10)+
   " | "+t().repCount+": "+rows.length+" | "+bits.join(" · ");
 openPrint(t().repTtl,sub,rows.map(carBlock).join('')+
   '<p class="tot"><b>'+t().grand+": "+money(tot)+' '+t().sar+'</b></p>');
}


let fSortBy=null, fSortDir=1;
function fsort(f){fSortDir=fSortBy===f?-fSortDir:1;fSortBy=f;renderFines();}

function fineFilters(){
 const dv=fdrv.value||"", yv=fyr.value||"";
 const drv=[...new Set(fineList.map(x=>x.driver).filter(Boolean))]
   .sort((a,b)=>a.localeCompare(b,"ar"));
 fdrv.innerHTML='<option value="">'+t().allDrivers+'</option>'+
   drv.map(d=>'<option value="'+d+'">'+d+'</option>').join('');
 fdrv.value=drv.includes(dv)?dv:"";
 const yrs=[...new Set(fineList.map(x=>(x.date||"").slice(0,4)).filter(Boolean))]
   .sort().reverse();
 fyr.innerHTML='<option value="">'+t().allYears+'</option>'+
   yrs.map(y=>'<option value="'+y+'">'+y+'</option>').join('');
 fyr.value=yrs.includes(yv)?yv:"";
}

function renderFines(){
 fineFilters();
 const term=fq.value.trim().toLowerCase(), dv=fdrv.value, yv=fyr.value;
 let rows=fineList.filter(x=>{
   if(term&&!FCOLS.map(f=>x[f]).join(" ").toLowerCase().includes(term))return false;
   if(dv&&x.driver!==dv)return false;
   if(yv&&(x.date||"").slice(0,4)!==yv)return false;
   return true;});

 if(fSortBy)rows.sort((a,b)=>{
   const x=a[fSortBy]||"",y=b[fSortBy]||"";
   if(fSortBy==="amount")return (num(x)-num(y))*fSortDir;
   return String(x).localeCompare(String(y),"ar",{numeric:true})*fSortDir;});
 else rows.sort((a,b)=>String(b.date||"").localeCompare(String(a.date||"")));

 const scope=fineList.filter(x=>(!dv||x.driver===dv));
 const yr=String(new Date().getFullYear());
 let tot=0,ytot=0,ycnt=0;
 scope.forEach(x=>{const a=num(x.amount);tot+=a;
   if((x.date||"").slice(0,4)===yr){ytot+=a;ycnt++;}});
 const perDrv={};
 scope.forEach(x=>{if(x.driver)perDrv[x.driver]=(perDrv[x.driver]||0)+1;});
 const top=Object.entries(perDrv).sort((a,b)=>b[1]-a[1])[0];

 fstats.innerHTML=
  '<div class="stat"><b style="color:var(--acc)">'+scope.length+'</b><span>'+t().fCount+'</span></div>'+
  '<div class="stat"><b style="color:var(--bad)">'+money(tot)+'</b><span>'+t().fTotal+' ('+t().sar+')</span></div>'+
  '<div class="stat"><b style="color:var(--warn)">'+ycnt+'</b><span>'+t().fYear+'</span></div>'+
  '<div class="stat"><b style="color:var(--warn)">'+money(ytot)+'</b><span>'+t().fYearAmt+' ('+t().sar+')</span></div>'+
  '<div class="stat"><b style="color:var(--acc)">'+Object.keys(perDrv).length+'</b><span>'+t().fDrivers+'</span></div>'+
  (top?'<div class="stat"><b style="color:var(--mut)">'+top[1]+'</b><span>'+t().topDriver+': '+top[0]+'</span></div>':'');

 lastFines=rows;
 fbody.innerHTML=rows.length?rows.map(x=>'<tr>'+FCOLS.map(f=>{
   let v;
   if(f==="amount")v=x[f]?money(x[f]):"—";
   else if(f==="date")v='<span class="pill n">'+(x[f]||"—")+'</span>';
   else v=x[f]||"—";
   return '<td>'+v+'</td>';}).join('')+
   '<td>'+(Number(x.photos)?'<button onclick="viewPhotos(\''+x.id+
     '\')">📷 '+x.photos+'</button>':'<span style="color:var(--mut)">—</span>')+'</td>'+lastCell(x)+
   '<td><div class="row-actions">'+
   (seesBy()?'<button onclick="openHist(\''+x.id+'\')">'+t().history+'</button>':'')+
   '<button onclick="openFine(\''+x.id+'\')">'+t().edit+'</button>'+
   '<button class="danger" onclick="delFine(\''+x.id+'\')">'+t().del+'</button>'+
   '</div></td></tr>').join(''):
   '<tr><td colspan="9" style="text-align:center;color:var(--mut);padding:26px">'+
   t().noFines+'</td></tr>';
}

async function openFine(id){
 if(!(await needUser())||(id&&!(await needEdit())))return;
 editingFine=id||null;
 const x=id?fineList.find(y=>y.id===id):{};
 fTitle2.textContent=id?t().editFine:t().newFine;
 const today=new Date().toISOString().slice(0,10);
 const opts='<option value="">'+t().pickCar+'</option>'+
   data.map(c=>'<option value="'+c.id+'">'+(c.make||"")+' '+(c.model||"")+
   ' — '+(c.plate||"")+'</option>').join('');
 fGrid.innerHTML=
  '<div class="fld"><label>'+t().fDate+'</label><input id="n_date" type="date" value="'+
   (x.date||today)+'"></div>'+
  '<div class="fld"><label>'+t().fNo+'</label><input id="n_violation_no" type="text" value="'+
   (x.violation_no||"").replace(/"/g,"&quot;")+'"></div>'+
  '<div class="fld" style="grid-column:1/-1"><label>'+t().pickCar+
   '</label><select id="n_pick" onchange="pickCar()">'+opts+'</select></div>'+
  '<div class="fld"><label>'+t().fCar+'</label><input id="n_car" type="text" value="'+
   (x.car||"").replace(/"/g,"&quot;")+'"></div>'+
  '<div class="fld"><label>'+t().fPlate+'</label><input id="n_plate" type="text" value="'+
   (x.plate||"").replace(/"/g,"&quot;")+'"></div>'+
  '<div class="fld"><label>'+t().fDriver+'</label><input id="n_driver" type="text" value="'+
   (x.driver||"").replace(/"/g,"&quot;")+'"></div>'+
  '<div class="fld"><label>'+t().fAmount+'</label><input id="n_amount" type="number" min="0" step="any" value="'+
   (x.amount||"")+'"></div>'+
  '<div class="fld" style="grid-column:1/-1"><label>'+t().photos+
   ' <span style="color:var(--mut)">— '+t().photoHint+'</span></label>'+
   '<input id="n_files" type="file" accept="image/*" multiple onchange="addPhotos(this)">'+
   '<span id="pStatus" style="font-size:12.5px;color:var(--warn)"></span>'+
   '<div class="thumbs" id="pThumbs"></div></div>';
 pendingPhotos=[];curPhotos=[];
 fmodal.classList.add("on");
 drawThumbs();
 if(id)loadPhotos(id).then(drawThumbs);
}

function pickCar(){
 const c=data.find(y=>y.id===n_pick.value);
 if(!c)return;
 n_car.value=((c.make||"")+" "+(c.model||"")).trim();
 n_plate.value=c.plate||"";
}

function closeFine(){fmodal.classList.remove("on");editingFine=null;
 pendingPhotos=[];curPhotos=[];}

async function saveFine(){
 const p={};FCOLS.forEach(f=>{const el=document.getElementById("n_"+f);
   if(el)p[f]=String(el.value||"").trim();});
 const r=await send("/api/fines"+(editingFine?"/"+editingFine:""),editingFine?"PUT":"POST",p);
 if(!r)return;
 if(!editingFine&&pendingPhotos.length){
   let newId=null;
   try{newId=(await r.json()).id;}catch(e){}
   if(newId){
     const el=document.getElementById("pStatus");
     if(el)el.textContent=t().uploading;
     for(const ph of pendingPhotos){
       await send("/api/fines/"+newId+"/photos","POST",ph);
     }
   }
 }
 pendingPhotos=[];curPhotos=[];
 closeFine();await loadFines();renderFines();
}

async function delFine(id){
 if(!confirm(t().confirmFine))return;
 if(!(await send("/api/fines/"+id,"DELETE")))return;
 await loadFines();renderFines();
}

function printFines(){
 const rows=lastFines;
 if(!rows.length){alert(t().noFines);return;}
 let tot=0;rows.forEach(x=>tot+=num(x.amount));
 const bits=[];
 if(fdrv.value)bits.push(t().fDriver+": "+fdrv.value);
 if(fyr.value)bits.push(fyr.value);
 if(fq.value.trim())bits.push('"'+fq.value.trim()+'"');
 const sub=t().repDate+": "+new Date().toISOString().slice(0,10)+
   " | "+t().fCount+": "+rows.length+(bits.length?" | "+bits.join(" · "):"");
 const body='<table class="p"><tr>'+
   FCOLS.map(f=>'<th>'+t()[FLBL[f]]+'</th>').join('')+'</tr>'+
   rows.map(x=>'<tr>'+FCOLS.map(f=>'<td>'+
     (f==="amount"?(x[f]?money(x[f]):"—"):(x[f]||"—"))+'</td>').join('')+'</tr>').join('')+
   '<tr><td colspan="5"><b>'+t().fTotal+'</b></td><td><b>'+money(tot)+' '+t().sar+'</b></td></tr>'+
   '</table>';
 openPrint(t().repFines,sub,body);
}


// ---------- photos ----------
let pendingPhotos=[], curPhotos=[];

function shrink(file){
 return new Promise((res,rej)=>{
  if(!file.type||!file.type.startsWith("image/")){rej(t().photoBad);return;}
  const fr=new FileReader();
  fr.onerror=()=>rej(t().photoBad);
  fr.onload=()=>{
    const img=new Image();
    img.onerror=()=>rej(t().photoBad);
    img.onload=()=>{
      const MAX=1400;
      let w=img.width,h=img.height;
      if(w>MAX||h>MAX){const r=Math.min(MAX/w,MAX/h);w=Math.round(w*r);h=Math.round(h*r);}
      const cv=document.createElement("canvas");cv.width=w;cv.height=h;
      cv.getContext("2d").drawImage(img,0,0,w,h);
      let q=0.72,out=cv.toDataURL("image/jpeg",q);
      while(out.length>1800000&&q>0.35){q-=0.12;out=cv.toDataURL("image/jpeg",q);}
      if(out.length>1800000){rej(t().photoBig);return;}
      res(out);
    };
    img.src=fr.result;
  };
  fr.readAsDataURL(file);
 });
}

async function addPhotos(input){
 const files=[...(input.files||[])];
 input.value="";
 if(!files.length)return;
 pStatus.textContent=t().uploading;
 for(const f of files){
   let data;
   try{data=await shrink(f);}catch(e){alert(e);continue;}
   if(editingFine){
     await send("/api/fines/"+editingFine+"/photos","POST",{data:data,name:f.name});
   } else {
     pendingPhotos.push({data:data,name:f.name});
   }
 }
 pStatus.textContent="";
 if(editingFine)await loadPhotos(editingFine);
 drawThumbs();
}

async function loadPhotos(id){
 try{curPhotos=await (await fetch("/api/fines/"+id+"/photos")).json();}
 catch(e){curPhotos=[];}
}

function drawThumbs(){
 const saved=curPhotos.map(p=>
   '<div class="thumb"><img src="/api/photo/'+p.id+'" onclick="openBox(\'/api/photo/'+p.id+'\')">'+
   '<button onclick="delPhoto(\''+p.id+'\')">✕</button></div>');
 const pend=pendingPhotos.map((p,i)=>
   '<div class="thumb"><img src="'+p.data+'" onclick="openBox(this.src)">'+
   '<button onclick="dropPending('+i+')">✕</button></div>');
 const all=saved.concat(pend);
 pThumbs.innerHTML=all.length?all.join(''):
   '<span style="color:var(--mut);font-size:13px">'+t().noPhotos+'</span>';
}

function dropPending(i){pendingPhotos.splice(i,1);drawThumbs();}

async function delPhoto(id){
 if(!confirm(t().confirmPhoto))return;
 if(!(await send("/api/photos/"+id,"DELETE")))return;
 if(editingFine)await loadPhotos(editingFine);
 drawThumbs();await loadFines();renderFines();
}

function openBox(src){lboxImg.src=src;lbox.classList.add("on");}
function closeBox(){lbox.classList.remove("on");lboxImg.src="";}

async function viewPhotos(id){
 editingFine=null;
 const list=await (await fetch("/api/fines/"+id+"/photos")).json();
 if(!list.length){alert(t().noPhotos);return;}
 openBox("/api/photo/"+list[0].id);
}

async function testMail(){
 bMail.disabled=true;const old=bMail.textContent;bMail.textContent="...";
 try{const r=await (await fetch("/api/send-digest")).json();
   if(r.sent)alert(t().mailOk(r.count));
   else if(r.reason==="email not configured")alert(t().mailCfg);
   else if(r.reason==="nothing to report")alert(t().mailNo);
   else alert(t().mailErr+r.reason);
 }catch(e){alert(t().mailErr+e);}
 bMail.disabled=false;bMail.textContent=old;
}

async function loadFines(){
 try{fineList=await (await fetch("/api/fines")).json();}catch(e){fineList=[];}
}

async function load(){
 data=await (await fetch("/api/cars")).json();
 await loadPlates();await loadFines();owners();render();renderFines();
 if(isOwner){await loadSold();renderSold();}}

// ---------- sold cars (owner only; the server only sends them after owner login) ----------
let soldList=[], saleFor=null, saleEdit=false, lastSold=[];
const SCOLS=["make","model","year","plate","color","serial","owner"];
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
async function checkOwner(){
 try{const r=await (await fetch("/api/owner/me")).json();isOwner=!!r.owner;ownerCfg=!!r.configured;me=r.user||"";}
 catch(e){isOwner=false;me="";}
 paint();
}
function ownerBtn(){if(isOwner)setView("sold");else openLogin();}
// one password dialog: opens the owner section, or (askDone set) unlocks a single edit
let askDone=null;
function openLogin(done){
 if(!ownerCfg){alert(done?t().noOwnerPw:t().notCfg);if(done)done(false);return;}
 askDone=done||null;
 oTitle.textContent=done?t().editTtl:t().ownerLogin;oLbl.textContent=t().ownerPw;
 oLogin.textContent=t().login;oCancel.textContent=t().cancel;
 oPw.value="";oMsg.textContent="";omodal.classList.add("on");setTimeout(()=>oPw.focus(),50);
}
function closeLogin(ok){omodal.classList.remove("on");oPw.value="";
 const d=askDone;askDone=null;if(d)d(ok===true);}
async function doLogin(){
 const forEdit=!!askDone;
 const r=await post(forEdit?"/api/edit/unlock":"/api/owner/login",{password:oPw.value});
 if(r.ok){closeLogin(true);if(!forEdit){await checkOwner();await load();setView("sold");}return;}
 oMsg.textContent=r.status===429?t().locked:r.status===503?t().notCfg:t().wrongPw;
}
function needEdit(){return isOwner?Promise.resolve(true):new Promise(res=>openLogin(res));}

// ---------- users ----------
function post(url,body,method){return fetch(url,{method:method||"POST",
 headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});}
function seesBy(){return !!me||isOwner;}
function who(n){return !n?"—":n==="@owner"?t().ownerName:n;}
function when(s){if(!s)return "—";const d=new Date(s+"Z");const p=n=>String(n).padStart(2,"0");
 return d.getFullYear()+"-"+p(d.getMonth()+1)+"-"+p(d.getDate())+" "+p(d.getHours())+":"+p(d.getMinutes());}
function actName(x){return (t().act[x.action]||x.action)+(x.doc?" ("+(t()[x.doc]||x.doc)+")":"");}
function lastCell(x){
 if(!seesBy())return "";
 const l=x.last||{};
 return '<td>'+(l.by?'<b>'+esc(who(l.by))+'</b><br><span style="color:var(--mut);font-size:12px">'+
   esc(actName(l))+'<br><bdi>'+when(l.at)+'</bdi></span>':"—")+'</td>';
}
let userDone=null;
function askUser(done){
 userDone=done||null;
 uTitle.textContent=t().userLogin;uHint.textContent=t().userHint;uNameLbl.textContent=t().userName;
 uPwLbl.textContent=t().userPw;uCancel.textContent=t().cancel;uLogin.textContent=t().login;
 uPw.value="";uMsg.textContent="";umodal.classList.add("on");setTimeout(()=>uName.focus(),50);
}
function closeUser(ok){umodal.classList.remove("on");uPw.value="";
 const d=userDone;userDone=null;if(d)d(ok);}
function needUser(){return seesBy()?Promise.resolve(true):new Promise(res=>askUser(res));}
async function doUserLogin(){
 const r=await post("/api/user/login",{name:uName.value,password:uPw.value});
 if(!r.ok){uMsg.textContent=r.status===429?t().locked:t().wrongUser;return;}
 await checkOwner();await load();closeUser(true);
}
async function userBtn(){
 if(!me){askUser();return;}
 if(!confirm(me+" — "+t().confirmOut))return;
 await post("/api/user/logout",{});await checkOwner();await load();
}
// every change goes through here: asks for the missing login or password, then retries
async function send(url,method,body,pass){
 for(;;){
  let r;
  try{r=await fetch(url,{method:method,headers:{"Content-Type":"application/json"},
    body:body?JSON.stringify(body):undefined});}
  catch(e){alert(t().saveFail);return null;}
  if(r.ok||(pass||[]).includes(r.status))return r;
  let err="";try{err=(await r.json()).error;}catch(e){}
  if(r.status===401&&err==="user login required"){
    if(await new Promise(res=>askUser(res)))continue;return null;}
  if(r.status===401&&err==="edit password required"){
    if(await new Promise(res=>openLogin(res)))continue;return null;}
  alert(t().saveFail);return null;
 }
}
let userList=[];
async function openUsers(){
 aTitle.textContent=t().users;aNameLbl.textContent=t().userName;aPwLbl.textContent=t().userPw;
 aAdd.textContent=t().addUser;aClose.textContent=t().close;aName.value=aPw.value="";
 await loadUsers();amodal.classList.add("on");
}
async function loadUsers(){
 const r=await fetch("/api/users");
 if(!r.ok){amodal.classList.remove("on");await checkOwner();return;}
 userList=await r.json();
 aList.innerHTML=userList.length?'<table class="mini">'+userList.map((u,i)=>'<tr><td style="font-size:14px">'+esc(u.name)+
  (u.active?'':' <span class="pill n">'+t().disabled+'</span>')+'</td><td><div class="row-actions" style="justify-content:flex-end">'+
  '<button onclick="setPw('+i+')">'+t().newPw+'</button><button class="'+(u.active?'danger':'')+'" onclick="toggleUser('+i+')">'+
  (u.active?t().disable:t().enable)+'</button></div></td></tr>').join('')+'</table>':'<p class="sechead">'+t().noUsers+'</p>';
}
async function saveUser(body,method){
 const r=await post("/api/users",body,method);
 if(!r.ok){let e="";try{e=(await r.json()).error;}catch(x){}
   alert(e==="duplicate"?t().dupUser:e==="short password"?t().shortPw:e==="bad name"?t().badUser:t().saveFail);return false;}
 await loadUsers();return true;
}
async function addUser(){if(await saveUser({name:aName.value,password:aPw.value},"POST"))aName.value=aPw.value="";}
function setPw(i){const p=prompt(t().askPw+" "+userList[i].name);
 if(p!==null)saveUser({name:userList[i].name,password:p},"PUT");}
function toggleUser(i){saveUser({name:userList[i].name,active:!userList[i].active},"PUT");}

// ---------- activity log ----------
let logRows=[];
function openLog(){return showLog("/api/audit",t().activity);}
function openHist(id){const c=data.concat(fineList).find(x=>x.id===id)||{};
 return showLog("/api/audit/"+id,t().history+": "+(c.make?c.make+" "+c.model+" — "+c.plate:
   [c.violation_no,c.car,c.plate].filter(Boolean).join(" — ")));}
async function showLog(url,title){
 const r=await fetch(url);
 if(!r.ok){await checkOwner();alert(t().saveFail);return;}
 logRows=await r.json();
 hTitle.textContent=title;hClose.textContent=t().close;hq.placeholder=t().histSearch;hq.value="";
 hwho.innerHTML='<option value="">'+t().allUsers+'</option>'+[...new Set(logRows.map(x=>x.by))]
   .map(n=>'<option value="'+esc(n)+'">'+esc(who(n))+'</option>').join('');
 drawLog();hmodal.classList.add("on");
}
function fieldName(f,action){
 if(action.startsWith("fine"))return t()[FLBL[f]];
 return {done:t().doneDate,new_expiry:t().newExp,amount:t().amount,note:t().note,date:t().saleDate,
   price:t().salePrice,buyer:t().buyer}[f]||t().cols[f]||f;
}
function changeText(x){return (x.changes||[]).map(c=>{
 // isolate each value so dates keep their order inside Arabic text
 const v=y=>!y?"":c[0]==="status"?(y==="stored"?t().storedOne:t().active):
   "\u2068"+(["amount","price"].includes(c[0])?money(num(y)):y)+"\u2069";
 const a=v(c[1]),b=v(c[2]);
 return fieldName(c[0],x.action)+": "+(a&&b?(t().dir==="rtl"?a+" ← "+b:a+" → "+b):x.action.endsWith("_edit")?(a||"—")+(t().dir==="rtl"?" ← ":" → ")+(b||"—"):a||b);});}
function drawLog(){
 const term=hq.value.trim().toLowerCase(),w=hwho.value;
 const rows=logRows.filter(x=>(!w||x.by===w)&&(!term||
   [who(x.by),actName(x),x.label].concat(changeText(x)).join(" ").toLowerCase().includes(term)));
 hList.innerHTML=rows.length?'<table class="mini"><tr>'+[t().when,t().by,t().what,t().item,t().details]
   .map(h=>'<th>'+h+'</th>').join('')+'</tr>'+rows.map(x=>'<tr><td><bdi>'+when(x.at)+'</bdi></td><td><b>'+esc(who(x.by))+
   '</b></td><td>'+esc(actName(x))+'</td><td>'+esc(x.label||"—")+'</td><td style="white-space:normal;min-width:200px">'+
   (changeText(x).map(esc).join('<br>')||"—")+'</td></tr>').join('')+'</table>':'<p class="sechead">'+t().noHist+'</p>';
}
async function doLogout(){
 await fetch("/api/owner/logout",{method:"POST"});
 isOwner=false;soldList=[];setView("cars");await checkOwner();await load();
}
async function loadSold(){
 if(!isOwner){soldList=[];return;}
 try{const r=await fetch("/api/sold");
   if(r.status===401){soldList=[];await checkOwner();if(view==="sold")setView("cars");return;}
   soldList=await r.json();}catch(e){soldList=[];}
}
function soldFilters(){
 const yv=syr.value||"";
 const yrs=[...new Set(soldList.map(x=>(x.sale.date||"").slice(0,4)).filter(Boolean))].sort().reverse();
 syr.innerHTML='<option value="">'+t().allYears+'</option>'+yrs.map(y=>'<option value="'+y+'">'+y+'</option>').join('');
 syr.value=yrs.includes(yv)?yv:"";
}
function renderSold(){
 if(typeof soldList==="undefined")return;
 soldFilters();
 const term=sq.value.trim().toLowerCase(),yv=syr.value;
 const rows=soldList.filter(x=>{
   if(term&&!SCOLS.map(f=>x[f]).concat([x.sale.buyer,x.sale.note]).join(" ").toLowerCase().includes(term))return false;
   if(yv&&(x.sale.date||"").slice(0,4)!==yv)return false;
   return true;}).sort((a,b)=>String(b.sale.date||"").localeCompare(String(a.sale.date||"")));
 const yr=String(new Date().getFullYear());
 let tot=0,ytot=0,ycnt=0;
 rows.forEach(x=>tot+=num(x.sale.price));
 soldList.forEach(x=>{if((x.sale.date||"").slice(0,4)===yr){ytot+=num(x.sale.price);ycnt++;}});
 sstats.innerHTML=
  '<div class="stat"><b style="color:var(--acc)">'+rows.length+'</b><span>'+t().soldCount+'</span></div>'+
  '<div class="stat"><b style="color:var(--ok)">'+money(tot)+'</b><span>'+t().soldTotal+' ('+t().sar+')</span></div>'+
  '<div class="stat"><b style="color:var(--warn)">'+money(ytot)+'</b><span>'+t().soldYear+' ('+ycnt+')</span></div>';
 lastSold=rows;
 sbody.innerHTML=rows.length?rows.map(x=>'<tr>'+SCOLS.map(f=>'<td>'+esc(x[f]||"—")+'</td>').join('')+
   '<td><span class="pill n">'+esc(x.sale.date||"—")+'</span></td>'+
   '<td><b style="color:var(--ok)">'+money(x.sale.price)+' '+t().sar+'</b></td>'+
   '<td>'+esc(x.sale.buyer||"—")+'</td><td>'+esc(x.sale.note||"—")+'</td>'+
   '<td><div class="row-actions">'+
   '<button onclick="openSale(\''+x.id+'\',true)">'+t().edit+'</button>'+
   '<button class="danger" onclick="restoreSold(\''+x.id+'\')">'+t().restore+'</button>'+
   '</div></td></tr>').join(''):
   '<tr><td colspan="12" style="text-align:center;color:var(--mut);padding:26px">'+t().noSold+'</td></tr>';
}
function openSale(id,edit){
 saleFor=id;saleEdit=edit;
 const c=(edit?soldList:data).find(x=>x.id===id);if(!c)return;
 const s=edit?(c.sale||{}):{};
 sTitle.textContent=edit?t().editSale:t().sellTtl;
 sCar.textContent=(c.make||"")+" "+(c.model||"")+" — "+(c.plate||"");
 const today=new Date().toISOString().slice(0,10);
 sGrid.innerHTML=
  '<div class="fld"><label>'+t().saleDate+'</label><input id="s_date" type="date" value="'+esc(s.date||today)+'"></div>'+
  '<div class="fld"><label>'+t().salePrice+'</label><input id="s_price" type="number" min="0" step="any" value="'+esc(s.price||"")+'"></div>'+
  '<div class="fld"><label>'+t().buyer+'</label><input id="s_buyer" type="text" value="'+esc(s.buyer||"")+'"></div>'+
  '<div class="fld"><label>'+t().note+'</label><input id="s_note" type="text" value="'+esc(s.note||"")+'"></div>'+
  (edit?'':'<p style="grid-column:1/-1;margin:0;color:var(--mut);font-size:12.5px">'+t().sellHint+'</p>');
 sSave.textContent=edit?t().save:t().sell;sCancel.textContent=t().cancel;
 smodal.classList.add("on");
}
function closeSale(){smodal.classList.remove("on");saleFor=null;}
async function saveSale(){
 const p={date:s_date.value,price:s_price.value,buyer:s_buyer.value.trim(),note:s_note.value.trim()};
 if(!p.date||!(num(p.price)>0)){alert(t().needSale);return;}
 const r=await fetch(saleEdit?"/api/sold/"+saleFor:"/api/cars/"+saleFor+"/sell",
   {method:saleEdit?"PUT":"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(p)});
 if(r.status===401){alert(t().ownerLogin);closeSale();await checkOwner();return;}
 if(!r.ok){alert(t().saveFail);return;}
 closeSale();await load();await loadSold();renderSold();
}
async function restoreSold(id){
 if(!confirm(t().confirmRestore))return;
 const r=await fetch("/api/sold/"+id+"/restore",{method:"POST"});
 if(!r.ok){alert(t().saveFail);return;}
 await load();await loadSold();renderSold();
}
function printSold(){
 const rows=lastSold;
 if(!rows.length){alert(t().noSold);return;}
 let tot=0;rows.forEach(x=>tot+=num(x.sale.price));
 const sub=t().repDate+": "+new Date().toISOString().slice(0,10)+" | "+t().soldCount+": "+rows.length+
   (syr.value?" | "+syr.value:"");
 const body='<table class="p"><tr>'+SCOLS.map(f=>'<th>'+t().cols[f]+'</th>').join('')+
   '<th>'+t().saleDate+'</th><th>'+t().salePrice+'</th><th>'+t().buyer+'</th><th>'+t().note+'</th></tr>'+
   rows.map(x=>'<tr>'+SCOLS.map(f=>'<td>'+esc(x[f]||"—")+'</td>').join('')+
     '<td>'+esc(x.sale.date||"—")+'</td><td>'+money(x.sale.price)+'</td><td>'+esc(x.sale.buyer||"—")+
     '</td><td>'+esc(x.sale.note||"—")+'</td></tr>').join('')+
   '<tr><td colspan="8"><b>'+t().soldTotal+'</b></td><td colspan="3"><b>'+money(tot)+' '+t().sar+'</b></td></tr></table>';
 openPrint(t().repSold,sub,body);
}

modal.addEventListener("click",e=>{if(e.target===modal)closeForm();});
wmodal.addEventListener("click",e=>{if(e.target===wmodal)closeWallet();});
fmodal.addEventListener("click",e=>{if(e.target===fmodal)closeFine();});
omodal.addEventListener("click",e=>{if(e.target===omodal)closeLogin();});
smodal.addEventListener("click",e=>{if(e.target===smodal)closeSale();});
umodal.addEventListener("click",e=>{if(e.target===umodal)closeUser(false);});
amodal.addEventListener("click",e=>{if(e.target===amodal)amodal.classList.remove("on");});
hmodal.addEventListener("click",e=>{if(e.target===hmodal)hmodal.classList.remove("on");});
uPw.addEventListener("keydown",e=>{if(e.key==="Enter")doUserLogin();});
oPw.addEventListener("keydown",e=>{if(e.key==="Enter")doLogin();});
wInput.addEventListener("keydown",e=>{if(e.key==="Enter")addPlate();});
paint();load();checkOwner();
</script>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json; charset=utf-8", headers=()):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for key, val in headers:
            self.send_header(key, val)
        self.end_headers()
        self.wfile.write(data)

    def _payload(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n) if n else b"{}"
        body = json.loads(raw.decode("utf-8"))
        out = {f: str(body.get(f, "")).strip() for f in FIELDS}
        if out["status"] not in ("active", "stored"):
            out["status"] = "active"   # "sold" can only be set through the owner endpoints
        return out

    def _body(self):
        n = int(self.headers.get("Content-Length", 0))
        if n <= 0 or n > 20000:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except ValueError:
            return {}

    def _owner(self):
        return is_owner(self.headers.get("Cookie"))

    def _need_owner(self):
        if self._owner():
            return True
        self._send(401, json.dumps({"error": "owner login required"}))
        return False

    def _owner_login(self):
        err = check_owner_password(self._body().get("password", ""))
        if err:
            self._send(err[0], json.dumps({"error": err[1]}))
            return
        self._send(200, json.dumps({"ok": True}),
                   headers=[set_cookie(OWNER_COOKIE, owner_token(), OWNER_SECONDS)])

    def _cookie(self, name):
        return cookie_value(self.headers.get("Cookie"), name)

    def _user(self):
        ses = find_session("user", self._cookie(USER_COOKIE))
        doc = users.find_one({"_id": ses["user"], "active": True}) if ses else None
        return doc["name"] if doc else ""

    def _actor(self):
        """Who is making this request: a user name, the owner, or "" when unknown."""
        return self._user() or (OWNER_ACTOR if self._owner() else "")

    def _refuse(self, error):
        # read what was sent first, or the browser may see a dropped connection
        left = min(int(self.headers.get("Content-Length", 0) or 0), 4_000_000)
        while left > 0:
            chunk = self.rfile.read(min(left, 65536))
            if not chunk:
                break
            left -= len(chunk)
        self._send(401, json.dumps({"error": error}))

    def _need_actor(self):
        self.actor = self._actor()
        if self.actor:
            return True
        self._refuse("user login required")
        return False

    def _need_edit(self):
        if self._owner() or find_session("edit", self._cookie(EDIT_COOKIE)):
            return True
        self._refuse("edit password required")
        return False

    def _end_edit(self):
        """The unlock covers one saved edit; drop it afterwards."""
        token = self._cookie(EDIT_COOKIE)
        if not token:
            return []
        sessions.delete_one({"_id": _token_id(token)})
        return [set_cookie(EDIT_COOKIE, "", 0)]

    def _log(self, action, ref="", label="", changes=(), doc="", owner_only=False, touch=None):
        """Add to the activity log; touch = collection whose row shows the last change."""
        now = datetime.utcnow().isoformat()
        try:
            audit.insert_one({"at": now, "by": self.actor, "action": action, "ref": str(ref),
                              "label": label, "doc": doc, "changes": list(changes),
                              "owner_only": owner_only})
            if touch is not None:
                touch.update_one({"_id": ObjectId(str(ref))},
                                 {"$set": {"last": {"by": self.actor, "at": now,
                                                    "action": action, "doc": doc}}})
        except Exception as e:
            print("[audit] could not log", action, repr(e), flush=True)

    def _user_login(self):
        body = self._body()
        key = user_key(body.get("name", ""))
        fail = _user_fail.get(key, {"n": 0, "until": 0.0})
        if time.time() < fail["until"]:
            self._send(429, json.dumps({"error": "locked"}))
            return
        doc = users.find_one({"_id": key, "active": True})
        # hash even for unknown names so timing does not reveal who exists
        _, digest = hash_password(str(body.get("password", "")), doc["salt"] if doc else None)
        if not doc or not hmac.compare_digest(digest, doc["hash"]):
            if doc:
                fail["n"] += 1
                if fail["n"] >= OWNER_MAX_FAILS:
                    fail = {"n": 0, "until": time.time() + OWNER_LOCK_SECONDS}
                _user_fail[key] = fail
            self._send(401, json.dumps({"error": "wrong login"}))
            return
        _user_fail.pop(key, None)
        self._send(200, json.dumps({"ok": True}), headers=[
            set_cookie(USER_COOKIE, new_session("user", USER_SECONDS, key), USER_SECONDS)])

    def _save_user(self, adding):
        """Owner only: add a user, or change a user's password / active state."""
        body = self._body()
        name = " ".join(str(body.get("name", "")).split())
        key = user_key(name)
        password = str(body.get("password", ""))
        if not name or name.startswith("@") or len(name) > 60:
            self._send(400, json.dumps({"error": "bad name"}))
            return
        if (adding or "password" in body) and len(password) < MIN_USER_PASSWORD:
            self._send(400, json.dumps({"error": "short password"}))
            return
        old = users.find_one({"_id": key})
        if adding:
            if old:
                self._send(409, json.dumps({"error": "duplicate"}))
                return
            salt, digest = hash_password(password)
            users.insert_one({"_id": key, "name": name, "salt": salt, "hash": digest,
                              "active": True, "created": datetime.utcnow().isoformat()})
            action = "user_add"
        elif not old:
            self._send(404, json.dumps({"error": "not found"}))
            return
        elif "password" in body:
            salt, digest = hash_password(password)
            users.update_one({"_id": key}, {"$set": {"salt": salt, "hash": digest}})
            sessions.delete_many({"user": key})
            _user_fail.pop(key, None)
            action = "user_password"
        else:
            active = bool(body.get("active"))
            users.update_one({"_id": key}, {"$set": {"active": active}})
            if not active:
                sessions.delete_many({"user": key})
            action = "user_on" if active else "user_off"
        self.actor = OWNER_ACTOR
        self._log(action, label=old["name"] if old else name, owner_only=True)
        self._send(200, json.dumps({"ok": True}))

    def do_GET(self):
        path = urlparse(self.path).path
        no_store = [("Cache-Control", "no-store")]
        if path in ("/api/send-digest", "/cron/daily"):
            try:
                res = send_digest()
            except Exception as e:
                res = {"sent": False, "reason": str(e)}
            self._send(200, json.dumps(res, ensure_ascii=False))
        elif path == "/api/fines":
            show = bool(self._actor())
            docs = [clean_fine(d, show) for d in fines.find()]
            docs.sort(key=lambda x: x["date"], reverse=True)
            self._send(200, json.dumps(docs, ensure_ascii=False))
        elif path.startswith("/api/fines/") and path.endswith("/photos"):
            fid = path.split("/")[3]
            out = [{"id": str(d["_id"]), "name": d.get("name", "")}
                   for d in photos.find({"fine_id": fid})]
            self._send(200, json.dumps(out, ensure_ascii=False))
        elif path.startswith("/api/photo/"):
            pid = path.split("/")[3]
            try:
                doc = photos.find_one({"_id": ObjectId(pid)})
            except Exception:
                doc = None
            if not doc:
                self._send(404, json.dumps({"error": "not found"}))
                return
            try:
                raw = base64.b64decode(doc.get("b64", ""))
            except Exception:
                raw = b""
            self._send(200, raw, doc.get("type", "image/jpeg"))
        elif path == "/api/plates":
            docs = [{"id": str(d["_id"]), "plate": d.get("plate", "")}
                    for d in plates.find()]
            docs.sort(key=lambda x: x["plate"])
            self._send(200, json.dumps(docs, ensure_ascii=False))
        elif path == "/api/owner/me":
            self._send(200, json.dumps({"owner": self._owner(), "user": self._user(),
                                        "configured": bool(OWNER_PASSWORD)}, ensure_ascii=False),
                       headers=[("Cache-Control", "no-store")])
        elif path == "/api/sold":
            if not self._need_owner():
                return
            docs = [clean_sold(d) for d in cars.find({"status": "sold"})]
            docs.sort(key=lambda x: str(x["sale"].get("date", "")), reverse=True)
            self._send(200, json.dumps(docs, ensure_ascii=False),
                       headers=[("Cache-Control", "no-store")])
        elif path == "/api/cars":
            show = bool(self._actor())
            docs = [clean(d, show) for d in cars.find({"status": {"$ne": "sold"}})]
            self._send(200, json.dumps(docs, ensure_ascii=False), headers=no_store)
        elif path == "/api/users":
            if not self._need_owner():
                return
            docs = [{"name": d["name"], "active": bool(d.get("active"))} for d in users.find()]
            docs.sort(key=lambda x: x["name"])
            self._send(200, json.dumps(docs, ensure_ascii=False), headers=no_store)
        elif path == "/api/audit":
            if not self._need_owner():
                return
            docs = [clean_audit(d) for d in audit.find().sort("at", -1).limit(500)]
            self._send(200, json.dumps(docs, ensure_ascii=False), headers=no_store)
        elif path.startswith("/api/audit/"):
            ref = path.split("/")[3]
            if not self._need_actor():
                return
            query = {"ref": ref}
            if not self._owner():
                if is_sold_id(ref):
                    self._send(404, json.dumps({"error": "not found"}))
                    return
                query["owner_only"] = False
            docs = [clean_audit(d) for d in audit.find(query).sort("at", -1).limit(500)]
            self._send(200, json.dumps(docs, ensure_ascii=False), headers=no_store)
        elif path in ("/", "/index.html"):
            self._send(200, HTML, "text/html; charset=utf-8")
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        parts = urlparse(self.path).path.strip("/").split("/")
        path = urlparse(self.path).path
        if path == "/api/owner/login":
            self._owner_login()
            return
        if path == "/api/owner/logout":
            cookie = "%s=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict" % OWNER_COOKIE
            self._send(200, json.dumps({"ok": True}), headers=[("Set-Cookie", cookie)])
            return
        if path == "/api/user/login":
            self._user_login()
            return
        if path == "/api/user/logout":
            sessions.delete_one({"_id": _token_id(self._cookie(USER_COOKIE))})
            self._send(200, json.dumps({"ok": True}), headers=[set_cookie(USER_COOKIE, "", 0)])
            return
        # everything below changes data, so we must know who is doing it
        if not self._need_actor():
            return
        if path == "/api/edit/unlock":
            err = check_owner_password(self._body().get("password", ""))
            if err:
                self._send(err[0], json.dumps({"error": err[1]}))
                return
            self._send(200, json.dumps({"ok": True}), headers=[
                set_cookie(EDIT_COOKIE, new_session("edit", EDIT_SECONDS), EDIT_SECONDS)])
            return
        if path == "/api/users":
            if self._need_owner():
                self._save_user(adding=True)
            return
        # /api/cars/<id>/sell  (owner only)
        if len(parts) == 4 and parts[1] == "cars" and parts[3] == "sell":
            if not self._need_owner():
                return
            sale = clean_sale(self._body())
            if not sale["date"]:
                self._send(400, json.dumps({"error": "sale date required"}))
                return
            doc = cars.find_one({"_id": ObjectId(parts[2])})
            if not doc or doc.get("status") == "sold":
                self._send(404, json.dumps({"error": "not found"}))
                return
            sale["at"] = datetime.utcnow().isoformat()
            cars.update_one({"_id": doc["_id"]},
                            {"$set": {"status": "sold", "sale": sale,
                                      "status_before_sale": doc.get("status") or "active"}})
            self._log("sale_add", doc["_id"], car_label(doc), diff({}, sale, SALE_FIELDS),
                      owner_only=True)
            self._send(200, json.dumps({"ok": True}))
            return
        # /api/sold/<id>/restore  (owner only) - undo a sale by mistake
        if len(parts) == 4 and parts[1] == "sold" and parts[3] == "restore":
            if not self._need_owner():
                return
            doc = cars.find_one({"_id": ObjectId(parts[2]), "status": "sold"})
            if not doc:
                self._send(404, json.dumps({"error": "not found"}))
                return
            back = doc.get("status_before_sale") if doc.get("status_before_sale") in ("active", "stored") else "active"
            cars.update_one({"_id": doc["_id"]},
                            {"$set": {"status": back},
                             "$unset": {"sale": "", "status_before_sale": ""}})
            self._log("sale_restore", doc["_id"], car_label(doc), owner_only=True)
            self._send(200, json.dumps({"ok": True}))
            return
        if len(parts) >= 3 and parts[1] == "cars" and is_sold_id(parts[2]):
            self._send(404, json.dumps({"error": "not found"}))
            return
        # /api/cars/<id>/renew
        if len(parts) == 4 and parts[1] == "cars" and parts[3] == "renew":
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            kind = str(body.get("kind", "")).strip()
            if kind not in DOC_FIELD:
                self._send(400, json.dumps({"error": "bad kind"}))
                return
            try:
                amount = float(str(body.get("amount", "")).strip() or 0)
            except ValueError:
                amount = 0.0
            car = cars.find_one({"_id": ObjectId(parts[2])})
            if not car:
                self._send(404, json.dumps({"error": "not found"}))
                return
            entry = {
                "by": self.actor,
                "kind": kind,
                "done": str(body.get("done", "")).strip(),
                "new_expiry": str(body.get("new_expiry", "")).strip(),
                "amount": amount,
                "note": str(body.get("note", "")).strip(),
                "at": datetime.utcnow().isoformat(),
            }
            upd = {"$push": {"renewals": entry}}
            if entry["new_expiry"]:
                upd["$set"] = {DOC_FIELD[kind]: entry["new_expiry"]}
            cars.update_one({"_id": car["_id"]}, upd)
            self._log("renew_add", car["_id"], car_label(car),
                      diff({}, entry, ("done", "new_expiry", "amount", "note")), kind, touch=cars)
            self._send(201, json.dumps({"ok": True}, ensure_ascii=False))
            return
        if len(parts) == 4 and parts[1] == "fines" and parts[3] == "photos":
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            data = str(body.get("data", ""))
            if "," in data and data.startswith("data:"):
                head, b64 = data.split(",", 1)
                ctype = head[5:].split(";")[0] or "image/jpeg"
            else:
                b64, ctype = data, "image/jpeg"
            if ctype not in PHOTO_TYPES:
                self._send(400, json.dumps({"error": "unsupported type"}))
                return
            try:
                raw = base64.b64decode(b64, validate=True)
            except Exception:
                self._send(400, json.dumps({"error": "bad image data"}))
                return
            if not raw or len(raw) > MAX_PHOTO_BYTES:
                self._send(413, json.dumps({"error": "image too large"}))
                return
            fine = fines.find_one({"_id": ObjectId(parts[2])})
            if not fine:
                self._send(404, json.dumps({"error": "not found"}))
                return
            photos.insert_one({
                "fine_id": parts[2],
                "name": str(body.get("name", ""))[:120],
                "type": ctype,
                "b64": base64.b64encode(raw).decode("ascii"),
                "size": len(raw),
                "created": datetime.utcnow().isoformat(),
            })
            self._log("photo_add", parts[2], fine_label(fine))
            self._send(201, json.dumps({"ok": True}))
            return
        if urlparse(self.path).path == "/api/fines":
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            doc = {f: str(body.get(f, "")).strip() for f in FINE_FIELDS}
            doc["created"] = datetime.utcnow().isoformat()
            res = fines.insert_one(doc)
            self._log("fine_add", res.inserted_id, fine_label(doc),
                      diff({}, doc, FINE_FIELDS), touch=fines)
            self._send(201, json.dumps({"ok": True, "id": str(res.inserted_id)}))
            return
        if urlparse(self.path).path == "/api/plates":
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            p = " ".join(str(body.get("plate", "")).split())
            if not p:
                self._send(400, json.dumps({"error": "empty plate"}))
                return
            if plates.find_one({"plate": p}):
                self._send(409, json.dumps({"error": "duplicate"}))
                return
            res = plates.insert_one({"plate": p, "created": datetime.utcnow().isoformat()})
            self._log("plate_add", res.inserted_id, p)
            self._send(201, json.dumps({"ok": True}))
            return
        if urlparse(self.path).path == "/api/cars":
            doc = self._payload()
            doc["created"] = datetime.utcnow().isoformat()
            res = cars.insert_one(doc)
            self._log("car_add", res.inserted_id, car_label(doc), diff({}, doc, FIELDS), touch=cars)
            self._send(201, json.dumps({"ok": True}))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_PUT(self):
        parts = urlparse(self.path).path.strip("/").split("/")
        if not self._need_actor():
            return
        if parts == ["api", "users"]:
            if self._need_owner():
                self._save_user(adding=False)
            return
        # /api/sold/<id>  (owner only) - edit sale date / price / buyer / note
        if len(parts) == 3 and parts[1] == "sold":
            if not self._need_owner():
                return
            sale = clean_sale(self._body())
            if not sale["date"]:
                self._send(400, json.dumps({"error": "sale date required"}))
                return
            old = cars.find_one({"_id": ObjectId(parts[2]), "status": "sold"})
            if not old:
                self._send(404, json.dumps({"error": "not found"}))
                return
            sale["at"] = (old.get("sale") or {}).get("at") or datetime.utcnow().isoformat()
            cars.update_one({"_id": old["_id"]}, {"$set": {"sale": sale}})
            self._log("sale_edit", old["_id"], car_label(old),
                      diff(old.get("sale") or {}, sale, SALE_FIELDS), owner_only=True)
            self._send(200, json.dumps({"ok": True}))
            return
        if len(parts) >= 3 and parts[1] == "cars" and is_sold_id(parts[2]):
            self._send(404, json.dumps({"error": "not found"}))
            return
        if not self._need_edit():
            return
        if len(parts) == 3 and parts[1] == "fines":
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            doc = {f: str(body.get(f, "")).strip() for f in FINE_FIELDS}
            old = fines.find_one({"_id": ObjectId(parts[2])})
            if not old:
                self._send(404, json.dumps({"error": "not found"}))
                return
            fines.update_one({"_id": old["_id"]}, {"$set": doc})
            changes = diff(old, doc, FINE_FIELDS)
            if changes:
                self._log("fine_edit", old["_id"], fine_label(doc), changes, touch=fines)
            self._send(200, json.dumps({"ok": True}), headers=self._end_edit())
            return
        if len(parts) == 3 and parts[1] == "cars":
            doc = self._payload()
            old = cars.find_one({"_id": ObjectId(parts[2])})
            if not old:
                self._send(404, json.dumps({"error": "not found"}))
                return
            cars.update_one({"_id": old["_id"]}, {"$set": doc})
            changes = diff(dict(old, status=old.get("status") or "active"), doc, FIELDS)
            if changes:
                self._log("car_edit", old["_id"], car_label(doc), changes, touch=cars)
            self._send(200, json.dumps({"ok": True}), headers=self._end_edit())
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_DELETE(self):
        parts = urlparse(self.path).path.strip("/").split("/")
        if not self._need_actor():
            return
        if len(parts) >= 3 and parts[1] == "cars" and is_sold_id(parts[2]):
            self._send(404, json.dumps({"error": "not found"}))
            return
        if len(parts) == 5 and parts[1] == "cars" and parts[3] == "renew":
            if not self._need_edit():
                return
            doc = cars.find_one({"_id": ObjectId(parts[2])})
            rens = (doc or {}).get("renewals") or []
            rens = sorted(rens, key=lambda r: str(r.get("done", "")), reverse=True)
            try:
                idx = int(parts[4])
                target = rens[idx]
            except (ValueError, IndexError):
                self._send(400, json.dumps({"error": "bad index"}))
                return
            cars.update_one({"_id": ObjectId(parts[2])},
                            {"$pull": {"renewals": {"at": target.get("at")}}})
            self._log("renew_delete", parts[2], car_label(doc),
                      diff(target, {}, ("done", "new_expiry", "amount", "note")),
                      str(target.get("kind", "")), touch=cars)
            self._send(200, json.dumps({"ok": True}))
            return
        if len(parts) == 3 and parts[1] == "photos":
            if not self._need_edit():
                return
            doc = photos.find_one_and_delete({"_id": ObjectId(parts[2])})
            if doc:
                fine = fines.find_one({"_id": ObjectId(doc["fine_id"])}) or {}
                self._log("photo_delete", doc["fine_id"], fine_label(fine))
            self._send(200, json.dumps({"ok": True}))
            return
        if len(parts) == 3 and parts[1] == "fines":
            doc = fines.find_one_and_delete({"_id": ObjectId(parts[2])})
            photos.delete_many({"fine_id": parts[2]})
            if doc:
                self._log("fine_delete", parts[2], fine_label(doc), diff(doc, {}, FINE_FIELDS))
            self._send(200, json.dumps({"ok": True}))
            return
        if len(parts) == 3 and parts[1] == "plates":
            doc = plates.find_one_and_delete({"_id": ObjectId(parts[2])})
            if doc:
                self._log("plate_delete", parts[2], doc.get("plate", ""))
            self._send(200, json.dumps({"ok": True}))
            return
        if len(parts) == 3 and parts[1] == "cars":
            doc = cars.find_one_and_delete({"_id": ObjectId(parts[2])})
            if doc:
                self._log("car_delete", parts[2], car_label(doc), diff(doc, {}, FIELDS))
            self._send(200, json.dumps({"ok": True}))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    print("Car tracker running on port", port)
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()
