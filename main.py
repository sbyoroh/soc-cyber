# خادم SentinelX القديم (Legacy). الاستخدام الإنتاجي هو sentinelx_unified_gateway.py.
# هذا الملف محتفظ به للتوافق فقط؛ لا يحتوي مصادقة API أو Rate Limiting.
import datetime
import hmac
import ipaddress
import logging
import os
import pickle
import platform
import secrets
import subprocess
import threading
import time

import numpy as np
import pandas as pd
import requests
import shap
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from pymongo import MongoClient
from sklearn.ensemble import IsolationForest
# إعداد تسجيل الأخطاء (Logging)
logging.basicConfig(
    filename='alerts.log',
    level=logging.WARNING,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

app = FastAPI(title="SentinelX Unified Secure Gateway")

# =========================================================
# 1. إعدادات قاعدة البيانات مع Fault Tolerance
# =========================================================
db = None
network_alerts_db = None
iam_sessions_db = None

# يفتح اتصال MongoDB ويجهّز مجموعتي تنبيهات الشبكة وجلسات الهوية.
def init_db_connection():
    global db, network_alerts_db, iam_sessions_db
    try:
        client = MongoClient("mongodb://localhost:27017/", serverSelectionTimeoutMS=2000)
        client.admin.command("ping") # فحص الاتصال
        db = client["soc_database"]
        network_alerts_db = db["security_alerts"]
        iam_sessions_db = db["iam_sessions"]
        print("✅ [Database] Connected to MongoDB successfully.")
    except Exception as e:
        print(f"⚠️ [Database Warning] MongoDB is unreachable: {e}. Running in degraded fault-tolerant mode.")
        db = None

init_db_connection()

# =========================================================
# 2. إعدادات Telegram والإدارة المؤقتة للـ OTP
# =========================================================
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()

# تخزين مؤقت للـ OTPs النشطة لغرض التحقق: {username: {"otp": code, "expires": timestamp}}
active_otps = {}

# يرسل رمز التحقق إلى وجهة Telegram المهيأة لهذا التطبيق.
def send_telegram_mfa(username: str, risk_score: int, otp_code: int):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        print("Telegram notification skipped: TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID is not set.")
        return
    message = (
        f"🔐 *SentinelX Zero-Trust MFA*\n"
        f"👤 User: `{username}`\n"
        f"⚠️ Risk Score: `{risk_score}%`\n"
        f"🔑 OTP Code: *{otp_code}*\n"
        f"Valid for 5 minutes."
    )
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        requests.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": message, "parse_mode": "Markdown"}, timeout=3)
    except Exception as e:
        print(f"Telegram API Error: {e}")

# =========================================================
# 3. تحميل النماذج (XGBoost & Isolation Forest)
# =========================================================
try:
    with open('xgb_model_light.pkl', 'rb') as f:
        model = pickle.load(f)
    explainer = shap.TreeExplainer(model)
    print("✅ [AI] XGBoost and SHAP Explainer loaded.")
except Exception as e:
    print(f"⚠️ [AI Warning] Model files not found: {e}. Using rule-based fallback.")
    model = None
    explainer = None

normal_behavior_data = np.array([
    [9, 0, 12], [10, 0, 15], [14, 1, 20], [11, 0, 18],
    [16, 0, 25], [13, 0, 10], [15, 1, 22], [12, 0, 14]
])
ueba_model = IsolationForest(contamination=0.15, random_state=42)
ueba_model.fit(normal_behavior_data)

blacklisted_tokens = set()
blocked_ips = set()
whitelist_ips = {"127.0.0.1", "192.168.1.1"}

# يحوّل النص إلى عنوان IP صالح ويرفض أي قيمة أخرى قبل استخدامها في أوامر النظام.
def parse_ip(value):
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid IP address.")


# يثبّت قاعدة حظر في جدار الحماية للعنوان بعد التحقق منه.
def block_ip_system(ip_address, top_reason="AI Anomaly"):
    try:
        ip = parse_ip(ip_address)
    except HTTPException:
        logging.warning("Rejected invalid IP for firewall block.")
        return
    canonical = str(ip)
    if ip.is_loopback or ip.is_private or canonical in whitelist_ips:
        return

    if canonical not in blocked_ips:
        current_os = platform.system()
        safe_suffix = canonical.replace('.', '_').replace(':', '_')
        rule_name = f"SentinelX_BLOCK_{safe_suffix}"
        
        if current_os == "Windows":
            command = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}", "dir=in", "action=block", f"remoteip={canonical}",
            ]
        elif current_os == "Linux":
            command = ["iptables", "-A", "INPUT", "-s", canonical, "-j", "DROP"]
        else:
            return

        try:
            subprocess.run(command, shell=False, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            blocked_ips.add(canonical)
            print(f"\n[🛡️ IPS FIREWALL PROOF] Rule '{rule_name}' successfully applied for IP {canonical} | Reason: {top_reason}")
            
            # تسجيل في MongoDB مع دعم Fault Tolerance
            if network_alerts_db is not None:
                network_alerts_db.insert_one({
                    "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "ip_address": canonical,
                    "threat_type": "AI_Detected_Threat",
                    "action_taken": f"Firewall Blocked ({rule_name})",
                    "top_reason": top_reason
                })
        except Exception as e:
            print(f"\n⚠️ [IPS ERROR] Failed to enforce firewall rule. Run as Admin/Root. Error: {e}")

# =========================================================
# 5. مسار حماية الهوية وتحدي الـ MFA (Zero-Trust)
# =========================================================
@app.post("/iam/evaluate-session/")
async def evaluate_zero_trust_session(request: Request, background_tasks: BackgroundTasks):
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload format.")

    username = data.get("username")
    session_token = data.get("token")
    ip_address = data.get("ip_address", "0.0.0.0")

    if not username or not session_token:
        raise HTTPException(status_code=422, detail="Missing required fields: 'username' or 'token'.")

    login_hour = float(data.get("login_hour", datetime.datetime.now().hour))
    ip_rotations = float(data.get("ip_rotations", 0))
    request_rate = float(data.get("request_rate", 10))

    if session_token in blacklisted_tokens:
        return {"status": "Blocked", "decision": "Blacklist", "risk_score": 100}

    # التنبؤ السلوكي
    features = np.array([[login_hour, ip_rotations, request_rate]])
    is_anomaly = ueba_model.predict(features)[0] == -1

    risk_score = 5
    if login_hour < 6 or login_hour > 22: risk_score += 35
    if ip_rotations >= 2: risk_score += 40
    if request_rate > 50: risk_score += 30
    if is_anomaly: risk_score += 20
    risk_score = min(risk_score, 100)

    if risk_score >= 85:
        decision = "Blacklist"
        blacklisted_tokens.add(session_token)
    elif risk_score >= 50:
        decision = "Step-Up MFA"
        otp_code = f"{secrets.randbelow(900000) + 100000}"
        active_otps[username] = {"otp": otp_code, "expires": time.time() + 300} # صالح لـ 5 دقائق
        background_tasks.add_task(send_telegram_mfa, username, risk_score, otp_code)
    else:
        decision = "Allow"

    session_record = {
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "username": username,
        "ip_address": ip_address,
        "login_hour": login_hour,
        "request_rate": request_rate,
        "ip_changes": ip_rotations,
        "risk_score": risk_score,
        "decision": decision
    }

    if iam_sessions_db is not None:
        try:
            iam_sessions_db.insert_one(session_record)
        except Exception:
            pass # منع انهيار السيرفر لو حصل فصل مؤقت في الداتابيز

    return {"username": username, "risk_score": risk_score, "decision": decision}

# مسار التحقق من الـ OTP (لإثبات منع الوصول بدون الرمز الصحيح)
@app.post("/iam/verify-otp/")
async def verify_otp(request: Request):
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload format.")
    username = data.get("username")
    user_otp = data.get("otp")

    if not username or user_otp is None:
        raise HTTPException(status_code=422, detail="Missing username or otp.")
    if username not in active_otps:
        raise HTTPException(status_code=400, detail="No active MFA challenge found for this user.")

    record = active_otps[username]
    if time.time() > record["expires"]:
        del active_otps[username]
        raise HTTPException(status_code=403, detail="OTP expired.")

    if hmac.compare_digest(str(user_otp), str(record["otp"])):
        del active_otps[username]
        return {"status": "Verified", "message": "Access granted successfully."}
    else:
        raise HTTPException(status_code=401, detail="Invalid OTP code. Access denied.")

# =========================================================
# 6. مسار كشف هجمات الشبكة (Network SOC)
# =========================================================
@app.post("/detect/")
async def detect_threat(request: Request):
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON format.")

    ip = data.get("ip_address")
    if not ip:
        raise HTTPException(status_code=422, detail="Missing 'ip_address' field.")
    ip = str(parse_ip(ip))

    is_local = ipaddress.ip_address(ip).is_private or ipaddress.ip_address(ip).is_loopback or ip in whitelist_ips
    is_attack = False
    shap_dict = {}
    top_reason = "High Traffic Anomaly"

    if model is not None:
        try:
            df_features = pd.DataFrame([{
                'spkts': data.get('spkts', 0),
                'sbytes': data.get('sbytes', 0),
                'rate': data.get('rate', 0.0)
            }])
            prediction = model.predict(df_features)
            if int(prediction[0]) == 1:
                is_attack = True
                if explainer is not None:
                    shap_values = explainer.shap_values(df_features)
                    vals = shap_values[1][0] if isinstance(shap_values, list) else shap_values[0]
                    for i, col in enumerate(df_features.columns):
                        shap_dict[col] = round(float(vals[i]), 4)
                    max_feat = max(shap_dict, key=lambda k: abs(shap_dict[k]))
                    top_reason = f"Abnormal {max_feat} (Impact: {shap_dict[max_feat]})"
        except Exception as e:
            logging.error(f"Prediction error: {e}")
    else:
        # Fallback قاعدة بديلة لو الموديل مش موجود
        if data.get('spkts', 0) > 150 or data.get('rate', 0.0) > 80:
            is_attack = True

    if is_attack and not is_local:
        if ip not in blocked_ips:
            threading.Thread(target=block_ip_system, args=(ip, top_reason)).start()
        return {"status": "Malicious", "action": "Blocked", "explanation": shap_dict}

    return {"status": "Safe", "action": "None"}

# يضيف العنوان إلى قائمة الثقة المستخدمة قبل قرار كشف الشبكة.
@app.post("/whitelist/add")
async def add_to_whitelist(request: Request):
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload format.")
    ip = data.get("ip_address")
    if ip:
        canonical = str(parse_ip(ip))
        whitelist_ips.add(canonical)
        return {"status": "Success", "message": f"IP {canonical} added to whitelist."}
    raise HTTPException(status_code=400, detail="Invalid IP.")

# يعرض العناوين الموثوقة الحالية.
@app.get("/whitelist/list")
async def get_whitelist():
    return {"whitelist": list(whitelist_ips)}

# يرد برسالة مختصرة عند زيارة المسار الأساسي للتأكد من وصول الطلب.
@app.get('/')
def read_root():
    return {'status': 'Active', 'message': 'SentinelX Gateway Operational'}