# يفحص إعداد تكامل Telegram بإرسال رسالة اختبار عند تشغيل الملف.
import os

import requests

TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()

if not TOKEN or not CHAT_ID:
    raise SystemExit("Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID environment variables first.")

url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"
# يحدّد محتوى رسالة الاختبار قبل إرسالها إلى الوجهة المهيأة.
payload = {
    "chat_id": CHAT_ID,
    "text": "🚀 Hello from SOC Backend! Test is successful."
}

print("⏳ Sending message to Telegram...")
# يرسل رسالة اختبار ويعرض هل استجاب التكامل بنجاح.
try:
    response = requests.post(url, json=payload)
    print(f"Status Code: {response.status_code}")
    print(f"Response: {response.text}")
except Exception as e:
    print(f"❌ Connection Error: {e}")