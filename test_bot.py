import requests

TOKEN = "8381185001:AAErfy_K1tY7C6WXYFTD2seQ_MCBq7PB-wo"
CHAT_ID = "8917603694"

url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"
payload = {
    "chat_id": CHAT_ID,
    "text": "🚀 Hello from SOC Backend! Test is successful."
}

print("⏳ Sending message to Telegram...")
try:
    response = requests.post(url, json=payload)
    print(f"Status Code: {response.status_code}")
    print(f"Response: {response.text}")
except Exception as e:
    print(f"❌ Connection Error: {e}")