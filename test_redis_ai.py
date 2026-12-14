# اختبارات لقرار الحظر وسلوك الجلسة العادية مع البوابة المحلية.
import requests
import time

API_URL = "http://127.0.0.1:8000"

# يتحقق من بقاء قرار الحظر للجلسة التجريبية عند الطلب اللاحق.
def test_redis_blacklist_persistence():
    print("\n--- TEST 4: Redis In-Memory Blacklist Persistence ---")
    attack_payload = {
        "username": "attacker_x",
        "token": "tok_stolen",
        "login_hour": 2, 
        "ip_rotations": 5, 
        "access_velocity": 200,
        "failed_attempts": 10
    }
    # 1. إرسال الهجوم الأول ليتم حظره
    requests.post(f"{API_URL}/iam/authenticate", json=attack_payload)
    print("⏳ Threat detected. Awaiting Redis caching...")
    time.sleep(1)
    
    # 2. محاولة الدخول مرة أخرى لاختبار سرعة تصدي Redis
    res = requests.post(f"{API_URL}/iam/authenticate", json=attack_payload)
    print(f"Redis Fast-Block Status: {res.status_code}")
    print(f"Redis Response: {res.json()}")

# يتأكد من بقاء المرور الطبيعي ممكنًا ضمن سيناريو التحقق.
def test_ai_normal_behavior():
    print("\n--- TEST 5: AI Normal Behavior Verification ---")
    normal_payload = {
        "username": "ahmed_nader",
        "token": "tok_valid",
        "login_hour": 12,
        "ip_rotations": 0,
        "access_velocity": 15,
        "failed_attempts": 0
    }
    res = requests.post(f"{API_URL}/iam/authenticate", json=normal_payload)
    print(f"AI Decision Status: {res.status_code}")
    print(f"AI Response: {res.json()}")

if __name__ == "__main__":
    print("==========================================")
    print("🛡️ SentinelX AI & Redis Stress Tests")
    print("==========================================")
    test_redis_blacklist_persistence()
    time.sleep(2)
    test_ai_normal_behavior()