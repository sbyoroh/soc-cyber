# حالات تحقق دفاعية على البوابة بمدخلات اصطناعية لمراجعة الاستجابة.
import requests
import time

API_URL = "http://127.0.0.1:8000"

# يتحقق من قرار الحظر في تجربة SentinelX بمدخلات شبكة معدّة للاختبار.
def test_1_firewall_blocking():
    print("\n--- TEST 1: Enforcing Firewall Block (IPS) ---")
    payload = {"ip_address": "203.0.113.55", "spkts": 500, "sbytes": 20000, "rate": 150.0}
    res = requests.post(f"{API_URL}/detect/", json=payload)
    print(f"Response Status: {res.status_code}")
    print(f"Response Body: {res.json()}")
    print("👉 Check your OS firewall rules (e.g., Windows Defender Firewall -> Advanced Settings -> Inbound Rules) to verify rule 'SentinelX_BLOCK_203_0_113_55' exists!")

# يعرض خطوات التحقق الإضافي المتوقعة في سيناريو اختبار الهوية.
def test_2_zero_trust_mfa_and_verification():
    print("\n--- TEST 2: Zero-Trust MFA Flow & Verification ---")
    # 1. إرسال جلسة مريبة لتوليد الـ OTP وإرساله لـ Telegram
    login_payload = {
        "username": "analyst_john",
        "token": "tok_test_999",
        "ip_address": "45.33.12.10",
        "login_hour": 3, # وقت مريب
        "ip_rotations": 2,
        "request_rate": 60
    }
    res = requests.post(f"{API_URL}/iam/evaluate-session/", json=login_payload)
    data = res.json()
    print(f"Login Decision: {data}")
    
    if data.get("decision") == "Step-Up MFA":
        print("📱 MFA Challenge triggered. Telegram message sent.")
        otp_input = input("👉 Enter the OTP code you received on Telegram to test verification: ")
        
        # 2. اختبار التحقق من الـ OTP
        verify_res = requests.post(f"{API_URL}/iam/verify-otp/", json={"username": "analyst_john", "otp": otp_input})
        print(f"Verification Result Status: {verify_res.status_code}")
        print(f"Verification Result Body: {verify_res.json()}")

# يفحص استجابة الواجهة عندما تكون بيانات الطلب ناقصة.
def test_3_fault_tolerance_invalid_json():
    print("\n--- TEST 3: Fault Tolerance (Malformed JSON / Missing Fields) ---")
    # إرسال بيانات ناقصة لا تحتوي على IP
    res = requests.post(f"{API_URL}/detect/", json={"wrong_field": 123})
    print(f"Malformed Request Status Code (Expected 422): {res.status_code}")
    print(f"Error Detail: {res.json()}")

if __name__ == "__main__":
    print("==========================================")
    print("🧪 SentinelX Practical Execution Tests")
    print("==========================================")
    
    while True:
        print("\nChoose an execution proof test:")
        print("1. Test Real Firewall Rule Creation (IPS)")
        print("2. Test Zero-Trust MFA & OTP Verification")
        print("3. Test Fault Tolerance (Bad Inputs / API Resilience)")
        print("4. Run All Tests sequentially")
        print("q. Quit")
        
        choice = input("\nEnter choice: ").strip()
        if choice == '1':
            test_1_firewall_blocking()
        elif choice == '2':
            test_2_zero_trust_mfa_and_verification()
        elif choice == '3':
            test_3_fault_tolerance_invalid_json()
        elif choice == '4':
            test_1_firewall_blocking()
            time.sleep(1)
            test_3_fault_tolerance_invalid_json()
            time.sleep(1)
            test_2_zero_trust_mfa_and_verification()
        elif choice.lower() == 'q':
            break
        else:
            print("Invalid selection.")