
# ينشئ بيانات سلوك اصطناعية للحالات العادية وغير المعتادة لاختبار UEBA.
import pandas as pd
import numpy as np

# تثبيت العشوائية لضمان نفس النتائج في كل مرة يتم تشغيل الكود فيها
np.random.seed(42)

# ---------------------------------------------------------
# 1. توليد السلوك الطبيعي (Normal Behavior) - 9500 سجل (95%)
# ---------------------------------------------------------
n_normal = 9500

# ساعات العمل الطبيعية (تتركز بين 8 صباحاً و 6 مساءً)
normal_hours = np.random.normal(12, 3, n_normal).clip(8, 18).astype(int)

# احتمالية تغيير الـ IP نادرة جداً (1% فقط)
normal_ip_change = np.random.choice([0, 1], p=[0.99, 0.01], size=n_normal)

# معدل طلبات طبيعي في الدقيقة (مثلاً تصفح طبيعي للنظام)
normal_req_rate = np.random.normal(20, 5, n_normal).clip(5, 50).astype(int)

# محاولات الدخول الفاشلة (غالباً 0، وأحياناً قليلة 1 أو 2 بسبب نسيان الباسوورد)
normal_failed_logins = np.random.choice([0, 1, 2], p=[0.90, 0.08, 0.02], size=n_normal)

normal_df = pd.DataFrame({
    'hour_of_day': normal_hours,
    'ip_change_flag': normal_ip_change,
    'request_rate': normal_req_rate,
    'failed_login_attempts': normal_failed_logins,
    'is_anomaly': 0 # علامة مرجعية لك (0 = طبيعي)
})

# ---------------------------------------------------------
# 2. توليد السلوك الشاذ (Anomalous Behavior) - 500 سجل (5%)
# ---------------------------------------------------------
n_anomaly = 500

# أوقات دخول مريبة (خارج أوقات العمل: منتصف الليل أو الفجر)
anomaly_hours = np.random.choice([0, 1, 2, 3, 4, 20, 21, 22, 23], size=n_anomaly)

# احتمالية عالية لتغيير الـ IP (شائع في هجمات سرقة الجلسات)
anomaly_ip_change = np.random.choice([0, 1], p=[0.2, 0.8], size=n_anomaly)

# معدل طلبات عالي جداً (يحاكي محاولات سحب البيانات Scraping أو هجوم آلي)
anomaly_req_rate = np.random.normal(150, 40, n_anomaly).clip(80, 300).astype(int)

# محاولات دخول فاشلة كثيرة (يحاكي Brute Force)
anomaly_failed_logins = np.random.choice([3, 4, 5, 6, 7], size=n_anomaly)

anomaly_df = pd.DataFrame({
    'hour_of_day': anomaly_hours,
    'ip_change_flag': anomaly_ip_change,
    'request_rate': anomaly_req_rate,
    'failed_login_attempts': anomaly_failed_logins,
    'is_anomaly': 1 # علامة مرجعية لك (1 = اختراق)
})

# ---------------------------------------------------------
# 3. دمج البيانات، خلطها، وحفظها
# ---------------------------------------------------------
# دمج البيانات الطبيعية مع الشاذة وخلطها (Shuffle) لكي لا يحفظ النموذج الترتيب
dataset = pd.concat([normal_df, anomaly_df]).sample(frac=1, random_state=42).reset_index(drop=True)

# حفظ البيانات في ملف CSV
dataset.to_csv('synthetic_iam_dataset.csv', index=False)
print("✅ تم إنشاء ملف 'synthetic_iam_dataset.csv' بنجاح وتوليد 10,000 سجل!")