# واجهة كشف شبكة تجريبية تحمّل النموذج وتقيّم الطلبات الواردة.
import pickle
import pandas as pd
from fastapi import FastAPI, Request, BackgroundTasks

# تعريف الخادم (app) لتجنب خطأ Pylance
app = FastAPI()

# تعريف دالة التنبيه لتجنب خطأ Pylance
def trigger_n8n_soar(event_type, ip, username, risk_score, decision):
    pass # سيتم استدعاء n8n من هنا

# 1. تحميل النموذج في بداية الملف (خارج أي دوال)
try:
    with open('xgb_model_light.pkl', 'rb') as f:
        network_model = pickle.load(f)
    print("✅ XGBoost Network Model loaded successfully")
except Exception as e:
    print(f"⚠️ Error loading XGBoost model: {e}")

# ---------------------------------------------------------

# 2. إنشاء المسار (Endpoint) 
@app.post("/detect/")
async def network_soc_interceptor(request: Request, background_tasks: BackgroundTasks):
    """Layer 1: Network SOC & IPS (XGBoost)"""
    data = await request.json()
    client_ip = data.get("ip_address", request.client.host)
    
    # استخراج الخصائص الثلاثة للشبكة
    spkts = float(data.get("spkts", 0))
    sbytes = float(data.get("sbytes", 0))
    rate = float(data.get("rate", 0))
    
    # التنبؤ اللحظي
    features = pd.DataFrame([{'spkts': spkts, 'sbytes': sbytes, 'rate': rate}])
    prediction = network_model.predict(features)[0]
    
    # في قاعدة بيانات UNSW-NB15، الرقم 1 يعني وجود هجوم (DDoS/Exploit)
    if prediction == 1:
        decision = "Firewall_Block"
        background_tasks.add_task(trigger_n8n_soar, "network_ddos_attack", client_ip, "N/A", 99, decision)
        return {"status": "Threat Detected", "action": decision}
        
    return {"status": "Clean", "action": "Pass"}