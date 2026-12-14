# دليل أوامر SentinelX على Windows

افتح PowerShell داخل مجلد المشروع بعد فكّ الضغط. انسخ أوامر القسم المطلوب فقط. السطور التي تبدأ بـ `#` تعليقات توضح وظيفة الأمر.

## 1. تجهيز الجهاز أول مرة

```powershell
# تأكد أن Python 3.13 إصدار 64 بت متاح
py -3.13 -c "import sys; print(sys.version, sys.maxsize > 2**32)"

# أنشئ بيئة مستقلة على الجهاز الجديد
py -3.13 -m venv .venv

# اختر مفسر Python. نفّذ هذا السطر في كل نافذة PowerShell جديدة داخل المشروع.
# يدعم .venv في نسخة التسليم وvenv في مجلد التطوير الحالي.
$py = if (Test-Path '.\.venv\Scripts\python.exe') { '.\.venv\Scripts\python.exe' } else { '.\venv\Scripts\python.exe' }

# ثبّت المكتبات المطلوبة للإصدار الحالي ثم تحقق منها
& $py -m pip install -r requirements-runtime.txt
& $py -m pip check
```

## 2. التشغيل اليومي بترمينال واحد

افتح Docker Desktop وانتظر بدء المحرك. لو المشروع شغال بالفعل، افتح رابط الداشبورد مباشرة.

```powershell
# شغّل Redis في الخلفية
docker compose up -d redis

# شغّل الباك والفرونت معًا بمفتاح مشترك. اترك النافذة مفتوحة.
& $py start_sentinelx.py
```

افتح [الداشبورد وتسجيل الدخول](http://127.0.0.1:8501) أو [توثيق FastAPI](http://127.0.0.1:8001/docs). على جهاز جديد، اتبع تعليمات إنشاء الأدمن في شاشة الدخول. على جهازك الحالي استخدم حسابك المحفوظ.

## 3. تشغيل الباك والفرونت كل واحد لوحده

استخدم هذا المسار عند التطوير أو تشغيل المستشعر الخارجي. لا تبدأ نسخة ثانية على نفس المنافذ. شغّل Redis أولًا. افتح نافذتين، ونفّذ سطر اختيار `$py` من القسم الأول في كل نافذة.

```powershell
# في كل نافذة: أدخل نفس مفتاح API الخاص الذي تختاره للبوابة. الإدخال مخفي.
# ده مفتاح الربط بين الخدمات، وهو مستقل عن باسورد الأدمن وكود Authenticator.
$secret = Read-Host 'Gateway API key' -AsSecureString
$env:SENTINELX_API_KEY = [System.Net.NetworkCredential]::new('', $secret).Password
$env:SENTINELX_API_URL = 'http://127.0.0.1:8001'
$env:SENTINELX_REDIS_URL = 'redis://127.0.0.1:6379/0'
```

```powershell
# النافذة الأولى فقط: شغّل الباك FastAPI محليًا
& $py -m uvicorn sentinelx_unified_gateway:app --host 127.0.0.1 --port 8001
```

```powershell
# النافذة الثانية فقط: شغّل الفرونت Streamlit محليًا
& $py -m streamlit run sentinelx_live_dashboard.py --server.address=127.0.0.1 --server.port=8501
```

## 4. التحقق من التشغيل وعرض اللوجات

```powershell
# من نافذة ثالثة: اعرض حالة خدمات Docker ثم تحقق من استجابة Redis
docker compose ps
docker compose exec redis redis-cli ping

# تحقق من استجابة الباك والفرونت
Invoke-RestMethod 'http://127.0.0.1:8001/'
Invoke-RestMethod 'http://127.0.0.1:8501/_stcore/health'

# بعد إعداد المفتاح في النافذة الثالثة بنفس طريقة القسم 3: اختبر Redis والنماذج واقرأ العدادات
$headers = @{ 'X-API-Key' = $env:SENTINELX_API_KEY }
Invoke-RestMethod 'http://127.0.0.1:8001/ready' -Headers $headers
Invoke-RestMethod 'http://127.0.0.1:8001/stats' -Headers $headers

# تابع رسائل Redis؛ Ctrl+C ينهي المتابعة فقط. لوجات الباك والفرونت تظهر في نوافذ التشغيل.
docker compose logs --follow redis
```

## 5. المستشعر والديمو والاختبارات

نفّذ سطر اختيار `$py` في نافذة مستقلة. المستشعر والمحاكاة يتصلان بالبوابة الحالية ويحتاجان نفس مفتاحها وعنوانها من القسم 3. لو استخدمت المشغّل الموحّد وعايز توصل له من أداة خارجية، عيّن المفتاح قبل بدء المشغّل.

```powershell
# مع Npcap مثبت على Windows: اعرض كروت الشبكة واختَر رقم الكارت المطلوب
& $py -c "from scapy.all import conf; print(conf.ifaces)"
$iface = [int](Read-Host 'Network interface index')

# راقب الكارت 60 ثانية وأرسل قياساته للبوابة
& $py sensor_live.py --iface $iface --duration 60

# ديمو التقييم بمدخلات اصطناعية؛ يكتب أحداثًا ويغيّر العدادات في البوابة الحالية
& $py simulate_attack.py --require-models

# اختبر البوابة وقرارات الوصول وMFA في بيئة اختبار مع Redis
& $py sentinelx_gateway_demo_check.py

# اختبر دورة مستشعر loopback حتى عرض الحدث في الداشبورد؛ يتطلب Npcap
& $py sentinelx_soc_live_check.py

# اختبر سياسة الوصول باستخدام خدمة HTTP محلية مؤقتة
& $py sentinelx_api_forwarding_lab.py

# اختبر TOTP تلقائيًا مع Redis
& $py sentinelx_mfa_case.py --self-test

# افتح ديمو Authenticator تفاعليًا مع بوابة مؤقتة
& $py sentinelx_mfa_case.py

# نسخة التطوير: شغّل معاينة التوجيه المحلية وافتح http://127.0.0.1:8013/demo/summary
& $py sentinelx_forward_preview.py
```

## 6. تدريب النماذج وتقييمها — نسخة التطوير فقط

الديمو يستخدم النماذج الجاهزة. أوامر التدريب التالية تكتب ملفات النماذج والتقارير داخل المشروع، وتحتاج ملفات CSV الأصلية. شغّلها في نسخة تطوير لو عايز تحتفظ بنماذج العرض الحالية.

```powershell
# تدريب نموذج الشبكة من UNSW_NB15_training-set.csv
& $py train_light.py

# تدريب UEBA v2 من train_data.csv ثم مقارنة النموذجين
& $py train_ueba_v2.py
& $py compare_ueba.py

# تثبيت LightGBM الاختياري وتشغيل مقارنة الشبكة مع XGBoost
& $py -m pip install lightgbm
& $py sentinelx_compare_network_models.py
```

## 7. الخدمات الاختيارية والإيقاف

```powershell
# شغّل RabbitMQ إذا كنت تستخدم التكامل الاختياري؛ لتفعيله للبوابة اضبط المتغير قبل تشغيل الباك
docker compose up -d rabbitmq
$env:SENTINELX_ENABLE_RABBITMQ = 'true'

# أوقف RabbitMQ بعد التجربة
docker compose stop rabbitmq

# أوقف المشغّل الموحّد بالضغط على Ctrl+C، أو اضغط Ctrl+C في كل نافذة عند التشغيل المنفصل.
# بعد إيقاف التطبيق، أوقف Redis من مجلد المشروع
docker compose stop redis
```

SQLite تُفتح تلقائيًا من الباك. صفحات XAI وIAM وUEBA وMFA والتقارير تشتغل ضمن Streamlit. MongoDB تخص النسخة القديمة، وPostgreSQL خدمة اختيارية في Compose؛ التشغيل المعتاد للنسخة الموحّدة يحتاج Redis فقط.
