# يستعرض أول صفوف الداتا وأسماء الأعمدة لفهم شكل الملف قبل التدريب.
import pandas as pd
# يقرأ ملف CSV ويطبع معلومات سريعة عنه دون تعديل بياناته.
df = pd.read_csv('UNSW_NB15_training-set.csv')
print('Data Shape:', df.shape)
print(df.head())
