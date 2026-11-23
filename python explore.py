import pandas as pd

# قراءة ملف البيانات الذي قمت بتحميله
file_path = 'UNSW_NB15_training-set.csv' 
df = pd.read_csv(file_path)

print("شكل البيانات (صفوف، أعمدة):", df.shape)
print("\nأول 5 صفوف من البيانات:")
print(df.head())
