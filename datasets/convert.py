import glob
import os
import pandas as pd

folder = "datasets/CICIDS2017"
parquet_files = glob.glob(os.path.join(folder, "*.parquet"))

for file in parquet_files:
  df = pd.read_parquet(file)
  csv_path = file.replace(".parquet", ".csv")
  df.to_csv(csv_path, index=False)
  print(f"Converted: {os.path.basename(csv_path)}")