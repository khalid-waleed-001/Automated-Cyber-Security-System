import os
import glob
import joblib
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
    roc_auc_score
)

# =====================================
# 1. SET PROJECT PATHS
# =====================================

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATASET_DIR = os.path.join(
    BASE_DIR, "datasets", "CICIDS2017"
)

MODEL_PATH = os.path.join(
    BASE_DIR, "models", "cyber_model.pkl"
)

# =====================================
# 2. LOAD ALL CSV FILES
# =====================================

print("\nLoading CICIDS2017 dataset...")

csv_files = glob.glob(
    os.path.join(DATASET_DIR, "*.csv")
)

if not csv_files:
    raise FileNotFoundError(
        f"No CSV files found in: {DATASET_DIR}"
    )

dataframes = []

for file in csv_files:

    print("Reading:", os.path.basename(file))

    df = pd.read_csv(
        file,
        low_memory=False
    )

    # Clean column names
    df.columns = df.columns.str.strip()

    dataframes.append(df)

# Combine all CSV files
data = pd.concat(
    dataframes,
    ignore_index=True
)

print("\nAll CSV files combined successfully!")

print("Total records:", len(data))

# =====================================
# 3. CLEAN DATASET
# =====================================

data.columns = data.columns.str.strip()

# Find label column
label_column = next(
    (col for col in data.columns
     if col.lower() == "label"),
    None
)

if label_column is None:
    raise ValueError("Label column not found in dataset.")

# Remove duplicate records
data.drop_duplicates(inplace=True)

# Remove rows with missing labels
data.dropna(subset=[label_column], inplace=True)

# Separate features and labels
# =====================================
# CONVERT LABELS TO BINARY
# =====================================

X = data.drop(columns=[label_column])

# Clean original labels
y = data[label_column].astype(str).str.strip()

# Convert labels:
# 0 = Benign
# 1 = Malicious

y = (
    y.str.lower() != "benign"
).astype(int)

print("\nLabel conversion completed!")

print("Label distribution:")
print(y.value_counts())

# =====================================
# 4. LOAD TRAINED MODEL
# =====================================

print("\nLoading trained model...")

bundle = joblib.load(MODEL_PATH)

model = bundle["model"]
expected_features = bundle["features"]

print("Model loaded successfully!")
print("Number of features:", len(expected_features))

print("Model loaded successfully!")

# =====================================
# 5. MATCH MODEL FEATURES
# =====================================

# Use the same feature columns that the model
# received during training, when available.

if hasattr(model, "feature_names_in_"):

    expected_features = list(model.feature_names_in_)

    missing_features = [
        col for col in expected_features
        if col not in X.columns
    ]

    if missing_features:
        raise ValueError(
            f"Missing model features: {missing_features}"
        )

    X = X[expected_features]

# =====================================
# 6. PREPARE TEST DATA
# =====================================

# IMPORTANT:
# This split is valid only if the model was
# trained separately using the corresponding
# training portion and the same preprocessing.

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nDataset prepared successfully!")

print("Training records:", len(X_train))
print("Testing records:", len(X_test))

# =====================================
# 7. MODEL PREDICTIONS
# =====================================

print("\nMaking predictions...")

y_pred = model.predict(X_test)

# =====================================
# 8. EVALUATION METRICS
# =====================================

accuracy = accuracy_score(y_test, y_pred)

precision = precision_score(
    y_test,
    y_pred,
    average="weighted",
    zero_division=0
)

recall = recall_score(
    y_test,
    y_pred,
    average="weighted",
    zero_division=0
)

f1 = f1_score(
    y_test,
    y_pred,
    average="weighted",
    zero_division=0
)

print("\n================================")
print("       MODEL EVALUATION")
print("================================")

print(f"Accuracy  : {accuracy * 100:.2f}%")
print(f"Precision : {precision * 100:.2f}%")
print(f"Recall    : {recall * 100:.2f}%")
print(f"F1 Score  : {f1 * 100:.2f}%")

# =====================================
# 9. CLASSIFICATION REPORT
# =====================================

print("\nCLASSIFICATION REPORT")

print(
    classification_report(
        y_test,
        y_pred,
        zero_division=0
    )
)

# =====================================
# 10. CONFUSION MATRIX
# =====================================

cm = confusion_matrix(
    y_test,
    y_pred,
    labels=model.classes_ if hasattr(model, "classes_") else None
)

plt.figure(figsize=(12, 8))

sns.heatmap(
    cm,
    annot=True,
    fmt="d",
    cmap="Blues"
)

plt.title("CICIDS2017 - Confusion Matrix")
plt.xlabel("Predicted Label")
plt.ylabel("Actual Label")

plt.tight_layout()

output_path = os.path.join(
    BASE_DIR, "models", "confusion_matrix.png"
)

plt.savefig(output_path)

plt.show()

print("\nConfusion matrix saved successfully!")

# =====================================
# 11. ROC-AUC SCORE
# =====================================

try:

    if hasattr(model, "predict_proba"):

        probabilities = model.predict_proba(X_test)

        if len(model.classes_) == 2:

            auc = roc_auc_score(
                y_test,
                probabilities[:, 1],
                labels=model.classes_
            )

        else:

            auc = roc_auc_score(
                y_test,
                probabilities,
                multi_class="ovr",
                average="weighted",
                labels=model.classes_
            )

        print(f"\nROC-AUC Score: {auc:.4f}")

    else:

        print("\nROC-AUC not supported by this model.")

except Exception as error:

    print("\nROC-AUC calculation failed:", error)

# =====================================
# 12. COMPLETION
# =====================================

print("\n================================")
print(" EVALUATION COMPLETED SUCCESSFULLY")
print("================================")