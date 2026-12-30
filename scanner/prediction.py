import joblib
import pandas as pd

from pathlib import Path
from functools import lru_cache


# =====================================
# 1. PROJECT PATHS
# =====================================

BASE_DIR = Path(__file__).resolve().parent.parent

MODEL_PATH = BASE_DIR / "models" / "cyber_model.pkl"

DATASET_DIR = BASE_DIR / "datasets" / "CICIDS2017"


# =====================================
# 2. LOAD TRAINED MODEL
# =====================================

@lru_cache(maxsize=1)
def load_model():

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Model not found: {MODEL_PATH}"
        )

    bundle = joblib.load(MODEL_PATH)

    if not isinstance(bundle, dict):
        raise ValueError("Invalid model bundle.")

    model = bundle.get("model")
    expected_features = bundle.get("features")

    if model is None or not expected_features:
        raise ValueError("Model or features are missing.")

    if not hasattr(model, "classes_"):
        raise ValueError("Model is not trained.")

    if 1 not in model.classes_:
        raise ValueError("Malicious class 1 not found.")

    if not hasattr(model, "predict_proba"):
        raise ValueError("Model does not support predict_proba.")

    return model, expected_features


# =====================================
# 3. PREDICT ACTIVITY
# =====================================

def predict_activity(features):

    model, expected_features = load_model()

    if not isinstance(features, dict):
        raise TypeError("Features must be a dictionary.")

    missing_features = [
        feature for feature in expected_features
        if feature not in features
    ]

    if missing_features:
        raise ValueError(
            f"Missing required features: {missing_features}"
        )

    data = pd.DataFrame(
        [[features[feature] for feature in expected_features]],
        columns=expected_features
    )

    # Ensure numeric feature values
    data = data.apply(pd.to_numeric, errors="raise")

    prediction = model.predict(data)[0]

    malicious_index = list(model.classes_).index(1)

    probability = model.predict_proba(data)[0][malicious_index]

    risk_score = round(float(probability) * 100, 2)

    return {
        "prediction": (
            "Malicious" if prediction == 1 else "Benign"
        ),
        "risk_score": risk_score,
        "status": "Success"
    }


# =====================================
# 4. FIND CICIDS2017 DATASET
# =====================================

def load_dataset():

    if not DATASET_DIR.exists():
        raise FileNotFoundError(
            f"CICIDS2017 folder not found: {DATASET_DIR}"
        )

    csv_files = list(DATASET_DIR.glob("*.csv"))

    if not csv_files:
        raise FileNotFoundError(
            "No CSV files found in CICIDS2017 folder."
        )

    model, expected_features = load_model()

    for csv_file in csv_files:

        print(f"Checking dataset: {csv_file.name}")

        data = pd.read_csv(
            csv_file,
            low_memory=False
        )

        data.columns = data.columns.str.strip()

        if all(feature in data.columns for feature in expected_features):
            print("Compatible dataset found!")
            return data, csv_file.name

    raise ValueError(
        "No CSV file contains all the features required by the model."
    )


# =====================================
# 5. TEST MODEL USING REAL DATA
# =====================================

def test_dataset():

    model, expected_features = load_model()

    data, filename = load_dataset()

    print("\nDataset:", filename)

    # Identify label column
    label_column = next(
        (
            col for col in data.columns
            if col.strip().lower() == "label"
        ),
        None
    )

    if label_column is None:
        raise ValueError("Dataset label column not found.")

    # Convert features to numeric
    X = data[expected_features].apply(
        pd.to_numeric,
        errors="coerce"
    )

    # Remove invalid rows
    valid_rows = X.notna().all(axis=1)

    X = X.loc[valid_rows]
    labels = data.loc[valid_rows, label_column]

    if X.empty:
        raise ValueError("No valid dataset records found.")

    # Select one benign and one malicious record
    benign_rows = labels.astype(str).str.strip().str.lower() == "benign"

    malicious_rows = ~benign_rows

    samples = []

    if benign_rows.any():
        samples.append(
            ("Benign", X.loc[benign_rows].iloc[0])
        )

    if malicious_rows.any():
        samples.append(
            ("Malicious", X.loc[malicious_rows].iloc[0])
        )

    if not samples:
        raise ValueError("No suitable test records found.")

    print("\n========== PREDICTION RESULTS ==========")

    for actual_label, row in samples:

        features = row.to_dict()

        result = predict_activity(features)

        print("\nActual Activity:", actual_label)
        print("Predicted Activity:", result["prediction"])
        print("Risk Score:", str(result["risk_score"]) + "%")
        print("Status:", result["status"])

    print("\nDataset testing completed!")


# =====================================
# 6. MAIN PROGRAM
# =====================================

if __name__ == "__main__":

    try:

        print("\nLoading Cybersecurity AI Model...")

        load_model()

        print("Model loaded successfully!")

        test_dataset()

    except Exception as error:

        print("\nPrediction Error:", error)