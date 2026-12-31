import joblib
import pandas as pd
import numpy as np

from pathlib import Path
from functools import lru_cache


# =====================================
# 1. PROJECT PATHS
# =====================================

BASE_DIR = Path(__file__).resolve().parent.parent

MODEL_PATH = BASE_DIR / "models" / "cyber_model.pkl"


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

        raise ValueError(
            "Invalid model bundle."
        )

    model = bundle.get("model")

    expected_features = bundle.get("features")

    if model is None or expected_features is None:

        raise ValueError(
            "Model or features are missing."
        )

    expected_features = list(expected_features)

    if not expected_features:

        raise ValueError(
            "Feature list is empty."
        )

    if len(expected_features) != len(set(expected_features)):

        raise ValueError(
            "Duplicate feature names found."
        )

    if not hasattr(model, "classes_"):

        raise ValueError(
            "Model is not trained."
        )

    if 0 not in model.classes_ or 1 not in model.classes_:

        raise ValueError(
            "Model must contain both classes: 0 and 1."
        )

    if not hasattr(model, "predict_proba"):

        raise ValueError(
            "Model does not support predict_proba."
        )

    return model, expected_features


# =====================================
# 3. GET EXPECTED FEATURES
# =====================================

def get_expected_features():

    model, expected_features = load_model()

    return expected_features.copy()


# =====================================
# 4. PREDICT SECURITY ACTIVITY
# =====================================

def predict_activity(features):

    model, expected_features = load_model()

    if not isinstance(features, dict):

        raise TypeError(
            "Features must be provided as a dictionary."
        )

    # Check missing features
    missing_features = [

        feature for feature in expected_features

        if feature not in features

    ]

    if missing_features:

        raise ValueError(
            f"Missing required features: {missing_features}"
        )

    # Arrange features in training order
    data = pd.DataFrame(

        [[features[feature] for feature in expected_features]],

        columns=expected_features

    )

    # Convert values into numeric format
    data = data.apply(

        pd.to_numeric,

        errors="raise"

    )

    # Check invalid values
    if data.isnull().any().any():

        raise ValueError(
            "Missing values found in input features."
        )

    if not np.isfinite(data.to_numpy(dtype=float)).all():

        raise ValueError(
            "Infinite or invalid feature values detected."
        )

    # ML prediction
    prediction = model.predict(data)[0]

    # Calculate malicious probability
    probabilities = model.predict_proba(data)[0]

    malicious_index = list(model.classes_).index(1)

    malicious_probability = probabilities[malicious_index]

    risk_score = round(

        float(malicious_probability) * 100,

        2

    )

    # Convert prediction into readable output
    if prediction == 1:

        activity = "Malicious"

    else:

        activity = "Benign"

    return {

        "prediction": activity,

        "risk_score": risk_score,

        "status": "Success"

    }


# =====================================
# 5. TEST PREDICTION MODULE
# =====================================

if __name__ == "__main__":

    try:

        print("\nLoading Cybersecurity AI Model...")

        model, expected_features = load_model()

        print("Model loaded successfully!")

        print("\nTotal Required Features:", len(expected_features))

        print("\nRequired Features:")

        for feature in expected_features:

            print("-", feature)

        print("\nPrediction module is ready!")

    except Exception as error:

        print("\nPrediction Error:", error)
