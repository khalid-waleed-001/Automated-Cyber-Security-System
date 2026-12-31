import glob
import os

from datetime import datetime, timezone
from uuid import uuid4

import pandas as pd


# =====================================
# 1. IMPORT PROJECT MODULES
# =====================================

try:

    from .feature_extraction import extract_features

    from .prediction import predict_activity, get_expected_features

except ImportError:

    from scanner.feature_extraction import extract_features

    from prediction import predict_activity, get_expected_features


# =====================================
# 2. SET PROJECT PATHS
# =====================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

CICIDS_DIR = os.path.join(
    BASE_DIR,
    "datasets",
    "CICIDS2017"
)


# =====================================
# 3. SCAN SECURITY EVENT
# =====================================

def scan_event(event):

    # Validate incoming event
    if not isinstance(event, dict):

        raise TypeError(
            "Security event must be a dictionary."
        )

    if not event:

        raise ValueError(
            "Empty security event received."
        )

    # Generate unique incident ID
    event_id = str(uuid4())

    # Get event information
    source_ip = event.get(
        "source_ip", "Unknown"
    )

    event_type = event.get(
        "event_type", "Unknown"
    )

    # =====================================
    # STEP 1: FEATURE EXTRACTION
    # =====================================

    print("\n[1] Extracting network features...")

    features = extract_features(event)

    if not isinstance(features, dict):

        raise TypeError(
            "Feature extraction must return a dictionary."
        )

    if not features:

        raise ValueError(
            "No network features extracted."
        )

    print(
        f"Successfully extracted {len(features)} features."
    )

    # =====================================
    # STEP 2: ML PREDICTION
    # =====================================

    print("\n[2] Sending features to ML model...")

    prediction_result = predict_activity(features)

    if not isinstance(prediction_result, dict):

        raise ValueError(
            "Invalid prediction result."
        )

    if "prediction" not in prediction_result:

        raise ValueError(
            "Prediction result is missing prediction."
        )

    if "risk_score" not in prediction_result:

        raise ValueError(
            "Prediction result is missing risk score."
        )

    prediction = prediction_result["prediction"]

    if prediction not in ["Benign", "Malicious"]:

        raise ValueError(
            "Unknown ML prediction returned."
        )

    risk_score = float(
        prediction_result["risk_score"]
    )

    if not 0 <= risk_score <= 100:

        raise ValueError(
            "Invalid risk score."
        )

    print("ML prediction completed successfully.")

    # =====================================
    # STEP 3: GENERATE SCAN REPORT
    # =====================================

    result = {

        "event_id": event_id,

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "source_ip": source_ip,

        "event_type": event_type,

        "prediction": prediction,

        "risk_score": risk_score,

        "status": "Success"

    }

    return result


# =====================================
# 4. LOAD TEST EVENT FROM CICIDS2017
# =====================================

def load_test_event():

    print("\nSearching CICIDS2017 dataset...")

    if not os.path.exists(CICIDS_DIR):

        raise FileNotFoundError(
            f"CICIDS2017 folder not found: {CICIDS_DIR}"
        )

    csv_files = glob.glob(
        os.path.join(CICIDS_DIR, "*.csv")
    )

    if not csv_files:

        raise FileNotFoundError(
            "No CSV files found in CICIDS2017 folder."
        )

    # Get expected model features
    expected_features = get_expected_features()

    # Search for compatible dataset
    for csv_file in csv_files:

        print(
            f"Checking: {os.path.basename(csv_file)}"
        )

        df = pd.read_csv(
            csv_file,
            nrows=100,
            low_memory=False
        )

        df.columns = df.columns.str.strip()

        # Check whether dataset contains all model features
        if not all(
            feature in df.columns
            for feature in expected_features
        ):

            continue

        # Select one row with valid numeric features
        numeric_data = df[
            expected_features
        ].apply(
            pd.to_numeric,
            errors="coerce"
        )

        valid_rows = numeric_data.notna().all(axis=1)

        if not valid_rows.any():

            continue

        sample = numeric_data.loc[
            valid_rows
        ].iloc[0]

        # Build security event
        event = {

            "source_ip": "Dataset_Test",

            "event_type": "network_activity",

            "features": sample.to_dict()

        }

        print("Compatible dataset found!")

        return event

    raise ValueError(
        "No compatible CICIDS2017 dataset found. "
        "Check your model feature names and dataset columns."
    )


# =====================================
# 5. TEST COMPLETE SCANNER
# =====================================

if __name__ == "__main__":

    try:

        print("\n================================")

        print(" AI CYBERSECURITY SCANNER ")

        print("================================")

        # Load sample security event
        sample_event = load_test_event()

        # Send event through complete pipeline
        result = scan_event(sample_event)

        # Display final scan report
        print("\n========== SECURITY SCAN REPORT ==========")

        for key, value in result.items():

            print(f"{key}: {value}")

        print("\n================================")

        print(" SCAN COMPLETED SUCCESSFULLY ")

        print("================================")

    except Exception as error:

        print("\n========== SCANNER ERROR ==========")

        print(error)