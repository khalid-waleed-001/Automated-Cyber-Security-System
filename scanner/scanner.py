import glob
import os
from datetime import datetime, timezone
from uuid import uuid4

import pandas as pd

try:
    from .feature_extraction import extract_features
    from .prediction import predict_activity
except ImportError:
    from feature_extraction import extract_features
    from prediction import predict_activity


# =====================================
# 1. SET PROJECT PATHS
# =====================================

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CICIDS_DIR = os.path.join(BASE_DIR, "datasets", "CICIDS2017")


# =====================================
# 2. SCAN SECURITY EVENT
# =====================================

def scan_event(event):

    # Validate event
    if not isinstance(event, dict):
        raise TypeError("Event must be a dictionary.")

    if not event:
        raise ValueError("Empty security event received.")

    # Generate incident ID
    event_id = str(uuid4())

    # Extract event information
    source_ip = event.get("source_ip", "Unknown")
    event_type = event.get("event_type", "Unknown")

    # Extract network traffic features
    features = extract_features(event)

    if not isinstance(features, dict):
        raise TypeError(
            "Feature extraction must return a dictionary."
        )

    if not features:
        raise ValueError(
            "No network features extracted from event."
        )

    # Run AI prediction
    prediction_result = predict_activity(features)

    # Validate prediction result
    if not isinstance(prediction_result, dict):
        raise ValueError("Invalid prediction result.")

    # Build final scan report
    result = {
        "event_id": event_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": source_ip,
        "event_type": event_type,
        "prediction": prediction_result["prediction"],
        "risk_score": prediction_result["risk_score"],
        "status": prediction_result.get("status", "Success")
    }

    return result


# =====================================
# 3. TEST SCANNER
# =====================================

if __name__ == "__main__":

    try:
        print("\nStarting Cybersecurity Scanner...")

        # Automatically find the first CSV file inside datasets/CICIDS2017/
        csv_files = glob.glob(os.path.join(CICIDS_DIR, "*.csv"))
        if not csv_files:
            raise FileNotFoundError(
                f"No CSV files found in: {CICIDS_DIR}"
            )

        # Load just 1 row for testing
        df = pd.read_csv(csv_files[0], nrows=1)
        df.columns = df.columns.str.strip()

        # Drop the Label column and convert the row to a dictionary
        sample_features = (
            df.drop(columns=["Label", "label"], errors="ignore")
            .iloc[0]
            .to_dict()
        )

        sample_event = {
            "source_ip": "192.168.101.4",
            "event_type": "network_activity",
            "features": sample_features,
        }

        result = scan_event(sample_event)

        print("\n========== SECURITY SCAN REPORT ==========")

        for key, value in result.items():
            print(f"{key}: {value}")

        print("\nScan completed successfully!")

    except Exception as error:

        print("\nScanner Error:", error)