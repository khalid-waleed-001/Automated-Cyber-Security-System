import pandas as pd
import glob
import os

from scanner.scanner import scan_event
from scanner.prediction import get_expected_features


# =====================================
# 1. PROJECT DATASET PATH
# =====================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATASET_DIR = os.path.join(
    BASE_DIR,
    "datasets",
    "CICIDS2017"
)


# =====================================
# 2. LOAD CICIDS2017 DATASET
# =====================================

def load_sample_event():

    print("\nLoading CICIDS2017 dataset...")

    csv_files = glob.glob(
        os.path.join(DATASET_DIR, "*.csv")
    )

    if not csv_files:

        raise FileNotFoundError(
            "No CICIDS2017 CSV files found."
        )

    expected_features = get_expected_features()

    for csv_file in csv_files:

        print("Checking:", os.path.basename(csv_file))

        df = pd.read_csv(
            csv_file,
            nrows=100,
            low_memory=False
        )

        df.columns = df.columns.str.strip()

        # Check model feature compatibility
        if not all(
            feature in df.columns
            for feature in expected_features
        ):

            continue

        # Extract required network features
        features_df = df[expected_features].apply(
            pd.to_numeric,
            errors="coerce"
        )

        # Find a valid network flow
        valid_rows = features_df.notna().all(axis=1)

        if not valid_rows.any():

            continue

        sample_features = features_df.loc[
            valid_rows
        ].iloc[0].to_dict()

        # Build security event
        event = {

            "source_ip": "192.168.56.101",

            "event_type": "network_activity",

            "features": sample_features

        }

        print("Compatible dataset found!")

        return event

    raise ValueError(
        "No compatible dataset record found."
    )


# =====================================
# 3. TEST COMPLETE SCANNER
# =====================================

def test_scanner():

    print("\n===================================")

    print(" AI CYBERSECURITY SCANNER TEST ")

    print("===================================")

    # Load sample security event
    event = load_sample_event()

    print("\nSending security event to scanner...")

    # Send event to scanner
    result = scan_event(event)

    # Display results
    print("\n========== SCANNER TEST RESULT ==========")

    for key, value in result.items():

        print(f"{key}: {value}")

    print("\n===================================")

    if result.get("status") == "Success":

        print("SCANNER TEST COMPLETED SUCCESSFULLY!")

    else:

        print("SCANNER TEST FAILED!")

    print("===================================")


# =====================================
# 4. MAIN PROGRAM
# =====================================

if __name__ == "__main__":

    try:

        test_scanner()

    except Exception as error:

        print("\nTEST ERROR:", error)