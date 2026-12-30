import pandas as pd


# =====================================
# 1. EXTRACT NETWORK FEATURES
# =====================================

def extract_features(event):

    if not isinstance(event, dict):
        raise TypeError("Event must be a dictionary.")

    # Check whether network-flow features exist
    if "features" not in event:
        raise ValueError(
            "Network-flow features are missing from the event."
        )

    features = event["features"]

    if not isinstance(features, dict):
        raise TypeError(
            "Network features must be provided as a dictionary."
        )

    if not features:
        raise ValueError("No network features received.")

    # Convert feature values into numeric format
    extracted_features = {}

    for name, value in features.items():

        try:
            extracted_features[name] = float(value)

        except (ValueError, TypeError):
            raise ValueError(
                f"Invalid numeric value for feature: {name}"
            )

    return extracted_features


# =====================================
# 2. VALIDATE NETWORK FEATURES
# =====================================

def validate_features(features, expected_features):

    missing_features = [
        feature for feature in expected_features
        if feature not in features
    ]

    if missing_features:
        raise ValueError(
            f"Missing network features: {missing_features}"
        )

    return True


# =====================================
# 3. TEST FEATURE EXTRACTION
# =====================================

if __name__ == "__main__":

    sample_event = {

        "source_ip": "192.168.101.4",

        "event_type": "network_activity",

        "features": {

            "Protocol": 6,
            "Flow Duration": 120000,
            "Total Fwd Packets": 10,
            "Total Backward Packets": 8,
            "Fwd Packets Length Total": 1200,
            "Bwd Packets Length Total": 900,
            "Flow Bytes/s": 1500.5,
            "Flow Packets/s": 25.5

        }
    }

    try:

        result = extract_features(sample_event)

        print("\n========== EXTRACTED FEATURES ==========")

        for name, value in result.items():
            print(f"{name}: {value}")

        print("\nFeature extraction completed!")

    except Exception as error:

        print("\nFeature Extraction Error:", error)