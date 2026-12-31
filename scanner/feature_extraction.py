import math

from scanner.prediction import get_expected_features


# =====================================
# 1. EXTRACT NETWORK FEATURES
# =====================================

def extract_features(event):

    if not isinstance(event, dict):

        raise TypeError(
            "Security event must be a dictionary."
        )

    # Check network features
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

        raise ValueError(
            "No network features received."
        )

    # Get features required by trained ML model
    expected_features = get_expected_features()

    extracted_features = {}

    # =====================================
    # 2. CHECK REQUIRED FEATURES
    # =====================================

    missing_features = [

        feature for feature in expected_features

        if feature not in features

    ]

    if missing_features:

        raise ValueError(
            f"Missing required network features: {missing_features}"
        )

    # =====================================
    # 3. CONVERT FEATURES TO NUMERIC
    # =====================================

    for feature in expected_features:

        value = features[feature]

        try:

            numeric_value = float(value)

        except (ValueError, TypeError):

            raise ValueError(
                f"Invalid numeric value for feature: {feature}"
            )

        # Check infinite and invalid values
        if not math.isfinite(numeric_value):

            raise ValueError(
                f"Invalid or infinite value for feature: {feature}"
            )

        extracted_features[feature] = numeric_value

    return extracted_features


# =====================================
# 4. VALIDATE NETWORK FEATURES
# =====================================

def validate_features(features, expected_features=None):

    if not isinstance(features, dict):

        raise TypeError(
            "Features must be provided as a dictionary."
        )

    if expected_features is None:

        expected_features = get_expected_features()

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
# 5. TEST FEATURE EXTRACTION
# =====================================

if __name__ == "__main__":

    try:

        print("\nLoading required ML features...")

        expected_features = get_expected_features()

        print(
            f"Total required features: {len(expected_features)}"
        )

        # Sample event structure
        sample_event = {

            "source_ip": "192.168.101.4",

            "event_type": "network_activity",

            "features": {

                # Replace these sample values with
                # actual network-flow measurements.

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

        # Extract network features
        result = extract_features(sample_event)

        # Validate extracted features
        validate_features(result, expected_features)

        print("\n========== EXTRACTED FEATURES ==========")

        for name, value in result.items():

            print(f"{name}: {value}")

        print("\nFeature extraction completed successfully!")

    except Exception as error:

        print("\nFeature Extraction Error:", error)
