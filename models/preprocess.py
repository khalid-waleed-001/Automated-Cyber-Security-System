import pandas as pd
import glob
import os


DATASET_PATH = "datasets/CICIDS2017"


def load_dataset():

    files = glob.glob(
        os.path.join(DATASET_PATH, "*.csv")
    )

    if not files:
        raise FileNotFoundError(
            "No CICIDS2017 CSV files found!"
        )

    dataframes = []

    for file in files:

        print("Loading:", file)

        df = pd.read_csv(
            file,
            low_memory=False
        )

        df.columns = df.columns.str.strip()

        dataframes.append(df)

    data = pd.concat(
        dataframes,
        ignore_index=True
    )

    return data


def clean_dataset(data):

    data.columns = data.columns.str.strip()

    data = data.drop_duplicates()

    data = data.replace(
        [float("inf"), float("-inf")],
        float("nan")
    )

    data = data.dropna()

    if "Label" not in data.columns:
        raise ValueError(
            "Label column not found in dataset."
        )

    return data


def prepare_features(data):

    # Binary classification:
    # BENIGN = 0, other labels = 1

    y = (
        data["Label"]
        .astype(str)
        .str.strip()
        .str.upper()
        .ne("BENIGN")
        .astype(int)
    )

    X = data.drop(
        columns=["Label"],
        errors="ignore"
    )

    # Keep numerical features for this baseline
    X = X.select_dtypes(
        include=["number"]
    )

    X = X.replace(
        [float("inf"), float("-inf")],
        float("nan")
    )

    # Use training medians for missing values
    X = X.fillna(X.median())

    return X, y


if __name__ == "__main__":

    data = load_dataset()

    print("Original dataset:", data.shape)

    data = clean_dataset(data)

    X, y = prepare_features(data)

    os.makedirs("datasets/processed", exist_ok=True)

    X.to_csv(
        "datasets/processed/features.csv",
        index=False
    )

    y.to_csv(
        "datasets/processed/labels.csv",
        index=False
    )

    print("Preprocessing completed!")
    print("Features:", X.shape)
    print("Labels:", y.shape)