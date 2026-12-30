import pandas as pd
import joblib
import os

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report


X = pd.read_csv(
    "datasets/processed/features.csv"
)

y = pd.read_csv(
    "datasets/processed/labels.csv"
).iloc[:, 0]


# Split the dataset

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)


# Build the ML pipeline

model = Pipeline([
    ("imputer", SimpleImputer(strategy="median")),

    ("classifier", RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced"
    ))
])


# Train

print("Training model...")

model.fit(X_train, y_train)


# Evaluate

predictions = model.predict(X_test)

print("\nClassification Report")

print(
    classification_report(
        y_test,
        predictions,
        zero_division=0
    )
)


# Save model and feature schema

os.makedirs("models", exist_ok=True)

joblib.dump(
    {
        "model": model,
        "features": list(X.columns)
    },
    "models/cyber_model.pkl"
)

print("\nModel saved successfully!")