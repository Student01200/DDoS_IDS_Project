
import pandas as pd
import joblib

# Load the trained model and its feature names
saved = joblib.load("random_forest_20_features.joblib")
features = list(saved["features"])

# Load training and live traffic data
train = pd.read_csv(
    "training_sample.csv",
    usecols=features + ["Label"]
)

live = pd.read_csv(
    "live_flow_features.csv",
    usecols=features
)

# Select only benign training records
benign = train[
    train["Label"].astype(str).str.strip().str.upper() == "BENIGN"
].copy()

print("=== DATASET COUNTS ===")
print("Training rows:", len(train))
print("BENIGN training rows:", len(benign))
print("Live flows:", len(live))

if benign.empty:
    raise ValueError("No BENIGN records found in training data.")

# Compare the median of each feature
results = []

for feature in features:
    results.append({
        "Feature": feature,
        "BENIGN Median": benign[feature].median(),
        "Live Median": live[feature].median()
    })

comparison = pd.DataFrame(results)

print("\n=== FEATURE COMPARISON ===")
print(comparison.to_string(index=False))

comparison.to_csv(
    "benign_live_comparison.csv",
    index=False
)

print("\nSaved: benign_live_comparison.csv")
