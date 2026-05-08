import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
import joblib

print("Loading dataset...")

# Load dataset
data = pd.read_csv("malicious_phish.csv")

print(data.head())

# Convert labels
data['label'] = data['type'].apply(
    lambda x: 0 if x == 'benign' else 1
)

print("\nLabel Counts:")
print(data['label'].value_counts())

# Feature extraction
def extract_features(url):
    features = []

    # URL length
    features.append(len(url))

    # Count dots
    features.append(url.count('.'))

    # Count hyphens
    features.append(url.count('-'))

    # Count @
    features.append(url.count('@'))

    # Count digits
    features.append(sum(c.isdigit() for c in url))

    # HTTPS
    features.append(1 if "https" in url else 0)

    # Suspicious words
    suspicious_words = [
        "login",
        "verify",
        "secure",
        "account",
        "update",
        "bank",
        "paypal",
        "free"
    ]

    features.append(
        1 if any(word in url.lower() for word in suspicious_words) else 0
    )

    return features

print("\nExtracting features...")

X = data['url'].apply(extract_features).tolist()
y = data['label'].astype(int)

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42
)

print("\nTraining model...")

# Train model
model = RandomForestClassifier(
    n_estimators=100,
    random_state=42
)

model.fit(X_train, y_train)

# Accuracy
y_pred = model.predict(X_test)

accuracy = accuracy_score(y_test, y_pred)

print(f"\nAccuracy: {accuracy * 100:.2f}%")

# Save model
joblib.dump(model, "phishing_model.pkl")

print("\nModel saved successfully!")