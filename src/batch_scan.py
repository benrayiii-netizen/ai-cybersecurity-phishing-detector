
import pandas as pd
import joblib
from datetime import datetime

pd.set_option("display.max_columns", None)
pd.set_option("display.width", 200)
pd.set_option("display.max_colwidth", 80)

model = joblib.load("models/phishing_model.pkl")
vectorizer = joblib.load("models/vectorizer.pkl")

INPUT_FILE = "data/raw/phishing_email.csv"
OUTPUT_FILE = "data/processed/batch_predictions.csv"
ALERT_FILE = "data/processed/high_priority_alerts.csv"
TEXT_COLUMN = "text_combined"
NOISY_TERMS = {
    "yo", "hey", "man", "men", "love", "life", "ti", "com", "www", "http",
    "net", "org", "email", "free"
}

REPORT_FILE = "data/processed/analyst_report.csv"


SECURITY_TERMS = {
    "account", "login", "verify", "password", "secure", "security",
    "bank", "credit", "card", "payment", "invoice", "order",
    "click", "link", "update", "confirm", "urgent", "suspended",
    "locked", "limited", "citibank", "paypal", "amazon", "phone"
}

def categorize_alert(indicators):
    indicators_set = set(indicators.split(", "))

    if {"account", "login", "password", "verify", "secure"} & indicators_set:
        return "Credential Theft"

    if {"credit", "card", "payment", "invoice", "order"} & indicators_set:
        return "Financial Scam"

    if {"click", "link", "http"} & indicators_set:
        return "Suspicious Link"

    if {"free", "buy", "offer", "discount", "sale"} & indicators_set:
        return "Spam/Marketing"

    return "General Phishing"

TEST_MODE = True
TEST_ROWS = 2000

def get_confidence_level(confidence):
    if confidence >= 95:
        return "High"
    elif confidence >= 80:
        return "Medium"
    else:
        return "Low"

def explain_prediction(text, prediction, top_n=5):
    feature_names = vectorizer.get_feature_names_out()
    text_vec = vectorizer.transform([str(text)])
    coefficients = model.coef_[0]

    scores = text_vec.toarray()[0] * coefficients

    if prediction == 1:
        top_indices = scores.argsort()[::-1]
        candidates = [
            feature_names[i]
            for i in top_indices
            if scores[i] > 0 and feature_names[i] not in NOISY_TERMS
        ]
    else:
        top_indices = scores.argsort()
        candidates = [
            feature_names[i]
            for i in top_indices
            if scores[i] < 0 and feature_names[i] not in NOISY_TERMS
        ]

    security_indicators = [term for term in candidates if term in SECURITY_TERMS]
    fallback_indicators = [term for term in candidates if term not in SECURITY_TERMS]

    indicators = security_indicators + fallback_indicators

    return ", ".join(indicators[:top_n])

print("Loading data...")
df = pd.read_csv(INPUT_FILE)

if TEST_MODE:
    df = df.head(TEST_ROWS)
    print(f"TEST MODE ON: scanning first {TEST_ROWS} emails")

print("Transforming text...")
X_vec = vectorizer.transform(df[TEXT_COLUMN].astype(str))

print("Running predictions...")
predictions = model.predict(X_vec)
probabilities = model.predict_proba(X_vec)

print("Adding results...")
df["prediction"] = predictions
df["confidence"] = probabilities.max(axis=1) * 100
df["confidence_level"] = df["confidence"].apply(get_confidence_level)

print("Saving full results...")
df.to_csv(OUTPUT_FILE, index=False)

total = len(df)
phishing = (df["prediction"] == 1).sum()
legit = (df["prediction"] == 0).sum()
high_conf = (df["prediction"] == 1).sum()
phishing_ratio = (phishing / total) * 100

alerts = df[df["prediction"] == 1]

print("Saving high priority alerts...")
alerts.to_csv(ALERT_FILE, index=False)

top_alerts = alerts.sort_values(by="confidence", ascending=False).head(10).copy()
top_alerts["alert_timestamp"] = datetime.now()

print("Explaining top alerts...")
top_alerts["top_indicators"] = [
    explain_prediction(text, pred)
    for text, pred in zip(top_alerts[TEXT_COLUMN], top_alerts["prediction"])
]

top_alerts["category"] = top_alerts["top_indicators"].apply(categorize_alert)

analyst_report = top_alerts[
    ["alert_timestamp", TEXT_COLUMN, "confidence", "top_indicators", "category"]
]

analyst_report.to_csv(REPORT_FILE, index=False)

# Category summary
category_counts = top_alerts["category"].value_counts()

print("\n📊 ALERT CATEGORY SUMMARY:")
for category, count in category_counts.items():
    print(f"{category}: {count}")


print("\n================ SOC REPORT ================")
print(f"Timestamp: {datetime.now()}")
print(f"Total Emails Scanned: {total}")
print(f"Phishing Detected: {phishing}")
print(f"Legitimate Emails: {legit}")
print(f"Phishing Rate: {phishing_ratio:.2f}%")
print(f"Phishing Alerts for Review: {high_conf}")
print(f"Full results saved to: {OUTPUT_FILE}")
print(f"High priority alerts saved to: {ALERT_FILE}")
print(f"Analyst report saved to: {REPORT_FILE}")
print("============================================\n")

print("🔴 TOP 10 HIGHEST RISK PHISHING EMAILS:")
print(top_alerts[[TEXT_COLUMN, "confidence", "top_indicators", "category"]])