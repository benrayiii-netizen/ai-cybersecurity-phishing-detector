import csv
import os
from datetime import datetime

import joblib
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

model = joblib.load("models/phishing_model.pkl")
vectorizer = joblib.load("models/vectorizer.pkl")

app = FastAPI(title="AI Phishing Detection API")

LOG_FILE = "logs/api_logs.csv"
API_KEY = os.getenv("API_KEY")
if not API_KEY:
    raise ValueError("API_KEY environment variable not set")

NOISY_TERMS = {
    "yo", "hey", "man", "men", "love", "life", "ti", "com", "www", "http",
    "net", "org", "email", "free"
}

SECURITY_TERMS = {
    "account", "login", "verify", "password", "secure", "security",
    "bank", "credit", "card", "payment", "invoice", "order",
    "click", "link", "update", "confirm", "urgent", "suspended",
    "locked", "limited", "citibank", "paypal", "amazon", "phone"
}

class EmailRequest(BaseModel):
    email: str

def get_confidence_level(confidence):
    if confidence >= 95:
        return "High"
    elif confidence >= 80:
        return "Medium"
    else:
        return "Low"

def get_severity(prediction, confidence):
    if prediction == "phishing" and confidence >= 95:
        return "Critical"
    elif prediction == "phishing" and confidence >= 80:
        return "High"
    elif prediction == "phishing":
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

    return (security_indicators + fallback_indicators)[:top_n]

def categorize_alert(indicators):
    indicators_set = set(indicators)

    if {"account", "login", "password", "verify", "secure"} & indicators_set:
        return "Credential Theft"

    if {"credit", "card", "payment", "invoice", "order"} & indicators_set:
        return "Financial Scam"

    if {"click", "link", "http"} & indicators_set:
        return "Suspicious Link"

    if {"free", "buy", "offer", "discount", "sale"} & indicators_set:
        return "Spam/Marketing"

    return "General Phishing"

def log_prediction(email, prediction, confidence, confidence_level, indicators, category, severity):
    os.makedirs("logs", exist_ok=True)
    file_exists = os.path.isfile(LOG_FILE)

    with open(LOG_FILE, mode="a", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)

        if not file_exists:
            writer.writerow([
                "timestamp",
                "email",
                "prediction",
                "confidence",
                "confidence_level",
                "top_indicators",
                "category",
                "severity"
            ])

        writer.writerow([
            datetime.now(),
            email,
            prediction,
            confidence,
            confidence_level,
            ", ".join(indicators),
            category,
            severity
        ])

def verify_api_key(x_api_key: str):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
@app.get("/")
def home():
    return {"message": "AI Phishing Detection API is running"}

@app.post("/predict")
def predict_email(request: EmailRequest, x_api_key: str = Header(None)):
    verify_api_key(x_api_key)
    text = request.email

    text_vec = vectorizer.transform([text])
    prediction = int(model.predict(text_vec)[0])
    probabilities = model.predict_proba(text_vec)[0]
    confidence = float(max(probabilities) * 100)
    confidence_level = get_confidence_level(confidence)
    indicators = explain_prediction(text, prediction)

    if prediction == 1:
        label = "phishing"
        category = categorize_alert(indicators)
    else:
        label = "legitimate"
        category = "Not Applicable"

    rounded_confidence = round(confidence, 2)
    severity = get_severity(label, rounded_confidence)

    log_prediction(
        text,
        label,
        rounded_confidence,
        confidence_level,
        indicators,
        category,
        severity
    )

    return {
        "prediction": label,
        "confidence": rounded_confidence,
        "confidence_level": confidence_level,
        "top_indicators": indicators,
        "category": category,
        "severity": severity
    }

@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "model_loaded": model is not None,
        "vectorizer_loaded": vectorizer is not None
    }