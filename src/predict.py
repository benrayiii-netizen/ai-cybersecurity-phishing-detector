import joblib

model = joblib.load("models/phishing_model.pkl")
vectorizer = joblib.load("models/vectorizer.pkl")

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
        top_indices = scores.argsort()[-top_n:][::-1]
        indicators = [feature_names[i] for i in top_indices if scores[i] > 0]
    else:
        top_indices = scores.argsort()[:top_n]
        indicators = [feature_names[i] for i in top_indices if scores[i] < 0]

    return indicators

def predict_email(text):
    text_vec = vectorizer.transform([str(text)])
    prediction = model.predict(text_vec)[0]
    probabilities = model.predict_proba(text_vec)[0]
    confidence = max(probabilities) * 100
    confidence_level = get_confidence_level(confidence)
    indicators = explain_prediction(text, prediction)

    return prediction, confidence, confidence_level, indicators

email = input("Enter email text: ")

result, confidence, confidence_level, indicators = predict_email(email)

if result == 1:
    print("⚠️ This looks like a PHISHING email")
else:
    print("✅ This looks like a LEGITIMATE email")

print(f"Confidence: {confidence:.2f}%")
print(f"Confidence level: {confidence_level}")
print(f"Top indicators: {indicators}")