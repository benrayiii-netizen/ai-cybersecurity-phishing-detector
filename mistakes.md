🔗 How Your Project Fits

GitHub credentials
benrayiii-cyb

Drive for API
cd C:\Users\benra\ai-cybersecurity-phishing-detector
PW for Docker- Rider

Drive for suspicious logins
C:\Users\benra\suspicious-login-detector\

Test Emails:
"URGENT: Your account has been suspended. Click here to verify immediately."
"Hey, just checking if you're available for our meeting tomorrow."

Detection → Confidence → Prioritization → Explainability → Signal Quality

What you built is basically a mini SOC tool:

Emails → analyzed → flagged → confidence scored

In a real SOC, tools like yours:

scan incoming emails
flag phishing attempts
prioritize alerts based on confidence

✅ Correct (and stronger) way:

“I built an AI-powered phishing detection module that could integrate into SOC workflows for alert triage.”

🎯 What You’ve Actually Built

Be precise here:

“AI-driven phishing detection pipeline with batch processing, confidence scoring, and SOC-style alert prioritization.”

That’s resume-ready.

Mental Notes
Route = Door
Function = What happens when someone walks through the door

Run server → open browser → go to /docs → test endpoints


\## ❌ Mistake: Vectorizer not saved



\*\*What I did:\*\*

Saved model but forgot vectorizer



\*\*Problem:\*\*

Model cannot process new input without same preprocessing



\*\*Rule:\*\*

Always save:

\- model

\- preprocessing (vectorizer, scaler, etc.)



\*\*Fix:\*\*

joblib.dump(vectorizer, "models/vectorizer.pkl")







\## ❌ Mistake: Running file path inside Python



\*\*What I did:\*\*

Tried to run `src\\predict.py` inside Python REPL



\*\*Error:\*\*

SyntaxError: unexpected character after line continuation character



\*\*Why it happened:\*\*

I confused Python REPL with PowerShell



\*\*Rule:\*\*

\- Python REPL → Python code only

\- PowerShell → run scripts/files



\*\*Fix:\*\*

Exit Python → run `python src\\predict.py` in PowerShell









\## ❌ Mistake: I exited Python without saving

⚠️ Important Concept



Python does NOT auto-save anything.



If you don’t explicitly save:



variables disappear when Python closes ❌

models are lost ❌

work is gone ❌



joblib.dump → save ML models

open() → save text

to\_csv() → save data



\## ❌ Mistake:
⚠️ What Went Wrong (Log This)

You did:

wrote code in Python REPL ❌
expected it to behave like a saved script ❌
🔑 Rule:
Python REPL (>>>) = testing
.py file = real code (saved + reusable)



\## ❌ Mistake:
Mistake: Saved a new vectorizer separately from the model.
Rule: Always save the model and the exact vectorizer/preprocessor from the same training run.


NEXT: Test explainability (top indicators) in predict.py 2026-05-03



\## ❌ Mistake:

Mistake/Lesson: “High confidence alerts” was counting all high-confidence predictions, not just phishing predictions.
Rule: Metrics must match their labels exactly.
Fix: Align alert count logic with report wording.


Deployment blocker:
GitHub account creation/sign-up limit reached.

Current project status:
- API works locally
- Docker image builds successfully
- Docker container runs successfully
- /predict works with API key
- /health works

Next deployment options:
1. Retry GitHub later
2. Use Docker Hub
3. Use Azure later with subscription
4. Keep private and continue building portfolio locally

You now have two real cybersecurity projects:

AI Phishing Detection API
ML
FastAPI
Docker
Authentication
Logging
Risk severity
Suspicious Login Detector
SOC detections
Authentication monitoring
Risk scoring
Alert categorization
Deduplication
Analyst reporting

Next move

We should make Project #2 more realistic.

Right now:

Static CSV → detection → report

Next upgrade:

CSV → API → SOC endpoint

Meaning:

POST /analyze-login

You send login events to the API and it returns:

{
  "suspicious": true,
  "severity": "Critical",
  "risk_score": 100,
  "category": "Possible Account Compromise"
}

That becomes:

Identity Threat Detection API

Execute in the Try it out Request Body area


Project #2 milestone:
Built a suspicious login detection system with rule-based detections, risk scoring, threat intelligence enrichment, FastAPI endpoint, and API logging.

Project 1:
AI Phishing Detection API
+ FastAPI
+ Docker
+ Logging
+ ML model
+ Severity & categorization

Project 2:
Suspicious Login Detection API
+ Threat intel enrichment
+ Risk scoring
+ FastAPI
+ Docker
+ Logging
+ SOC-style detections

1. AI Phishing Detection API
   - ML model
   - FastAPI
   - Docker
   - Logging
   - Threat categorization
   - Confidence scoring

2. Suspicious Login Detection API
   - Rule-based detections
   - Threat intelligence enrichment
   - Risk scoring
   - FastAPI
   - Docker
   - Logging
   - SOC-style alerting


Project #3: SOC Alert Correlation Engine.

Goal

This project will take alerts from different sources and connect them into one investigation.

Example:

Phishing alert
+ suspicious login alert
+ same user
= possible account compromise

This is a big SOC concept:

Correlation = connecting separate alerts into a bigger incident

Project #4 — Threat Intelligence IOC Analyzer

Goal:

Take suspicious indicators (IOCs)
→ enrich them with threat intelligence
→ score risk
→ recommend analyst actions

IOC = Indicator of Compromise

Examples:

IP Address
Domain
File Hash
Email Sender
URL

This is something SOC analysts do constantly.