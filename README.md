\# AI-Powered Phishing Detection Tool



\## 📌 Overview

This project is an AI-driven phishing detection system that analyzes email content and classifies messages as \*\*phishing\*\* or \*\*legitimate\*\*. It includes both single-email prediction and batch processing with SOC-style reporting.



\## 🚀 Features

\- Single email phishing detection (`predict.py`)

\- Batch email scanning (`batch\_scan.py`)

\- Confidence scoring (percentage)

\- Confidence levels (High / Medium / Low)

\- SOC-style summary report

\- High-priority alert queue

\- Top 10 highest-risk phishing emails



\## 🧠 How It Works

1\. Email text is processed using TF-IDF vectorization

2\. A Logistic Regression model classifies the email

3\. Confidence scores are generated using prediction probabilities

4\. Alerts are prioritized based on confidence levels



\## 📂 Project Structure



🔐 AI Phishing Detection API
Overview

This project provides an AI-powered phishing detection system exposed via an API.
It analyzes email text and returns prediction, confidence, indicators, category, and severity.