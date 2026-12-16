# Phishing URL Detector (2025)

**Python Tool for Phishing Detection**

**Author:** Nicholas Okunwe | **GitHub:** github.com/osazuwamiracle

## Overview
A Python tool that detects phishing URLs using URL features and machine learning. It helps protect users from fake login pages and malicious links.

## Features
- URL feature extraction: length, subdomains, IP in URL, suspicious keywords
- Check for HTTPS, brand impersonation, URL shortening
- Machine Learning classification: Legitimate vs Phishing
- Uses PhishTank dataset for training
- Command-line and batch URL checking

## How To Run
pip install -r requirements.txt
python phishing_detector.py --url https://example.com

## Tech Stack
Python, Scikit-learn, Pandas, PhishTank

## Status
Completed 2025. Published on GitHub.
