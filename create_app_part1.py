""""
Create app.py for Email Analyser
"""
import os

filepath = r"C:\Users\sunka\OneDrive\Documents\Email_Phishing\app.py"

# We'll write the app in parts to avoid the 6000 char limit
# Part 1: imports and app setup

part1 = '''import os
import re
from flask import Flask, render_template, request, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from analyzer.parser import parse_email_source, extract_parts, detect_mixed_content
from analyzer.headers import parse_auth_results, parse_received_chain, extract_domain, compare_domains, check_header_domain_alignment
from analyzer.urls import extract_urls_from_email, analyze_url, defang_url, check_form_password_field
from analyzer.content import load_keywords, get_keywords, score_keywords, detect_intent, analyze_urgency, analyze_signature, analyze_greeting, analyze_content_part
from analyzer.attachments import *
from analyzer.correlation import combine_findings, calculate_confidence
from analyzer.scoring import calculate_content_score, calculate_url_score, calculate_header_score, calculate_attachment_score, compute_risk_score, determine_verdict_from_score

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "email-analyser-dev-key")
limiter = Limiter(app=app, key_func=get_remote_address, default_limits=["200 per day", "50 per hour"])
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024
'''
with open(filepath, "w", encoding="utf-8") as f:
    f.write(part1)

print("Part 1 written")