""""
Write app.py using Python script parts
"""
import os

# Part 1: Write the first portion of app.py
filepath = r"C:\Users\sunka\OneDrive\Documents\Email_Phishing\app.py"

part1 = """import os
import re
from flask import Flask, render_template, request, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "email-analyser-dev-key")
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

from analyzer.parser import parse_email_source, extract_parts
from analyzer.headers import parse_auth_results, parse_received_chain, check_header_domain_alignment
from analyzer.urls import extract_urls_from_email, defang_url
from analyzer.content import analyze_content_part, load_keywords
from analyzer.correlation import combine_findings, calculate_confidence
from analyzer.scoring import compute_risk_score, determine_verdict_from_score, load_config, generate_advice
"""

with open(filepath, "w", encoding="utf-8") as f:
    f.write(part1)

print("Part 1 written")