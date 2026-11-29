""""
Email Content and Intent Analysis Module

Analyzes email content for phishing intent, urgency, and social engineering.
Keywords live in editable JSON files (keywords_en.json, keywords_hi.json).
"""
import re
import json
import os

# Base directory for keyword files
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_keywords(language='en'):
    """Load keyword lists from JSON files."""
    keyword_file = os.path.join(BASE_DIR, 'data', f'keywords_{language}.json')
    try:
        with open(keyword_file, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def get_keywords(language='en'):
    """Get keyword dictionary for the specified language."""
    return load_keywords(language)


def score_keywords(text, keywords):
    """Score text based on keyword matches."""
    if not text:
        return 0, []
    score = 0
    matched = []
def detect_intent(text, language='en'):
    """Detect the intent category of an email."""
    keywords = load_keywords(language)
    if not keywords:
        return 'other', 0, []
    
    category_keywords = {
        'account_suspension': ['suspend', 'suspension', 'expired', 'frozen', 'restricted',
                              'account', 'login', 'verify', 'confirm'],
        'invoice_payment': ['invoice', 'payment', 'overdue', 'outstanding', 'due',
                           'amount', 'bill', 'remit', 'transfer'],
        'gift_cards': ['gift card', 'giftcard', 'gift_card', 'bitcoin', 'crypto',
                      'btc', 'eth', 'wallet', 'payment'],
        'delivery_notice': ['delivery', 'shipping', 'tracking', 'package', 'parcel',
                           'out for delivery', 'missed delivery', 'delivery attempt'],
        'bec_impersonation': ['boss', 'ceo', 'manager', 'director', 'urgent business',
                             'wire transfer', 'urgent wire', 'salary', 'payroll',
                             'dear employee', 'dear staff'],
        'job_offer': ['job', 'employment', 'opportunity', 'recruitment', 'hr',
                     'salary', 'pay', 'resume', 'interview'],
        'prize_lottery': ['prize', 'lottery', 'winner', 'won', 'contest', 'sweepstakes',
                         'congratulations', 'award', 'selected'],
        'tax_refund': ['refund', 'tax return', 'tax_refund', 'rebate', 'irs', 'hmrc',
                      'tax office', 'refund'],
        'mfa_password_reset': ['mfa', '2fa', 'reset password', 'change password',
                              'password', 'verify account', 'secure account']
    }
    
    text_lower = text.lower()
    best_category = 'other'
    best_score = 0
    all_matched = []
    
    for category, cat_keywords in category_keywords.items():
        score = 0
        matched = []
        for kw in cat_keywords:
            if kw in text_lower:
                score += 1
def analyze_urgency(text):
    """Analyze text for urgency language."""
    urgency_words = ['urgent', 'asap', 'immediately', 'immediate', 'quickly',
                    'hurry', 'pressing', 'prompt', 'without delay']
    text_lower = text.lower()
    found = [w for w in urgency_words if w in text_lower]
    urgency_level = min(len(found) * 2, 10)
    return urgency_level, len(found) > 0
                matched.append(kw)
        if score > best_score:
            best_score = score
            best_category = category
            all_matched = matched
    
    if best_score < 2:
        best_category = 'other'
        best_score = 0
    
    return best_category, best_score, all_matched
    text_lower = text.lower()
    for keyword, weight in keywords.items():
        if keyword.lower() in text_lower:
            score += weight
            matched.append(keyword)
    return score, matched
def analyze_signature(text):
    """Analyze email signature for red flags."""
    findings = []
    text_lower = text.lower()
    
    if not re.search(r'-[sS]ignature|sent from|regards|sincerely', text_lower):
        findings.append({
            'rule_id': 'generic_signature',
            'severity': 'low',
            'points': 1,
            'evidence': "No clear signature or standard closing detected",
            'explanation': "Emails without a proper signature block can be suspicious, "
                          "especially when combined with other red flags."
        })
    
    if re.search(r'(do not call|do not verify|do not contact|avoid calling|avoid verification)', text_lower):
        findings.append({
            'rule_id': 'avoid_verification',
            'severity': 'high',
            'points': 5,
            'evidence': "Email contains instruction to avoid verification or calling",
            'explanation': "Requests to avoid calling the company or verifying the "
                          "message are classic phishing social engineering."
        })
    
    if re.search(r'(keep this between us|don't tell anyone|confidential|secret)', text_lower):
        findings.append({
            'rule_id': 'request_secrecy',
            'severity': 'high',
            'points': 5,
def analyze_greeting(text):
    """Analyze greeting for generic patterns."""
    generic_greetings = ['dear customer', 'dear user', 'dear member', 'dear valued customer',
                        'dear sir/madam', 'hello', 'hi there']
    text_lower = text.lower()
    for greeting in generic_greetings:
        if greeting in text_lower:
            return {
                'rule_id': 'generic_greeting',
                'severity': 'low',
                'points': 1,
                'evidence': f"Generic greeting detected: '{greeting}'",
                'explanation': f"The email uses a generic greeting ('{greeting}') instead of "
                              f"addressing you by name. Legitimate companies typically use "
                              f"your name."
            }
    return None


def analyze_content_part(text, language='en'):
    """Analyze a single content part (plain or HTML) for phishing signals."""
    findings = []
    
    # Detect intent
    category, confidence, matched_keywords = detect_intent(text, language)
    if category != 'other':
        findings.append({
            'rule_id': 'intent_detection',
            'severity': 'high' if confidence > 3 else 'medium',
            'points': 5 if confidence > 3 else 3,
            'evidence': f"Intent category: {category} (keywords: {', '.join(matched_keywords[:3])})",
            'explanation': f"Email content matches phishing intent category: {category}. "
                          f"Keywords found: {', '.join(matched_keywords[:3])}"
        })
    
    # Analyze urgency
    urgency_level, urgency_present = analyze_urgency(text)
    if urgency_present:
        findings.append({
            'rule_id': 'urgency_language',
            'severity': 'medium',
            'points': urgency_level,
            'evidence': f"Urgency language detected (level {urgency_level}/10)",
            'explanation': f"Email contains urgency language indicating immediate action is required. "
                          f"Urgency combined with other phishing signals increases risk."
        })
    
    # Analyze signature
    sig_findings = analyze_signature(text)
    findings.extend(sig_findings)
    
    # Analyze greeting
    greeting_findings = analyze_greeting(text)
    if greeting_findings:
        findings.append(greeting_findings)
    
    # Generic warning about money/requests for transfer
    money_keywords = ['transfer', 'wire', 'send money', 'bank transfer', 'payment']
    text_lower = text.lower()
    found_money = [kw for kw in money_keywords if kw in text_lower]
    if found_money:
        findings.append({
            'rule_id': 'money_request',
            'severity': 'high',
            'points': 5,
            'evidence': f"Money/transfer request detected: {', '.join(found_money)}",
            'explanation': f"Email requests a money transfer or payment ({', '.join(found_money)}). "
                          f"This is a common phishing tactic, especially in BEC and invoice scams."
        })
    
    return findings
            'evidence': "Email requests recipient to keep information secret",
            'explanation': "Legitimate companies rarely ask recipients to keep "
                          "matters secret. This is a common phishing tactic."
        })
    
    return findings