""""
Email Scoring Module

Defines the scoring weights and rules for the email analysis pipeline.
Handles weighted rules AND combination rules as specified in the pipeline.
"""

import json
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_keywords(language='en'):
    """Load keyword lists from JSON files."""
    keyword_file = os.path.join(BASE_DIR, 'data', f'keywords_{language}.json')
    try:
        with open(keyword_file, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def calculate_content_score(intent_category, urgency_level, has_money_request,
                           has_generic_greeting, has_avoid_verification,
                           has_request_secrecy):
    """
    Calculate score based on content analysis.
    Returns total points (0-20 capped).
    """
    points = 0
    
    # Intent category scoring
    intent_points = {
        'account_suspension': 3,
        'invoice_payment': 4,
        'gift_cards': 3,
        'delivery_notice': 2,
        'bec_impersonation': 5,
        'job_offer': 2,
        'prize_lottery': 4,
        'tax_refund': 3,
        'mfa_password_reset': 3,
        'other': 1
    }
    points += intent_points.get(intent_category, 1)
    
    # Urgency language
    if urgency_level > 0:
        points += min(urgency_level, 5)  # Up to 5 points for urgency
    
    # Money request is high risk
    if has_money_request:
        points += 5
    
    # Generic warning signs
    if has_avoid_verification:
        points += 3
    
    if has_request_secrecy:
        points += 3
    
    # Generic greeting lowers confidence but doesn't add many points
    # (already accounted for in confidence, not score)
    
    return min(points, 20)


def calculate_url_score(url_findings, config):
    """
    Calculate score based on URL analysis.
    Returns total points (0-25 capped).
    """
    points = 0
    
    for finding in url_findings:
        points += finding.get('points', 0)
    
    # Cap per category
    return min(points, 25)


def calculate_header_score(header_findings, config):
    """
    Calculate score based on header forensics.
    Returns total points (0-20 capped).
    """
    points = 0
    
    # High-impact header findings
    high_severity_findings = [f for f in header_findings if f.get('severity') == 'high']
    medium_severity_findings = [f for f in header_findings if f.get('severity') == 'medium']
    
    points += len(high_severity_findings) * 5
    points += len(medium_severity_findings) * 3
    
    # Specific rule point contributions
    rule_points = {
        'from_returnpath_mismatch': 8,
        'reply_to_free_domain_bec': 7,
        'received_bogon_ip': 8,
        'received_timestamp_anomaly': 5,
        'auth_spf_fail': 10,
        'auth_dkim_fail': 10,
        'auth_dmarc_fail': 10,
    }
    
    for finding in header_findings:
        rule_id = finding.get('rule_id', '')
        if rule_id in rule_points:
            points += rule_points[rule_id]
    
    return min(points, 20)


def calculate_attachment_score(attachment_findings, config):
    """
    Calculate score based on attachment analysis.
    Returns total points (0-15 capped).
    """
    points = 0
    
    for finding in attachment_findings:
        points += finding.get('points', 0)
    
    # Cap per category
    return min(points, 15)


def compute_risk_score(category_scores):
    """
    Compute overall risk score from category scores.
    Weights: headers 30%, URLs 30%, content 25%, attachments 15%
    Returns total score (0-100).
    """
    weights = {'headers': 0.30, 'urls': 0.30, 'content': 0.25, 'attachments': 0.15}
    
    total = 0
    for category, score in category_scores.items():
        total += score * weights.get(category, 0.1)
    
    return min(max(total, 0), 100)  # Clamp to 0-100


def determine_verdict_from_score(score):
    """
    Determine verdict from risk score.
    Returns (verdict, confidence_based-on-score).
    
    Scale:
    0-20: Safe
    21-45: Suspicious
    46-100: Likely Phishing
    """
    if score <= 20:
        return 'Safe', 'Low'
    elif score <= 45:
        return 'Suspicious', 'Medium'
    else:
        return 'Likely Phishing', 'High'