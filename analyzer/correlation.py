""""
Email Correlation and Scoring Module

Combines findings from all analysis modules into a coherent verdict,
risk score, and confidence level.
"""
import json
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_config():
    """Load configuration from data files."""
    config = {}
    try:
        with open(os.path.join(BASE_DIR, 'data', 'risky_tlds.json'), 'r') as f:
            config['risky_tlds'] = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        config['risky_tlds'] = {"risky_tlds": [], "weights": {}}
    try:
        with open(os.path.join(BASE_DIR, 'data', 'risky_extensions.json'), 'r') as f:
            config['risky_extensions'] = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        config['risky_extensions'] = {"risky_extensions": [], "macro_office": [], "safe_extensions": []}
    try:
        with open(os.path.join(BASE_DIR, 'data', 'allowlist.json'), 'r') as f:
            config['allowlist'] = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        config['allowlist'] = {"allowlist_domains": [], "allowlist_reasons": []}
    return config
def combine_findings(header_findings, url_findings, content_findings, attachment_findings):
    """
    Combine findings from all analysis modules.
    Applies weighting rules and correlation logic.
    Returns (verdict, risk_score, confidence, all_findings_by_category).
    """
    config = load_config()
    
    all_findings = []
    points_by_category = {
        'headers': 0,
        'urls': 0,
        'content': 0,
        'attachments': 0
    }
    
    # Header analysis
    header_points = sum(f.get('points', 0) for f in header_findings)
    points_by_category['headers'] = header_points
    all_findings.extend(header_findings)
    
    # URL analysis
    url_points = sum(f.get('points', 0) for f in url_findings)
    points_by_category['urls'] = url_points
    all_findings.extend(url_findings)
    
    # Content analysis
    content_points = sum(f.get('points', 0) for f in content_findings)
    points_by_category['content'] = content_points
    all_findings.extend(content_findings)
    
    # Attachment analysis
    attachment_points = sum(f.get('points', 0) for f in attachment_findings)
    points_by_category['attachments'] = attachment_points
    all_findings.extend(attachment_findings)
    
    # Apply weighting caps per category
    points_by_category = cap_points(points_by_category)
    
    # Calculate total score
    total_points = sum(points_by_category.values())
    
    # Apply correlation rules
    total_points = apply_correlation_rules(total_points, header_findings, url_findings, content_findings)
    
    # Determine verdict
    verdict, risk_score = determine_verdict(total_points)
    
    # Calculate confidence level
    confidence = calculate_confidence(header_findings, url_findings, content_findings, attachment_findings)
    
    return verdict, risk_score, confidence, all_findings


def apply_correlation_rules(total_points, header_findings, url_findings, content_findings):
    """
    Apply correlation rules that escalate risk when multiple
    independent categories agree.
    """
    # Rule: auth failure + lookalike domain + credential request => escalate
    auth_failures = [f for f in header_findings if f.get('rule_id', '').startswith('auth_')]
    lookalike_domains = [f for f in url_findings if f.get('rule_id', '').startswith('url_credential_hint_')]
    credential_requests = [f for f in content_findings if f.get('rule_id') == 'money_request']
    
    if auth_failures and lookalike_domains and credential_requests:
        total_points = min(total_points + 10, 100)
    
    # Rule: display-text/href mismatch + urgency language => escalate
    url_mismatches = [f for f in url_findings if 'mismatch' in f.get('rule_id', '')]
    urgency_signals = [f for f in content_findings if f.get('rule_id') == 'urgency_language']
    
    if url_mismatches and urgency_signals:
        total_points = min(total_points + 5, 100)
    
    # Rule: single weak signal alone should not dominate
    # (This is handled by the capping function above)
    
    return total_points


def determine_verdict(total_points):
    """
    Determine verdict based on total points.
    Returns (verdict, risk_score).
    
    Scale:
    0-20: Safe
    21-45: Suspicious
    46-100: Likely Phishing
    """
    if total_points <= 20:
        verdict = 'Safe'
        risk_score = max(0, min(100, total_points * 5))
    elif total_points <= 45:
        verdict = 'Suspicious'
        risk_score = max(21, min(100, total_points * 2 + 1))
    else:
        verdict = 'Likely Phishing'
        risk_score = max(46, min(100, total_points))
    
    return verdict, risk_score


def calculate_confidence(header_findings, url_findings, content_findings, attachment_findings):
    """
    Calculate confidence level based on how many independent
    categories (headers, URLs, content, attachments) agree.
    
    Confidence: Low (1 category), Medium (2 categories), High (3+ categories)
    """
    categories_with_findings = 0
    total_categories = 4
    
    if header_findings:
        categories_with_findings += 1
    if url_findings:
        categories_with_findings += 1
    if content_findings:
        categories_with_findings += 1
    if attachment_findings:
        categories_with_findings += 1
    
    if categories_with_findings <= 1:
        return 'Low'
    elif categories_with_findings == 2:
        return 'Medium'
    else:
        return 'High'


def cap_points(points_by_category):
    """Cap points per category so one category can't dominate."""
    caps = {'headers': 20, 'urls': 25, 'content': 20, 'attachments': 15}
    capped = {}
    for category, points in points_by_category.items():
        capped[category] = min(points, caps.get(category, 25))
    return capped