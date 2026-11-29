import os

filepath = r"C:\Users\sunka\OneDrive\Documents\Email_Phishing\analyzer\headers.py"

# Read current content
with open(filepath, "r", encoding="utf-8") as f:
    content = f.read()

# Check if extract_domain already exists
if "def extract_domain" not in content:
    append_content = '''

def extract_domain(header_value):
    """Extract domain from a header value like 'Name <email>' or just 'email'."""
    if not header_value:
        return None

    angle_bracket = re.search(r'<([^>]+)>', header_value)
    if angle_bracket:
        domain = angle_bracket.group(1).split('@')[-1] if '@' in angle_bracket.group(1) else None
        return domain

    if '@' in header_value:
        return header_value.split('@')[-1]

    return None


def compare_domains(domain1, domain2):
    """Compare two domains for alignment."""
    if not domain1 or not domain2:
        return 'none'

    d1 = domain1.lower().strip()
    d2 = domain2.lower().strip()

    if d1 == d2:
        return 'pass'

    d1_parts = d1.split('.')
    d2_parts = d2.split('.')

    if len(d1_parts) >= len(d2_parts) and d1_parts[-len(d2_parts):] == d2_parts:
        return 'subdomain'

    if len(d2_parts) >= len(d1_parts) and d2_parts[-len(d1_parts):] == d1_parts:
        return 'subdomain'

    return 'fail'


def check_header_domain_alignment(msg):
    """Check alignment between From, Reply-To, Return-Path, and Message-ID domains."""
    findings = []

    from_domain = extract_domain(msg.get('From', ''))
    return_path_domain = extract_domain(msg.get('Return-Path', ''))
    reply_to_domain = extract_domain(msg.get('Reply-To', ''))
    message_id_domain = extract_domain(msg.get('Message-ID', ''))

    if from_domain and return_path_domain:
        alignment = compare_domains(from_domain, return_path_domain)
        if alignment == 'fail':
            findings.append({
                'rule_id': 'from_returnpath_mismatch',
                'severity': 'high',
                'points': 8,
                'evidence': f"From: {from_domain}, Return-Path: {return_path_domain}",
                'explanation': f"From domain ({from_domain}) does not align with Return-Path domain ({return_path_domain}). "
                              f"This indicates the sender address may be forged."
            })
        elif alignment == 'subdomain':
            findings.append({
                'rule_id': 'from_returnpath_subdomain',
                'severity': 'medium',
                'points': 3,
                'evidence': f"From: {from_domain}, Return-Path: {return_path_domain} (subdomain)",
                'explanation': f"From domain ({from_domain}) is a subdomain of Return-Path ({return_path_domain}) or vice versa. "
                              f"This may be acceptable but should be verified."
            })

    if from_domain and reply_to_domain and from_domain != reply_to_domain:
        free_domains = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com']
        if reply_to_domain in free_domains:
            findings.append({
                'rule_id': 'reply_to_free_domain_bec',
                'severity': 'high',
                'points': 7,
                'evidence': f"From: {from_domain}, Reply-To: {reply_to_domain}",
                'explanation': f"Reply-To address ({reply_to_domain}) is a free email domain while From looks corporate. "
                              f"This is a classic Business Email Compromise (BEC) pattern."
            })

    if from_domain and message_id_domain:
        if from_domain != message_id_domain:
            findings.append({
                'rule_id': 'from_messageid_mismatch',
                'severity': 'low',
                'points': 2,
                'evidence': f"From: {from_domain}, Message-ID: {message_id_domain}",
                'explanation': f"From domain ({from_domain}) differs from Message-ID domain ({message_id_domain}). "
                              f"Missing or mismatched Message-ID can be a sign of a forged email."
            })

    return findings
'''
    content += append_content
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(content)
    print("Appendix added to headers.py")
else:
    print("extract_domain already exists in headers.py")