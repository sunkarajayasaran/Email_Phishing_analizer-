"""
Email Headers Forensics Module

Analyzes email authentication headers, sender domains, and received chains.
"""
from email.message import EmailMessage


def parse_received_chain(msg):
    """Parse the Received header chain for anomalies."""
    findings = []
    received_headers = msg.get_all('Received', [])
    
    if not received_headers:
        return findings
    
    parsed_received = []
    for i, rh in enumerate(received_headers):
        try:
            date_match = re.search(r',\s*(\d{1,2}\s+\w{3}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+[+-]\d{4})', rh)
            date_str = date_match.group(1) if date_match else None
            
            ip_match = re.search(r'from\s+([\d.]+|[^,\s]+)', rh, re.IGNORECASE)
            ip_addr = ip_match.group(1) if ip_match else None
            
            host_match = re.search(r'by\s+([^;\s]+)', rh, re.IGNORECASE)
            hostname = host_match.group(1) if host_match else None
            
            parsed_received.append({
                'index': i,
                'raw': rh[:200] if len(rh) > 200 else rh,
                'date': date_str,
                'ip': ip_addr,
                'hostname': hostname
            })
        except Exception:
            continue
    
    # Check for timestamp anomalies
    for i in range(len(parsed_received) - 1):
        curr = parsed_received[i]
        next_ = parsed_received[i + 1]
        
        if curr['date'] and next_['date']:
            try:
                from email.utils import parsedate_to_datetime
                curr_time = parsedate_to_datetime(curr['date'])
                next_time = parsedate_to_datetime(next_['date'])
                if next_time > curr_time:
                    findings.append({
                        'rule_id': 'received_timestamp_anomaly',
                        'severity': 'medium',
                        'points': 5,
                        'evidence': f"Received chain timestamp anomaly at hop {i+1}",
                        'explanation': f"Received header order suggests timestamps are not in expected order. "
                                      f"Hop {i+1} has a newer timestamp than hop {i}."
                    })
            except Exception:
                pass
    
    # Check for private/bogon IPs
    bogon_patterns = [
        r'from\s+192\.168\.', r'from\s+10\.', r'from\s+172\.\d{1,3}\.',
        r'from\s+169\.254', r'from\s+localhost', r'from\s+::1'
    ]
    
    for pr in parsed_received:
        if pr['ip']:
            for pattern in bogon_patterns:
                if re.search(pattern, pr['raw'], re.IGNORECASE):
                    severity = 'high' if '169.254' in pattern else 'medium'
                    points = 8 if '169.254' in pattern else 5
                    findings.append({
                        'rule_id': 'received_bogon_ip',
                        'severity': severity,
                        'points': points,
                        'evidence': f"Bogon IP in Received: {pr['ip']}",
                        'explanation': f"Received header contains a private or bogon IP address ({pr['ip']}). "
                                      f"This is unusual for external email and may indicate spoofing."
                    })
                    break
    
    return findings


def parse_auth_results(msg):
    """Parse Authentication-Results header for SPF, DKIM, DMARC results."""
    findings = []
    auth_results = msg.get('Authentication-Results', '')
    
    if not auth_results:
        return findings
    
    # Parse SPF
    spf_match = re.search(r'spf=(\w+)(?:[^d]*d=([^;\s]+))?', auth_results, re.IGNORECASE)
    if spf_match:
        spf_result = spf_match.group(1).lower()
        spf_domain = spf_match.group(2) if spf_match.group(2) else None
        severity = 'high' if spf_result == 'fail' else 'medium' if spf_result == 'pass' else 'low'
        points = 10 if spf_result == 'fail' else (5 if spf_result == 'pass' else 0)
        findings.append({
            'rule_id': 'auth_spf',
            'severity': severity,
            'points': points,
            'evidence': f"SPF: {spf_result.upper()}",
            'explanation': f"SPF check result is {spf_result}. "
                          f"If pass, check that the sender domain aligns with the From header."
        })
        
        if spf_domain:
            findings.append({
                'rule_id': 'auth_spf_alignment',
                'severity': 'medium',
                'points': 5,
                'evidence': f"SPF domain: {spf_domain}",
                'explanation': f"SPF authentication uses domain {spf_domain}. "
                              f"Alignment with the visible From domain is critical."
            })
    
    # Parse DKIM
    dkim_match = re.search(r'dkim=(\w+)', auth_results, re.IGNORECASE)
    if dkim_match:
        dkim_result = dkim_match.group(1).lower()
        severity = 'high' if dkim_result == 'fail' else 'medium' if dkim_result == 'pass' else 'low'
        points = 10 if dkim_result == 'fail' else (5 if dkim_result == 'pass' else 0)
        findings.append({
            'rule_id': 'auth_dkim',
            'severity': severity,
            'points': points,
            'evidence': f"DKIM: {dkim_result.upper()}",
            'explanation': f"DKIM signature result is {dkim_result}. "
                          f"A fail means the message could be spoofed."
        })
        
        dkim_domain_match = re.search(r'd=([^;\s]+)', auth_results, re.IGNORECASE)
        if dkim_domain_match:
            dkim_domain = dkim_domain_match.group(1).lower()
            findings.append({
                'rule_id': 'auth_dkim_alignment',
                'severity': 'medium',
                'points': 5,
                'evidence': f"DKIM d= domain: {dkim_domain}",
                'explanation': f"DKIM signature d= domain is {dkim_domain}. "
                              f"This must align with the From header domain for proper authentication."
            })
    
    # Parse DMARC
    dmarc_match = re.search(r'dmarc=(\w+)', auth_results, re.IGNORECASE)
    if dmarc_match:
        dmarc_result = dmarc_match.group(1).lower()
        severity = 'high' if dmarc_result == 'fail' else 'medium' if dmarc_result == 'pass' else 'low'
        points = 10 if dmarc_result == 'fail' else (5 if dmarc_result == 'pass' else 0)
        findings.append({
            'rule_id': 'auth_dmarc',
            'severity': severity,
            'points': points,
            'evidence': f"DMARC: {dmarc_result.upper()}",
            'explanation': f"DMARC result is {dmarc_result}. "
                          f"Fail means the message failed DMARC alignment checks."
        })
        
        dmarc_policy = re.search(r'p=([^;\s]+)', auth_results, re.IGNORECASE)
        if dmarc_policy:
            findings.append({
                'rule_id': 'auth_dmarc_policy',
                'severity': 'medium',
                'points': 3,
                'evidence': f"DMARC policy: {dmarc_policy.group(1)}",
                'explanation': f"DMARC policy is {dmarc_policy.group(1)}. "
                              f"Quarantine or reject policies are stronger."
            })
    
    return findings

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