""""
Email URL Analysis Module

Extracts and analyzes URLs from email content without following them.
Imports and combined functionality from urls_part1 and urls_part2.
"""
import re
import tldextract

COMMON_SHORTENERS = {
    'bit.ly', 'goo.gl', 'tinyurl.com', 'ow.ly', 't.co', 'short.link',
    'is.gd', 'cli.gs', 'rebrandly.com', 'buff.ly', 'adf.ly', 'bitly.com',
    'shorturl.at', 'v.gd', 'ity.im'
}


def defang_url(url):
    if not url:
        return url
    return url.replace('://', '[:]//')


def is_shortened_url(url):
    if not url:
        return False
    u = url
    if not u.startswith(('http://', 'https://')):
        u = 'http://' + u
    try:
        extracted = tldextract.extract(u)
        domain = f"{extracted.domain}.{extracted.suffix}".lower()
        return domain in COMMON_SHORTENERS
    except Exception:
        return False


def extract_urls_from_part(part_text):
    if not part_text:
        return []
    urls = []
    url_pattern = r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+(?:[^\s]*)'
    matches = re.findall(url_pattern, part_text)
    urls.extend(matches)
    www_pattern = r'www\.[\w.-]+(?:\.[\w.-]+)+(?:/[^\s]*)?'
    matches = re.findall(www_pattern, part_text)
    urls.extend(matches)
    return urls
def analyze_url(url, brand_list=None):
    """Analyze a single URL for phishing indicators."""
    findings = []
    if not url:
        return findings
    u = url
    if not u.startswith(('http://', 'https://')):
        u = 'http://' + u
    # Check for IP address hosts
    ip_pattern = r'https?://(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
    if re.search(ip_pattern, u):
        findings.append({
            'rule_id': 'url_ip_host',
            'severity': 'high',
            'points': 8,
            'evidence': f"URL contains IP address host: {u}",
            'explanation': f"The URL uses an IP address ({u}) instead of a domain name. "
                          f"This is highly suspicious as legitimate services typically use domains."
        })
    # Check for URL shorteners
    if is_shortened_url(url):
        findings.append({
            'rule_id': 'url_shortener',
            'severity': 'medium',
            'points': 5,
            'evidence': f"URL shortener detected: {url}",
            'explanation': f"The URL uses a shortening service ({url}). "
                          f"Shortened URLs hide the true destination and are commonly used in phishing."
        })
    # Check for @ in URL
    if '@' in u.split('://')[1] if '://' in u else '@' in u:
        findings.append({
            'rule_id': 'url_at_sign',
            'severity': 'high',
            'points': 10,
            'evidence': f"URL contains @ sign: {url}",
            'explanation': f"The URL contains an @ sign ({url}), which is unusual and can be used to hide the true destination "
                          f"or for credential harvesting via fake login pages."
        })
    # Check for non-HTTPS
    if u.startswith('http://') and not u.startswith('https://'):
        findings.append({
            'rule_id': 'url_non_https',
            'severity': 'medium',
            'points': 3,
            'evidence': f"URL uses HTTP instead of HTTPS: {url}",
            'explanation': f"The URL uses HTTP ({url}) instead of HTTPS. "
                          f"Legitimate services increasingly use HTTPS for security."
        })
    # Check for data: or javascript: URIs
    if u.startswith('data:') or u.startswith('javascript:'):
        findings.append({
            'rule_id': 'url_data_javascript',
            'severity': 'high',
            'points': 8,
            'evidence': f"Data or JavaScript URI detected: {url}",
            'explanation': f"The URL uses a data: or javascript: URI ({url}), which can execute code in the browser. "
                          f"Legitimate emails rarely contain such URLs."
        })
    # Check for open-redirect parameters
    open_redirect_patterns = [
        r'\?url=', r'\?redirect=', r'&url=', r'&redirect=',
    ]
    for pattern in open_redirect_patterns:
        if re.search(pattern, u, re.IGNORECASE):
            findings.append({
                'rule_id': 'url_open_redirect',
                'severity': 'medium',
                'points': 4,
                'evidence': f"Open-redirect parameter detected in: {url}",
                'explanation': f"The URL contains an open-redirect parameter (?url= or ?redirect=) which can be used "
                              f"to redirect users to malicious sites after appearing to go to a legitimate domain."
            })
            break
    # Check for credential-harvest hints in path
    credential_hints = ['login', 'verify', 'secure', 'update', 'password', 'account', 'wallet', 'signin']
    u_lower = u.lower()
    for hint in credential_hints:
        path_start = u_lower.find('/', u_lower.find('://') + 3) if '://' in u_lower else 0
        path = u_lower[path_start:] if path_start >= 0 else ''
        if hint in path.split('/'):
            domain_part = u_lower.split('/')[2] if len(u_lower.split('/')) > 2 else ''
            if hint not in domain_part:
                findings.append({
                    'rule_id': f'url_credential_hint_{hint}',
                    'severity': 'medium',
                    'points': 3,
                    'evidence': f"Credential hint '{hint}' in URL: {url}",
                    'explanation': f"The URL contains a sensitive word ('{hint}') commonly used to trick users into "
                                  f"entering credentials on fake login pages."
                })
                break
    # Check for excessive subdomains
    if '://' in u:
        host_part = u.split('://')[1]
        host_part = host_part.split('/')[0]
        subdomain_count = host_part.count('.')
        if subdomain_count >= 4:
            findings.append({
                'rule_id': 'url_excessive_subdomains',
                'severity': 'medium',
                'points': 4,
                'evidence': f"URL has excessive subdomains: {url}",
                'explanation': f"The URL has many subdomain levels ({subdomain_count} dots), which can indicate typosquatting or "
                              f"a attempt to mimic a legitimate domain with a lookalike at the end."
            })
    return findings


def extract_urls_from_email(msg):
    """Extract all URLs from an email message."""
    findings = []
    urls = []
    try:
        parts = msg.walk()
        for part in parts:
            content_type = part.get_content_type()
            if content_type in ['text/plain', 'text/html']:
                try:
                    charset = part.get_content_charset() or 'utf-8'
                    payload = part.get_payload(decode=True)
                    if payload:
                        decoded = payload.decode(charset, errors='replace')
                    else:
                        decoded = part.get_payload()
                    found_urls = extract_urls_from_part(decoded)
                    urls.extend(found_urls)
                    if content_type == 'text/html':
                        action_matches = re.findall(r'action\s*=\s*["\']([^"\']+)["\']', decoded, re.IGNORECASE)
                        for action in action_matches:
                            urls.append(action)
                except Exception:
                    continue
    except Exception:
        pass
    for url in urls:
        url_findings = analyze_url(url)
        findings.extend(url_findings)
    defanged_urls = [defang_url(u) for u in urls]
    return findings, defanged_urls


def check_form_password_field(html_content):
    """Check if HTML form posts to external domain or has password fields."""
    findings = []
    if not html_content:
        return findings
    password_pattern = r'<input[^>]*type=["\']password["\'][^>]*>'
    password_matches = re.findall(password_pattern, html_content, re.IGNORECASE)
    if password_matches:
        findings.append({
            'rule_id': 'form_password_field',
            'severity': 'medium',
            'points': 3,
            'evidence': f"HTML form with password field detected",
            'explanation': f"An HTML form with a password field was found in the email. "
                          f"Legitimate services typically don't ask for passwords via email forms."
        })
    return findings