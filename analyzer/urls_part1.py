""""
Email URL Analysis Module

Extracts and analyzes URLs from email content without following them.
"""
import re
import tldextract

# URL shorteners list
COMMON_SHORTENERS = {
    'bit.ly', 'goo.gl', 'tinyurl.com', 'ow.ly', 't.co', 'short.link',
    'is.gd', 'cli.gs', 'rebrandly.com', 'buff.ly', 'adf.ly', 'bitly.com',
    'shorturl.at', 'v.gd', 'ity.im'
}


def defang_url(url):
    """Defang a URL by replacing dangerous components."""
    if not url:
        return url
    defanged = url.replace('://', '[:]//')
    return defanged


def is_shortened_url(url):
    """Check if the URL uses a known URL shortener domain."""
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
    """Extract URLs from a text part of an email."""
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