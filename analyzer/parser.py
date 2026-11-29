""""
Email Parser Module

Handles MIME parsing, header decoding, and content extraction using
Python's built-in `email` library with policy=default.
"""
import email
import re
import unicodedata
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime

# Confusable characters set for IDN detection
CONFUSABLE_SET = set(
    "àáâãäåæçèéêëìíîïðñòóôõöøùúûüýþÿ"
    "ÀÁÂÃÄÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖØÙÚÛÜÝÞß"
)


def normalize_unicode(text):
    """Apply NFKC normalization and flag confusable characters."""
    if not text:
        return text, []
    confusables = []
    normalized = unicodedata.normalize("NFKC", text)
    for i, ch in enumerate(normalized):
        if ord(ch) > 127 and ch.isalpha():
            if ch not in CONFUSABLE_SET:
                confusables.append((i, ch))
    return normalized, confusables


def strip_hidden_content(html):
    """Strip or flag hidden content used to fool filters."""
    issues = []

    # Display:none elements
    display_none = re.findall(r'style="[^"]*display\s*:\s*[^;]*;?[^"]*"', html, re.IGNORECASE)
    if display_none:
        issues.append(("display_none", f"Found {len(display_none)} element(s) with display:none"))
        html = re.sub(r'style="[^"]*display\s*:\s*[^;]*;?[^"]*"', ' style="..."', html, flags=re.IGNORECASE)

    # font-size:0
    font_size_zero = re.findall(r'style="[^"]*font-size\s*:\s*0[^;]*;?[^"]*"', html, re.IGNORECASE)
    if font_size_zero:
        issues.append(("font_size_zero", f"Found {len(font_size_zero)} element(s) with font-size:0"))

    # HTML comments stuffed with capitalized words
    comments = re.findall(r'<!--(.*?)-->', html, re.DOTALL)
    stuffed_comments = []
    for comment in comments:
        words = re.findall(r'[A-Z]{4,}', comment)
        if len(words) >= 3:
            stuffed_comments.append(comment[:80])
            issues.append(("stuffed_comment", "Stuffed comment found"))

    for comment in stuffed_comments:
        html = html.replace(f"<!--{comment}-->", "")

    # Zero-width characters
    zw_chars = ['\u200b', '\u200c', '\u200d', '\ufeff']
    for zw in zw_chars:
        count = html.count(zw)
        if count > 0:
            issues.append(("zero_width", f"Found {count} zero-width character(s)"))
        html = html.replace(zw, '')

    # White-on-white text
    white_text = re.findall(r'color\s*:\s*[#]?\s*white\s*;?', html, re.IGNORECASE)
    if white_text:
        issues.append(("white_text", f"Found {len(white_text)} element(s) with white-on-white text"))

    return html, issues


def decode_rfc2047(text):
    """Decode RFC 2047 encoded headers."""
    if not text:
        return text

    def _decode(match):
        full = match.group(0)
        try:
            parts = full[2:-1].split('?')
            if len(parts) == 4:
                charset, encoding, encoded_text = parts[0], parts[1], parts[2]
                if encoding.lower() == 'b':
                    decoded = encoded_text.encode('ascii').decode(charset, errors='replace')
                elif encoding.lower() == 'q':
                    decoded = encoded_text.replace('_', ' ').replace('=', '%').decode('utf-8', errors='replace')
                else:
                    decoded = encoded_text
                return decoded
        except Exception:
            pass
        return full

    pattern = r'=\?([^?]+)\?(b|q)\?(.*?)\?='
    return re.sub(pattern, _decode, text)


def parse_parts(msg, part_type=None):
    """Extract all text/plain and text/html parts from a multipart email."""
    result = {'plain': [], 'html': []}

    try:
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                try:
                    charset = part.get_content_charset() or 'utf-8'
                    payload = part.get_payload(decode=True)
                    if payload:
                        decoded = payload.decode(charset, errors='replace')
                    else:
                        decoded = part.get_payload()

                    if content_type == 'text/plain':
                        result['plain'].append(decoded)
                    elif content_type == 'text/html':
                        result['html'].append(decoded)
                except Exception:
                    continue
        else:
            # Single-part email
            content_type = msg.get_content_type()
            try:
                charset = msg.get_content_charset() or 'utf-8'
                payload = msg.get_payload(decode=True)
                if payload:
                    decoded = payload.decode(charset, errors='replace')
                else:
                    decoded = msg.get_payload()

                if content_type == 'text/plain':
                    result['plain'].append(decoded)
                elif content_type == 'text/html':
                    result['html'].append(decoded)
            except Exception:
                pass
    except Exception:
        pass

    return result

Handles MIME parsing, header decoding, and content extraction using
Python's built-in `email` library with policy=default.
"""
import email
import re
import unicodedata
from email import policy
from email.parser import BytesParser



def normalize_unicode(text):
    """Apply NFKC normalization and flag confusable characters."""
    if not text:
        return text, []
    confusables = []
    normalized = unicodedata.normalize("NFKC", text)
    for i, ch in enumerate(normalized):
        if ord(ch) > 127 and ch.isalpha():
            if ch not in CONFUSABLE_SET:
                confusables.append((i, ch))
    return normalized, confusables


def strip_hidden_content(html):
    """Strip or flag hidden content used to fool filters."""
    issues = []

    # Display:none elements
    display_none = re.findall(r'style="[^"]*display\s*:\s*[^;;]*;?[^"]*"', html, re.IGNORECASE)
    if display_none:
        issues.append(("display_none", f"Found {len(display_none)} element(s) with display:none"))
        html = re.sub(r'style="[^"]*display\s*:\s*[^;]*;?[^"]*"', ' style="..."', html, flags=re.IGNORECASE)

    # font-size:0
    font_size_zero = re.findall(r'style="[^"]*font-size\s*:\s*0[^;]*;?[^"]*"', html, re.IGNORECASE)
    if font_size_zero:
        issues.append(("font_size_zero", f"Found {len(font_size_zero)} element(s) with font-size:0"))

    # HTML comments stuffed with capitalized words
    comments = re.findall(r'<!--(.*?)-->', html, re.DOTALL)
    stuffed_comments = []
    for comment in comments:
        words = re.findall(r'[A-Z]{4,}', comment)
        if len(words) >= 3:
            stuffed_comments.append(comment[:80])
            issues.append(("stuffed_comment", f"Stuffed comment found"))

    for comment in stuffed_comments:
        html = html.replace(f"<!--{comment}-->", "")

    # Zero-width characters
    zw_chars = ['\u200b', '\u200c', '\u200d', '\ufeff']
    for zw in zw_chars:
        count = html.count(zw)
        if count > 0:
            issues.append(("zero_width", f"Found {count} zero-width character(s)"))
        html = html.replace(zw, '')

    # White-on-white text
    white_text = re.findall(r'color\s*:\s*[#]?\s*white\s*;?', html, re.IGNORECASE)
    if white_text:
        issues.append(("white_text", f"Found {len(white_text)} element(s) with white-on-white text"))

    return html, issues


def decode_rfc2047(text):
    """Decode RFC 2047 encoded headers."""
    if not text:
        return text

    def _decode(match):
        full = match.group(0)
        try:
            parts = full[2:-1].split('?')
            if len(parts) == 4:
                charset, encoding, encoded_text = parts[0], parts[1], parts[2]
                if encoding.lower() == 'b':
                    decoded = encoded_text.encode('ascii').decode(charset, errors='replace')
                elif encoding.lower() == 'q':
                    decoded = encoded_text.replace('_', ' ').replace('=',
                                                                     '%').decode('utf-8', errors='replace')
                else:
                    decoded = encoded_text
                return decoded
        except Exception:
            pass
        return full

    pattern = r'=\?([^?]+)\?(b|q)\?(.*?)\?='
    return re.sub(pattern, _decode, text)


def parse_parts(msg, part_type=None):
def parse_parts(msg, part_type=None):
    """Extract all text/plain and text/html parts from a multipart email."""
    result = {'plain': [], 'html': []}

    try:
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                try:
                    charset = part.get_content_charset() or 'utf-8'
                    payload = part.get_payload(decode=True)
                    if payload:
                        decoded = payload.decode(charset, errors='replace')
                    else:
                        decoded = part.get_payload()

                    if content_type == 'text/plain':
                        result['plain'].append(decoded)
                    elif content_type == 'text/html':
                        result['html'].append(decoded)
                except Exception:
                    continue
        else:
            # Single-part email
            content_type = msg.get_content_type()
            try:
                charset = msg.get_content_charset() or 'utf-8'
                payload = msg.get_payload(decode=True)
                if payload:
                    decoded = payload.decode(charset, errors='replace')
                else:
                    decoded = msg.get_payload()

                if content_type == 'text/plain':
                    result['plain'].append(decoded)
                elif content_type == 'text/html':
                    result['html'].append(decoded)
            except Exception:
                pass
    except Exception:
        pass

    return result