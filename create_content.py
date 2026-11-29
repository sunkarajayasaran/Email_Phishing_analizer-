import os

filepath = r"C:\Users\sunka\OneDrive\Documents\Email_Phishing\analyzer\content.py"

content = '''""""
Email Content and Intent Analysis Module

Analyzes email content for phishing intent, urgency, and social engineering.
Keywords live in editable JSON files (keywords_en.json, keywords_hi.json).
'''
with open(filepath, "w", encoding="utf-8") as f:
    f.write(content)

print("Part 1 written")