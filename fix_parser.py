import os

# Fix the parser.py file
filepath = r"C:\Users\sunka\OneDrive\Documents\Email_Phishing\analyzer\parser.py"

# Read current content
with open(filepath, "r", encoding="utf-8") as f:
    content = f.read()

# Fix the pattern line - replace double-escaped backslashes with single-escaped
content = content.replace(
    "r'=\\\\\\?([^?]+)\\\\\\?(b|q)\\\\\\?(.*?)\\\\\\?='",
    "r'=\\?([^?]+)\\?(b|q)\\?(.*?)\\?='"
)

# Also fix the parse_parts duplicate issue
# Remove the duplicate line 99
lines = content.split("\n")
# Find and fix the duplicate
new_lines = []
skip_next_parse_parts = False
for i, line in enumerate(lines):
    if i == 98 and line.strip() == "def parse_parts(msg, part_type=None):":
        # This is the duplicate, skip it
        continue
    new_lines.append(line)

content = "\n".join(new_lines)

# Write back
with open(filepath, "w", encoding="utf-8") as f:
    f.write(content)

print("Fixed parser.py")