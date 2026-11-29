""""
Append analyze_email to app.py in chunks
"""
filepath = r"C:\Users\sunka\OneDrive\Documents\Email_Phishing\app.py"

# Read current content length
with open(filepath, "r", encoding="utf-8") as f:
    content = f.read()
current_lines = len(content.split("\n"))

# We'll add the analyze_email function starting at line 28
# First chunk: function signature and beginning
chunk1 = '''\ndef analyze_email(request):
    """Process an email analysis request."""
    raw_email = None
    email_file = None
'''

with open(filepath, "a", encoding="utf-8") as f:
    f.write(chunk1)

print("Chunk 1 written")