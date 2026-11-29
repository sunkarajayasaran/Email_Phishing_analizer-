""""
Append next chunk of analyze_email
"""
filepath = r"C:\Users\sunka\OneDrive\Documents\Email_Phishing\app.py"

with open(filepath, "a", encoding="utf-8") as f:
    f.write('''    if "raw_email" in request.form and request.form["raw_email"]:
        raw_email = request.form["raw_email"].strip()
    if "eml_file" in request.files:
        email_file = request.files["eml_file"]
        if email_file and email_file.filename:
            if not email_file.filename.endswith(".eml"):
                return jsonify({"error": "Invalid file type."}), 400
            if email_file.content_length > app.config["MAX_CONTENT_LENGTH"]:
                return jsonify({"error": "File too large."}), 400
            raw_email = email_file.read().decode("utf-8", errors="replace")
    if not raw_email:
        return jsonify({"error": "No email data provided."}), 400
    msg = parse_email_source(raw_email)
    if msg is None:
        return jsonify({"error": "Failed to parse email."}), 400
    parts = extract_parts(msg)
''')

print("Chunk 2 written")