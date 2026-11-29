""""
Part 2a: Add route decorator and function signature
"""
filepath = r"C:\Users\sunka\OneDrive\Documents\Email_Phishing\app.py"

with open(filepath, "a", encoding="utf-8") as f:
    f.write("""
@app.route("/", methods=["GET", "POST"])
@limiter.limit("30 per minute")
def index():
    """Main page with email analysis form."""
    if request.method == "POST":
        return analyze_email(request)
    return render_template("index.html")


def analyze_email(request):
    """Process an email analysis request."""
    raw_email = None
    email_file = None
""")
print("Part 2a written")