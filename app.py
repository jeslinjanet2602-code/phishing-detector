from flask import Flask, request, render_template_string
import joblib
import re
import os

app = Flask(__name__)
model = joblib.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "model.pkl"))

TRUSTED = ["google.com", "youtube.com", "wikipedia.org", "microsoft.com", "sbi.co.in"]

def is_trusted(url):
    domain = url.split('/')[0].lower()
    return any(domain == d or domain.endswith("." + d) for d in TRUSTED)

# Must be exactly the same as in train.py
def extract_features(url):
    url = re.sub(r'^https?://', '', str(url).strip())
    host = url.split('/')[0]
    path = url[len(host):]
    digits = sum(c.isdigit() for c in url)
    return [
        len(url),
        len(host),
        len(path),
        url.count('.'),
        host.count('.'),
        url.count('-'),
        host.count('-'),
        url.count('/'),
        url.count('?'),
        url.count('='),
        url.count('%'),
        url.count('_'),
        int('@' in url),
        digits,
        digits / len(url) if len(url) > 0 else 0,
        int(bool(re.search(r'\d+\.\d+\.\d+\.\d+', host))),
        int(any(w in url.lower() for w in ['login','verify','bank','update','secure','account','confirm'])),
        int(host.endswith(('.xyz','.top','.tk','.ml','.ga','.cf','.gq','.info')))
    ]

PAGE = """
<h2>Phishing Link Detector</h2>
<form method="post">
  <input name="url" size="60" placeholder="Paste the link here">
  <button type="submit">Check</button>
</form>
{% if result %}
  <h3>{{ result }}</h3>
  <p>Phishing probability: {{ score }}%</p>
{% endif %}
"""

@app.route("/", methods=["GET", "POST"])
def home():
    result, score = None, None
    if request.method == "POST":
        url = request.form["url"].strip()
        url = re.sub(r'^https?://', '', url)
        if is_trusted(url):
            prob = 0.0
        else:
            prob = model.predict_proba([extract_features(url)])[0][1]
        score = round(prob * 100, 1)
        if prob < 0.4:
            result = "Safe ✅"
        elif prob < 0.7:
            result = "Suspicious ⚠️"
        else:
            result = "Dangerous ❌"
    return render_template_string(PAGE, result=result, score=score)

if __name__ == "__main__":
    app.run()
