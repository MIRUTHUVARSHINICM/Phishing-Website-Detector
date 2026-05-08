from flask import Flask, render_template, request
import joblib

from feature_extraction import extract_features

app = Flask(__name__)

# Load trained model
model = joblib.load("phishing_model.pkl")

@app.route("/", methods=["GET", "POST"])
def home():

    prediction = None
    url = ""

    if request.method == "POST":

        url = request.form["url"]

        # Add https automatically
        if not url.startswith("http"):
            url = "https://" + url

        features = extract_features(url)

        result = model.predict([features])[0]

        # Manual whitelist for trusted sites
        trusted_sites = [
            "google.com",
            "microsoft.com",
            "github.com",
            "amazon.com",
            "facebook.com",
            "youtube.com",
            "openai.com"
        ]

        if any(site in url for site in trusted_sites):
            prediction = "✅ Legitimate Website"

        else:
            if result == 1:
                prediction = "⚠️ Phishing Website Detected"
            else:
                prediction = "✅ Legitimate Website"

    return render_template(
        "index.html",
        prediction=prediction,
        url=url
    )

if __name__ == "__main__":
    app.run(debug=True)