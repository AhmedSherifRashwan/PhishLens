from flask import Flask, render_template, request
from analyzer import analyze_email
from ollama_analyst import analyze_with_ollama

app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def index():
    return render_template("index.html",)

@app.route("/app", methods=["GET", "POST"])
def mainApp():
    result = None
    ai_analysis = None
    email_text = None

    if request.method == "POST":
        email_text = request.form.get("email", "")
        result = analyze_email(email_text)

        if result and result.get("techniques"):
            ai_analysis = analyze_with_ollama(
                email_text=email_text,
                techniques=result["techniques"],
                evidence=result["evidence"]
            )

    return render_template(
        "app.html",
        result=result,
        ai_analysis=ai_analysis,
        email_text=email_text
    )

if __name__ == "__main__":
    app.run(debug=True)
