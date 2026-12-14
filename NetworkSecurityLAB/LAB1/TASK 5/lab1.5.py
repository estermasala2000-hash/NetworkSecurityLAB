from flask import Flask, request

app = Flask(__name__)
stored_token = ""  # last token received via POST /claim, shared across requests


@app.route("/", methods=["GET"])
def index():
    return "OK", 200


@app.route("/claim", methods=["GET", "POST"])
def claim():
    global stored_token

    if request.method == "POST":
        stored_token = request.get_data(as_text=True)  # store the raw request body
        return "OK", 200

    print(stored_token)  #log the stored token
    return stored_token, 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8090)
