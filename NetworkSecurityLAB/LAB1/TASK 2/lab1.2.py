import re
import threading
from flask import Flask, jsonify, request

app = Flask(__name__)

notes: dict[int, str] = {}  #in-memory note storage: id -> text
next_id = 1  #id to assign to the next created note
lock = threading.Lock()  #lock to synchronize access to notes and next_id

DIGITS = re.compile(r"^[0-9]+$")  #matches ASCII digits only

@app.route("/")
def index():
    return "OK"


@app.route("/echo")
def echo():
    msg = request.args.get("msg")  #message passed as a query parameter
    if msg is None:
        return jsonify(error="missing msg"), 400
    return jsonify(msg=msg)

@app.route("/notes", methods=["POST"])
def create_note():
    global next_id

    if request.mimetype != "application/json":  #enforce JSON content type
        return jsonify(error="Content-Type must be application/json"), 415

    data = request.get_json(silent=True)  #parse body, returning None on invalid JSON
    if not isinstance(data, dict) or not isinstance(data.get("text"), str):
        return jsonify(error="'text' must be a string"), 400

    with lock:  #allocate a new id and store the note atomically
        note_id = next_id
        next_id += 1
        notes[note_id] = data["text"]
    return jsonify(id=note_id), 201


@app.route("/notes/<raw_id>", methods=["GET"])
def get_note(raw_id):
    if not DIGITS.match(raw_id):  #reject non-numeric ids early
        return jsonify(error="not found"), 404
    note_id = int(raw_id)

    with lock:  #read the note under the lock
        text = notes.get(note_id)
    if text is None:
        return jsonify(error="not found"), 404
    return jsonify(id=note_id, text=text)


@app.route("/notes/<raw_id>", methods=["DELETE"])
def delete_note(raw_id):
    if not DIGITS.match(raw_id):  #reject non-numeric ids early
        return jsonify(error="not found"), 404
    note_id = int(raw_id)

    with lock:  #remove the note under the lock, checking whether it existed
        existed = notes.pop(note_id, None) is not None
    if not existed:
        return jsonify(error="not found"), 404
    return "", 204


#return errors in JSON format
@app.errorhandler(404)
def not_found(_):
    return jsonify(error="not found"), 404


@app.errorhandler(405)
def not_allowed(e):
    resp = jsonify(error="method not allowed")
    resp.status_code = 405
    if e.valid_methods:  #advertise the allowed methods in the header
        resp.headers["Allow"] = ", ".join(e.valid_methods)
    return resp


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, threaded=True)
