import ssl, subprocess, threading
from flask import Flask, jsonify, request, session

#Generate a self-signed certificate with SAN using Python (via openssl)
subprocess.run([
    'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-days', '365', '-keyout', 'server.key', '-out', 'server.crt',
    '-subj', '/CN=server.netsec.lab',
    '-addext', 'subjectAltName=DNS:server.netsec.lab',
], check=True)

#App on port 8443
app1 = Flask(__name__)
app1.secret_key = 'k'  #key used to sign the session cookie
app1.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True)  # cookie only over HTTPS, hidden from JS

@app1.route('/')
def idx(): 
    return 'ok'

@app1.route('/login', methods=['POST'])
def login():
    d = request.get_json() or {}  #body may be missing or invalid JSON
    if d.get('password') == 'netsec':  #hardcoded demo password
        session['user'] = d['user']  #store the authenticated user in the session
        return 'ok'
    return 'no', 401

@app1.route('/me')
def me():
    u = session.get('user')  #read the user from the session
    return jsonify(user=u) if u else ('no', 401)

#App on port 8444 (mTLS)
app2 = Flask(__name__)

@app2.route('/whoami')
def who():
    cert = request.environ['werkzeug.socket'].getpeercert()  #client certificate from the TLS handshake
    for t in cert.get('subject', ()):  #walk the certificate subject fields
        for k, v in t:
            if k == 'commonName':
                return v  #return the client's common name
    return '?', 400

ctx1 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx1.load_cert_chain('server.crt', 'server.key')

ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx2.load_cert_chain('server.crt', 'server.key')
ctx2.verify_mode = ssl.CERT_REQUIRED       #reject clients without a certificate
ctx2.load_verify_locations('ca.crt')       #trust only the course CA

#Run the mTLS app in a background daemon thread
threading.Thread(
    target=lambda: app2.run(host='0.0.0.0', port=8444, ssl_context=ctx2),
    daemon=True,
).start()
app1.run(host='0.0.0.0', port=8443, ssl_context=ctx1)


#netsec{mTLS_wh0_4r3_y0u_051423c5} KEY
