import ssl
import subprocess
import threading
import asyncio
import hashlib

from flask import Flask, request, make_response

from aioquic.asyncio import serve, QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import HeadersReceived, DataReceived


#Self-signed certificate with SAN, generated from Python
subprocess.run([
    'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-days', '365', '-keyout', 'servertcp.key', '-out', 'servertcp.crt',
    '-subj', '/CN=server.netsec.lab',
    '-addext', 'subjectAltName=DNS:server.netsec.lab',
], check=True)


#TCP (HTTPS) app
app1 = Flask(__name__)
app1.secret_key = 'k'

@app1.route('/')
def idx(): 
    resp = make_response('OK', 200)
    resp.headers['Alt-Svc'] = 'h3=":4433"'  #advertise HTTP/3 on the same port
    return resp

@app1.route('/proto')
def proto():
    #HTTP version used by the TCP connection
    return request.environ.get('SERVER_PROTOCOL', 'HTTP/1.1'), 200


@app1.route('/hash', methods=['POST'])
def hash_tcp():
    body = request.get_data()  #raw request body
    result = hashlib.sha256(body).hexdigest()  #SHA-256 hex digest of the body
    return result, 200


ctx1 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx1.load_cert_chain('servertcp.crt', 'servertcp.key')

def run_tcp():
    app1.run(
        host='0.0.0.0',
        port=4433,
        ssl_context=ctx1,
        threaded=True,
        use_reloader=False
    )


class H3ServerProtocol(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = None  #HTTP/3 connection, created after ALPN negotiation
        self.requests = {}  #pending requests keyed by stream id

    def quic_event_received(self, event):

        #When HTTP/3 is negotiated, initialize the H3 connection
        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic)
            return

        if self.http is None:
            return

        #Convert QUIC events into HTTP/3 events
        for http_event in self.http.handle_event(event):

            if isinstance(http_event, HeadersReceived):

                headers = dict(http_event.headers)

                method = headers.get(b':method', b'').decode()
                path = headers.get(b':path', b'').decode()
                stream_id = http_event.stream_id

                #Each request has its own stream and body buffer
                self.requests[stream_id] = {
                    'method': method,
                    'path': path,
                    'body': bytearray()
                }

                #If the request has no body, it is already complete
                if http_event.stream_ended:
                    self.handle_request(stream_id)

            elif isinstance(http_event, DataReceived):

                stream_id = http_event.stream_id

                #Append the received body chunk
                if stream_id in self.requests:
                    self.requests[stream_id]['body'].extend(
                        http_event.data
                    )

                    #The request is complete
                    if http_event.stream_ended:
                        self.handle_request(stream_id)

    def handle_request(self, stream_id):

        req = self.requests.pop(stream_id)  #remove and take the pending request

        method = req['method']
        path = req['path']
        body = bytes(req['body'])

        #Route the HTTP/3 endpoints
        if method == 'GET' and path == '/':
            status = 200
            response = b'OK'

        elif method == 'GET' and path == '/proto':
            status = 200
            response = b'HTTP/3'

        elif method == 'POST' and path == '/hash':
            status = 200
            response = hashlib.sha256(body).hexdigest().encode()

        else:
            status = 404
            response = b'Not Found'

        #Build the HTTP/3 response
        self.http.send_headers(
            stream_id=stream_id,
            headers=[
                (b':status', str(status).encode()),
                (b'content-type', b'text/plain'),
                (b'content-length', str(len(response)).encode())
            ]
        )

        self.http.send_data(
            stream_id=stream_id,
            data=response,
            end_stream=True
        )

        self.transmit()  #flush pending QUIC packets


#QUIC/HTTP3 configuration
quic_config = QuicConfiguration(
    is_client=False,
    alpn_protocols=H3_ALPN
)

quic_config.load_cert_chain(
    'servertcp.crt',
    'servertcp.key'
)


async def run_http3():
    await serve(
        host='0.0.0.0',
        port=4433,
        configuration=quic_config,
        create_protocol=H3ServerProtocol
    )

    #Keep the server running forever
    await asyncio.Future()


#Start the TCP (HTTPS) server in a background daemon thread
tcp_thread = threading.Thread(
    target=run_tcp,
    daemon=True
)

tcp_thread.start()

asyncio.run(run_http3())
