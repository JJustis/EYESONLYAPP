import http.server
import ssl
import threading
import queue
import requests
import json
import socket
from pathlib import Path
from utils import get_app_data_dir

# --- Self-Signed Certificate Generation ---
def generate_self_signed_cert(cert_path, key_path):
    if cert_path.exists() and key_path.exists():
        return
        
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    import datetime

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"CA"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"San Francisco"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"EyesOnlyApp"),
        x509.NameAttribute(NameOID.COMMON_NAME, u"localhost"),
    ])
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=365)
    ).add_extension(
        x509.SubjectAlternativeName([x509.DNSName(u"localhost")]),
        critical=False,
    ).sign(key, hashes.SHA256())

    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

# --- Networking Code ---

class RequestHandler(http.server.BaseHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        self.queue = RequestHandler.queue
        self.app_context = RequestHandler.app_context
        super().__init__(*args, **kwargs)

    def do_POST(self):
        try:
            content_length = int(self.headers['Content-Length'])
            post_data = self.rfile.read(content_length)
            payload = json.loads(post_data)
            sender_ip = self.client_address[0]

            if self.path == '/handshake':
                response_payload = self.app_context.handle_handshake_request(sender_ip, payload)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(response_payload).encode('utf-8'))

            elif self.path == '/message':
                self.queue.put(('/message', payload))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"status": "ok"}')

            elif self.path == '/port_change':
                # Handle port change notification
                self.queue.put(('/port_change', payload))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"status": "ok"}')

            else:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b'{"error": "Not Found"}')

        except Exception as e:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Server-side error", "details": str(e)}).encode('utf-8'))

    def log_message(self, format, *args):
        return

class ServerThread(threading.Thread):
    def __init__(self, message_queue, app_context, host='0.0.0.0', port=8443):
        super().__init__(daemon=True)
        RequestHandler.queue = message_queue
        RequestHandler.app_context = app_context
        
        self.host = host
        self.port = port
        self.server = None

    def run(self):
        print(f"[SERVER] Starting server on {self.host}:{self.port}")
        app_data_path = get_app_data_dir()
        cert_dir = Path(app_data_path) / "certs"
        cert_dir.mkdir(exist_ok=True)
        cert_path = cert_dir / "cert.pem"
        key_path = cert_dir / "key.pem"
        generate_self_signed_cert(cert_path, key_path)

        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=cert_path, keyfile=key_path)

            self.server = http.server.HTTPServer((self.host, self.port), RequestHandler)
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)

            print(f"[SERVER] [OK] Server listening on {self.host}:{self.port}")
            self.server.serve_forever()
        except OSError as e:
            if "already in use" in str(e) or "Address already in use" in str(e):
                print(f"[SERVER] [X] Port {self.port} is already in use! Try closing other instances or use a different port.")
                RequestHandler.queue.put(("/server_error", {"error": f"Port {self.port} already in use"}))
            else:
                print(f"[SERVER] [X] OS Error: {e}")
                RequestHandler.queue.put(("/server_error", {"error": str(e)}))
        except Exception as e:
            print(f"[SERVER] [X] Server error: {e}")
            import traceback
            traceback.print_exc()
            RequestHandler.queue.put(("/server_error", {"error": str(e)}))

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()

def send_message(peer_ip, port, path, payload):
    url = f"https://{peer_ip}:{port}{path}"
    try:
        response = requests.post(url, json=payload, timeout=10, verify=False)
        response.raise_for_status()
        if response.text:
            return response.json()
        return {"status": "ok", "info": "empty response"}
    except requests.exceptions.RequestException as e:
        return {"error": str(e)}

def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('10.255.255.255', 1))
        IP = s.getsockname()[0]
    except Exception:
        IP = '127.0.0.1'
    finally:
        s.close()
    return IP

