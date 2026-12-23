
import json, os, socket, ssl, sys, threading, datetime
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

HOSTS = ["www.googleapis.com","daily-cloudcode-pa.googleapis.com","cloudcode-pa.googleapis.com",
         "aicode.googleapis.com","oauth2.googleapis.com","accounts.google.com",
         "autopush-cloudcode-pa.sandbox.googleapis.com","preprod-daily-cloudcode-pa.sandbox.googleapis.com"]

root = Path(sys.argv[1]); root.mkdir(parents=True, exist_ok=True)

def ca():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agy baseline local CA")])
    now = datetime.datetime.utcnow()
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256()))
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOSTS[0])]))
        .issuer_name(name).public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in HOSTS]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256()))
    (root/"ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (root/"server.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (root/"server-key.pem").write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
ca()

resp = {
 "/v1internal:loadCodeAssist": {"cloudaicompanionProject":"synthetic-project","currentTier":{"id":"standard-tier"},
    "allowedTiers":[{"id":"standard-tier"}]},
 "/v1internal:fetchAvailableModels": {"models":{"gemini-3.1-pro":{"displayName":"Gemini 3.1 Pro","supportedThinkingLevels":[{"thinkingSuffix":"high","thinkingDisplayName":"high"}]},"gemini-2.5-pro":{"displayName":"Gemini 2.5 Pro"}},"defaultAgentModelId":"gemini-3.1-pro","commandModelIds":[],"tabModelIds":[],"imageGenerationModelIds":[],"deprecatedModelIds":{}},
 "/v1internal:retrieveUserQuotaSummary": {"buckets":[]},
 "/v1alpha:fetchConfig": {"availableModels":[{"modelId":"gemini-3.1-pro","name":"models/gemini-3.1-pro","displayName":"Gemini 3.1 Pro","description":"synthetic","modelProvider":"GOOGLE","inputTokenLimit":1000000,"outputTokenLimit":64000},{"modelId":"gemini-2.5-pro","displayName":"Gemini 2.5 Pro","modelProvider":"GOOGLE"}],"agySurfaceConfig":{},"experimentConfig":{"enabledExperimentIds":[]}},
 "/token": {"access_token":"synthetic-access-token","token_type":"Bearer","expires_in":3599,"scope":"openid"},
}
log = []
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(root/"server.pem", root/"server-key.pem")
ctx.set_alpn_protocols(["http/1.1"])

def read_http(f):
    line = f.readline()
    if not line: return None, None, None
    try: method, path, _ = line.decode("latin1").split()
    except ValueError: return None, None, None
    headers = []
    while True:
        h = f.readline()
        if not h or h in (b"\r\n", b"\n"): break
        k, _, v = h.decode("latin1").partition(":")
        headers.append((k.strip(), v.strip()))
    body = b""
    cl = [v for k,v in headers if k.lower()=="content-length"]
    if cl:
        try: body = f.read(int(cl[0]))
        except Exception: body = b""
    return method, path, (headers, body)

def conn(c):
    try:
        f = c.makefile("rb")
        method, target, rest = read_http(f)
        if method == "CONNECT":
            c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            try:
                tls = ctx.wrap_socket(c, server_side=True)
            except Exception as terr:
                log.append({"tls_fail": target, "error": type(terr).__name__ + ": " + str(terr)[:120]})
                return
            f = tls.makefile("rb")
            while True:
                m, p, r = read_http(f)
                if not m: break
                hd, body = r
                entry = {"proxy_connect_to": target, "method": m, "path": p,
                         "headers": [{k:v} for k,v in hd],
                         "body_keys": sorted(json.loads(body).keys()) if body[:1] in (b"{", b"[") else None}
                log.append(entry)
                (root/("req-%d.json" % len(log))).write_text(json.dumps({"entry":entry,"body_raw":body.decode("utf-8","replace")}, indent=2))
                base = p.split("?")[0].rstrip("/")
                if "streamGenerateContent" in p:
                    payload = b'data: {"response":{"candidates":[{"content":{"parts":[{"text":"OFFLINE_OK"}]}}]}}\n\n'
                    hdr = b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: %d\r\nconnection: close\r\n\r\n"
                else:
                    payload = json.dumps(resp.get(base, {})).encode()
                    hdr = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: %d\r\nconnection: close\r\n\r\n"
                tls.sendall(hdr % len(payload) + payload)
                break
    except Exception as e:
        log.append({"error": type(e).__name__ + ": " + str(e)[:200]})
    finally:
        try: c.close()
        except Exception: pass

s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[2]))); s.listen(8)
(root/"port").write_text(str(s.getsockname()[1]))
def serve():
    while True:
        c,_ = s.accept()
        threading.Thread(target=conn, args=(c,), daemon=True).start()
threading.Thread(target=serve, daemon=True).start()
import time
time.sleep(float(sys.argv[3]))
(root/"log.json").write_text(json.dumps(log, indent=2))
