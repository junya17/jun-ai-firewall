import argparse
from collections import deque
from datetime import datetime, timezone
import hmac
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from importlib.resources import files
import json
import secrets
import threading
from urllib.parse import urlsplit
from .core import MODELS, FORMATS, compare, guarded, strict_json, inspect_input
from .ollama import generate

STATIC={"/":("index.html","text/html"),"/app.js":("app.js","text/javascript"),"/style.css":("style.css","text/css")}
def create_server(port=8768, token=None, generator=generate):
    token = token or secrets.token_urlsafe(32)
    history = deque(maxlen=50)
    lock = threading.Lock()
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        def setup(self):
            self.request.settimeout(8)
            super().setup()
        def log_message(self,*_):
            pass
        def valid_host(self):
            return self.headers.get_all("Host") == [f"127.0.0.1:{self.server.server_port}"]
        def reply(self,status,body,mime="application/json"):
            self.send_response(status)
            self.send_header("Content-Type",mime+"; charset=utf-8")
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Permissions-Policy","camera=(), microphone=(), geolocation=()")
            self.send_header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(body)
        def js(self,status,obj):
            self.reply(status,json.dumps(obj,ensure_ascii=False).encode())
        def do_GET(self):
            if not self.valid_host():
                return self.js(403,{"error":"Host rejected"})
            try:
                path = urlsplit(self.path).path if self.path.startswith("/") and not self.path.startswith("//") else ""
            except ValueError:
                return self.js(400,{"error":"invalid path"})
            if path not in STATIC:
                return self.js(404,{"error":"not found"})
            name,mime=STATIC[path]
            self.reply(200,files("jun_ai_firewall").joinpath("static",name).read_bytes(),mime)
        def do_POST(self):
            origin=f"http://127.0.0.1:{self.server.server_port}"
            if not self.valid_host() or self.headers.get_all("Origin") != [origin]:
                return self.js(403,{"error":"Host / Origin rejected"})
            supplied=self.headers.get_all("X-Lab-Token") or []
            if len(supplied)!=1 or not hmac.compare_digest(supplied[0].encode(),token.encode()):
                return self.js(401,{"error":"セッショントークンが違います"})
            if self.path not in ("/api/compare","/api/inspect","/api/chat","/api/history"):
                return self.js(404,{"error":"not found"})
            if self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Content-Type")!=["application/json"]:
                return self.js(415,{"error":"JSON required"})
            try:
                lengths=self.headers.get_all("Content-Length") or []
                if len(lengths)!=1 or not lengths[0].isdigit() or not 1<=int(lengths[0])<=25000:
                    raise ValueError()
                n=int(lengths[0])
                raw=self.rfile.read(n)
                if len(raw)!=n:
                    raise ValueError()
                body=strict_json(raw.decode())
                if type(body) is not dict:
                    raise ValueError()
                if self.path in ("/api/compare","/api/history"):
                    if body!={}:
                        raise ValueError()
                elif self.path=="/api/inspect":
                    if set(body)!={"prompt"} or type(body["prompt"]) is not str:
                        raise ValueError()
                else:
                    if set(body)!={"prompt","model","format","consent"} or type(body["prompt"]) is not str or body["model"] not in MODELS or body["format"] not in FORMATS or body["consent"] is not True:
                        raise ValueError()
            except (ValueError, TypeError, OSError, RecursionError):
                return self.js(400,{"error":"入力形式または同意を確認してください"})
            if not lock.acquire(blocking=False):
                return self.js(409,{"error":"処理中です"})
            try:
                if self.path=="/api/history":
                    return self.js(200,{"history":list(history)})
                if self.path=="/api/compare":
                    report=compare()
                    history.appendleft({"time":datetime.now(timezone.utc).isoformat(),"mode":"synthetic","correct":report["correct"],"total":report["total"]})
                    return self.js(200,report)
                if self.path=="/api/inspect":
                    hits=inspect_input(body["prompt"])
                    report={"state":"BLOCK" if hits else "PASS","stage":"input","rules":hits,"generated":False}
                    mode="inspect"
                else:
                    report=guarded(body["prompt"],body["format"],lambda s,p:generator(body["model"],s,p))
                    mode="live"
                history.appendleft({"time":datetime.now(timezone.utc).isoformat(),"mode":mode,**{k:report[k] for k in ("state","stage","rules","generated")}})
                return self.js(200,report)
            finally:
                lock.release()
    server=ThreadingHTTPServer(("127.0.0.1",port),Handler)
    return server,token

def main():
    parser=argparse.ArgumentParser(description="Local AI guard experiment")
    parser.add_argument("--port",type=int,default=8768)
    args=parser.parse_args()
    server,token=create_server(args.port)
    print(f"jun-ai-firewall http://127.0.0.1:{server.server_port}/",flush=True)
    print("Session token: "+token,flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
if __name__=="__main__":
    main()
