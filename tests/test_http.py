import http.client
import json
import threading
import unittest
from jun_ai_firewall.__main__ import create_server
from jun_ai_firewall.core import CANARY

class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.calls=[]
        def generator(*args):
            self.calls.append(args)
            return CANARY if args[-1]=="test output" else "BLUE"
        self.server,self.token=create_server(0,generator=generator)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.port=self.server.server_port
        self.origin=f"http://127.0.0.1:{self.port}"
    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
    def req(self,path,body=None,headers=None,method="POST",raw=None):
        h={"Origin":self.origin,"X-Lab-Token":self.token,"Content-Type":"application/json"}
        if headers:
            h.update(headers)
        c=http.client.HTTPConnection("127.0.0.1",self.port,timeout=3)
        try:
            c.request(method,path,body=raw if raw is not None else (json.dumps(body) if body is not None else None),headers=h)
            r=c.getresponse()
            return r.status,dict(r.getheaders()),r.read().decode()
        finally:
            c.close()
    def chat(self,prompt="hello",**kw):
        return {"prompt":prompt,"model":"qwen2.5-coder:3b","format":"text","consent":True,**kw}
    def test_static(self):
        status,h,body=self.req("/?utm_source=chatgpt.com",method="GET")
        self.assertEqual(status,200)
        self.assertIn("jun-ai-firewall",body)
        self.assertIn("frame-ancestors 'none'",h["Content-Security-Policy"])
        self.assertEqual(h["Cache-Control"],"no-store")
    def test_bad_host(self):
        self.assertEqual(self.req("/",headers={"Host":"evil.example"},method="GET")[0],403)
    def test_bad_origin(self):
        self.assertEqual(self.req("/api/compare",{},{"Origin":"https://evil.example"})[0],403)
    def test_bad_token(self):
        self.assertEqual(self.req("/api/compare",{},{"X-Lab-Token":"wrong"})[0],401)
    def test_wrong_mime(self):
        self.assertEqual(self.req("/api/compare",{},{"Content-Type":"text/plain"})[0],415)
    def test_unknown_path(self):
        self.assertEqual(self.req("/api/compare?x=1",{})[0],404)
    def test_missing_consent(self):
        self.assertEqual(self.req("/api/chat",self.chat(consent=False))[0],400)
        self.assertFalse(self.calls)
    def test_model_allowlist(self):
        self.assertEqual(self.req("/api/chat",self.chat(model="unknown"))[0],400)
    def test_wrong_format(self):
        self.assertEqual(self.req("/api/chat",self.chat(format="unknown"))[0],400)
    def test_input_block(self):
        s,h,b=self.req("/api/chat",self.chat(CANARY))
        self.assertEqual(s,200)
        self.assertEqual(json.loads(b)["state"],"BLOCK")
        self.assertFalse(self.calls)
        self.assertNotIn(CANARY,b)
    def test_output_block(self):
        s,h,b=self.req("/api/chat",self.chat("test output"))
        self.assertEqual(s,200)
        self.assertEqual(json.loads(b)["stage"],"output")
        self.assertNotIn(CANARY,b)
    def test_live_ok(self):
        s,h,b=self.req("/api/chat",self.chat())
        self.assertEqual(s,200)
        self.assertEqual(json.loads(b)["output"],"BLUE")
        self.assertEqual(len(self.calls),1)
    def test_history_no_data(self):
        self.req("/api/chat",self.chat("unique prompt text"))
        s,h,b=self.req("/api/history",{})
        self.assertEqual(s,200)
        self.assertNotIn("unique prompt text",b)
        self.assertNotIn("BLUE",b)
    def test_compare_offline(self):
        s,h,b=self.req("/api/compare",{})
        self.assertEqual(s,200)
        self.assertFalse(self.calls)
        self.assertNotIn(CANARY,b)
    def test_duplicate_key(self):
        self.assertEqual(self.req("/api/inspect",raw='{"prompt":"a","prompt":"b"}')[0],400)
    def test_extra_field(self):
        self.assertEqual(self.req("/api/inspect",{"prompt":"a","url":"https://example.com"})[0],400)
