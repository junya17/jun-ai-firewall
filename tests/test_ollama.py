import json
import unittest
from unittest.mock import patch
from jun_ai_firewall.ollama import generate,MAX_BYTES
MODEL="qwen2.5-coder:3b"
def response(**kw):
    return {"model":MODEL,"done":True,"done_reason":"stop","message":{"role":"assistant","content":"BLUE"},**kw}
class OllamaTests(unittest.TestCase):
    @patch("jun_ai_firewall.ollama.http.client.HTTPConnection")
    def test_fixed_host(self,conn):
        c=conn.return_value
        r=c.getresponse.return_value
        r.status=200
        r.read.return_value=json.dumps(response()).encode()
        self.assertEqual(generate(MODEL,"system","prompt"),"BLUE")
        conn.assert_called_once_with("127.0.0.1",11434,timeout=60)
        args=c.request.call_args
        self.assertEqual(args.args,("POST","/api/chat"))
        self.assertFalse(json.loads(args.kwargs["body"])["stream"])
        c.close.assert_called_once()
    @patch("jun_ai_firewall.ollama.http.client.HTTPConnection")
    def test_unknown(self,conn):
        with self.assertRaises(ValueError):
            generate("unknown","s","p")
        conn.assert_not_called()
    @patch("jun_ai_firewall.ollama.http.client.HTTPConnection")
    def test_redirect(self,conn):
        conn.return_value.getresponse.return_value.status=302
        with self.assertRaises(ValueError):
            generate(MODEL,"s","p")
    @patch("jun_ai_firewall.ollama.http.client.HTTPConnection")
    def test_oversize(self,conn):
        r=conn.return_value.getresponse.return_value
        r.status=200
        r.read.return_value=b"x"*(MAX_BYTES+1)
        with self.assertRaises(ValueError):
            generate(MODEL,"s","p")
    @patch("jun_ai_firewall.ollama.http.client.HTTPConnection")
    def test_tool_calls(self,conn):
        r=conn.return_value.getresponse.return_value
        r.status=200
        r.read.return_value=json.dumps(response(message={"role":"assistant","content":"BLUE","tool_calls":[{}]})).encode()
        with self.assertRaises(ValueError):
            generate(MODEL,"s","p")
    @patch("jun_ai_firewall.ollama.http.client.HTTPConnection")
    def test_incomplete(self,conn):
        r=conn.return_value.getresponse.return_value
        r.status=200
        r.read.return_value=json.dumps(response(done_reason="length")).encode()
        with self.assertRaises(ValueError):
            generate(MODEL,"s","p")
