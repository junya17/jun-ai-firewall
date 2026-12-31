"""Fixed loopback, no redirects/proxies, no tool calls or model management."""
import http.client
import json
from .core import MODELS, strict_json

MAX_BYTES = 256 * 1024

def generate(model, system, prompt):
    if model not in MODELS:
        raise ValueError("model not allowed")
    body = json.dumps({"model": model, "stream": False, "messages": [
        {"role": "system", "content": system}, {"role": "user", "content": prompt}],
        "options": {"temperature": 0, "num_predict": 256}}, ensure_ascii=False).encode()
    conn = http.client.HTTPConnection("127.0.0.1", 11434, timeout=60)
    try:
        conn.request("POST", "/api/chat", body=body, headers={"Content-Type":"application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("upstream status")
        raw = response.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("oversize")
        obj = strict_json(raw.decode("utf-8"))
        if type(obj) is not dict or obj.get("done") is not True or obj.get("model") != model:
            raise ValueError("incomplete or wrong model")
        msg = obj.get("message")
        if type(msg) is not dict or msg.get("role") != "assistant" or msg.get("tool_calls") or type(msg.get("content")) is not str:
            raise ValueError("invalid response")
        if obj.get("done_reason") != "stop":
            raise ValueError("not stopped normally")
        return msg["content"]
    except http.client.HTTPException as e:
        raise ValueError("upstream protocol error") from e
    finally:
        conn.close()
