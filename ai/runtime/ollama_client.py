"""Optional local-only Ollama adapter. Remote endpoints are rejected by default."""
from __future__ import annotations
import json
from urllib.error import URLError
from urllib.request import Request, urlopen
from urllib.parse import urlsplit

class LocalAIError(RuntimeError): pass

class OllamaClient:
    def __init__(self, model: str = "qwen2.5:7b", endpoint: str = "http://127.0.0.1:11434", timeout: int = 60):
        parsed = urlsplit(endpoint)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("ARES local AI accepts loopback Ollama endpoints only")
        self.model, self.endpoint, self.timeout = model, endpoint.rstrip("/"), timeout

    def generate(self, prompt: str, *, system: str = "You are an evidence-focused security research assistant.") -> str:
        payload = json.dumps({"model": self.model, "prompt": prompt, "system": system, "stream": False}).encode()
        req = Request(self.endpoint + "/api/generate", data=payload, headers={"Content-Type": "application/json"})
        try:
            with urlopen(req, timeout=self.timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
            result = data.get("response")
            if not isinstance(result, str): raise LocalAIError("Ollama response has no text")
            return result
        except (URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise LocalAIError(f"local Ollama request failed: {exc}") from exc
