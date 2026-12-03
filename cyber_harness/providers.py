"""Ollama transport and a deterministic, explicitly non-LLM demo."""
import json
import http.client
import socket
import threading
import time
from urllib.parse import urlparse

from .network import PinnedHTTP


class OllamaProvider:
    def __init__(self, model, endpoint="http://127.0.0.1:11434", timeout=300,
                 context_size=4096, num_predict=1024):
        parsed = urlparse(endpoint)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("This starter only connects to a local Ollama HTTP endpoint")
        if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
            raise ValueError("Endpoint must be a plain local origin")
        self.url = endpoint.rstrip("/") + "/api/chat"
        self.model, self.timeout = model, timeout
        self.context_size, self.num_predict = context_size, num_predict
        self.deadline = None
        self.on_event = lambda event: None
        self.last_metrics = {}

    def configure_run(self, deadline, on_event):
        self.deadline, self.on_event = deadline, on_event

    def respond(self, messages, tools):
        self.last_metrics = {}
        body = json.dumps({"model": self.model, "messages": messages, "tools": tools, "stream": False,
                           "options": {"temperature": 0, "num_predict": self.num_predict,
                                       "num_ctx": self.context_size}}).encode()
        started = time.monotonic()
        remaining = self.deadline - started if self.deadline is not None else self.timeout
        timeout = min(self.timeout, remaining)
        if timeout <= 0:
            raise TimeoutError("Investigation budget exhausted before requesting Ollama")
        parsed = urlparse(self.url)
        host = parsed.hostname
        connection = PinnedHTTP(host, parsed.port or 11434, "::1" if host == "::1" else "127.0.0.1", timeout=timeout)
        stopped = threading.Event()
        expired = threading.Event()
        timer = None

        def progress():
            while not stopped.wait(10):
                self.on_event(f"Waiting for Ollama: {time.monotonic() - started:.0f}s elapsed")

        heartbeat = threading.Thread(target=progress, daemon=True)
        self.on_event(f"Requesting {self.model}: {len(tools)} tools, timeout {timeout:.0f}s")
        heartbeat.start()
        try:
            connection.connect()
            live_socket = connection.sock
            def cancel():
                expired.set()
                try:
                    live_socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            timer = threading.Timer(max(0.01, started + timeout - time.monotonic()), cancel)
            timer.daemon = True
            timer.start()
            connection.request("POST", parsed.path, body, {"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(2_000_001)
            if expired.is_set():
                raise TimeoutError("Ollama request deadline reached")
            if 300 <= response.status < 400:
                raise ValueError("Ollama redirects are blocked")
            if response.status != 200:
                raise ValueError(f"Ollama HTTP {response.status}: {raw[:500].decode(errors='replace')}")
            if len(raw) > 2_000_000:
                raise ValueError("Model response exceeds size limit")
            payload = json.loads(raw)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            if expired.is_set() or isinstance(exc, TimeoutError):
                raise TimeoutError(f"Ollama did not finish within {timeout:.0f}s. "
                                   "Increase --model-timeout and --max-seconds, reduce --tools, "
                                   "or use a smaller model. Cold loading and CPU inference can take longer.") from exc
            raise
        finally:
            stopped.set()
            if timer:
                timer.cancel()
            connection.close()
            heartbeat.join(timeout=0.2)
        message = payload["message"]
        if not isinstance(message, dict) or message.get("role") != "assistant":
            raise ValueError("Invalid model response")
        self.last_metrics = {k: payload[k] for k in ["load_duration", "prompt_eval_count", "prompt_eval_duration",
                             "prompt_eval_cached_count", "eval_count", "eval_duration", "total_duration", "done_reason"] if k in payload}
        if payload.get("done_reason") == "length" and not message.get("tool_calls"):
            raise ValueError("Model reached --num-predict before finishing. Increase the output budget.")
        duration = payload.get("eval_duration", 0) / 1e9
        speed = f"; {payload['eval_count'] / duration:.1f} tokens/s" if duration and payload.get("eval_count") else ""
        self.on_event(f"Ollama responded in {time.monotonic() - started:.1f}s{speed}")
        return message


class DemoProvider:
    def respond(self, messages, tools):
        results = [json.loads(m["content"]) for m in messages
                   if m["role"] == "tool" and m.get("tool_name") == "search_text"]
        if not results:
            return {"role": "assistant", "content": "", "tool_calls": [
                {"function": {"name": "search_text", "arguments": {"path": "auth.log", "text": "failed"}}}]}
        result = results[-1]
        if result["status"] != "ok":
            text = "Demo could not inspect auth.log. See the recorded tool result."
        else:
            count = result["data"]["total_matches"]
            text = (f"# Demo investigation\n\nObserved {count} lines containing 'failed' in auth.log "
                    f"[{result['evidence_id']}]. Review the numbered matches in the evidence database.\n\n"
                    "This is a deterministic demo, not an LLM analysis. Failed login events alone do not "
                    "establish compromise. Correlate account, source, timing, and successful logins next.")
        return {"role": "assistant", "content": text}
