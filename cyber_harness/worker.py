"""Bounded Docker-only execution. No host subprocess fallback for security tools."""
import json
import os
import queue
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from uuid import uuid4

IMAGE = "cyber-harness-worker:local"
MAX_WIRE_BYTES = 4_000_000


class UnavailableError(RuntimeError):
    pass


class DockerWorker:
    def __init__(self, image=IMAGE):
        self.image = image

    def availability(self):
        docker = shutil.which("docker")
        if not docker:
            return {"available": False, "reason": "Docker executable not found"}
        try:
            result = subprocess.run([docker, "image", "inspect", self.image], capture_output=True, timeout=8)
            if result.returncode:
                return {"available": False, "reason": "Start Docker Desktop and build the worker image; see README.md"}
            return {"available": True, "image": self.image}
        except (OSError, subprocess.TimeoutExpired):
            return {"available": False, "reason": "Docker engine unavailable"}

    def run(self, operation, payload, scope=None, files=None, timeout=45, on_request=None):
        if operation not in {"semgrep", "browser", "nmap"}:
            raise ValueError("Unsupported worker operation")
        docker = shutil.which("docker")
        if not docker:
            raise UnavailableError("Install Docker Desktop and build docker/Dockerfile")
        name = "cyber-harness-" + uuid4().hex[:16]
        deadline = time.monotonic() + timeout
        with tempfile.TemporaryDirectory(prefix="cyber-harness-") as staging:
            # Match the host's non-root UID so a 0700 staging directory stays private.
            # A root host assigns only this temporary directory to the worker UID.
            uid = os.getuid() if hasattr(os, "getuid") else 1000
            gid = os.getgid() if hasattr(os, "getgid") else 1000
            if uid == 0:
                uid, gid = 1000, 1000
                os.chown(staging, uid, gid)
            # Stage only files already admitted by Scope; never mount the entire user's scope.
            for relative in files or []:
                if scope is None:
                    raise ValueError("Missing file scope")
                text = scope.read(relative)
                destination = Path(staging) / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(text, encoding="utf-8")
            command = [docker, "run", "--rm", "--pull=never", "--name", name, "--init",
                       "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                       "--memory=1g", "--cpus=1", "--pids-limit=128", "--shm-size=128m",
                       "--tmpfs=/tmp:rw,nosuid,nodev,size=384m",
                       "--mount", f"type=bind,source={staging},target=/input,readonly",
                       "--workdir=/tmp", "--network=" + ("bridge" if operation == "nmap" else "none")]
            if operation == "nmap":
                # The trusted worker sets a destination firewall, then drops privileges before Nmap.
                command += ["--cap-add=NET_ADMIN", "--cap-add=SETUID", "--cap-add=SETGID", "--cap-add=SETPCAP"]
            else:
                command += [f"--user={uid}:{gid}"]
            command += ["-i", self.image, operation]
            process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, bufsize=0)
            events = queue.Queue(maxsize=16)
            stderr = bytearray()
            overflow = threading.Event()

            def read_output():
                total = 0
                while True:
                    line = process.stdout.readline(1_000_001)
                    if not line:
                        break
                    total += len(line)
                    if len(line) > 1_000_000 or total > MAX_WIRE_BYTES:
                        overflow.set()
                        break
                    try:
                        events.put(line, timeout=1)
                    except queue.Full:
                        overflow.set()
                        break
                # A sentinel also wakes the caller when Docker exits before producing a result.
                try:
                    events.put(None, timeout=1)
                except queue.Full:
                    overflow.set()

            def read_errors():
                while True:
                    chunk = process.stderr.read(4096)
                    if not chunk:
                        return
                    stderr.extend(chunk)
                    if len(stderr) > 8192:
                        del stderr[:-8192]

            threads = [threading.Thread(target=read_output, daemon=True), threading.Thread(target=read_errors, daemon=True)]
            for thread in threads:
                thread.start()
            result = None
            try:
                process.stdin.write((json.dumps(payload) + "\n").encode())
                process.stdin.flush()
                while True:
                    if overflow.is_set():
                        raise ValueError("Worker output budget exceeded")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("Worker timed out")
                    try:
                        line = events.get(timeout=min(remaining, 0.5))
                    except queue.Empty:
                        continue
                    if line is None:
                        break
                    message = json.loads(line)
                    if message.get("type") == "http_request" and on_request:
                        reply = on_request(message["request"])
                        process.stdin.write((json.dumps(reply) + "\n").encode())
                        process.stdin.flush()
                    elif message.get("type") == "result":
                        result = message["data"]
                    else:
                        raise ValueError("Unexpected worker message")
                code = process.wait(timeout=max(0.1, deadline - time.monotonic()))
                if code or result is None:
                    diagnostic = stderr.decode("utf-8", errors="replace")[-1000:]
                    raise UnavailableError("Worker failed. Start Docker and build the worker image. " + diagnostic)
                if isinstance(result, dict) and result.get("worker_error"):
                    raise RuntimeError(result["worker_error"])
                return result
            finally:
                # Named container cleanup covers daemon-side work even if the Docker client was killed.
                try:
                    subprocess.run([docker, "rm", "-f", name], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    pass
                if process.poll() is None:
                    process.kill()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
                for thread in threads:
                    thread.join(timeout=1)
                for stream in (process.stdin, process.stdout, process.stderr):
                    stream.close()
