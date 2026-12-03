"""Fixed operations only. Browser network requests are brokered over JSONL stdio."""
import base64
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile


def emit(kind, data):
    print(json.dumps({"type": kind, "data": data}), flush=True)


def nmap(payload):
    address = str(ipaddress.IPv4Address(payload["address"]))
    ports = payload["ports"]
    if not ports or len(ports) > 32 or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
        raise ValueError("Invalid port list")
    # No broad egress: the scanner only gets TCP access to the selected IP and ports.
    for firewall in ["iptables", "ip6tables"]:
        subprocess.run([firewall, "-P", "OUTPUT", "DROP"], check=True)
        subprocess.run([firewall, "-P", "INPUT", "DROP"], check=True)
    subprocess.run(["iptables", "-A", "INPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"], check=True)
    for offset in range(0, len(ports), 15):
        subprocess.run(["iptables", "-A", "OUTPUT", "-d", address, "-p", "tcp", "-m", "multiport",
                        "--dports", ",".join(map(str, ports[offset:offset + 15])), "-j", "ACCEPT"], check=True)
    # setpriv clears the capability bounding set before starting unprivileged Nmap.
    command = ["setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "--bounding-set=-all",
               "--no-new-privs", "nmap", "--unprivileged", "-sT", "-Pn", "-n", "--max-retries", "1",
               "--host-timeout", "25s", "--scan-delay", "100ms", "-p", ",".join(map(str, ports)), "-oX", "-", address]
    result = subprocess.run(command, capture_output=True, timeout=30)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace")[:1000])
    return {"xml": result.stdout.decode(), "address": address, "ports": ports}


def semgrep(payload):
    with tempfile.TemporaryDirectory() as directory:
        output = os.path.join(directory, "semgrep.json")
        result = subprocess.run(["semgrep", "scan", "--config", "/worker/rules.yml", "--json",
                                 "--metrics=off", "--disable-version-check", "--no-git-ignore",
                                 "--timeout", "5", "--max-target-bytes", "256000", "--output", output, "/input"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=55)
        if result.returncode not in {0, 1} or not os.path.isfile(output):
            raise RuntimeError(result.stderr.decode(errors="replace")[:1000])
        if os.path.getsize(output) > 2_000_000:
            raise ValueError("Scanner result exceeds size limit")
        with open(output) as handle:
            data = json.load(handle)
    return {"results": [{"rule": r["check_id"], "path": r["path"].removeprefix("/input/"),
                         "line": r["start"]["line"], "message": r["extra"]["message"],
                         "severity": r["extra"]["severity"]} for r in data.get("results", [])[:100]],
            "total_results": len(data.get("results", [])), "errors": data.get("errors", [])[:10],
            "limitations": "Four bundled rules; matches are leads requiring validation, not proof of exploitability."}


def browser(payload):
    from playwright.sync_api import sync_playwright
    count = 0
    console = []
    with sync_playwright() as p:
        # Container boundaries, no network, no host mounts; Chromium sandbox depends on host support.
        instance = p.chromium.launch(headless=True, args=["--disable-quic"])
        context = instance.new_context(service_workers="block", accept_downloads=False)

        def route_request(route):
            nonlocal count
            count += 1
            if count > 60:
                route.abort()
                return
            request = route.request
            if request.resource_type in {"image", "media", "font"}:
                route.abort()
                return
            message = {"type": "http_request", "request": {"url": request.url, "method": request.method,
                       "headers": request.all_headers(), "body": request.post_data or ""}}
            if len(json.dumps(message)) > 32_000:
                route.abort()
                return
            print(json.dumps(message), flush=True)
            raw = sys.stdin.buffer.readline(1_000_001)
            if len(raw) > 1_000_000:
                raise ValueError("Broker response too large")
            reply = json.loads(raw)
            if reply.get("error"):
                route.abort()
                return
            headers = {k: v for k, v in reply["headers"].items()
                       if k.lower() not in {"transfer-encoding", "content-length", "connection"}}
            route.fulfill(status=reply["status_code"], headers=headers, body=base64.b64decode(reply["body_base64"]))

        context.route("**/*", route_request)
        context.route_web_socket("**/*", lambda websocket: websocket.close())
        page = context.new_page()
        page.set_default_timeout(5000)
        page.on("console", lambda msg: console.append(msg.text[:300]) if len(console) < 20 else None)
        page.goto(payload["url"], wait_until="domcontentloaded", timeout=20000)
        for action in payload.get("actions", []):
            if action["action"] == "fill":
                page.locator(action["selector"]).fill(action["value"])
            elif action["action"] == "click":
                page.locator(action["selector"]).click()
            elif action["action"] == "wait":
                page.wait_for_timeout(action["milliseconds"])
            else:
                raise ValueError("Unsupported browser action")
        result = {"url": page.url, "title": page.title(), "text": page.locator("body").inner_text()[:6000],
                  "links": page.locator("a[href]").evaluate_all("nodes => nodes.slice(0,30).map(n=>({text:n.innerText.slice(0,100),url:n.href}))"),
                  "forms": page.locator("form").evaluate_all("nodes => nodes.slice(0,20).map(n=>({action:n.action,method:n.method,fields:Array.from(n.querySelectorAll('input')).slice(0,20).map(i=>({name:i.name,type:i.type}))}))"),
                  "console": console, "intercepted_requests": count,
                  "limitations": "Fresh context per call; images, media, fonts, downloads, WebSockets and service workers are disabled."}
        instance.close()
        return result


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.readline(64_001)
        if len(raw) > 64_000:
            raise ValueError("Worker input too large")
        payload = json.loads(raw)
        operation = sys.argv[1]
        emit("result", {"nmap": nmap, "semgrep": semgrep, "browser": browser}[operation](payload))
    except Exception as exc:
        emit("result", {"worker_error": f"{type(exc).__name__}: {str(exc)[:1000]}"})
