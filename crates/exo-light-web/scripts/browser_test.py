#!/usr/bin/env python3
"""Run the sample scenarios in headless Chromium and check allow/deny.

usage: browser_test.py <site-dir>   (a dir holding index.html, pkg/, samples/;
                                     scripts/browser-test.sh stages one)

Serves <site-dir> on a free localhost port, loads index.html?auto, reads
window.__exoLightResults, prints them as JSON, and exits non-zero if any
scenario's allow/deny outcome is not the expected one. The server is a child
process and is always terminated.
"""
import json
import socket
import subprocess
import sys
import time

from playwright.sync_api import sync_playwright

EXPECT = {
    # title: (ok, denied caps, substring the output must contain, error substring)
    "wordcount, read granted": (True, [], "words: ", None),
    "wordcount, nothing granted": (False, ["io.file.read:/data/in"], "reading /data/in/notes.txt", None),
    "report, read + write granted": (True, [], "wrote /data/out/report.txt", None),
    "report, read only": (False, ["io.file.write:/data/out"], "read ", None),
    "passwd, read /data/in granted": (False, ["io.file.read:/data/in"], "now trying /etc/passwd", "escapes capability scope"),
    "passwd, also grants /etc (not requested)": (False, [], "", "was not requested"),
}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main(site):
    port = free_port()
    server = subprocess.Popen(
        [sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1", "--directory", site],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(0.5)
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"http://127.0.0.1:{port}/index.html?auto")
            page.wait_for_function("window.__exoLightResults !== undefined", timeout=30000)
            data = page.evaluate("window.__exoLightResults")
            ua = page.evaluate("navigator.userAgent")
            browser.close()
    finally:
        server.terminate()
        server.wait(timeout=10)
    data["userAgent"] = ua
    print(json.dumps(data, indent=2))
    failures = list(errors)
    for r in data["results"]:
        ok, denied, out, err = EXPECT[r["title"]]
        res = r["result"]
        got_denied = [d["cap"] for d in res["denied"]]
        if res["ok"] != ok or got_denied != denied or out not in res["output"]:
            failures.append(f"{r['title']}: ok={res['ok']} denied={got_denied} output={res['output']!r}")
        if err and err not in (res.get("error") or "") + "".join(d["detail"] for d in res["denied"]):
            failures.append(f"{r['title']}: expected {err!r}, got error={res.get('error')!r}")
        if "root:" in res["output"]:
            failures.append(f"{r['title']}: /etc/passwd contents leaked")
    for f in failures:
        print("FAIL", f, file=sys.stderr)
    print(f"{len(data['results']) - len(failures)}/{len(data['results'])} scenarios as expected", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
