#!/usr/bin/env python3
"""Deploy the compiled, static AlibiLock playground to Vercel production."""

import base64
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "alibilock-playground"
ENV = Path("/Users/apple/Desktop/my git/.env")
API = "https://api.vercel.com"
ASSETS = ("vercel.json", "public/index.html", "public/main.js", "public/main.css", "public/styles.css")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


client = build_opener(NoRedirect)


def read_token():
    for line in ENV.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(
            r"""\s*(?:export\s+)?VERCEL_TOKEN\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s#]+))\s*(?:#.*)?""", line
        )
        if match:
            return next(value for value in match.groups() if value)
    raise RuntimeError("Missing VERCEL_TOKEN in the configured .env file.")


def upload_files():
    files = []
    for name in ASSETS:
        path = ROOT / name
        if path.resolve() != path or not path.is_file() or not path.stat().st_size:
            raise RuntimeError(f"Missing or unsafe asset {name}. Run bun run build:playground first.")
        data = base64.b64encode(path.read_bytes()).decode("ascii")
        files.append({"file": name, "data": data, "encoding": "base64"})
    return files


def api(token, method, path, payload=None):
    body = None if payload is None else json.dumps(payload).encode()
    request = Request(API + path, method=method, data=body, headers={
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
    })
    try:
        with client.open(request, timeout=30) as response:
            return json.load(response)
    except HTTPError as exc:
        raise RuntimeError(f"Vercel {method} failed with HTTP {exc.code}.") from None
    except (URLError, OSError):
        raise RuntimeError(f"Could not reach api.vercel.com during {method}. Check DNS and network access.") from None


def deploy():
    files = upload_files()
    print("Deploying " + ", ".join(f["file"] for f in files), flush=True)
    token = read_token()
    deployment = api(token, "POST", "/v13/deployments", {
        "name": PROJECT, "target": "production", "files": files,
        "projectSettings": {"framework": None, "outputDirectory": "public"},
    })
    deploy_id = quote(deployment["id"], safe="")
    deadline = time.monotonic() + 300
    while deployment.get("readyState") != "READY":
        if deployment.get("readyState") in {"ERROR", "CANCELED", "CANCELLED"}:
            raise RuntimeError("Vercel deployment failed or was canceled.")
        if time.monotonic() >= deadline:
            raise RuntimeError("Deployment did not reach READY in five minutes.")
        time.sleep(2)
        deployment = api(token, "GET", f"/v13/deployments/{deploy_id}")

    if deployment.get("name") != PROJECT:
        raise RuntimeError("Unexpected project returned. Protection settings unchanged.")
    print("READY. Updating project protection.", flush=True)
    project = api(token, "PATCH", f"/v9/projects/{PROJECT}", {"ssoProtection": None})
    if project.get("ssoProtection") is not None:
        raise RuntimeError("SSO protection remains enabled.")

    # Fetch without credentials. A redirect to a sign-in screen is a failure.
    host = deployment["url"]
    if not re.fullmatch(r"[a-z0-9-]+\.vercel\.app", host):
        raise RuntimeError("Unexpected production hostname.")
    url = "https://" + host
    for attempt in range(10):
        try:
            with client.open(url, timeout=15) as response:
                if response.status == 200 and b"AlibiLock / Verification playground" in response.read(65536):
                    print("Public playground available at " + url)
                    return
        except (URLError, OSError):
            pass
        time.sleep(2)
    raise RuntimeError("Deployment ready but unauthenticated access could not be confirmed.")


if __name__ == "__main__":
    try:
        deploy()
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, KeyError, TypeError):
        sys.exit("Deployment failed. Check the local files and Vercel API response.")
