#!/usr/bin/env python3
"""flick asset-library-search client (standalone, no flick-3dstage dependency).

Mirrors the browser client extracted from the live flick.art bundle
(data/bundle_client_extract.js): POST endpoints, Bearer auth, 401-refresh retry,
HTML-entity normalization of text fields.

API surface (base: https://flick--asset-library-search-librarysearch-fastapi-app.modal.run):
  /sources        {}                                   -> {sources:[{slug,name,internal_only}]}
  /stats          {}                                   -> 403 internal-only (may need staff JWT)
  /search         {query,mode,match_count,source,category[,colors]} -> {results,count,mode}
  /similar        {asset_id,match_count,category}      -> {results}
  /search_image   {image(b64),match_count,category}    -> {results}
  /browse         {limit,source,category}              -> {results}
  /resolve        {ids:[<=100]}                        -> {results}

Result row (11 fields + similarity): id,title,creator,year,source,source_name,
attribution,source_page_url,width,height,similarity,image_url(presigned R2 thumb
1h),full_url(presigned R2 original 1h).

Auth: Supabase password grant at auth.flick.art (env FLICK_EMAIL/FLICK_PASSWORD),
cached at ~/.config/flick/auth_cache.json (0600) with refresh-token reuse.
The browser client falls back to the public anon JWT when logged out; whether the
endpoint accepts it is probed by `probe --anon`.

Egress caveat: *.modal.run may be TCP-443-blocked from the sandbox even while
auth.flick.art / flick.art / R2 stay reachable. `probe` TCP-checks first and
exits 2 (EGRESS_BLOCKED) so callers can health-gate. Retry later in the session.

CLI:
  python3 flick_asset_library.py probe [--anon]
  python3 flick_asset_library.py sources
  python3 flick_asset_library.py search "gothic cathedral interior" [--mode hybrid] [--count 20] [--source getty] [--category architecture]
  python3 flick_asset_library.py color "#4a5d6b" ["#1a1a1a"] [--source met] [--count 50]
  python3 flick_asset_library.py similar <asset_id> [--count 20]
  python3 flick_asset_library.py browse [--limit 40] [--source smk] [--category art]
  python3 flick_asset_library.py resolve <id>[,<id>...]
  python3 flick_asset_library.py stats
  python3 flick_asset_library.py search-image /path/img.jpg [--count 20]
All commands write pretty JSON to stdout; append --save <file> to also save.
"""
import argparse
import base64
import html
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request

BASE = "https://flick--asset-library-search-librarysearch-fastapi-app.modal.run"
AUTH_URL = "https://auth.flick.art"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANON_KEY_PATH = os.path.join(ROOT, "data", "anon_apikey.txt")
ANON_KEY = os.environ.get("FLICK_ANON_KEY") or open(ANON_KEY_PATH).read().strip()
CACHE = os.path.expanduser(
    os.environ.get("FLICK_AUTH_CACHE", "~/.config/flick/auth_cache.json")
)
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36")


class LibraryAuthError(Exception):
    pass


class EgressBlocked(Exception):
    pass


# ---------- auth ----------

def _token_request(grant, payload):
    req = urllib.request.Request(
        f"{AUTH_URL}/auth/v1/token?grant_type={grant}",
        data=json.dumps(payload).encode(),
        headers={"apikey": ANON_KEY, "Content-Type": "application/json"},
        method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def _write_cache(session):
    os.makedirs(os.path.dirname(CACHE), mode=0o700, exist_ok=True)
    doc = {"access_token": session["access_token"],
           "refresh_token": session.get("refresh_token"),
           "expires_at": time.time() + session.get("expires_in", 3600),
           "user_id": session["user"]["id"]}
    tmp = CACHE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(doc, f)
    os.replace(tmp, CACHE)
    os.chmod(CACHE, 0o600)


def _read_cache():
    try:
        return json.load(open(CACHE))
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def _password_login():
    email, password = os.environ.get("FLICK_EMAIL"), os.environ.get("FLICK_PASSWORD")
    if not (email and password):
        return None
    try:
        sess = _token_request("password", {"email": email, "password": password})
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"flick password login failed: HTTP {e.code}") from e
    _write_cache(sess)
    return sess["access_token"], "user"


def get_token(force=False):
    """Return (access_token, 'user') or None when only the anon fallback remains.

    Order: valid cache -> refresh-token -> password env. force=True (401 retry)
    skips the fresh-cache shortcut but still tries refresh + password.
    """
    cache = _read_cache()
    if not force and cache and cache.get("expires_at", 0) > time.time() + 60:
        return cache["access_token"], "user"
    if cache and cache.get("refresh_token"):
        try:
            sess = _token_request("refresh_token", {"refresh_token": cache["refresh_token"]})
            _write_cache(sess)
            return sess["access_token"], "user"
        except urllib.error.HTTPError:
            pass
    return _password_login()


# ---------- transport ----------

def tcp_ok(host="flick--asset-library-search-librarysearch-fastapi-app.modal.run",
           port=443, timeout=8):
    """Robust reachability check. DNS for *.modal.run can hang indefinitely in some
    sandboxes (getaddrinfo ignores timeouts; executor threads join at exit), so run
    resolve+connect in a child process that is hard-killed on timeout."""
    import subprocess
    code = (
        "import socket, sys\n"
        f"infos = socket.getaddrinfo({host!r}, {port}, socket.AF_INET, socket.SOCK_STREAM)\n"
        "addrs = sorted({i[4][0] for i in infos})\n"
        "ok = False\n"
        "for ip in addrs:\n"
        "    try:\n"
        f"        s = socket.create_connection((ip, {port}), timeout={timeout!r}); s.close(); ok = True; break\n"
        "    except OSError:\n"
        "        continue\n"
        "sys.exit(0 if ok else 1)\n"
    )
    try:
        r = subprocess.run([sys.executable, "-c", code], timeout=timeout + 8,
                           capture_output=True)
        return r.returncode == 0
    except subprocess.TimeoutExpired:
        return False
    except OSError:
        return False


def _post(path, payload, token, timeout=90):
    h = {"Content-Type": "application/json",
         "Origin": "https://flick.art", "Referer": "https://flick.art/",
         "User-Agent": UA}
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=json.dumps(payload).encode(),
                                 headers=h, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def call(path, payload, auth="user"):
    """POST with user JWT (anon fallback / refresh-retry like the browser)."""
    if not tcp_ok():
        raise EgressBlocked(
            f"TCP 443 to {BASE.split('//')[1].split('/')[0]} is blocked from this sandbox; "
            "retry later (egress is per-session and has recovered before).")
    if auth == "anon":
        token = ANON_KEY
    else:
        tok = get_token()
        token = tok[0] if tok else ANON_KEY  # browser falls back to anon JWT
    try:
        return _post(path, payload, token)
    except urllib.error.HTTPError as e:
        if e.code == 401:
            tok = get_token(force=True)
            if tok:
                return _post(path, payload, tok[0])
            raise LibraryAuthError("401 even after refresh (anon fallback rejected?)")
        raise


# ---------- normalization (mirror of client kD/uH) ----------

def normalize(rows):
    out = []
    for r in rows or []:
        def dec(v):
            if not isinstance(v, str):
                return v
            return html.unescape(v).strip() or None
        r2 = dict(r)
        for k in ("title", "creator", "source", "source_name", "attribution"):
            if k in r2:
                r2[k] = dec(r2[k])
        out.append(r2)
    return out


# ---------- endpoint wrappers ----------

def sources():
    return call("/sources", {})["sources"]

def stats():
    return call("/stats", {})

def search(query, mode="hybrid", match_count=40, source=None, category=None):
    body = {"query": query, "mode": mode, "match_count": match_count,
            "source": source, "category": category}
    res = call("/search", body)
    res["results"] = normalize(res.get("results"))
    return res

def color_search(colors, source=None, match_count=50):
    body = {"query": "", "mode": "color", "colors": colors,
            "source": source, "match_count": match_count,
            "category": None}
    res = call("/search", body)
    res["results"] = normalize(res.get("results"))
    return res

def similar(asset_id, match_count=40, category=None):
    res = call("/similar", {"asset_id": asset_id, "match_count": match_count,
                           "category": category})
    return normalize(res.get("results"))

def search_image(image_path, match_count=40, category=None):
    with open(image_path, "rb") as f:
        b64 = base64.b64encode(f.read()).decode()
    res = call("/search_image", {"image": b64, "match_count": match_count,
                                 "category": category})
    return normalize(res.get("results"))

def browse(limit=40, source=None, category=None):
    res = call("/browse", {"limit": limit, "source": source, "category": category})
    return normalize(res.get("results"))

def resolve(ids):
    ids = list(ids)
    out = []
    for i in range(0, len(ids), 100):
        res = call("/resolve", {"ids": ids[i:i+100]})
        out.extend(normalize(res.get("results")))
    return out


# ---------- CLI ----------

def _emit(obj, args):
    txt = json.dumps(obj, indent=2, ensure_ascii=False)
    print(txt)
    if args.save:
        with open(args.save, "w") as f:
            f.write(txt + "\n")


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--save", default=None)

    s = sub.add_parser("probe"); s.add_argument("--anon", action="store_true")
    s2 = sub.add_parser("sources"); common(s2)
    s3 = sub.add_parser("search"); s3.add_argument("query"); common(s3)
    s3.add_argument("--mode", default="hybrid"); s3.add_argument("--count", type=int, default=20)
    s3.add_argument("--source", default=None); s3.add_argument("--category", default=None)
    s4 = sub.add_parser("color"); s4.add_argument("colors", nargs="+"); common(s4)
    s4.add_argument("--source", default=None); s4.add_argument("--count", type=int, default=50)
    s5 = sub.add_parser("similar"); s5.add_argument("asset_id"); common(s5)
    s5.add_argument("--count", type=int, default=20); s5.add_argument("--category", default=None)
    s6 = sub.add_parser("browse"); common(s6)
    s6.add_argument("--limit", type=int, default=40); s6.add_argument("--source", default=None)
    s6.add_argument("--category", default=None)
    s7 = sub.add_parser("resolve"); s7.add_argument("ids"); common(s7)
    sub.add_parser("stats")
    s8 = sub.add_parser("search-image"); s8.add_argument("path"); common(s8)
    s8.add_argument("--count", type=int, default=20); s8.add_argument("--category", default=None)

    args = p.parse_args()

    if args.cmd == "probe":
        ok = tcp_ok()
        try:
            socket.create_connection(("auth.flick.art", 443), timeout=8).close()
            auth_ok = True
        except OSError:
            auth_ok = False
        print(json.dumps({"modal_tcp443": ok, "auth_tcp443": auth_ok}, indent=2))
        if not ok:
            print("EGRESS_BLOCKED: modal.run unreachable; retry later.", file=sys.stderr)
            sys.exit(2)
        tok = get_token()
        print(json.dumps({"token_kind": tok[1] if tok else "anon-fallback"}, indent=2))
        # optional anon acceptance probe
        if args.anon:
            try:
                r = _post("/sources", {}, ANON_KEY)
                print("ANON_ACCEPTED:", json.dumps(r)[:300])
            except urllib.error.HTTPError as e:
                print(f"ANON_REJECTED: HTTP {e.code}")
        return

    try:
        if args.cmd == "sources":
            _emit(sources(), args)
        elif args.cmd == "search":
            _emit(search(args.query, args.mode, args.count, args.source, args.category), args)
        elif args.cmd == "color":
            _emit(color_search(args.colors, args.source, args.count), args)
        elif args.cmd == "similar":
            _emit({"results": similar(args.asset_id, args.count, args.category)}, args)
        elif args.cmd == "browse":
            _emit({"results": browse(args.limit, args.source, args.category)}, args)
        elif args.cmd == "resolve":
            _emit({"results": resolve(args.ids.split(","))}, args)
        elif args.cmd == "stats":
            _emit(stats(), args)
        elif args.cmd == "search-image":
            _emit({"results": search_image(args.path, args.count, args.category)}, args)
    except EgressBlocked as e:
        print(f"EGRESS_BLOCKED: {e}", file=sys.stderr)
        sys.exit(2)
    except LibraryAuthError as e:
        print(f"LIBRARY_AUTH_ERROR: {e}", file=sys.stderr)
        sys.exit(3)


if __name__ == "__main__":
    main()
