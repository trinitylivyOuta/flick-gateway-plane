#!/usr/bin/env python3
"""GHA probe-plane smoke test: proves the runner has Modal egress + writes evidence."""
import json, os, sys, time, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import flick_asset_library as f

OUT = os.path.join(HERE, "..", "data", "probe_round3")
os.makedirs(OUT, exist_ok=True)

res = {"ts": time.time(), "host": "github-actions-runner"}
try:
    src = f.sources()
    res["sources_ok"] = len(src)
    r = f.search("gothic cathedral", match_count=3)
    res["search_ok"] = {"count": r.get("count"), "rows": len(r.get("results") or [])}
except Exception as e:
    res["error"] = str(e)

with open(os.path.join(OUT, "98_gha_plane_smoke.json"), "w") as fh:
    json.dump(res, fh, indent=2)
print(json.dumps(res, indent=2))
