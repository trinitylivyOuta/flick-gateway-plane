# flick-gateway-plane

Public egress plane for the (private) `flick-public-asset-gateway` workstream:
GitHub Actions on public repos are free, so this repo hosts the workflow that runs
flick asset-library probe suites from GH-hosted runners (which have full egress to
`*.modal.run`), committing results back here.

No secrets live in this repo: the flick library is accessed account-free via the
public anon JWT (embedded in flick's own public web bundle; supabase anon keys are
public by design) + the `Origin: https://flick.art` header.

Trigger:
```
curl -X POST -H "Authorization: Bearer <PAT>" \
  https://api.github.com/repos/trinitylivyOuta/flick-gateway-plane/actions/workflows/probe-plane.yml/dispatches \
  -d '{"ref":"main","inputs":{"script":"gha_smoke.py"}}'
```
