#!/usr/bin/env bash
# Simulate a GitHub `dependabot_alert: created` webhook (pyjwt-style finding).
SECRET="${WEBHOOK_SECRET:-change-me}"
BODY='{"action":"created","alert":{"number":11,
 "dependency":{"package":{"ecosystem":"pip","name":"pyjwt"},"manifest_path":"requirements/base.txt"},
 "security_advisory":{"ghsa_id":"GHSA-demo-pyjwt","cve_id":"CVE-2026-0000","severity":"high","summary":"JWT signature bypass (demo payload)"},
 "security_vulnerability":{"severity":"high","vulnerable_version_range":">= 2.0.0, < 2.13.0","first_patched_version":{"identifier":"2.13.0"}},
 "html_url":"https://github.com/demo/superset/security/dependabot/11"}}'
SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$SECRET" | awk '{print $2}')"
curl -s -X POST http://localhost:8000/webhook/github \
  -H "Content-Type: application/json" -H "X-GitHub-Event: dependabot_alert" \
  -H "X-GitHub-Delivery: demo-$(date +%s%N)" -H "X-Hub-Signature-256: $SIG" -d "$BODY"
echo
