#!/usr/bin/env bash
# Simulate GitHub labeling issue #1 with devin-fix (for local demos without a public webhook).
# Usage: ./scripts/demo_webhook.sh [issue_number]
ISSUE="${1:-1}"
BODY=$(cat <<JSON
{"action":"labeled","label":{"name":"devin-fix"},
 "issue":{"number":$ISSUE,"title":"demo issue","labels":[{"name":"devin-fix"}]}}
JSON
)
SECRET="${WEBHOOK_SECRET:-change-me}"
SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$SECRET" | awk '{print $2}')"
curl -s -X POST http://localhost:8000/webhook/github \
  -H "Content-Type: application/json" \
  -H "X-GitHub-Event: issues" \
  -H "X-Hub-Signature-256: $SIG" \
  -d "$BODY"
echo
