#!/usr/bin/env bash
# Simulate the `pull_request: closed (merged)` webhook for a PR url.
# Usage: ./scripts/demo_pr_merged.sh <pr_url>
SECRET="${WEBHOOK_SECRET:-change-me}"
BODY="{\"action\":\"closed\",\"pull_request\":{\"html_url\":\"$1\",\"merged\":true}}"
SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$SECRET" | awk '{print $2}')"
curl -s -X POST http://localhost:8000/webhook/github \
  -H "Content-Type: application/json" -H "X-GitHub-Event: pull_request" \
  -H "X-GitHub-Delivery: demo-$(date +%s%N)" -H "X-Hub-Signature-256: $SIG" -d "$BODY"
echo
