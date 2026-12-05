#!/bin/sh
# Deploy zeront-scan-gateway through the Cloudflare API (the path the
# 05/12/2026 production deploy used). Requires CF_TOKEN in the
# environment (a scoped API token: Workers Scripts Edit + Workers KV
# Storage Edit + zone Workers Routes/DNS Edit for dannyphan.me).
# The E2B_API_KEY secret is PRESERVED by declaring its binding as
# {"type":"secret_text","name":"E2B_API_KEY"} with no text field -
# omitting the binding from metadata would drop the secret.
set -eu
ACCT=055fae72026ad46d008a26038695dc0b
SCRIPT=zeront-scan-gateway
cd "$(dirname "$0")"

cat > /tmp/cf-meta.json <<'EOF'
{"main_module":"worker.js","compatibility_date":"2026-12-01","bindings":[
 {"type":"kv_namespace","name":"SCAN_KV","namespace_id":"366df92809fd43eca34ae83ffe8609a7"},
 {"type":"plain_text","name":"PUBLIC_BASE_URL","text":"https://gateway.secuscan.dannyphan.me"},
 {"type":"plain_text","name":"E2B_TEMPLATE_ID","text":"base"},
 {"type":"secret_text","name":"E2B_API_KEY"}]}
EOF

echo "--- upload script"
curl -s -X PUT -H "Authorization: Bearer $CF_TOKEN" \
  "https://api.cloudflare.com/client/v4/accounts/$ACCT/workers/scripts/$SCRIPT" \
  -F "metadata=@/tmp/cf-meta.json;type=application/json" \
  -F "worker.js=@src/worker.js;type=application/javascript+module" \
  -F "engines.js=@src/engines.js;type=application/javascript+module" \
  | head -c 400; echo

echo "--- set cron schedules (weekly rescan, Mondays 03:00 UTC)"
curl -s -X PUT -H "Authorization: Bearer $CF_TOKEN" -H "Content-Type: application/json" \
  "https://api.cloudflare.com/client/v4/accounts/$ACCT/workers/scripts/$SCRIPT/schedules" \
  -d '[{"cron":"0 3 * * 1"}]' | head -c 400; echo

echo "--- verify schedules"
curl -s -H "Authorization: Bearer $CF_TOKEN" \
  "https://api.cloudflare.com/client/v4/accounts/$ACCT/workers/scripts/$SCRIPT/schedules" \
  | head -c 400; echo
echo "DEPLOY DONE"
