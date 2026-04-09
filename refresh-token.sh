#!/bin/bash
# Refresh Claude Code OAuth token via the platform OAuth endpoint
# Uses JSON body with the correct production CLIENT_ID

LOG_TAG="openclaw-proxy"
CREDS="$HOME/.claude/.credentials.json"
TOKEN_URL="https://platform.claude.com/v1/oauth/token"
CLIENT_ID="9d1c250a-e61b-44d9-88ed-5944d1962f5e"
SCOPES="user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload"

if [ ! -f "$CREDS" ]; then
    logger -t $LOG_TAG "ERROR: No credentials file"
    exit 1
fi

HOURS_LEFT=$(python3 -c "
import json; from datetime import datetime
creds = json.load(open('$CREDS'))
exp = creds['claudeAiOauth']['expiresAt'] / 1000
print(f'{(exp - datetime.now().timestamp()) / 3600:.1f}')
" 2>/dev/null)

logger -t $LOG_TAG "Token check: ${HOURS_LEFT}h remaining"

# Skip if >3h remaining
if (( $(echo "$HOURS_LEFT > 3" | bc -l 2>/dev/null || echo 0) )); then
    logger -t $LOG_TAG "Token fresh (${HOURS_LEFT}h), skipping"
    exit 0
fi

# If expired, still try — the refresh_token might still be valid even if access_token expired
logger -t $LOG_TAG "Refreshing token (${HOURS_LEFT}h remaining)..."

REFRESH_TOKEN=$(python3 -c "import json; print(json.load(open('$CREDS'))['claudeAiOauth']['refreshToken'])")

RESPONSE=$(curl -s -X POST "$TOKEN_URL" \
    -H "Content-Type: application/json" \
    -d "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"$REFRESH_TOKEN\",\"client_id\":\"$CLIENT_ID\",\"scope\":\"$SCOPES\"}" \
    2>&1)

# Parse response
python3 -c "
import json, sys, time

try:
    response = json.loads('''$RESPONSE''')
except:
    print('Failed to parse response')
    sys.exit(1)

if response.get('access_token'):
    with open('$CREDS') as f:
        creds = json.load(f)
    creds['claudeAiOauth']['accessToken'] = response['access_token']
    if response.get('refresh_token'):
        creds['claudeAiOauth']['refreshToken'] = response['refresh_token']
    if response.get('expires_in'):
        creds['claudeAiOauth']['expiresAt'] = int((time.time() + response['expires_in']) * 1000)
    with open('$CREDS', 'w') as f:
        json.dump(creds, f)
    hours = response.get('expires_in', 0) / 3600
    print(f'REFRESHED: {hours:.1f}h until expiry')
elif response.get('error', {}).get('type') == 'rate_limit_error':
    print('RATE_LIMITED: will retry next hour')
else:
    error = response.get('error', {}).get('message', json.dumps(response)[:200])
    print(f'FAILED: {error}')
" 2>&1 | while read line; do logger -t $LOG_TAG "$line"; echo "$line"; done
