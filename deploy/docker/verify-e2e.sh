#!/usr/bin/env bash
set -euo pipefail

CADDY_URL="${CADDY_URL:-http://127.0.0.1:18080}"
TRAEFIK_URL="${TRAEFIK_URL:-http://127.0.0.1:18081}"
API_APP_URL="${API_APP_URL:-http://127.0.0.1:18090}"
ORIGIN_URL="http://auth.vaelspire.local:18080"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

wait_for() {
  local name="$1" url="$2" host="$3"
  for _ in $(seq 1 40); do
    if curl -fsS -H "Host: $host" "$url" >/dev/null 2>&1; then
      echo "READY: $name"
      return 0
    fi
    sleep 1
  done
  echo "TIMEOUT waiting for $name ($url)" >&2
  return 1
}

wait_for "caddy->vaelspire" "$CADDY_URL/healthz" "auth.vaelspire.local:18080"
wait_for "traefik->vaelspire" "$TRAEFIK_URL/healthz" "auth.vaelspire.local:18081"
wait_for "vaelspire-api-app" "$API_APP_URL/healthz" "127.0.0.1:18090"

sign_in() {
  local base="$1" host="$2" email="$3" pass="$4"
  curl -sS -D "$TMP_DIR/sess_hdr.txt" -o /dev/null -H "Host: $host" "$base/session"
  local csrf
  csrf="$(python3 -c '
import re,sys
for line in sys.stdin:
    if line.lower().startswith("set-cookie:"):
        m = re.search(r"neotales\.csrf=([^;]+)", line)
        if m: print(m.group(1)); break
' <"$TMP_DIR/sess_hdr.txt")"
  if [[ -z "$csrf" ]]; then
    echo "Failed to obtain CSRF cookie from $base/session" >&2
    cat "$TMP_DIR/sess_hdr.txt" >&2
    return 1
  fi
  local code
  code="$(curl -sS -D "$TMP_DIR/login_hdr.txt" -o "$TMP_DIR/signin.json" -w "%{http_code}" \
    -H "Host: $host" \
    -H "Origin: $ORIGIN_URL" \
    -H "Cookie: neotales.csrf=$csrf" \
    -H "X-CSRF-Token: $csrf" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"$email\",\"password\":\"$pass\"}" \
    "$base/sign-in")"
  [[ "$code" == "200" ]] || { echo "sign_in($email) failed ($code): $(cat "$TMP_DIR/signin.json")" >&2; return 1; }
  local sess
  sess="$(python3 -c '
import re,sys
for line in sys.stdin:
    if line.lower().startswith("set-cookie:"):
        m = re.search(r"neotales\.session=([^;]+)", line)
        if m: print(m.group(1)); break
' <"$TMP_DIR/login_hdr.txt")"
  [[ -n "$sess" ]] || { echo "Missing neotales.session Set-Cookie for $email" >&2; return 1; }
  echo "neotales.session=$sess; neotales.csrf=$csrf"
}

echo "--- 1. Sign in as bootstrapped admin via Caddy ---"
ADMIN_COOKIE="$(sign_in "$CADDY_URL" "auth.vaelspire.local:18080" "admin@vaelspire.local" "AdminPass123!")"

api_admin() {
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    curl -fsS -H "Cookie: $ADMIN_COOKIE" -X "$method" \
      -H "Host: auth.vaelspire.local:18080" \
      -H "Content-Type: application/json" \
      -d "$body" "$CADDY_URL$path"
  else
    curl -fsS -H "Cookie: $ADMIN_COOKIE" -X "$method" \
      -H "Host: auth.vaelspire.local:18080" \
      "$CADDY_URL$path"
  fi
}

echo "--- 2. Provision alice (ops group -> portal+grafana) and bob (billing-admin -> portal+billing) ---"
ALICE_JSON="$(api_admin POST /scim/v2/Users '{"userName":"alice@vaelspire.local","password":"AlicePass123!"}')"
BOB_JSON="$(api_admin POST /scim/v2/Users '{"userName":"bob@vaelspire.local","password":"BobPass123!"}')"
ALICE_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$ALICE_JSON")"
BOB_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$BOB_JSON")"

OPS_GROUP="$(api_admin POST /admin/rbac/groups '{"name":"ops"}')"
OPS_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$OPS_GROUP")"
api_admin POST "/admin/rbac/groups/$OPS_ID/members/$ALICE_ID" >/dev/null

BILL_ROLE="$(api_admin POST /admin/rbac/roles '{"app_id":"billing","name":"billing-admin","description":"Billing access"}')"
BILL_ROLE_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$BILL_ROLE")"
api_admin POST "/admin/rbac/users/$BOB_ID/roles/$BILL_ROLE_ID" >/dev/null

echo "--- 3. Register 3 protected apps in Vaelspire ---"
api_admin POST /admin/proxy/apps '{
  "slug":"portal",
  "name":"Company Portal",
  "external_host":"portal.vaelspire.local",
  "path_prefix":"/",
  "required_roles":[],
  "required_groups":[],
  "skip_paths":["/public"],
  "upstream_url":"http://app-portal:8000",
  "enabled":true
}' >/dev/null

api_admin POST /admin/proxy/apps '{
  "slug":"grafana",
  "name":"Grafana Observability",
  "external_host":"grafana.vaelspire.local",
  "path_prefix":"/",
  "required_roles":[],
  "required_groups":["ops"],
  "skip_paths":["/healthz"],
  "upstream_url":"http://app-grafana:8000",
  "enabled":true
}' >/dev/null

api_admin POST /admin/proxy/apps '{
  "slug":"billing",
  "name":"Billing Console",
  "external_host":"billing.vaelspire.local",
  "path_prefix":"/",
  "app_id":"billing",
  "required_roles":["billing-admin"],
  "required_groups":[],
  "skip_paths":[],
  "upstream_url":"http://app-billing:8000",
  "enabled":true
}' >/dev/null

check_http() {
  local label="$1" expected="$2" base="$3" host="$4" path="$5" cookie_val="${6:-}" accept="${7:-application/json}"
  local headers=(-H "Host: $host" -H "Accept: $accept")
  if [[ -n "$cookie_val" ]]; then
    headers+=(-H "Cookie: $cookie_val")
  fi
  local code
  code="$(curl -sS -D "$TMP_DIR/hdrs.txt" -o "$TMP_DIR/body.txt" -w "%{http_code}" "${headers[@]}" "$base$path")"
  if [[ "$code" != "$expected" ]]; then
    echo "FAIL [$label]: expected HTTP $expected, got $code ($base$path Host=$host)" >&2
    cat "$TMP_DIR/hdrs.txt" >&2
    cat "$TMP_DIR/body.txt" >&2
    return 1
  fi
  echo "OK [$label]: HTTP $code"
}

ALICE_COOKIE="$(sign_in "$CADDY_URL" "auth.vaelspire.local:18080" "alice@vaelspire.local" "AlicePass123!")"
BOB_COOKIE="$(sign_in "$CADDY_URL" "auth.vaelspire.local:18080" "bob@vaelspire.local" "BobPass123!")"

echo "--- 4. Verify Caddy forward_auth across 3 apps ---"
check_http "caddy unauth json portal" 401 "$CADDY_URL" "portal.vaelspire.local:18080" "/dashboard"
check_http "caddy unauth html redirect" 302 "$CADDY_URL" "portal.vaelspire.local:18080" "/dashboard" "" "text/html"
grep -qi "Location: http://auth.vaelspire.local:18080/ui/login?next=" "$TMP_DIR/hdrs.txt"

check_http "caddy skip path /public" 200 "$CADDY_URL" "portal.vaelspire.local:18080" "/public"
grep -q '"x-vaelspire-auth-method": "public_skip"' "$TMP_DIR/body.txt"

check_http "caddy alice portal" 200 "$CADDY_URL" "portal.vaelspire.local:18080" "/dashboard" "$ALICE_COOKIE"
grep -q '"app": "portal"' "$TMP_DIR/body.txt"
grep -q '"x-vaelspire-email": "alice@vaelspire.local"' "$TMP_DIR/body.txt"

check_http "caddy alice grafana (ops group)" 200 "$CADDY_URL" "grafana.vaelspire.local:18080" "/explore" "$ALICE_COOKIE"
grep -q '"app": "grafana"' "$TMP_DIR/body.txt"
grep -q '"x-vaelspire-groups": "ops"' "$TMP_DIR/body.txt"

check_http "caddy alice billing denied" 403 "$CADDY_URL" "billing.vaelspire.local:18080" "/invoices" "$ALICE_COOKIE"

echo "--- 4b. Verify non-admin RBAC 403, /readyz, and /metrics ---"
check_http "non-admin /admin/rbac/roles" 403 "$CADDY_URL" "auth.vaelspire.local:18080" "/admin/rbac/roles" "$ALICE_COOKIE"
check_http "non-admin /admin/proxy/apps" 403 "$CADDY_URL" "auth.vaelspire.local:18080" "/admin/proxy/apps" "$ALICE_COOKIE"
check_http "non-admin /scim/v2/Users" 403 "$CADDY_URL" "auth.vaelspire.local:18080" "/scim/v2/Users" "$ALICE_COOKIE"
check_http "vaelspire /readyz" 200 "$CADDY_URL" "auth.vaelspire.local:18080" "/readyz"
grep -q '"ready"' "$TMP_DIR/body.txt"
check_http "vaelspire /metrics" 200 "$CADDY_URL" "auth.vaelspire.local:18080" "/metrics"
grep -q "vaelspire_forward_auth_total" "$TMP_DIR/body.txt"
grep -q "vaelspire_forward_auth_duration_seconds" "$TMP_DIR/body.txt"

check_http "caddy bob billing (billing-admin)" 200 "$CADDY_URL" "billing.vaelspire.local:18080" "/invoices" "$BOB_COOKIE"
grep -q '"app": "billing"' "$TMP_DIR/body.txt"
grep -q '"x-vaelspire-roles": "billing:billing-admin"' "$TMP_DIR/body.txt"

check_http "caddy bob grafana denied" 403 "$CADDY_URL" "grafana.vaelspire.local:18080" "/explore" "$BOB_COOKIE"

echo "--- 5. Verify Traefik forwardAuth across 3 apps ---"
check_http "traefik unauth json portal" 401 "$TRAEFIK_URL" "portal.vaelspire.local:18081" "/dashboard"
check_http "traefik unauth html redirect" 302 "$TRAEFIK_URL" "portal.vaelspire.local:18081" "/dashboard" "" "text/html"
check_http "traefik skip path /healthz" 200 "$TRAEFIK_URL" "grafana.vaelspire.local:18081" "/healthz"
grep -q '"x-vaelspire-auth-method": "public_skip"' "$TMP_DIR/body.txt"

check_http "traefik alice grafana" 200 "$TRAEFIK_URL" "grafana.vaelspire.local:18081" "/dashboards" "$ALICE_COOKIE"
grep -q '"x-vaelspire-groups": "ops"' "$TMP_DIR/body.txt"
check_http "traefik alice billing denied" 403 "$TRAEFIK_URL" "billing.vaelspire.local:18081" "/invoices" "$ALICE_COOKIE"
check_http "traefik bob billing" 200 "$TRAEFIK_URL" "billing.vaelspire.local:18081" "/invoices" "$BOB_COOKIE"
grep -q '"x-vaelspire-roles": "billing:billing-admin"' "$TMP_DIR/body.txt"
check_http "traefik bob grafana denied" 403 "$TRAEFIK_URL" "grafana.vaelspire.local:18081" "/dashboards" "$BOB_COOKIE"

echo "--- 6. Verify Embedded Outpost (/outpost/portal/hello) header stripping ---"
OUTPOST_OUT="$(curl -fsS -H "Host: auth.vaelspire.local:18080" -H "Cookie: $ALICE_COOKIE" -H "X-Vaelspire-Email: spoof@evil.test" "$CADDY_URL/outpost/portal/hello")"
python3 -c 'import json,sys
d=json.loads(sys.stdin.read())
assert d["app"]=="portal" and d["path"]=="/hello", d
assert d["identity"]["x-vaelspire-email"]=="alice@vaelspire.local", d
' <<<"$OUTPOST_OUT"
echo "OK [outpost portal]: verified identity and stripped spoofed header"

echo "--- 7. Verify API-driven vaelspire-api-app (Users/Groups/Roles/Permissions/Auth + Secret Report) ---"
UI_CODE="$(curl -sS -o /dev/null -w "%{http_code}" "$API_APP_URL/")"
[[ "$UI_CODE" == "200" ]]

UNAUTH_REP="$(curl -sS -o /dev/null -w "%{http_code}" "$API_APP_URL/api/secret-report")"
[[ "$UNAUTH_REP" == "401" ]]

CHARLIE_JSON="$(curl -fsS -H "Cookie: $ADMIN_COOKIE" -X POST -H "Content-Type: application/json" \
  -d '{"email":"charlie@vaelspire.local","password":"CharliePass123!"}' \
  "$API_APP_URL/api/users")"
CHARLIE_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$CHARLIE_JSON")"

LIST_USERS="$(curl -fsS -H "Cookie: $ADMIN_COOKIE" "$API_APP_URL/api/users")"
grep -q "charlie@vaelspire.local" <<<"$LIST_USERS"

curl -fsS -D "$TMP_DIR/charlie_hdr.txt" -o /dev/null -X POST -H "Content-Type: application/json" \
  -d '{"email":"charlie@vaelspire.local","password":"CharliePass123!"}' \
  "$API_APP_URL/api/auth/login"
CHARLIE_COOKIE="$(python3 -c '
import re,sys
s=c=""
for line in sys.stdin:
    if line.lower().startswith("set-cookie:"):
        m1=re.search(r"neotales\.session=([^;]+)", line)
        m2=re.search(r"neotales\.csrf=([^;]+)", line)
        if m1: s=m1.group(1)
        if m2: c=m2.group(1)
print(f"neotales.session={s}; neotales.csrf={c}")
' <"$TMP_DIR/charlie_hdr.txt")"

BEFORE_ROLE="$(curl -sS -o /dev/null -w "%{http_code}" -H "Cookie: $CHARLIE_COOKIE" "$API_APP_URL/api/secret-report")"
[[ "$BEFORE_ROLE" == "403" ]]
echo "OK [api-app before role]: HTTP 403"

ANALYSTS_JSON="$(curl -fsS -H "Cookie: $ADMIN_COOKIE" -X POST -H "Content-Type: application/json" -d '{"name":"analysts"}' "$API_APP_URL/api/groups")"
ANALYSTS_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$ANALYSTS_JSON")"

ROLE_JSON="$(curl -fsS -H "Cookie: $ADMIN_COOKIE" -X POST -H "Content-Type: application/json" -d '{"name":"report-reader","description":"Read secret reports"}' "$API_APP_URL/api/roles")"
ROLE_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$ROLE_JSON")"

PERM_JSON="$(curl -fsS -H "Cookie: $ADMIN_COOKIE" -X POST -H "Content-Type: application/json" -d '{"name":"reports:read","description":"Read permission"}' "$API_APP_URL/api/permissions")"
PERM_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$PERM_JSON")"

curl -fsS -H "Cookie: $ADMIN_COOKIE" -X POST "$API_APP_URL/api/roles/$ROLE_ID/permissions/$PERM_ID" >/dev/null
curl -fsS -H "Cookie: $ADMIN_COOKIE" -X POST "$API_APP_URL/api/groups/$ANALYSTS_ID/members/$CHARLIE_ID" >/dev/null
curl -fsS -H "Cookie: $ADMIN_COOKIE" -X POST "$API_APP_URL/api/groups/$ANALYSTS_ID/roles/$ROLE_ID" >/dev/null

REPORT_COOKIE="$(curl -fsS -H "Cookie: $CHARLIE_COOKIE" "$API_APP_URL/api/secret-report")"
python3 -c 'import json,sys
d=json.loads(sys.stdin.read())
assert d["authorized_by"]=="session", d
assert "analysts" in d["groups"], d
assert "report-reader" in d["roles"], d
assert "reports:read" in d["permissions"], d
' <<<"$REPORT_COOKIE"
echo "OK [api-app session after group->role]: HTTP 200 with analysts + report-reader + reports:read"

KEY_JSON="$(curl -fsS -H "Cookie: $CHARLIE_COOKIE" -X POST -H "Content-Type: application/json" \
  -d "{\"user_id\":\"$CHARLIE_ID\",\"scopes\":[\"reports:read\"]}" \
  "$API_APP_URL/api/auth/api-keys")"
CHARLIE_KEY="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])' <<<"$KEY_JSON")"

REPORT_KEY="$(curl -fsS -H "Host: api-app.vaelspire.local:18080" -H "Authorization: Bearer $CHARLIE_KEY" "$CADDY_URL/api/secret-report")"
python3 -c 'import json,sys
d=json.loads(sys.stdin.read())
assert d["authorized_by"]=="api_key", d
assert "report-reader" in d["roles"], d
' <<<"$REPORT_KEY"
echo "OK [api-app bearer key via Caddy]: HTTP 200"

echo "ALL DOCKER + CADDY + TRAEFIK + API-APP CHECKS PASSED"
