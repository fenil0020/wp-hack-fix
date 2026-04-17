#!/usr/bin/env bash
# securitytrails.sh — SecurityTrails API wrapper
# Requires: common.sh sourced first

ST_API_BASE="https://api.securitytrails.com/v1"
ST_API_KEY="${SECURITYTRAILS_API_KEY:-}"

# -------------------------------------------------------------------
# Load SecurityTrails API key from ~/.claude/settings.json
# -------------------------------------------------------------------
load_st_credentials() {
    if [[ -n "$ST_API_KEY" ]]; then
        return 0
    fi

    local settings_file="$HOME/.claude/settings.json"

    if [[ ! -f "$settings_file" ]]; then
        log_error "Settings file not found: $settings_file"
        return 1
    fi

    if command -v jq &>/dev/null; then
        ST_API_KEY=$(jq -r '.mcpServers.securitytrails.env.SECURITYTRAILS_API_KEY // empty' "$settings_file")
    elif command -v python3 &>/dev/null; then
        ST_API_KEY=$(python3 -c "
import json
with open('$settings_file') as f:
    d = json.load(f)
print(d.get('mcpServers',{}).get('securitytrails',{}).get('env',{}).get('SECURITYTRAILS_API_KEY',''))
")
    else
        log_error "Neither jq nor python3 available for JSON parsing"
        return 1
    fi

    if [[ -z "$ST_API_KEY" ]]; then
        log_error "SecurityTrails API key not found in $settings_file"
        log_error "Expected path: .mcpServers.securitytrails.env.SECURITYTRAILS_API_KEY"
        return 1
    fi

    export ST_API_KEY
    log_info "SecurityTrails API key loaded"
}

# -------------------------------------------------------------------
# Core API call wrapper
# -------------------------------------------------------------------
st_api_call() {
    local method="$1" endpoint="$2"
    local url="${ST_API_BASE}${endpoint}"

    local response http_code body
    response=$(curl -s -w "\n%{http_code}" \
        -X "$method" \
        -H "APIKEY: ${ST_API_KEY}" \
        -H "Content-Type: application/json" \
        --connect-timeout 10 \
        --max-time 30 \
        "$url" 2>/dev/null)

    http_code=$(echo "$response" | tail -1)
    body=$(echo "$response" | sed '$d')

    if [[ "$http_code" == "429" ]]; then
        log_warn "SecurityTrails rate limit hit, waiting 5s..."
        sleep 5
        response=$(curl -s -w "\n%{http_code}" \
            -X "$method" \
            -H "APIKEY: ${ST_API_KEY}" \
            -H "Content-Type: application/json" \
            --connect-timeout 10 \
            --max-time 30 \
            "$url" 2>/dev/null)
        http_code=$(echo "$response" | tail -1)
        body=$(echo "$response" | sed '$d')
    fi

    if [[ "$http_code" != "200" ]]; then
        log_error "SecurityTrails API returned HTTP $http_code for $endpoint"
        echo "$body" >&2
        return 1
    fi

    echo "$body"
}

# -------------------------------------------------------------------
# Test API connectivity
# -------------------------------------------------------------------
st_ping() {
    local result
    result=$(st_api_call GET "/ping") || return 1
    echo "$result" | python3 -c "import json,sys; d=json.load(sys.stdin); print('OK' if d.get('success') else 'FAIL')" 2>/dev/null
}

# -------------------------------------------------------------------
# Get domain overview (current DNS, alexa rank, etc)
# -------------------------------------------------------------------
st_domain_info() {
    local domain="$1"
    st_api_call GET "/domain/${domain}"
}

# -------------------------------------------------------------------
# Get current DNS records for a domain (parsed from domain info)
# Output: type|values|organization|first_seen
# -------------------------------------------------------------------
st_current_dns() {
    local domain="$1"
    local info
    info=$(st_domain_info "$domain") || return 1

    echo "$info" | python3 -c "
import json, sys

data = json.load(sys.stdin)
dns = data.get('current_dns', {})

for rtype in ['a', 'aaaa', 'mx', 'ns', 'soa', 'txt']:
    record = dns.get(rtype, {})
    if not record or not record.get('values'):
        continue
    first_seen = record.get('first_seen', 'unknown')
    for v in record['values']:
        if rtype == 'a' or rtype == 'aaaa':
            val = v.get('ip', '')
            org = v.get('ip_organization', '')
            print(f'{rtype.upper()}|{val}|{org}|{first_seen}')
        elif rtype == 'mx':
            val = v.get('hostname', '')
            org = v.get('hostname_organization', '')
            pri = v.get('priority', '')
            print(f'MX|{val} (priority {pri})|{org}|{first_seen}')
        elif rtype == 'ns':
            val = v.get('nameserver', '')
            org = v.get('nameserver_organization', '')
            print(f'NS|{val}|{org}|{first_seen}')
        elif rtype == 'soa':
            val = v.get('email', '')
            ttl = v.get('ttl', '')
            print(f'SOA|{val} (TTL {ttl})||{first_seen}')
        elif rtype == 'txt':
            val = v.get('value', '')
            print(f'TXT|{val}||{first_seen}')
" 2>/dev/null
}

# -------------------------------------------------------------------
# Get DNS history for a domain and record type
# Types: a, aaaa, mx, ns, txt, soa
# Output: type|values|organization|first_seen|last_seen
# -------------------------------------------------------------------
st_dns_history() {
    local domain="$1" rtype="${2:-a}"
    local result
    result=$(st_api_call GET "/history/${domain}/dns/${rtype}") || return 1

    echo "$result" | python3 -c "
import json, sys

data = json.load(sys.stdin)
rtype = data.get('type', '${rtype}').split('/')[0].upper()

for record in data.get('records', []):
    first_seen = record.get('first_seen', 'unknown')
    last_seen = record.get('last_seen', 'unknown')
    orgs = ', '.join(record.get('organizations', []))
    values = record.get('values', [])
    ips = []
    for v in values:
        if 'ip' in v:
            ips.append(v['ip'])
        elif 'host' in v:
            ips.append(v['host'])
        elif 'nameserver' in v:
            ips.append(v['nameserver'])
        elif 'hostname' in v:
            ips.append(v['hostname'])
        elif 'value' in v:
            ips.append(v['value'])
        elif 'email' in v:
            ips.append(v['email'])
    val_str = ', '.join(ips)
    print(f'{rtype}|{val_str}|{orgs}|{first_seen}|{last_seen}')
" 2>/dev/null
}

# -------------------------------------------------------------------
# Get all DNS history (all record types)
# Output: type|values|organization|first_seen|last_seen
# -------------------------------------------------------------------
st_dns_history_all() {
    local domain="$1"
    for rtype in a aaaa mx ns txt soa; do
        st_dns_history "$domain" "$rtype" 2>/dev/null
    done
}

# -------------------------------------------------------------------
# Get subdomains for a domain
# Output: one subdomain per line
# -------------------------------------------------------------------
st_subdomains() {
    local domain="$1"
    local result
    result=$(st_api_call GET "/domain/${domain}/subdomains") || return 1

    echo "$result" | python3 -c "
import json, sys
data = json.load(sys.stdin)
count = data.get('subdomain_count', 0)
subs = data.get('subdomains', [])
print(f'SUBDOMAIN_COUNT:{count}')
for s in sorted(subs):
    print(s)
" 2>/dev/null
}

# -------------------------------------------------------------------
# Get WHOIS data (requires paid plan)
# -------------------------------------------------------------------
st_whois() {
    local domain="$1"
    st_api_call GET "/domain/${domain}/whois"
}

# -------------------------------------------------------------------
# Get WHOIS history (requires paid plan)
# -------------------------------------------------------------------
st_whois_history() {
    local domain="$1"
    st_api_call GET "/history/${domain}/whois"
}

# -------------------------------------------------------------------
# Get associated domains by IP
# -------------------------------------------------------------------
st_domains_by_ip() {
    local ip="$1"
    local result
    result=$(st_api_call GET "/explore/ip/${ip}") || return 1
    echo "$result"
}

# -------------------------------------------------------------------
# Format current DNS as a readable table
# -------------------------------------------------------------------
st_print_current_dns() {
    local domain="$1"
    local dns_data
    dns_data=$(st_current_dns "$domain") || return 1

    if [[ -z "$dns_data" ]]; then
        log_warn "No DNS records found for $domain"
        return 0
    fi

    printf "  ${BOLD}%-6s %-45s %-25s %s${NC}\n" "Type" "Value" "Organization" "First Seen"
    printf "  %-6s %-45s %-25s %s\n" "──────" "─────────────────────────────────────────────" "─────────────────────────" "──────────"

    while IFS='|' read -r rtype value org first_seen; do
        printf "  %-6s %-45s %-25s %s\n" "$rtype" "$value" "$org" "$first_seen"
    done <<< "$dns_data"
}

# -------------------------------------------------------------------
# Format DNS history as a readable table
# -------------------------------------------------------------------
st_print_dns_history() {
    local domain="$1" rtype="${2:-a}"
    local history_data
    history_data=$(st_dns_history "$domain" "$rtype") || return 1

    if [[ -z "$history_data" ]]; then
        log_warn "No ${rtype^^} history found for $domain"
        return 0
    fi

    printf "  ${BOLD}%-6s %-35s %-22s %-12s %s${NC}\n" "Type" "Value" "Organization" "First Seen" "Last Seen"
    printf "  %-6s %-35s %-22s %-12s %s\n" "──────" "───────────────────────────────────" "──────────────────────" "────────────" "──────────"

    while IFS='|' read -r rtype value org first_seen last_seen; do
        printf "  %-6s %-35s %-22s %-12s %s\n" "$rtype" "$value" "$org" "$first_seen" "$last_seen"
    done <<< "$history_data"
}

# -------------------------------------------------------------------
# Generate DNS section for security report
# -------------------------------------------------------------------
st_report_dns() {
    local report_file="$1" domain="$2"

    report_add_section "$report_file" "DNS Intelligence (SecurityTrails)"

    # Current DNS
    report_add_subsection "$report_file" "Current DNS Records"
    local current_dns
    current_dns=$(st_current_dns "$domain" 2>/dev/null)

    if [[ -n "$current_dns" ]]; then
        echo "| Type | Value | Organization | First Seen |" >> "$report_file"
        echo "|------|-------|--------------|------------|" >> "$report_file"
        while IFS='|' read -r rtype value org first_seen; do
            echo "| **${rtype}** | ${value} | ${org} | ${first_seen} |" >> "$report_file"
        done <<< "$current_dns"
        echo "" >> "$report_file"
    else
        report_add_text "$report_file" "No DNS records found."
    fi

    # Subdomains
    report_add_subsection "$report_file" "Subdomains"
    local subdomains
    subdomains=$(st_subdomains "$domain" 2>/dev/null)

    if [[ -n "$subdomains" ]]; then
        local count
        count=$(echo "$subdomains" | head -1 | sed 's/SUBDOMAIN_COUNT://')
        report_add_text "$report_file" "**Total subdomains found:** ${count}"
        echo "$subdomains" | tail -n +2 | while IFS= read -r sub; do
            [[ -n "$sub" ]] && echo "- \`${sub}.${domain}\`" >> "$report_file"
        done
        echo "" >> "$report_file"
    fi

    # DNS History (A records — most useful for tracking hosting changes)
    report_add_subsection "$report_file" "DNS History (A Records)"
    local a_history
    a_history=$(st_dns_history "$domain" "a" 2>/dev/null)

    if [[ -n "$a_history" ]]; then
        echo "| Value | Organization | First Seen | Last Seen |" >> "$report_file"
        echo "|-------|--------------|------------|-----------|" >> "$report_file"
        while IFS='|' read -r rtype value org first_seen last_seen; do
            echo "| ${value} | ${org} | ${first_seen} | ${last_seen} |" >> "$report_file"
        done <<< "$a_history"
        echo "" >> "$report_file"
    else
        report_add_text "$report_file" "No A record history available."
    fi

    # NS History
    local ns_history
    ns_history=$(st_dns_history "$domain" "ns" 2>/dev/null)

    if [[ -n "$ns_history" ]]; then
        report_add_subsection "$report_file" "DNS History (NS Records)"
        echo "| Value | Organization | First Seen | Last Seen |" >> "$report_file"
        echo "|-------|--------------|------------|-----------|" >> "$report_file"
        while IFS='|' read -r rtype value org first_seen last_seen; do
            echo "| ${value} | ${org} | ${first_seen} | ${last_seen} |" >> "$report_file"
        done <<< "$ns_history"
        echo "" >> "$report_file"
    fi

    # MX History
    local mx_history
    mx_history=$(st_dns_history "$domain" "mx" 2>/dev/null)

    if [[ -n "$mx_history" ]]; then
        report_add_subsection "$report_file" "DNS History (MX Records)"
        echo "| Value | Organization | First Seen | Last Seen |" >> "$report_file"
        echo "|-------|--------------|------------|-----------|" >> "$report_file"
        while IFS='|' read -r rtype value org first_seen last_seen; do
            echo "| ${value} | ${org} | ${first_seen} | ${last_seen} |" >> "$report_file"
        done <<< "$mx_history"
        echo "" >> "$report_file"
    fi
}
