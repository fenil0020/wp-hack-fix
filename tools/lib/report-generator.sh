#!/usr/bin/env bash
# report-generator.sh — Markdown report generation helpers
# Requires: common.sh sourced first

# -------------------------------------------------------------------
# Initialize a report file with header metadata
# -------------------------------------------------------------------
report_init() {
    local report_file="$1" title="$2" domain="$3" report_type="${4:-Security Audit}"

    cat > "$report_file" << EOF
# ${title}

**Target:** https://${domain}
**Date:** $(date +%Y-%m-%d)
**Report Type:** ${report_type}
**Auditor:** Automated WP Security Scan

---

EOF
    log_info "Report initialized: $report_file"
}

# -------------------------------------------------------------------
# Add a section heading
# -------------------------------------------------------------------
report_add_section() {
    local report_file="$1" heading="$2"
    cat >> "$report_file" << EOF

## ${heading}

EOF
}

# -------------------------------------------------------------------
# Add a subsection heading
# -------------------------------------------------------------------
report_add_subsection() {
    local report_file="$1" heading="$2"
    cat >> "$report_file" << EOF

### ${heading}

EOF
}

# -------------------------------------------------------------------
# Add raw text content
# -------------------------------------------------------------------
report_add_text() {
    local report_file="$1" text="$2"
    echo "$text" >> "$report_file"
    echo "" >> "$report_file"
}

# -------------------------------------------------------------------
# Add a markdown table
# Usage: report_add_table report_file "Col1|Col2|Col3" "val1|val2|val3" "val4|val5|val6"
# -------------------------------------------------------------------
report_add_table() {
    local report_file="$1"; shift
    local header="$1"; shift

    # Header row
    echo "| $(echo "$header" | sed 's/|/ | /g') |" >> "$report_file"

    # Separator row
    local sep="|"
    IFS='|' read -ra cols <<< "$header"
    for _ in "${cols[@]}"; do
        sep+="---|"
    done
    echo "$sep" >> "$report_file"

    # Data rows
    for row in "$@"; do
        echo "| $(echo "$row" | sed 's/|/ | /g') |" >> "$report_file"
    done
    echo "" >> "$report_file"
}

# -------------------------------------------------------------------
# Add a finding entry under a severity section
# -------------------------------------------------------------------
report_add_finding() {
    local report_file="$1" severity="$2" title="$3" detail="$4" remediation="${5:-}"

    cat >> "$report_file" << EOF
#### ${title}
- **Severity:** ${severity}
- **Details:** ${detail}
EOF

    if [[ -n "$remediation" ]]; then
        echo "- **Remediation:** ${remediation}" >> "$report_file"
    fi
    echo "" >> "$report_file"
}

# -------------------------------------------------------------------
# Add infrastructure overview table
# -------------------------------------------------------------------
report_add_infrastructure() {
    local report_file="$1"
    shift
    # Expects key=value pairs
    report_add_section "$report_file" "Infrastructure Overview"
    echo "| Component | Details |" >> "$report_file"
    echo "|-----------|---------|" >> "$report_file"

    for pair in "$@"; do
        local key="${pair%%=*}"
        local val="${pair#*=}"
        echo "| **${key}** | ${val} |" >> "$report_file"
    done
    echo "" >> "$report_file"
}

# -------------------------------------------------------------------
# Add risk summary table from finding arrays
# -------------------------------------------------------------------
report_add_risk_summary() {
    local report_file="$1"
    local critical="${2:-0}" high="${3:-0}" medium="${4:-0}" low="${5:-0}" info="${6:-0}"

    report_add_section "$report_file" "Risk Summary"
    report_add_table "$report_file" "Severity|Count" \
        "**Critical**|$critical" \
        "**High**|$high" \
        "**Medium**|$medium" \
        "**Low**|$low" \
        "**Info**|$info"
}

# -------------------------------------------------------------------
# Add priority remediation checklist
# -------------------------------------------------------------------
report_add_remediation_checklist() {
    local report_file="$1"; shift

    report_add_section "$report_file" "Priority Remediation Checklist"
    local i=1
    for item in "$@"; do
        echo "${i}. ${item}" >> "$report_file"
        i=$((i + 1))
    done
    echo "" >> "$report_file"
}

# -------------------------------------------------------------------
# Add report footer
# -------------------------------------------------------------------
report_finalize() {
    local report_file="$1"
    cat >> "$report_file" << EOF

---

*Report generated: $(date +%Y-%m-%d) | Tool: wp-hack-fix automated scan*
EOF
    log_success "Report saved: $report_file"
}
