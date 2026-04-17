#!/usr/bin/env python3
"""
Generate standalone HTML security report that can be shared with developers.
Embeds all CSS/JS inline for complete portability.
"""

import json
import sys
import os
from datetime import datetime


def group_issues_by_file(issues):
    """Group issues by (title, file) composite key for compact display.

    Issues with the same title in the same file collapse into one group.
    Severity is promoted to the highest found in the group.
    """
    groups = {}
    sev_order = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'UNKNOWN': 0}

    for issue in issues:
        title = issue.get('title', issue.get('description', 'Security Issue'))
        file_path = issue.get('file', 'unknown')
        key = f"{title}||{file_path}"

        if key not in groups:
            groups[key] = {
                'title': title,
                'file': file_path,
                'severity': issue.get('severity', 'LOW').upper(),
                'category': issue.get('category', issue.get('type', '')),
                'issues': []
            }

        groups[key]['issues'].append(issue)

        # Promote to highest severity
        current_sev = issue.get('severity', 'LOW').upper()
        if sev_order.get(current_sev, 0) > sev_order.get(groups[key]['severity'], 0):
            groups[key]['severity'] = current_sev

    return list(groups.values())


def generate_standalone_html(report_path, output_path=None):
    """Generate a standalone HTML report from security-report.json"""

    # Load the security report
    with open(report_path, 'r', encoding='utf-8') as f:
        report = json.load(f)

    # Extract key data
    components = report.get('components', {})
    malware_comps = components.get('malware', [])
    vulnerable_comps = components.get('vulnerable', [])
    low_risk_comps = components.get('low_risk', [])

    summary = report.get('summary', {})
    total_findings = summary.get('total_issues', summary.get('total_findings', 0))
    by_severity = summary.get('by_severity', {})

    # If by_severity is empty, calculate from issues
    if not by_severity and 'issues' in report:
        from collections import Counter
        issues = report.get('issues', [])
        severity_counts = Counter([issue.get('severity', 'UNKNOWN').upper() for issue in issues])
        by_severity = {
            'CRITICAL': severity_counts.get('CRITICAL', 0),
            'HIGH': severity_counts.get('HIGH', 0),
            'MEDIUM': severity_counts.get('MEDIUM', 0),
            'LOW': severity_counts.get('LOW', 0)
        }

    scan_meta = report.get('scan_metadata', {})
    scan_date = scan_meta.get('scan_timestamp', datetime.now().isoformat())
    total_files = scan_meta.get('total_files_scanned', 0)
    duration = scan_meta.get('scan_duration_minutes', 0)

    # Generate output filename if not provided
    if not output_path:
        report_dir = os.path.dirname(report_path)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        output_path = os.path.join(report_dir, f'standalone_report_{timestamp}.html')

    # Build HTML
    html = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Audit Report - {scan_date}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            line-height: 1.6;
        }}

        .container {{
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            border-radius: 12px;
            padding: 40px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
        }}

        header {{
            text-align: center;
            margin-bottom: 40px;
            border-bottom: 3px solid #667eea;
            padding-bottom: 20px;
        }}

        h1 {{
            color: #2c3e50;
            font-size: 2.5em;
            margin-bottom: 10px;
        }}

        .scan-info {{
            color: #666;
            font-size: 1.1em;
        }}

        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 40px 0;
        }}

        .stat-card {{
            padding: 25px;
            border-radius: 10px;
            text-align: center;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}

        .stat-card.critical {{
            background: linear-gradient(135deg, #ff4757 0%, #e84118 100%);
            color: white;
        }}

        .stat-card.high {{
            background: linear-gradient(135deg, #ff6348 0%, #ff4757 100%);
            color: white;
        }}

        .stat-card.medium {{
            background: linear-gradient(135deg, #ffa502 0%, #ff6348 100%);
            color: white;
        }}

        .stat-card.low {{
            background: linear-gradient(135deg, #26de81 0%, #20bf6b 100%);
            color: white;
        }}

        .stat-number {{
            font-size: 3em;
            font-weight: bold;
            margin-bottom: 10px;
        }}

        .stat-label {{
            font-size: 1.1em;
            opacity: 0.9;
        }}

        /* Collapsible issue layout */
        details.issue-detail {{
            margin: 6px 0;
            border: 1px solid #e9ecef;
            border-radius: 6px;
            overflow: hidden;
        }}

        details.issue-detail summary {{
            padding: 10px 14px;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 10px;
            font-size: 0.92em;
            background: #fafafa;
            transition: background 0.15s;
        }}

        details.issue-detail summary:hover {{
            background: #f0f2f5;
        }}

        details.issue-detail[open] summary {{
            border-bottom: 1px solid #e9ecef;
            background: #f0f2f5;
        }}

        details.issue-detail .issue-body {{
            padding: 14px 18px;
            font-size: 0.9em;
            line-height: 1.6;
            color: #444;
        }}

        details.issue-detail .issue-body .detail-field {{
            margin-bottom: 10px;
        }}

        details.issue-detail .issue-body .detail-field:last-child {{
            margin-bottom: 0;
        }}

        details.issue-detail .issue-body .field-label {{
            color: #667eea;
            font-weight: 600;
            font-size: 0.85em;
            text-transform: uppercase;
            letter-spacing: 0.3px;
            margin-bottom: 3px;
        }}

        .sev-badge {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 4px;
            font-weight: 700;
            font-size: 0.78em;
            color: white;
            min-width: 58px;
            text-align: center;
        }}

        .sev-badge.critical {{ background: #e74c3c; }}
        .sev-badge.high {{ background: #ff6348; }}
        .sev-badge.medium {{ background: #ffa502; }}
        .sev-badge.low {{ background: #26de81; }}

        .count-badge {{
            display: inline-block;
            background: #eef2ff;
            color: #667eea;
            padding: 1px 7px;
            border-radius: 10px;
            font-size: 0.78em;
            font-weight: 600;
        }}

        .file-ref {{
            font-family: 'Courier New', Consolas, monospace;
            font-size: 0.88em;
            color: #2563eb;
        }}

        .expand-controls {{
            display: flex;
            gap: 8px;
            margin-bottom: 12px;
        }}

        .expand-controls button {{
            background: #f1f3f5;
            border: 1px solid #dee2e6;
            padding: 5px 12px;
            border-radius: 4px;
            cursor: pointer;
            font-size: 0.85em;
            color: #555;
        }}

        .expand-controls button:hover {{
            background: #e9ecef;
        }}

        .section {{
            margin: 40px 0;
        }}

        .section-title {{
            font-size: 1.8em;
            color: #2c3e50;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 2px solid #ddd;
        }}

        .action-buttons {{
            display: flex;
            gap: 10px;
            margin-top: 15px;
        }}

        .btn {{
            padding: 10px 20px;
            border-radius: 6px;
            border: none;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s;
        }}

        .btn-danger {{
            background: #ff4757;
            color: white;
        }}

        .btn-primary {{
            background: #667eea;
            color: white;
        }}

        @media print {{
            body {{
                background: white;
                padding: 0;
            }}

            .container {{
                box-shadow: none;
            }}

            .btn {{
                display: none;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🛡️ WordPress Security Audit Report</h1>
            <div class="scan-info">
                <p><strong>Scan Date:</strong> {scan_date}</p>
                <p><strong>Total Files Scanned:</strong> {total_files:,}</p>
                <p><strong>Scan Duration:</strong> {duration:.1f} minutes</p>
                <p><strong>Total Security Issues:</strong> {total_findings}</p>
            </div>
        </header>

        <div class="stats-grid">
            <div class="stat-card critical">
                <div class="stat-number">{by_severity.get('CRITICAL', by_severity.get('critical', 0))}</div>
                <div class="stat-label">CRITICAL</div>
            </div>
            <div class="stat-card high">
                <div class="stat-number">{by_severity.get('HIGH', by_severity.get('high', 0))}</div>
                <div class="stat-label">HIGH</div>
            </div>
            <div class="stat-card medium">
                <div class="stat-number">{by_severity.get('MEDIUM', by_severity.get('medium', 0))}</div>
                <div class="stat-label">MEDIUM</div>
            </div>
            <div class="stat-card low">
                <div class="stat-number">{by_severity.get('LOW', by_severity.get('low', 0))}</div>
                <div class="stat-label">LOW</div>
            </div>
        </div>

        <!-- Component Deletion Recommendations -->
        <div class="section">
            <h2 class="section-title">🎯 Component Deletion Recommendations</h2>
            <p style="margin-bottom: 20px; color: #666;">
                <strong>Quick wins:</strong> Delete these components to fix multiple issues at once.
                Choose between deleting the entire component or fixing individual issues.
            </p>
'''

    # Calculate deletion recommendations
    all_components = []

    # Add malware components with highest priority
    for comp in malware_comps:
        comp_name = comp.get('display_name', 'Unknown')
        issues = comp.get('issues', [])
        all_components.append({
            'name': comp_name,
            'type': 'malware',
            'issues_count': len(issues),
            'priority': 'CRITICAL - DELETE IMMEDIATELY',
            'recommendation': f'🚨 Contains malware! Delete entire "{comp_name}" component',
            'color': '#000',
            'path': comp.get('path', ''),
            'issues': issues[:3]  # Show first 3 issues as preview
        })

    # Add vulnerable components
    for comp in vulnerable_comps:
        comp_name = comp.get('display_name', 'Unknown')
        issues = comp.get('issues', [])
        comp_type = comp.get('type', 'plugin')
        all_components.append({
            'name': comp_name,
            'type': 'vulnerable',
            'issues_count': len(issues),
            'priority': 'HIGH - OUTDATED/VULNERABLE',
            'recommendation': f'⚠️ Vulnerable {comp_type}. Consider deleting "{comp_name}" or updating to latest version',
            'color': '#ff9502',
            'path': comp.get('path', ''),
            'issues': issues[:3]
        })

    # Add low risk components if they have many issues
    for comp in low_risk_comps:
        issues = comp.get('issues', [])
        if len(issues) >= 3:  # Only show if 3+ issues
            comp_name = comp.get('display_name', 'Unknown')
            all_components.append({
                'name': comp_name,
                'type': 'low_risk',
                'issues_count': len(issues),
                'priority': 'OPTIONAL',
                'recommendation': f'💡 Consider removing unused "{comp_name}" to reduce attack surface',
                'color': '#3498db',
                'path': comp.get('path', ''),
                'issues': issues[:3]
            })

    # Sort by issues count (descending) and priority
    all_components.sort(key=lambda x: (x['type'] == 'malware', x['issues_count']), reverse=True)

    if all_components:
        html += '''
            <div style="display: grid; gap: 20px;">
'''

        for comp_data in all_components[:5]:  # Show top 5 recommendations
            severity_badge_color = comp_data['color']
            html += f'''
                <div style="border: 2px solid {severity_badge_color}; border-radius: 8px; padding: 20px; background: #f8f9fa;">
                    <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 15px;">
                        <div>
                            <h3 style="margin: 0; color: {severity_badge_color};">
                                {comp_data['name']}
                            </h3>
                            <div style="margin-top: 8px;">
                                <span style="background: {severity_badge_color}; color: white; padding: 4px 8px; border-radius: 4px; font-size: 0.85em;">
                                    {comp_data['priority']}
                                </span>
                                <span style="margin-left: 10px; background: #e74c3c; color: white; padding: 4px 8px; border-radius: 4px; font-size: 0.85em;">
                                    {comp_data['issues_count']} issues
                                </span>
                            </div>
                        </div>
                        <div style="text-align: right;">
                            <div style="font-size: 2em; font-weight: bold; color: {severity_badge_color};">
                                -{comp_data['issues_count']}
                            </div>
                            <div style="font-size: 0.85em; color: #666;">issues fixed</div>
                        </div>
                    </div>

                    <div style="background: white; padding: 15px; border-radius: 6px; margin-bottom: 15px;">
                        <p style="margin: 0; font-weight: bold; color: #333;">
                            {comp_data['recommendation']}
                        </p>
'''

            if comp_data.get('path'):
                html += f'''
                        <p style="margin: 5px 0 0 0; font-size: 0.9em; color: #666;">
                            Path: <code>{comp_data['path']}</code>
                        </p>
'''

            html += '''
                    </div>

                    <div style="display: flex; gap: 15px; margin-top: 15px;">
                        <div style="flex: 1; padding: 10px; background: #ffebee; border-radius: 6px;">
                            <strong style="color: #c62828;">Option 1: Delete Component</strong>
                            <p style="margin: 5px 0; font-size: 0.9em;">
'''

            if comp_data['type'] == 'malware':
                html += f"Delete the entire component/plugin to remove all malware at once."
            elif comp_data['type'] == 'vulnerable':
                html += f"Remove the vulnerable component if not actively used."
            else:
                html += f"Remove if this component is not essential to your site."

            html += f'''
                            </p>
                            <code style="font-size: 0.85em;">Fixes all {comp_data['issues_count']} issues instantly</code>
                        </div>

                        <div style="flex: 1; padding: 10px; background: #e8f5e9; border-radius: 6px;">
                            <strong style="color: #2e7d32;">Option 2: Fix Individual Issues</strong>
                            <p style="margin: 5px 0; font-size: 0.9em;">
                                Review and fix each issue separately if the component is needed.
                            </p>
                            <code style="font-size: 0.85em;">See detailed issues below</code>
                        </div>
                    </div>
'''

            # Show preview of issues with full details
            if comp_data.get('issues'):
                html += '''
                    <details style="margin-top: 10px;">
                        <summary style="cursor: pointer; color: #3498db; font-weight: bold;">
                            View Issues Preview (Click to expand full details)
                        </summary>
                        <div style="margin-top: 10px; padding: 15px; background: white; border-radius: 4px;">
'''
                for issue in comp_data['issues']:
                    severity = issue.get('severity', 'UNKNOWN').upper()
                    title = issue.get('title', issue.get('description', 'Security Issue'))
                    file_path = issue.get('file', 'N/A')
                    line = issue.get('line', '')
                    sev_lower = severity.lower()

                    html += f'''
                            <div style="display: flex; align-items: center; gap: 8px; padding: 6px 0; border-bottom: 1px solid #f0f0f0; font-size: 0.9em;">
                                <span class="sev-badge {sev_lower}">{severity}</span>
                                <span class="file-ref">{file_path}{':' + str(line) if line else ''}</span>
                                <span style="color: #333;">{title}</span>
                            </div>
'''

                html += '''
                        </div>
                    </details>
'''

            html += '''
                </div>
'''

        html += '''
            </div>
        </div>
'''
    else:
        html += '''
            <p>No component-level recommendations available. Review individual issues below.</p>
        </div>
'''

    html += '''
        <!-- End Component Deletion Recommendations -->
'''

    # Group all issues by component for better organization
    issues_by_component = {}
    other_issues = []

    # First, map all issues to their components
    all_issues = report.get('issues', [])

    # Create a component name to component data mapping
    component_map = {}

    # Add malware components to map
    for comp in malware_comps:
        comp_name = comp.get('display_name', 'Unknown')
        component_map[comp_name] = {
            'type': 'malware',
            'data': comp,
            'priority': 'CRITICAL',
            'color': '#000'
        }

    # Add vulnerable components to map
    for comp in vulnerable_comps:
        comp_name = comp.get('display_name', 'Unknown')
        component_map[comp_name] = {
            'type': 'vulnerable',
            'data': comp,
            'priority': 'HIGH',
            'color': '#ff9502'
        }

    # Add low risk components to map
    for comp in low_risk_comps:
        comp_name = comp.get('display_name', 'Unknown')
        component_map[comp_name] = {
            'type': 'low_risk',
            'data': comp,
            'priority': 'MEDIUM',
            'color': '#3498db'
        }

    # Organize issues by component
    for comp_name, comp_info in component_map.items():
        comp_issues = comp_info['data'].get('issues', [])
        if comp_issues:
            issues_by_component[comp_name] = {
                'issues': comp_issues,
                'type': comp_info['type'],
                'priority': comp_info['priority'],
                'color': comp_info['color'],
                'path': comp_info['data'].get('path', '')
            }

    # Find issues not associated with any component
    component_issue_ids = set()
    for comp_name, comp_data in issues_by_component.items():
        for issue in comp_data['issues']:
            issue_id = f"{issue.get('file', '')}{issue.get('line', '')}{issue.get('title', '')}"
            component_issue_ids.add(issue_id)

    for issue in all_issues:
        issue_id = f"{issue.get('file', '')}{issue.get('line', '')}{issue.get('title', '')}"
        if issue_id not in component_issue_ids:
            other_issues.append(issue)

    # Now generate the component-based report sections
    if issues_by_component:
        html += '''
        <div class="section">
            <h2 class="section-title">📦 Security Issues by Component</h2>
            <p style="margin-bottom: 20px; color: #666;">
                Issues are grouped by component. Consider deleting entire components with critical issues or fix individual issues if the component is needed.
            </p>
            <div class="expand-controls">
                <button onclick="expandAll()">Expand All</button>
                <button onclick="collapseAll()">Collapse All</button>
            </div>
        </div>
'''

        # Sort components by priority (malware first, then vulnerable, then others)
        sorted_components = sorted(
            issues_by_component.items(),
            key=lambda x: (
                x[1]['type'] != 'malware',
                x[1]['type'] != 'vulnerable',
                -len(x[1]['issues'])
            )
        )

        for comp_name, comp_data in sorted_components:
            comp_type = comp_data['type']
            comp_issues = comp_data['issues']
            comp_color = comp_data['color']
            comp_path = comp_data['path']

            # Count severities
            severity_counts = {}
            for issue in comp_issues:
                sev = issue.get('severity', 'UNKNOWN').upper()
                severity_counts[sev] = severity_counts.get(sev, 0) + 1

            # Determine component header based on type
            if comp_type == 'malware':
                comp_header = f'🚨 MALWARE COMPONENT: {comp_name}'
                comp_badge = 'CRITICAL - DELETE IMMEDIATELY'
                action_text = 'This component contains malware and must be deleted immediately!'
            elif comp_type == 'vulnerable':
                comp_header = f'⚠️ VULNERABLE COMPONENT: {comp_name}'
                comp_badge = 'HIGH RISK - UPDATE OR DELETE'
                action_text = 'This component has known vulnerabilities. Update to latest version or delete if not needed.'
            else:
                comp_header = f'📦 COMPONENT: {comp_name}'
                comp_badge = 'REVIEW REQUIRED'
                action_text = 'Review these issues and fix or consider removing if component is not essential.'

            html += f'''
        <div class="section" style="border: 2px solid {comp_color}; border-radius: 8px; padding: 20px; margin-bottom: 20px;">
            <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 20px;">
                <div>
                    <h3 style="margin: 0 0 10px 0; color: {comp_color};">{comp_header}</h3>
                    <div style="display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 10px;">
                        <span style="background: {comp_color}; color: white; padding: 4px 8px; border-radius: 4px; font-size: 0.85em;">
                            {comp_badge}
                        </span>
                        <span style="background: #e74c3c; color: white; padding: 4px 8px; border-radius: 4px; font-size: 0.85em;">
                            {len(comp_issues)} total issues
                        </span>
'''

            # Add severity badges
            for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                if severity_counts.get(sev, 0) > 0:
                    sev_color = '#e74c3c' if sev == 'CRITICAL' else '#ff6348' if sev == 'HIGH' else '#ffa502' if sev == 'MEDIUM' else '#26de81'
                    html += f'''
                        <span style="background: {sev_color}; color: white; padding: 4px 8px; border-radius: 4px; font-size: 0.85em;">
                            {severity_counts[sev]} {sev}
                        </span>
'''

            html += f'''
                    </div>
                    <p style="margin: 10px 0; color: #666; font-size: 0.9em;">
                        <strong>Action Required:</strong> {action_text}
                    </p>
'''

            if comp_path:
                html += f'''
                    <p style="margin: 5px 0; font-size: 0.85em; color: #666;">
                        <strong>Path:</strong> <code>{comp_path}</code>
                    </p>
'''

            html += '''
                </div>
            </div>

            <div style="display: flex; gap: 15px; margin-bottom: 20px;">
                <div style="flex: 1; padding: 12px; background: #ffebee; border-radius: 6px;">
                    <strong style="color: #c62828;">💣 Option 1: Delete Component</strong>
                    <p style="margin: 5px 0; font-size: 0.9em;">
'''

            if comp_type == 'malware':
                html += f"Delete the entire component to remove all {len(comp_issues)} malware issues at once."
            else:
                html += f"Remove this component to fix all {len(comp_issues)} issues instantly."

            html += f'''
                    </p>
                </div>

                <div style="flex: 1; padding: 12px; background: #e8f5e9; border-radius: 6px;">
                    <strong style="color: #2e7d32;">🔧 Option 2: Fix Individual Issues</strong>
                    <p style="margin: 5px 0; font-size: 0.9em;">
                        Review and fix each issue below if this component is required.
                    </p>
                </div>
            </div>

            <h4 style="margin-top: 20px; margin-bottom: 15px; color: #333;">All Issues in This Component ({len(comp_issues)} total):</h4>
            <div style="padding: 10px; background: #f8f9fa; border-radius: 6px;">
'''

            # Group issues by file for compact display
            file_groups = group_issues_by_file(comp_issues)

            for fg in file_groups:
                fg_severity = fg['severity']
                fg_sev_lower = fg_severity.lower()
                fg_title = fg['title'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                fg_file = fg['file'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                fg_lines = [str(i.get('line', '')) for i in fg['issues'] if i.get('line')]
                fg_line_str = ':' + ','.join(fg_lines[:3]) if fg_lines else ''
                if len(fg_lines) > 3:
                    fg_line_str += '...'
                fg_count = len(fg['issues'])
                count_badge = f' <span class="count-badge">{fg_count}x</span>' if fg_count > 1 else ''

                html += f'''
                <details class="issue-detail">
                    <summary>
                        <span class="sev-badge {fg_sev_lower}">{fg_severity}</span>
                        <span class="file-ref">{fg_file}{fg_line_str}</span>
                        <span style="flex:1; color:#333;">{fg_title}{count_badge}</span>
                    </summary>
                    <div class="issue-body">
'''

                # Use first issue for detail content
                representative = fg['issues'][0]

                if representative.get('description'):
                    desc = representative['description'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                    html += f'''
                        <div class="detail-field">
                            <div class="field-label">Description</div>
                            <div>{desc}</div>
                        </div>
'''

                if representative.get('triage_reasoning') or representative.get('reasoning'):
                    reasoning = (representative.get('triage_reasoning') or representative.get('reasoning', '')).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                    html += f'''
                        <div class="detail-field">
                            <div class="field-label">Triage Analysis</div>
                            <div>{reasoning}</div>
                        </div>
'''

                if representative.get('attack_vector'):
                    av = representative['attack_vector'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                    html += f'''
                        <div class="detail-field">
                            <div class="field-label">Attack Vector</div>
                            <div>{av}</div>
                        </div>
'''

                if representative.get('impact'):
                    impact = representative['impact'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                    html += f'''
                        <div class="detail-field">
                            <div class="field-label">Impact</div>
                            <div>{impact}</div>
                        </div>
'''

                refs = []
                if representative.get('cwe'):
                    refs.append(f"CWE: {representative['cwe']}")
                if representative.get('owasp'):
                    refs.append(f"OWASP: {representative['owasp']}")
                if refs:
                    html += f'''
                        <div class="detail-field">
                            <div class="field-label">References</div>
                            <div>{' | '.join(refs)}</div>
                        </div>
'''

                if representative.get('recommendation'):
                    rec = representative['recommendation'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                    html += f'''
                        <div class="detail-field">
                            <div class="field-label">Recommendation</div>
                            <div>{rec}</div>
                        </div>
'''

                # Show all line numbers if grouped
                if fg_count > 1:
                    all_lines = [f"{i.get('file', 'N/A')}:{i.get('line', '?')}" for i in fg['issues']]
                    html += f'''
                        <div class="detail-field">
                            <div class="field-label">All Occurrences ({fg_count})</div>
                            <div style="font-family: monospace; font-size: 0.9em;">{', '.join(all_lines)}</div>
                        </div>
'''

                html += '''
                    </div>
                </details>
'''

            html += '''
            </div>
        </div>
'''

    # Add section for other issues not associated with components
    if other_issues:
        # Count severities for other issues
        other_severity_counts = {}
        for issue in other_issues:
            sev = issue.get('severity', 'UNKNOWN').upper()
            other_severity_counts[sev] = other_severity_counts.get(sev, 0) + 1

        html += f'''
        <div class="section">
            <h2 class="section-title">📋 Other Security Issues</h2>
            <p style="margin-bottom: 10px; color: #666;">
                Issues not associated with specific components ({len(other_issues)} issues)
            </p>
            <div style="display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 20px;">
'''

        # Add severity badges for other issues
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            if other_severity_counts.get(sev, 0) > 0:
                sev_color = '#e74c3c' if sev == 'CRITICAL' else '#ff6348' if sev == 'HIGH' else '#ffa502' if sev == 'MEDIUM' else '#26de81'
                html += f'''
                <span style="background: {sev_color}; color: white; padding: 4px 8px; border-radius: 4px; font-size: 0.85em;">
                    {other_severity_counts[sev]} {sev}
                </span>
'''

        html += '''
            </div>
            <div style="padding: 10px; background: #f8f9fa; border-radius: 6px;">
'''

        # Group other issues for compact display
        other_groups = group_issues_by_file(other_issues)

        for fg in other_groups:
            fg_severity = fg['severity']
            fg_sev_lower = fg_severity.lower()
            fg_title = fg['title'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            fg_file = fg['file'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            fg_lines = [str(i.get('line', '')) for i in fg['issues'] if i.get('line')]
            fg_line_str = ':' + ','.join(fg_lines[:3]) if fg_lines else ''
            if len(fg_lines) > 3:
                fg_line_str += '...'
            fg_count = len(fg['issues'])
            count_badge = f' <span class="count-badge">{fg_count}x</span>' if fg_count > 1 else ''
            fg_cat = (fg.get('category') or 'General').replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')

            html += f'''
            <details class="issue-detail">
                <summary>
                    <span class="sev-badge {fg_sev_lower}">{fg_severity}</span>
                    <span class="file-ref">{fg_file}{fg_line_str}</span>
                    <span style="flex:1; color:#333;">{fg_title}{count_badge}</span>
                    <span style="background:#6c757d; color:white; padding:2px 6px; border-radius:3px; font-size:0.78em;">{fg_cat}</span>
                </summary>
                <div class="issue-body">
'''

            representative = fg['issues'][0]

            if representative.get('description'):
                desc = representative['description'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                html += f'''
                    <div class="detail-field">
                        <div class="field-label">Description</div>
                        <div>{desc}</div>
                    </div>
'''

            if representative.get('recommendation'):
                rec = representative['recommendation'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                html += f'''
                    <div class="detail-field">
                        <div class="field-label">Recommendation</div>
                        <div>{rec}</div>
                    </div>
'''

            if fg_count > 1:
                all_lines = [f"{i.get('file', 'N/A')}:{i.get('line', '?')}" for i in fg['issues']]
                html += f'''
                    <div class="detail-field">
                        <div class="field-label">All Occurrences ({fg_count})</div>
                        <div style="font-family: monospace; font-size: 0.9em;">{', '.join(all_lines)}</div>
                    </div>
'''

            html += '''
                </div>
            </details>
'''

        html += '''
            </div>
        </div>
'''

    # Add expand/collapse controls script
    html += '''
    <script>
    function expandAll() { document.querySelectorAll('details.issue-detail').forEach(function(d) { d.open = true; }); }
    function collapseAll() { document.querySelectorAll('details.issue-detail').forEach(function(d) { d.open = false; }); }
    </script>
'''

    # Close HTML
    html += '''
    </div>
</body>
</html>
'''

    # Write output file
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)

    print(f"✅ Standalone HTML report generated:")
    print(f"   {output_path}")
    print(f"\n📧 Share this file with developers:")
    print(f"   - Can be opened directly in any browser")
    print(f"   - No server required")
    print(f"   - All styling embedded")

    return output_path

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python generate_standalone_report.py <security-report.json>")
        print("\nExample:")
        print("  python generate_standalone_report.py security-audit-reports/whiteboardsdirectzip-20251103-164408/security-report.json")
        sys.exit(1)

    report_path = sys.argv[1]

    if not os.path.exists(report_path):
        print(f"❌ Error: File not found: {report_path}")
        sys.exit(1)

    generate_standalone_html(report_path)
