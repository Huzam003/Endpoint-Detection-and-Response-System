import json
import os
from datetime import datetime

class ReportGenerator:
    def __init__(self):
        # We use absolute paths to find the data file reliably
        self.data_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'data', 'processes.json'))
        self.output_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'data', 'incident_report.html'))

    def load_data(self):
        """Refreshes the process list from the JSON file"""
        try:
            if not os.path.exists(self.data_path):
                return []
            with open(self.data_path, 'r') as f:
                data = json.load(f)
                return data.get('processes', [])
        except Exception as e:
            print(f"Error loading data: {e}")
            return []

    def get_recommendation(self, score, reason, name):
        """Generate actionable advice based on threat type."""
        reason_lower = reason.lower()
        if score >= 90: return "CRITICAL: Isolate machine immediately. Run full forensic analysis."
        if "signature" in reason_lower: return "MALWARE DETECTED: Terminate process and quarantine file."
        if "powershell" in reason_lower or "cmd" in reason_lower: return "INVESTIGATE: Check command line arguments and parent process."
        if "tainted" in reason_lower: return "CONTAINMENT: Process part of infection chain. Trace back to source."
        if score >= 70: return "HIGH PRIORITY: Terminate if unrecognized. Review auto-start entries."
        return "MONITOR: Watch for further suspicious behavior."

    def generate_html_report(self):
        processes = self.load_data()
        if not processes: return False

        # Stats
        total = len(processes)
        critical = sum(1 for p in processes if p.get('risk_score', 0) >= 70)
        high = sum(1 for p in processes if 50 <= p.get('risk_score', 0) < 70)
        medium = sum(1 for p in processes if 30 <= p.get('risk_score', 0) < 50)
        tainted = sum(1 for p in processes if p.get('is_tainted', False))
        
        # Risk List
        high_risk_procs = [p for p in processes if p.get('risk_score', 0) >= 30 or p.get('is_tainted', False)]
        high_risk_procs.sort(key=lambda x: x.get('risk_score', 0), reverse=True)
        
        timestamp = datetime.now().strftime("%B %d, %Y - %H:%M:%S")

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Incident Report</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;800&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg: #0f172a;
            --card: #1e293b;
            --text: #f8fafc;
            --text-dim: #94a3b8;
            --accent: #3b82f6;
            --danger: #ef4444;
            --warning: #f59e0b;
            --success: #10b981;
            --purple: #a855f7;
        }}
        body {{
            font-family: 'Inter', sans-serif;
            background-color: var(--bg);
            color: var(--text);
            margin: 0;
            padding: 40px;
            line-height: 1.6;
        }}
        .container {{ max_width: 1200px; margin: 0 auto; }}
        
        /* Headers */
        header {{ margin-bottom: 50px; border-bottom: 1px solid #334155; padding-bottom: 20px; }}
        h1 {{ font-size: 2.5em; margin: 0; background: linear-gradient(90deg, #3b82f6, #06b6d4); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }}
        h2 {{ color: var(--text); border-left: 4px solid var(--accent); padding-left: 15px; margin-top: 40px; }}
        .meta {{ color: var(--text-dim); margin-top: 5px; }}
        
        /* Stats Grid */
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 40px; }}
        .stat-card {{ background: var(--card); padding: 25px; border-radius: 12px; text-align: center; border: 1px solid #334155; }}
        .stat-val {{ font-size: 3em; font-weight: 800; line-height: 1; margin-bottom: 5px; }}
        .stat-label {{ color: var(--text-dim); font-size: 0.9em; text-transform: uppercase; letter-spacing: 1px; }}
        
        /* Table */
        .table-container {{ background: var(--card); border-radius: 12px; overflow: hidden; border: 1px solid #334155; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th {{ background: #0f172a; padding: 15px; text-align: left; color: var(--text-dim); font-size: 0.9em; }}
        td {{ padding: 15px; border-bottom: 1px solid #334155; }}
        tr:last-child td {{ border-bottom: none; }}
        
        /* Badges & Bars */
        .badge {{ padding: 4px 12px; border-radius: 20px; font-size: 0.8em; font-weight: 600; display: inline-block; }}
        .bg-danger {{ background: rgba(239, 68, 68, 0.2); color: var(--danger); }}
        .bg-warning {{ background: rgba(245, 158, 11, 0.2); color: var(--warning); }}
        .bg-purple {{ background: rgba(168, 85, 247, 0.2); color: var(--purple); }}
        .bg-success {{ background: rgba(16, 185, 129, 0.2); color: var(--success); }}
        
        .risk-bar-container {{ width: 100px; height: 6px; background: #334155; border-radius: 3px; overflow: hidden; margin-top: 5px; }}
        .risk-bar {{ height: 100%; }}
        
        .footer {{ margin-top: 60px; text-align: center; color: var(--text-dim); font-size: 0.8em; border-top: 1px solid #334155; padding-top: 20px; }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div style="display:flex; justify-content:space-between; align-items:end;">
                <div>
                    <div style="font-size: 0.9em; color: var(--accent); font-weight:bold; margin-bottom:5px;">AUTOMATED SECURITY REPORT</div>
                    <h1>Incident Analysis</h1>
                </div>
                <div style="text-align:right;">
                    <div class="meta">Generated: {timestamp}</div>
                    <div class="badge {'bg-danger' if critical > 0 else 'bg-success'}" style="margin-top:10px; font-size:1em;">
                        {'🔴 THREATS DETECTED' if critical > 0 else '🟢 SYSTEM SECURE'}
                    </div>
                </div>
            </div>
        </header>

        <div class="stats">
            <div class="stat-card">
                <div class="stat-val" style="color: var(--danger)">{critical}</div>
                <div class="stat-label">Critical Alerts</div>
            </div>
            <div class="stat-card">
                <div class="stat-val" style="color: var(--warning)">{high}</div>
                <div class="stat-label">High Risk</div>
            </div>
            <div class="stat-card">
                <div class="stat-val" style="color: var(--purple)">{tainted}</div>
                <div class="stat-label">Tainted Objects</div>
            </div>
            <div class="stat-card">
                <div class="stat-val">{medium}</div>
                <div class="stat-label">Medium Risk</div>
            </div>
        </div>

        <h2>Executive Summary</h2>
        <div style="background: var(--card); padding: 20px; border-radius: 12px; border-left: 4px solid {'var(--danger)' if critical > 0 else 'var(--success)'}; margin-bottom: 40px;">
            <p>
                The EDR system scanned <strong>{total}</strong> active processes. 
                {'Critical threats were identified that require immediate attention.' if critical > 0 else 'No critical threats were detected at this time.'}
                {'Suspicious behavior propagation (Tainting) was detected in the process tree.' if tainted > 0 else ''}
            </p>
        </div>

        <h2>Risk Analysis Details</h2>
        <div class="table-container">
            <table>
                <thead>
                    <tr>
                        <th width="80">Risk</th>
                        <th>Process Name</th>
                        <th width="80">PID</th>
                        <th>Detection Logic</th>
                        <th>Action Plan</th>
                    </tr>
                </thead>
                <tbody>
        """

        for p in high_risk_procs:
            score = p.get('risk_score', 0)
            is_tainted = p.get('is_tainted', False)
            reason = p.get('flag_reason', 'Behavioral Anomaly')
            name = p.get('name', 'Unknown')
            pid = p.get('pid', 0)
            rec = self.get_recommendation(score, reason, name)
            
            # Determine Color Logic
            color_var = "var(--success)"
            bg_class = "bg-success"
            if is_tainted: color_var = "var(--purple)"; bg_class="bg-purple"
            elif score >= 70: color_var = "var(--danger)"; bg_class="bg-danger"
            elif score >= 50: color_var = "var(--warning)"; bg_class="bg-warning"
            
            html += f"""
                    <tr>
                        <td>
                            <div style="font-weight:bold; color:{color_var}">{score}%</div>
                            <div class="risk-bar-container"><div class="risk-bar" style="width: {score}%; background: {color_var}"></div></div>
                        </td>
                        <td>
                            <div style="font-weight:600; font-size:1.1em;">{name}</div>
                            {f'<div class="badge bg-purple" style="margin-top:5px; font-size:0.7em;">TAINTED ORIGIN</div>' if is_tainted else ''}
                        </td>
                        <td style="font-family:'Courier New';">{pid}</td>
                        <td style="color: var(--text-dim);">{reason}</td>
                        <td style="font-size:0.9em;">{rec}</td>
                    </tr>
            """

        html += """
                </tbody>
            </table>
        </div>

        <div class="footer">
            Generated by DSA-EDR Agent | Powered by Antigravity
        </div>
    </div>
</body>
</html>
        """

        try:
            with open(self.output_path, 'w', encoding='utf-8') as f:
                f.write(html)
            return True
        except Exception as e:
            print(f"Error writing report: {e}")
            return False

if __name__ == "__main__":
    ReportGenerator().generate_html_report()