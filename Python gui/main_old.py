import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import json
import os
from datetime import datetime
import threading
import time
import signal
import sys

# Import alert logger
sys.path.append(os.path.dirname(__file__))
try:
    from alert_logger import AlertLogger
except:
    # Fallback if import fails
    class AlertLogger:
        def __init__(self, *args, **kwargs): pass
        def log_alert(self, proc): return {}
        def get_recent_alerts(self, count=10): return []
        def get_alert_count(self): return 0
        def get_statistics(self): return {'total': 0, 'critical': 0, 'high': 0, 'medium': 0, 'avg_risk': 0}

class EDR_GUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Real-Time Behavioral EDR System")
        self.root.geometry("1400x800")
        self.root.configure(bg='#1e1e1e')
        
        # Data storage
        self.processes = {}
        self.edges = []
        self.alerts = []
        
        # Alert logger (DSA: Queue-based logging)
        self.alert_logger = AlertLogger()
        self.logged_alerts = set()  # Track which PIDs we've already logged
        
        # Create UI
        self.create_ui()
        
        # Start monitoring
        self.monitoring = True
        self.monitor_thread = threading.Thread(target=self.update_loop, daemon=True)
        self.monitor_thread.start()
    
    def create_ui(self):
        # Title bar
        title_frame = tk.Frame(self.root, bg='#2d2d2d', height=60)
        title_frame.pack(fill=tk.X, padx=0, pady=0)
        
        title_label = tk.Label(title_frame, 
                              text="🛡️ Real-Time Behavioral EDR System", 
                              font=('Arial', 18, 'bold'),
                              bg='#2d2d2d', 
                              fg='#00ff00')
        title_label.pack(pady=15)
        
        # Main container
        main_container = tk.Frame(self.root, bg='#1e1e1e')
        main_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Left panel - Process Tree
        left_panel = tk.Frame(main_container, bg='#2d2d2d', width=500)
        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 5))
        
        # Action buttons
        action_frame = tk.Frame(left_panel, bg='#2d2d2d')
        action_frame.pack(fill=tk.X, padx=5, pady=5)
        
        tk.Label(action_frame, text="📊 Process Tree (Suspicious Only)", 
                font=('Arial', 12, 'bold'), 
                bg='#2d2d2d', 
                fg='#ffffff').pack(side=tk.LEFT, pady=5)
        
        # Toggle for showing safe processes
        self.show_safe_var = tk.BooleanVar(value=True) # Default to TRUE to show data immediately
        tk.Checkbutton(action_frame, 
                      text="Show Safe Processes", 
                      variable=self.show_safe_var,
                      command=self.update_process_tree,
                      bg='#2d2d2d',
                      fg='white',
                      selectcolor='#2d2d2d',
                      activebackground='#2d2d2d',
                      activeforeground='white').pack(side=tk.LEFT, padx=10)
        
        tk.Button(action_frame, 
                 text="🔪 Kill Process", 
                 command=self.kill_selected_process,
                 bg='#F44336',
                 fg='white',
                 font=('Arial', 9, 'bold'),
                 padx=10,
                 pady=3).pack(side=tk.RIGHT, padx=2)
        
        tk.Button(action_frame, 
                 text="📋 View Logs", 
                 command=self.view_alert_logs,
                 bg='#2196F3',
                 fg='white',
                 font=('Arial', 9, 'bold'),
                 padx=10,
                 pady=3).pack(side=tk.RIGHT, padx=2)
        
        tk.Button(action_frame, 
                 text="📄 Generate Report", 
                 command=self.generate_incident_report,
                 bg='#4CAF50',
                 fg='white',
                 font=('Arial', 9, 'bold'),
                 padx=10,
                 pady=3).pack(side=tk.RIGHT, padx=2)
        
        # Process tree with scrollbar
        tree_frame = tk.Frame(left_panel, bg='#2d2d2d')
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        tree_scroll = ttk.Scrollbar(tree_frame)
        tree_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.process_tree = ttk.Treeview(tree_frame, 
                                        columns=('PID', 'Risk', 'Status'),
                                        yscrollcommand=tree_scroll.set)
        self.process_tree.pack(fill=tk.BOTH, expand=True)
        tree_scroll.config(command=self.process_tree.yview)
        
        # Configure tree columns
        self.process_tree.heading('#0', text='Process Name')
        self.process_tree.heading('PID', text='PID')
        self.process_tree.heading('Risk', text='Risk %')
        self.process_tree.heading('Status', text='Status')
        
        self.process_tree.column('#0', width=200)
        self.process_tree.column('PID', width=80)
        self.process_tree.column('Risk', width=80)
        self.process_tree.column('Status', width=120)
        
        # Configure tags for colors
        self.process_tree.tag_configure('safe', foreground='#4CAF50')
        self.process_tree.tag_configure('low', foreground='#8BC34A')
        self.process_tree.tag_configure('medium', foreground='#FFC107')
        self.process_tree.tag_configure('high', foreground='#FF9800')
        self.process_tree.tag_configure('critical', foreground='#F44336')
        self.process_tree.tag_configure('tainted', foreground='#9C27B0') # Purple for Tainted
        
        # Right panel - Alerts and Details
        right_panel = tk.Frame(main_container, bg='#2d2d2d', width=500)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(5, 0))
        
        # Alerts section
        tk.Label(right_panel, text="🚨 Active Alerts (Risk ≥ 50%)", 
                font=('Arial', 12, 'bold'), 
                bg='#2d2d2d', 
                fg='#ffffff').pack(pady=5)
        
        self.alerts_text = scrolledtext.ScrolledText(right_panel, 
                                                     height=15, 
                                                     bg='#1a1a1a', 
                                                     fg='#ff6b6b',
                                                     font=('Consolas', 9))
        self.alerts_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Statistics section
        stats_frame = tk.Frame(right_panel, bg='#2d2d2d')
        stats_frame.pack(fill=tk.X, padx=5, pady=5)
        
        tk.Label(stats_frame, text="📈 Statistics", 
                font=('Arial', 11, 'bold'), 
                bg='#2d2d2d', 
                fg='#ffffff').pack(pady=5)
        
        self.stats_label = tk.Label(stats_frame, 
                                    text="Total Processes: 0\nHigh Risk: 0\nMedium Risk: 0\nLow Risk: 0",
                                    font=('Arial', 10),
                                    bg='#2d2d2d',
                                    fg='#00ff00',
                                    justify=tk.LEFT)
        self.stats_label.pack(pady=5)
        
        # Process details section
        tk.Label(right_panel, text="🔍 Process Details", 
                font=('Arial', 11, 'bold'), 
                bg='#2d2d2d', 
                fg='#ffffff').pack(pady=5)
        
        self.details_text = scrolledtext.ScrolledText(right_panel, 
                                                     height=10, 
                                                     bg='#1a1a1a', 
                                                     fg='#ffffff',
                                                     font=('Consolas', 9))
        self.details_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Bind tree selection
        self.process_tree.bind('<<TreeviewSelect>>', self.on_tree_select)
        
        # Status bar
        status_frame = tk.Frame(self.root, bg='#2d2d2d', height=30)
        status_frame.pack(fill=tk.X, side=tk.BOTTOM)
        
        self.status_label = tk.Label(status_frame, 
                                     text="🟢 Monitoring Active | Last Update: --:--:--",
                                     font=('Arial', 9),
                                     bg='#2d2d2d',
                                     fg='#00ff00')
        self.status_label.pack(side=tk.LEFT, padx=10, pady=5)
    
    def load_data(self):
        """Load data from JSON file with robust error handling"""
        try:
            # Robust path resolution
            current_dir = os.path.dirname(os.path.abspath(__file__))
            project_root = os.path.dirname(current_dir)
            data_file = os.path.join(project_root, 'data', 'processes.json')
            
            if not os.path.exists(data_file):
                self.status_label.config(text=f"⚠️ Data file not found: {data_file}", fg='orange')
                return False
                
            try:
                with open(data_file, 'r', encoding='utf-8', errors='ignore') as f:
                    data = json.load(f)
                    self.processes = {p['pid']: p for p in data.get('processes', [])}
                    self.edges = data.get('edges', [])
                    
                    # Update status to show success with DEBUG info
                    timestamp = datetime.now().strftime('%H:%M:%S')
                    count = len(self.processes)
                    short_path = "..." + data_file[-30:] if len(data_file) > 30 else data_file
                    
                    if count == 0:
                        self.status_label.config(text=f"⚠️ Loaded 0 procs from {short_path}", fg='orange')
                    else:
                        self.status_label.config(text=f"🟢 Running | {count} Procs | {timestamp}", fg='#00ff00')
                    
                    return True
            except json.JSONDecodeError:
                # Common race condition: C++ writing while we read
                self.status_label.config(text="⚠️ Retrying read (File Locked/Busy)...", fg='yellow')
                return False
            except PermissionError:
                 self.status_label.config(text="⚠️ Permission Denied (File Locked)", fg='red')
                 return False
                 
        except Exception as e:
            print(f"Error loading data: {e}")
            self.status_label.config(text=f"❌ Error: {str(e)[:50]}", fg='red')
        return False
    
    def get_risk_category(self, risk_score, is_tainted=False):
        """Categorize risk score"""
        if is_tainted:
             return ('🟣 TAINTED', 'tainted')
        elif risk_score >= 70:
            return ('🔴 CRITICAL', 'critical')
        elif risk_score >= 50:
            return ('🟠 HIGH', 'high')
        elif risk_score >= 30:
            return ('🟡 MEDIUM', 'medium')
        elif risk_score >= 10:
            return ('🟢 LOW', 'low')
        else:
            return ('✓ SAFE', 'safe')
    
    def update_process_tree(self):
        """Update the process tree display"""
        # 1. Save current selection
        selected_items = self.process_tree.selection()
        selected_pid = None
        if selected_items:
            # Get the PID of the currently selected item
            item_values = self.process_tree.item(selected_items[0], 'values')
            if item_values:
                selected_pid = int(item_values[0])

        # 2. Clear and Rebuild
        for item in self.process_tree.get_children():
            self.process_tree.delete(item)
        
        # Filter processes based on settings
        display_processes = []
        for pid, proc in self.processes.items():
            risk = proc.get('risk_score', 0)
            is_tainted = proc.get('is_tainted', False)
            is_flagged = proc.get('flagged', False)
            
            # SHOW IF: 
            # 1. It has risk/taint/flag
            # 2. OR "Show Safe" is checked
            if (risk >= 20 or is_flagged or is_tainted) or self.show_safe_var.get():
                display_processes.append((risk, pid, proc))
        
        # Sort by risk score (highest first)
        display_processes.sort(reverse=True, key=lambda x: x[0])
        
        # 3. Add to tree
        for risk, pid, proc in display_processes:
            name = proc.get('name', 'Unknown')
            is_tainted = proc.get('is_tainted', False)
            status, tag = self.get_risk_category(risk, is_tainted)
            
            # Insert node
            item_id = self.process_tree.insert('', 'end', 
                                   text=name,
                                   values=(pid, f"{risk}%", status),
                                   tags=(tag,))
            
            # 4. Restore selection if this is the saved PID
            if selected_pid and pid == selected_pid:
                self.process_tree.selection_set(item_id)
                self.process_tree.focus(item_id)
    
    def update_alerts(self):
        """Update alerts display"""
        self.alerts_text.delete(1.0, tk.END)
        
        # Get high-risk processes
        high_risk = []
        for proc in self.processes.values():
            risk = proc.get('risk_score', 0)
            if risk >= 50:
                high_risk.append((risk, proc))
                
                # Log to alert system if not already logged
                alert_key = f"{proc['pid']}_{risk}"
                if alert_key not in self.logged_alerts:
                    self.alert_logger.log_alert(proc)
                    self.logged_alerts.add(alert_key)
        
        # Sort by risk (highest first)
        high_risk.sort(reverse=True, key=lambda x: x[0])
        
        if len(high_risk) == 0:
            self.alerts_text.insert(tk.END, "✓ No high-risk alerts. System is secure.\n\n")
            self.alerts_text.insert(tk.END, "The EDR is monitoring all processes.\n")
            self.alerts_text.insert(tk.END, "Only processes with suspicious behavior are flagged.\n")
        else:
            for risk, proc in high_risk:
                timestamp = datetime.now().strftime('%H:%M:%S')
                is_tainted = proc.get('is_tainted', False)
                status, _ = self.get_risk_category(risk, is_tainted)
                
                alert_msg = f"[{timestamp}] {status}\n"
                alert_msg += f"  Process: {proc['name']} (PID: {proc['pid']})\n"
                alert_msg += f"  Risk Score: {risk}%\n"
                alert_msg += f"  Reason: {proc.get('flag_reason', 'Unknown')}\n"
                alert_msg += f"  Path: {proc.get('path', 'N/A')}\n\n"
                
                self.alerts_text.insert(tk.END, alert_msg)
    
    def kill_selected_process(self):
        """
        Terminate selected process with confirmation.
        Demonstrates: Tree traversal (can kill parent + children)
        """
        selected = self.process_tree.selection()
        if not selected:
            messagebox.showwarning("No Selection", "Please select a process to terminate.")
            return
        
        item = selected[0]
        values = self.process_tree.item(item, 'values')
        if not values:
            return
        
        pid = int(values[0])
        
        if pid in self.processes:
            proc = self.processes[pid]
            proc_name = proc.get('name', 'Unknown')
            risk = proc.get('risk_score', 0)
            
            # Confirmation dialog
            msg = f"Terminate Process?\n\n"
            msg += f"Name: {proc_name}\n"
            msg += f"PID: {pid}\n"
            msg += f"Risk: {risk}%\n\n"
            msg += "This action cannot be undone."
            
            result = messagebox.askyesno("Confirm Termination", msg, icon='warning')
            
            if result:
                try:
                    import os
                    import signal
                    
                    # Attempt to terminate process (Windows)
                    if os.name == 'nt':
                        import subprocess
                        # Capture stderr too
                        res = subprocess.run(['taskkill', '/F', '/PID', str(pid)], 
                                           capture_output=True, text=True)
                        
                        if res.returncode == 0:
                            messagebox.showinfo("Success", f"Process {pid} terminated successfully.")
                            
                            # Log the action
                            with open('../data/response_actions.log', 'a') as f:
                                f.write(f"[{datetime.now()}] TERMINATED: {proc_name} (PID: {pid}, Risk: {risk}%)\n")
                        else:
                            # Show the actual error from Windows (e.g. Access Denied)
                            err_msg = res.stderr.strip() or "Unknown Error"
                            messagebox.showerror("Failed", f"Could not kill process {pid}.\nReason: {err_msg}\n\nTry running as Administrator.")
                    else:
                        # Unix-like systems
                        os.kill(pid, signal.SIGTERM)
                        messagebox.showinfo("Success", f"Process {pid} terminated successfully.")
                        
                except Exception as e:
                    messagebox.showerror("Error", f"Failed to terminate process:\n{str(e)}")
        else:
            messagebox.showerror("Error", "Process not found in monitoring data.")
    
    def view_alert_logs(self):
        """Display alert logs in a new window"""
        log_window = tk.Toplevel(self.root)
        log_window.title("Alert Logs")
        log_window.geometry("800x600")
        log_window.configure(bg='#1e1e1e')
        
        # Title
        title_frame = tk.Frame(log_window, bg='#2d2d2d')
        title_frame.pack(fill=tk.X)
        
        tk.Label(title_frame, 
                text="📋 Alert History", 
                font=('Arial', 14, 'bold'),
                bg='#2d2d2d',
                fg='#00ff00',
                pady=10).pack()
        
        # Statistics
        stats = self.alert_logger.get_statistics()
        stats_frame = tk.Frame(log_window, bg='#2d2d2d')
        stats_frame.pack(fill=tk.X, padx=10, pady=5)
        
        stats_text = f"Total Alerts: {stats['total']} | "
        stats_text += f"Critical: {stats['critical']} | "
        stats_text += f"High: {stats['high']} | "
        stats_text += f"Medium: {stats['medium']} | "
        stats_text += f"Avg Risk: {stats['avg_risk']}%"
        
        tk.Label(stats_frame,
                text=stats_text,
                bg='#2d2d2d',
                fg='#FFC107',
                font=('Arial', 10)).pack()
        
        # Log display
        log_text = scrolledtext.ScrolledText(log_window,
                                            bg='#1a1a1a',
                                            fg='#ffffff',
                                            font=('Consolas', 9))
        log_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Load and display recent alerts
        recent_alerts = self.alert_logger.get_recent_alerts(50)
        
        if not recent_alerts:
            log_text.insert(tk.END, "No alerts logged yet.\n")
        else:
            for alert in reversed(recent_alerts):  # Show newest first
                log_text.insert(tk.END, f"[Alert #{alert['id']}] {alert['timestamp']}\n")
                log_text.insert(tk.END, f"  Process: {alert['process_name']} (PID: {alert['pid']})\n")
                log_text.insert(tk.END, f"  Risk: {alert['risk_score']}%\n")
                log_text.insert(tk.END, f"  Reason: {alert['reason']}\n")
                log_text.insert(tk.END, f"  {'-'*60}\n\n")
        
        log_text.config(state=tk.DISABLED)
        
        # Export button
        button_frame = tk.Frame(log_window, bg='#1e1e1e')
        button_frame.pack(fill=tk.X, padx=10, pady=5)
        
        tk.Button(button_frame,
                 text="💾 Export to JSON",
                 command=lambda: self.export_and_notify(log_window),
                 bg='#4CAF50',
                 fg='white',
                 font=('Arial', 10, 'bold'),
                 padx=20,
                 pady=5).pack(side=tk.LEFT, padx=5)
        
        tk.Button(button_frame,
                 text="📄 Open Log File",
                 command=self.open_log_file,
                 bg='#2196F3',
                 fg='white',
                 font=('Arial', 10, 'bold'),
                 padx=20,
                 pady=5).pack(side=tk.LEFT, padx=5)
    
    def export_and_notify(self, window):
        """Export alerts and show notification"""
        if self.alert_logger.export_alerts_json():
            messagebox.showinfo("Success", "Alerts exported to alerts_export.json", parent=window)
        else:
            messagebox.showerror("Error", "Failed to export alerts", parent=window)
    
    def open_log_file(self):
        """Open the alert log file in default text editor"""
        try:
            import os
            import subprocess
            log_path = os.path.abspath('../data/alerts.log')
            
            if os.name == 'nt':  # Windows
                os.startfile(log_path)
            elif os.name == 'posix':  # Unix-like
                subprocess.run(['xdg-open', log_path])
        except Exception as e:
            messagebox.showerror("Error", f"Could not open log file:\n{str(e)}")
    
    def generate_incident_report(self):
        """Generate HTML incident report"""
        try:
            # Import report generator
            import sys
            sys.path.append(os.path.dirname(__file__))
            from report_generator import ReportGenerator
            
            generator = ReportGenerator()
            if generator.generate_html_report():
                report_path = os.path.abspath('../data/incident_report.html')
                
                # Show success dialog
                result = messagebox.askyesno(
                    "Report Generated",
                    f"Incident report generated successfully!\n\nOpen report now?",
                    icon='info'
                )
                
                if result:
                    # Open in browser
                    import webbrowser
                    webbrowser.open('file://' + report_path)
            else:
                messagebox.showerror("Error", "Failed to generate incident report.")
                
        except Exception as e:
            messagebox.showerror("Error", f"Report generation failed:\n{str(e)}")
    
    def update_statistics(self):
        """Update statistics display"""
        total = len(self.processes)
        critical = sum(1 for p in self.processes.values() if p.get('risk_score', 0) >= 70)
        high = sum(1 for p in self.processes.values() if 50 <= p.get('risk_score', 0) < 70)
        medium = sum(1 for p in self.processes.values() if 30 <= p.get('risk_score', 0) < 50)
        low = sum(1 for p in self.processes.values() if 10 <= p.get('risk_score', 0) < 30)
        tainted = sum(1 for p in self.processes.values() if p.get('is_tainted', False))
        
        stats_text = f"Total Processes: {total}\n"
        stats_text += f"🔴 Critical Risk: {critical}\n"
        stats_text += f"🟣 Tainted (BFS): {tainted}\n"
        stats_text += f"🟠 High Risk: {high}\n"
        stats_text += f"🟡 Medium Risk: {medium}\n"
        stats_text += f"🟢 Low Risk: {low}\n"
        stats_text += f"✓ Safe: {total - critical - high - medium - low}"
        
        self.stats_label.config(text=stats_text)
    
    def on_tree_select(self, event):
        """Handle tree item selection"""
        selected = self.process_tree.selection()
        if not selected:
            return
        
        item = selected[0]
        values = self.process_tree.item(item, 'values')
        if not values:
            return
        
        pid = int(values[0])
        if pid in self.processes:
            proc = self.processes[pid]
            # [FIXED] Define risk before using it
            risk = proc.get('risk_score', 0)
            status, _ = self.get_risk_category(risk, proc.get('is_tainted', False))
            
            details = f"{'='*60}\n"
            details += f"PROCESS DETAILS\n"
            details += f"{'='*60}\n\n"
            details += f"Name: {proc.get('name', 'N/A')}\n"
            details += f"PID: {proc.get('pid', 'N/A')}\n"
            details += f"Parent PID: {proc.get('parent_pid', 'N/A')}\n"
            details += f"Full Path: {proc.get('path', 'N/A')}\n\n"
            details += f"{'='*60}\n"
            details += f"RISK ASSESSMENT\n"
            details += f"{'='*60}\n\n"
            details += f"Risk Score: {risk}%\n"
            details += f"Status: {status}\n"
            details += f"Is Tainted: {'Yes (BFS Propagation)' if proc.get('is_tainted', False) else 'No'}\n"
            if proc.get('is_tainted', False):
                 details += f"Taint Source PID: {proc.get('taint_source', 'Unknown')}\n"
            details += f"Signed: {'Yes' if proc.get('is_signed', False) else 'No'}\n"
            details += f"Child Count: {proc.get('child_count', 0)}\n"
            
            if proc.get('flagged', False):
                details += f"\n{'='*60}\n"
                details += f"THREAT DETAILS\n"
                details += f"{'='*60}\n\n"
                details += f"{proc.get('flag_reason', 'N/A')}\n"
                details += f"\nRECOMMENDED ACTION:\n"
                if risk >= 70:
                    details += "⚠️ CRITICAL - Investigate immediately\n"
                    details += "Consider terminating this process\n"
                elif risk >= 50:
                    details += "⚠️ HIGH - Monitor closely\n"
                    details += "Review process behavior\n"
                else:
                    details += "ℹ️ MEDIUM - Continue monitoring\n"
            
            self.details_text.delete(1.0, tk.END)
            self.details_text.insert(tk.END, details)
    
    def update_loop(self):
        """Background thread to update GUI"""
        while self.monitoring:
            if self.load_data():
                self.root.after(0, self.update_ui)
            time.sleep(2)
    
    def update_ui(self):
        """Update all UI components"""
        # Only update tree/stats if we actually have data (processes dict not empty)
        if self.processes:
            self.update_process_tree()
            self.update_alerts()
            self.update_statistics()
    
    def on_closing(self):
        """Handle window close"""
        self.monitoring = False
        self.root.destroy()

def main():
    root = tk.Tk()
    app = EDR_GUI(root)
    root.protocol("WM_DELETE_WINDOW", app.on_closing)
    root.mainloop()

if __name__ == "__main__":
    # Create data directory if it doesn't exist
    os.makedirs('../data', exist_ok=True)
    main()