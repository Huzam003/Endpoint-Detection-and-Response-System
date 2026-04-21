import customtkinter as ctk
import tkinter as tk
from tkinter import ttk, messagebox
import json
import os
import threading
import time
from datetime import datetime
import sys
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import matplotlib
matplotlib.use("TkAgg")

# Set theme
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

# Import AlertLogger (legacy compatibility)
sys.path.append(os.path.dirname(__file__))
try:
    from alert_logger import AlertLogger
except ImportError:
    class AlertLogger:
        def __init__(self, *args, **kwargs): pass
        def log_alert(self, proc): return {}
        def get_recent_alerts(self, count=10): return []
        def get_alert_count(self): return 0
        def get_statistics(self): return {'total': 0, 'critical': 0, 'high': 0, 'medium': 0, 'avg_risk': 0}

class ModernEDRApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        # Window setup
        self.title("🛡️ EDR System - Advanced Threat Protection")
        self.geometry("1400x900")
        
        # Grid layout (1x2)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Data
        self.processes = {}
        self.alert_logger = AlertLogger()
        self.logged_pids = set() # Track already alerted PIDs
        self.monitoring = True
        
        # Create UI
        self.create_sidebar()
        self.create_main_view()
        
        # Start Threads
        self.monitor_thread = threading.Thread(target=self.data_update_loop, daemon=True)
        self.monitor_thread.start()
        self.update_status_pulse()

    def create_sidebar(self):
        self.sidebar_frame = ctk.CTkFrame(self, width=200, corner_radius=0)
        self.sidebar_frame.grid(row=0, column=0, sticky="nsew")
        self.sidebar_frame.grid_rowconfigure(4, weight=1)

        # Title
        self.logo_label = ctk.CTkLabel(self.sidebar_frame, text="🛡️ EDR Core", font=ctk.CTkFont(size=20, weight="bold"))
        self.logo_label.grid(row=0, column=0, padx=20, pady=(20, 10))

        # Navigation Buttons
        self.btn_dashboard = ctk.CTkButton(self.sidebar_frame, text="Dashboard", command=self.show_dashboard)
        self.btn_dashboard.grid(row=1, column=0, padx=20, pady=10)
        
        self.btn_monitor = ctk.CTkButton(self.sidebar_frame, text="Process Monitor", command=self.show_monitor)
        self.btn_monitor.grid(row=2, column=0, padx=20, pady=10)
        
        self.btn_alerts = ctk.CTkButton(self.sidebar_frame, text="Threat Alerts", command=self.show_alerts)
        self.btn_alerts.grid(row=3, column=0, padx=20, pady=10)
        
        self.btn_report = ctk.CTkButton(self.sidebar_frame, text="📄 Generate Report", command=self.generate_report, fg_color="green", hover_color="darkgreen")
        self.btn_report.grid(row=4, column=0, padx=20, pady=10, sticky="s")
        
        # Status
        self.status_label = ctk.CTkLabel(self.sidebar_frame, text="System: Active", text_color="green")
        self.status_label.grid(row=5, column=0, padx=20, pady=(20, 5))
        
        self.lbl_health = ctk.CTkLabel(self.sidebar_frame, text="Health: 100%", font=ctk.CTkFont(size=15, weight="bold"), text_color="green")
        self.lbl_health.grid(row=6, column=0, padx=20, pady=(0, 20))

    def create_main_view(self):
        # Create frames for different views
        self.dashboard_frame = DashboardFrame(self)
        self.monitor_frame = MonitorFrame(self)
        self.alerts_frame = AlertsFrame(self)
        
        # Show default
        self.show_dashboard()

    def show_dashboard(self):
        self.hide_all_frames()
        self.dashboard_frame.grid(row=0, column=1, sticky="nsew", padx=20, pady=20)

    def show_monitor(self):
        self.hide_all_frames()
        self.monitor_frame.grid(row=0, column=1, sticky="nsew", padx=20, pady=20)

    def show_alerts(self):
        self.hide_all_frames()
        self.alerts_frame.grid(row=0, column=1, sticky="nsew", padx=20, pady=20)
        self.alerts_frame.refresh_logs() # Auto refresh when opened

    def hide_all_frames(self):
        self.dashboard_frame.grid_forget()
        self.monitor_frame.grid_forget()
        self.alerts_frame.grid_forget()
        
    def generate_report(self):
        try:
            from report_generator import ReportGenerator
            gen = ReportGenerator()
            if gen.generate_html_report():
                if messagebox.askyesno("Report Ready", "Incident report generated successfully.\nOpen it now?"):
                    import webbrowser
                    webbrowser.open(f'file://{gen.output_path}')
            else:
                messagebox.showerror("Error", "Failed to generate report.")
        except Exception as e:
            messagebox.showerror("Error", f"Report generation failed: {e}")

    def data_update_loop(self):
        """Background thread to read JSON and update UI"""
        while self.monitoring:
            if self.load_data():
                # Schedule UI update on main thread
                self.after(0, self.update_current_view)
            time.sleep(2)

    def load_data(self):
        try:
            current_dir = os.path.dirname(os.path.abspath(__file__))
            project_root = os.path.dirname(current_dir)
            data_file = os.path.join(project_root, 'data', 'processes.json')
            
            if not os.path.exists(data_file):
                return False
                
            with open(data_file, 'r', encoding='utf-8', errors='ignore') as f:
                data = json.load(f)
                self.processes = {p['pid']: p for p in data.get('processes', [])}
                return True
        except Exception as e:
            print(f"Data load error: {e}")
            return False

    def update_current_view(self):
        # 1. Update Alert Logger with new threats from the backend
        for pid, proc in self.processes.items():
            if proc.get('flagged', False) and pid not in self.logged_pids:
                self.alert_logger.log_alert(proc)
                self.logged_pids.add(pid)

        # 2. Pass data to active frames
        if self.dashboard_frame.winfo_viewable():
            self.dashboard_frame.update_stats(self.processes)
        if self.monitor_frame.winfo_viewable():
            self.monitor_frame.update_data(self.processes)
        if self.alerts_frame.winfo_viewable():
            self.alerts_frame.refresh_logs()
            
        # 3. Global Health Polish
        if self.processes:
            max_risk = max([p.get('risk_score', 0) for p in self.processes.values()] + [0])
            health = 100 - max_risk
            color = "green"
            if health < 30: color = "#F44336" # Red
            elif health < 70: color = "#FF9800" # Orange
            elif health < 90: color = "#FFC107" # Yellow
            self.lbl_health.configure(text=f"Health: {health}%", text_color=color)

    def update_status_pulse(self):
        """Simple animation to show the UI is alive and polling"""
        try:
            current_text = self.status_label.cget("text")
            if "Active..." in current_text:
                self.status_label.configure(text="System: Active")
            else:
                self.status_label.configure(text=current_text + ".")
            self.after(1000, self.update_status_pulse)
        except:
            pass

    def on_closing(self):
        self.monitoring = False
        self.destroy()

# =============================================================================
# DASHBOARD VIEW
# =============================================================================
class DashboardFrame(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, **kwargs)
        
        self.grid_columnconfigure((0, 1, 2, 3), weight=1)
        self.grid_rowconfigure(1, weight=1) # Main content area
        
        # Header
        self.header = ctk.CTkLabel(self, text="Security Overview", font=ctk.CTkFont(size=24, weight="bold"))
        self.header.grid(row=0, column=0, columnspan=4, padx=20, pady=20, sticky="w")
        
        # Stats Cards
        self.card_total = self.create_stat_card(0, "Total Processes", "0", "gray")
        self.card_high = self.create_stat_card(1, "High Risk", "0", "orange")
        self.card_crit = self.create_stat_card(2, "Critical", "0", "red")
        self.card_taint = self.create_stat_card(3, "Tainted", "0", "purple")
        
        # Main Visual Area - Matplotlib Graph
        self.viz_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.viz_frame.grid(row=2, column=0, columnspan=4, sticky="nsew", padx=20, pady=20)
        
        # Setup Figure
        self.fig = plt.Figure(figsize=(6, 4), dpi=100, facecolor="#2b2b2b")
        self.ax = self.fig.add_subplot(111)
        self.ax.set_facecolor("#2b2b2b")
        
        # Initial Plot
        self.chart = FigureCanvasTkAgg(self.fig, self.viz_frame)
        self.chart.get_tk_widget().pack(fill="both", expand=True)

    def create_stat_card(self, col, title, value, color):
        card = ctk.CTkFrame(self)
        card.grid(row=1, column=col, sticky="nsew", padx=10, pady=10)
        
        lbl_title = ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=14))
        lbl_title.pack(pady=(15, 5))
        
        lbl_val = ctk.CTkLabel(card, text=value, font=ctk.CTkFont(size=32, weight="bold"), text_color=color)
        lbl_val.pack(pady=(0, 15))
        return lbl_val

    def update_stats(self, processes):
        # Calc Stats
        total = len(processes)
        safe = sum(1 for p in processes.values() if p.get('risk_score', 0) < 10)
        low = sum(1 for p in processes.values() if 10 <= p.get('risk_score', 0) < 30)
        medium = sum(1 for p in processes.values() if 30 <= p.get('risk_score', 0) < 50)
        high = sum(1 for p in processes.values() if 50 <= p.get('risk_score', 0) < 70)
        crit = sum(1 for p in processes.values() if p.get('risk_score', 0) >= 70)
        
        tainted = sum(1 for p in processes.values() if p.get('is_tainted', False))
        
        # Update Cards
        self.card_total.configure(text=str(total))
        self.card_high.configure(text=str(high))
        
        if crit > 0:
            self.card_crit.configure(text=str(crit), text_color="#ff4444") # Bright red if active
        else:
            self.card_crit.configure(text="0", text_color="gray")
            
        self.card_taint.configure(text=str(tainted))
        
        # Update Graph
        self.ax.clear()
        categories = ['Safe', 'Low', 'Medium', 'High', 'Critical']
        counts = [safe, low, medium, high, crit]
        colors = ['#4CAF50', '#8BC34A', '#FFC107', '#FF9800', '#F44336']
        
        bars = self.ax.bar(categories, counts, color=colors)
        
        # Styling
        self.ax.set_title(f"Risk Distribution (Active: {total})", color='white', pad=20)
        self.ax.tick_params(axis='x', colors='white')
        self.ax.tick_params(axis='y', colors='white')
        self.ax.spines['bottom'].set_color('white')
        self.ax.spines['top'].set_color('#2b2b2b') 
        self.ax.spines['right'].set_color('#2b2b2b')
        self.ax.spines['left'].set_color('white')
        
        # Value labels
        for bar in bars:
            height = bar.get_height()
            if height > 0:
                self.ax.text(bar.get_x() + bar.get_width()/2., height,
                        '%d' % int(height),
                        ha='center', va='bottom', color='white')
        
        self.chart.draw()


# =============================================================================
# MONITOR VIEW
# =============================================================================
class MonitorFrame(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, **kwargs)
        
        # Split layout: List (2) | Details (1)
        self.grid_columnconfigure(0, weight=2)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)
        
        # --- LEFT SIDE: LIST ---
        
        # Header & Controls
        ctrl_frame = ctk.CTkFrame(self, fg_color="transparent")
        ctrl_frame.grid(row=0, column=0, sticky="ew", padx=20, pady=10)
        
        ctk.CTkLabel(ctrl_frame, text="Live Process Monitor", font=ctk.CTkFont(size=20, weight="bold")).pack(side="left")
        
        self.search_var = tk.StringVar()
        self.search_entry = ctk.CTkEntry(ctrl_frame, placeholder_text="Search Process...", width=150, textvariable=self.search_var)
        self.search_entry.pack(side="right", padx=10)
        
        self.show_safe = ctk.CTkSwitch(ctrl_frame, text="Safe", command=self.refresh_tree)
        self.show_safe.select()
        self.show_safe.pack(side="right", padx=10)
        
        # Treeview
        self.tree_frame = ctk.CTkFrame(self)
        self.tree_frame.grid(row=1, column=0, sticky="nsew", padx=20, pady=10)
        
        # Style
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", 
                        background="#2b2b2b", 
                        foreground="white", 
                        fieldbackground="#2b2b2b", 
                        rowheight=25)
        style.map("Treeview", background=[("selected", "#1f538d")])
        style.configure("Treeview.Heading", background="#333333", foreground="white", relief="flat")
        
        columns = ('PID', 'Name', 'Risk', 'Status')
        self.tree = ttk.Treeview(self.tree_frame, columns=columns, show='headings')
        
        self.tree.heading('PID', text='PID')
        self.tree.column('PID', width=60)
        self.tree.heading('Name', text='Name')
        self.tree.column('Name', width=120)
        self.tree.heading('Risk', text='Risk')
        self.tree.column('Risk', width=60)
        self.tree.heading('Status', text='Status')
        self.tree.column('Status', width=80)
        
        scrollbar = ctk.CTkScrollbar(self.tree_frame, command=self.tree.yview)
        scrollbar.pack(side="right", fill="y")
        self.tree.config(yscrollcommand=scrollbar.set)
        self.tree.pack(fill="both", expand=True)
        
        self.tree.bind('<<TreeviewSelect>>', self.on_select)
        self.search_var.trace("w", lambda *args: self.refresh_tree())
        
        # --- RIGHT SIDE: DETAILS PANEL ---
        
        self.details_frame = ctk.CTkFrame(self, fg_color="#232323") # Slightly darker
        self.details_frame.grid(row=0, column=1, rowspan=2, sticky="nsew", padx=(0,20), pady=20)
        self.details_frame.grid_columnconfigure(0, weight=1)
        
        ctk.CTkLabel(self.details_frame, text="Process Details", font=ctk.CTkFont(size=18, weight="bold")).pack(pady=20)
        
        self.lbl_name = ctk.CTkLabel(self.details_frame, text="Select a process...", font=ctk.CTkFont(size=14))
        self.lbl_name.pack(pady=5)
        
        self.lbl_pid = ctk.CTkLabel(self.details_frame, text="", text_color="gray")
        self.lbl_pid.pack(pady=0)
        
        # Risk Indicator
        self.risk_indicator = ctk.CTkButton(self.details_frame, text="Risk: --%", fg_color="gray", state="disabled", width=150)
        self.risk_indicator.pack(pady=20)
        
        # Info Box
        self.info_box = ctk.CTkTextbox(self.details_frame, height=200)
        self.info_box.pack(fill="x", padx=10, pady=10)
        
        # Action Button
        self.btn_kill = ctk.CTkButton(self.details_frame, text="TERMINATE PROCESS", command=self.kill_selected, fg_color="#F44336", hover_color="#D32F2F", state="disabled")
        self.btn_kill.pack(side="bottom", pady=20, padx=20, fill="x")

        self.processes = {}
        self.selected_pid = None

    def update_data(self, new_processes):
        self.processes = new_processes
        self.refresh_tree()
        
        # Update details if selected process still exists
        if self.selected_pid and self.selected_pid in self.processes:
            self.show_details(self.selected_pid)

    def refresh_tree(self):
        # Save selection
        selected_item = self.tree.selection()
        
        # Don't delete everything if we can avoid it to keep scroll pos? 
        # For simplicity, we rebuild but try to restore selection.
        for item in self.tree.get_children():
            self.tree.delete(item)
            
        search_term = self.search_var.get().lower()
        show_safe = self.show_safe.get()
        
        processes_list = []
        for pid, proc in self.processes.items():
            name = proc.get('name', 'Unknown')
            risk = proc.get('risk_score', 0)
            is_tainted = proc.get('is_tainted', False)
            
            # Filters
            if not show_safe and risk < 30 and not is_tainted:
                continue
            if search_term and search_term not in name.lower() and str(pid) not in search_term:
                continue
                
            processes_list.append((risk, pid, proc))
            
        # Sort by Risk
        processes_list.sort(key=lambda x: x[0], reverse=True)
        
        for risk, pid, proc in processes_list:
            status = "Safe"
            if risk >= 70: status = "CRITICAL"
            elif risk >= 50: status = "High"
            elif risk >= 30: status = "Medium"
            
            if proc.get('is_tainted', False):
                status += " (Tainted)"
                
            item_id = self.tree.insert('', 'end', values=(
                pid,
                proc.get('name', ''),
                f"{risk}%",
                status
            ))
            
            # Restore selection
            if self.selected_pid == pid:
                self.tree.selection_set(item_id)

    def on_select(self, event):
        selected = self.tree.selection()
        if not selected:
            return
            
        item = selected[0]
        values = self.tree.item(item, 'values')
        if values:
            try:
                pid = int(values[0])
                self.selected_pid = pid
                self.show_details(pid)
            except (ValueError, IndexError):
                pass
        
    def show_details(self, pid):
        proc = self.processes.get(pid)
        if not proc: return
        
        name = proc.get('name', 'Unknown')
        risk = proc.get('risk_score', 0)
        
        self.lbl_name.configure(text=name)
        self.lbl_pid.configure(text=f"PID: {pid}")
        
        self.risk_indicator.configure(text=f"Risk: {risk}%")
        if risk >= 70: self.risk_indicator.configure(fg_color="#F44336")
        elif risk >= 50: self.risk_indicator.configure(fg_color="#FF9800")
        elif risk >= 30: self.risk_indicator.configure(fg_color="#FFC107")
        else: self.risk_indicator.configure(fg_color="#4CAF50")
        
        self.info_box.delete("0.0", "end")
        
        # Details text
        details = f"Path: {proc.get('path', 'N/A')}\n\n"
        details += f"Parent PID: {proc.get('parent_pid', 'N/A')}\n"
        details += f"Child Processes: {proc.get('child_count', 0)}\n"
        details += f"Digital Signature: {'✅ Verified' if proc.get('is_signed', False) else '❌ Unsigned'}\n"
        details += f"Tainted (BFS): {'☣️ YES' if proc.get('is_tainted', False) else 'No'}\n"
        
        if proc.get('is_tainted', False):
             details += f"Taint Source: PID {proc.get('taint_source', 'Unknown')}\n"
             details += f"Infection Chain: {proc.get('taint_chain', 'Unknown')}\n"
        
        # List Loaded Modules (DLLs)
        modules = proc.get('loaded_modules', [])
        if modules:
            details += f"\n📦 Loaded Modules ({len(modules)}):\n"
            # Show first 12 modules for brevity
            details += ", ".join(modules[:12])
            if len(modules) > 12:
                details += " ... (and more)"
        
        if proc.get('flagged', False):
             details += "\n⚠️ THREATS DETECTED ⚠️\n"
             details += f"Reason: {proc.get('flag_reason', 'None')}\n"
             
        self.info_box.insert("0.0", details)
        self.btn_kill.configure(state="normal")

    def kill_selected(self):
        if not self.selected_pid: return
        
        pid = self.selected_pid
        proc = self.processes.get(pid)
        name = proc.get('name', 'Unknown') if proc else 'Unknown'
        
        if messagebox.askyesno("Confirm Kill", f"Are you sure you want to terminate {name} (PID: {pid})?", icon='warning'):
            try:
                if os.name == 'nt':
                    import subprocess
                    subprocess.run(['taskkill', '/F', '/PID', str(pid)], capture_output=True)
                else:
                    os.kill(pid, 9)
                messagebox.showinfo("Success", f"Process {pid} terminated.")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to kill process: {e}")


# =============================================================================
# ALERTS VIEW
# =============================================================================
class AlertsFrame(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, **kwargs)
        
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        
        # Header
        ctk.CTkLabel(self, text="Security Alerts Log", font=ctk.CTkFont(size=20, weight="bold")).grid(row=0, column=0, padx=20, pady=20, sticky="w")
        
        # Log Text Area
        self.log_text = ctk.CTkTextbox(self, font=("Consolas", 12))
        self.log_text.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 20))
        
        # Actions
        btn_frame = ctk.CTkFrame(self, fg_color="transparent")
        btn_frame.grid(row=2, column=0, sticky="e", padx=20, pady=10)
        
        ctk.CTkButton(btn_frame, text="Refresh Logs", command=self.refresh_logs).pack(side="right", padx=5)
        ctk.CTkButton(btn_frame, text="Clear View", command=lambda: self.log_text.delete("0.0", "end"), fg_color="gray").pack(side="right", padx=5)

    def refresh_logs(self):
        self.log_text.delete("0.0", "end")
        
        # In a real scenario, this would pull from the AlertLogger
        # For now, we simulate or pull compatible data if available
        # Note: The original AlertLogger didn't expose much easily without DB, 
        # but we'll try to use the one passed from Main.
        
        logger = self.master.alert_logger
        alerts = logger.get_recent_alerts(50)
        
        if not alerts:
            self.log_text.insert("0.0", "No recent alerts found in the session logs.")
            return

        for alert in alerts:
            line = f"[{alert['timestamp']}] PID:{alert['pid']} RISK:{alert['risk_score']}% - {alert['reason']}\n"
            self.log_text.insert("end", line)


if __name__ == "__main__":
    app = ModernEDRApp()
    app.protocol("WM_DELETE_WINDOW", app.on_closing)
    app.mainloop()