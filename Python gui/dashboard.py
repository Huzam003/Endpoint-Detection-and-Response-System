import tkinter as tk
from tkinter import ttk, messagebox
import json
import os
import time

class DebugDashboard:
    def __init__(self, root):
        self.root = root
        self.root.title("EDR Debug Dashboard (Fail-Safe)")
        self.root.geometry("1000x600")
        
        # Header
        tk.Label(root, text="Debug View - All Processes", font=("Arial", 14, "bold")).pack(pady=10)
        
        # Status Label
        self.status_label = tk.Label(root, text="Waiting...", fg="blue")
        self.status_label.pack()
        
        # Path Label
        self.path_label = tk.Label(root, text="Path: Finding...", font=("Consolas", 8))
        self.path_label.pack()
        
        # Treeview
        columns = ('pid', 'name', 'risk', 'tainted', 'path')
        self.tree = ttk.Treeview(root, columns=columns, show='headings')
        
        self.tree.heading('pid', text='PID')
        self.tree.heading('name', text='Process Name')
        self.tree.heading('risk', text='Risk Score')
        self.tree.heading('tainted', text='Is Tainted?')
        self.tree.heading('path', text='Path')
        
        self.tree.column('pid', width=60)
        self.tree.column('name', width=150)
        self.tree.column('risk', width=60)
        self.tree.column('tainted', width=80)
        self.tree.column('path', width=400)
        
        self.tree.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Refresh Button
        tk.Button(root, text="Force Refresh Data", command=self.load_data, bg="green", fg="white").pack(pady=5)
        
        # Auto-load
        self.load_data()
        
    def load_data(self):
        try:
            # 1. Resolve Path
            current_dir = os.path.dirname(os.path.abspath(__file__))
            project_root = os.path.dirname(current_dir)
            data_file = os.path.join(project_root, 'data', 'processes.json')
            
            self.path_label.config(text=f"Reading: {data_file}")
            
            if not os.path.exists(data_file):
                self.status_label.config(text="FILE NOT FOUND", fg="red")
                return
            
            # 2. Read JSON
            with open(data_file, 'r', encoding='utf-8', errors='ignore') as f:
                data = json.load(f)
                
            processes = data.get('processes', [])
            
            # 3. Update UI
            self.tree.delete(*self.tree.get_children()) # Clear old
            
            count = 0
            for proc in processes:
                # NO FILTERING - SHOW EVERYTHING
                self.tree.insert('', 'end', values=(
                    proc.get('pid', 0),
                    proc.get('name', '?'),
                    proc.get('risk_score', 0),
                    proc.get('is_tainted', False),
                    proc.get('path', '')
                ))
                count += 1
                
            self.status_label.config(text=f"Successfully loaded {count} processes", fg="green")
            
        except Exception as e:
            self.status_label.config(text=f"ERROR: {str(e)}", fg="red")
            messagebox.showerror("Error", str(e))

if __name__ == "__main__":
    root = tk.Tk()
    app = DebugDashboard(root)
    root.mainloop()
