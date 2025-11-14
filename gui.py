#!/usr/bin/env python3
"""
Network Scanner GUI Application
Modern GUI interface for the network scanner
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import json
import csv
from datetime import datetime
from scanner import NetworkScanner


class NetworkScannerGUI:
    """Main GUI application for network scanner"""

    def __init__(self, root):
        self.root = root
        self.root.title("Network Scanner - Python Nmap Alternative")
        self.root.geometry("1000x700")
        self.root.minsize(900, 600)

        # Scanner instance
        self.scanner = NetworkScanner(timeout=1.0, max_workers=100)
        self.scan_thread = None
        self.is_scanning = False

        # Configure styles
        self.setup_styles()

        # Create UI components
        self.create_widgets()

        # Protocol for closing window
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)

    def setup_styles(self):
        """Configure ttk styles for better appearance"""
        style = ttk.Style()
        style.theme_use('clam')

        # Configure colors
        bg_color = '#2b2b2b'
        fg_color = '#ffffff'
        accent_color = '#0d7377'
        button_color = '#14a085'

        # Configure frame styles
        style.configure('Main.TFrame', background=bg_color)
        style.configure('Control.TFrame', background='#353535', relief='raised')

        # Configure label styles
        style.configure('Title.TLabel', background=bg_color, foreground=fg_color,
                       font=('Arial', 14, 'bold'))
        style.configure('Normal.TLabel', background='#353535', foreground=fg_color,
                       font=('Arial', 10))

        # Configure button styles
        style.configure('Action.TButton', font=('Arial', 10, 'bold'),
                       background=button_color, foreground=fg_color)
        style.map('Action.TButton',
                 background=[('active', accent_color)])

        # Configure entry styles
        style.configure('Normal.TEntry', fieldbackground='#404040',
                       foreground=fg_color, borderwidth=2)

        # Configure combobox
        style.configure('Normal.TCombobox', fieldbackground='#404040',
                       foreground=fg_color, arrowcolor=fg_color)

    def create_widgets(self):
        """Create all GUI widgets"""
        # Main container
        main_frame = ttk.Frame(self.root, style='Main.TFrame', padding=10)
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Top control panel
        self.create_control_panel(main_frame)

        # Progress section
        self.create_progress_section(main_frame)

        # Results section
        self.create_results_section(main_frame)

        # Status bar
        self.create_status_bar(main_frame)

    def create_control_panel(self, parent):
        """Create the control panel with input fields"""
        control_frame = ttk.Frame(parent, style='Control.TFrame', padding=15)
        control_frame.pack(fill=tk.X, pady=(0, 10))

        # Target input
        ttk.Label(control_frame, text="Target:", style='Normal.TLabel').grid(
            row=0, column=0, sticky=tk.W, pady=5)
        self.target_entry = ttk.Entry(control_frame, width=40, style='Normal.TEntry')
        self.target_entry.grid(row=0, column=1, sticky=tk.EW, padx=5, pady=5)
        self.target_entry.insert(0, "192.168.1.0/24")
        ttk.Label(control_frame, text="(IP, CIDR, or hostname)",
                 style='Normal.TLabel', font=('Arial', 8)).grid(
            row=0, column=2, sticky=tk.W, padx=5)

        # Port range input
        ttk.Label(control_frame, text="Ports:", style='Normal.TLabel').grid(
            row=1, column=0, sticky=tk.W, pady=5)
        self.ports_entry = ttk.Entry(control_frame, width=40, style='Normal.TEntry')
        self.ports_entry.grid(row=1, column=1, sticky=tk.EW, padx=5, pady=5)
        self.ports_entry.insert(0, "1-1000")
        ttk.Label(control_frame, text="(e.g., 80,443 or 1-1000 or leave empty for common)",
                 style='Normal.TLabel', font=('Arial', 8)).grid(
            row=1, column=2, sticky=tk.W, padx=5)

        # Scan type selection
        ttk.Label(control_frame, text="Scan Type:", style='Normal.TLabel').grid(
            row=2, column=0, sticky=tk.W, pady=5)
        self.scan_type_var = tk.StringVar(value="TCP")
        scan_type_frame = ttk.Frame(control_frame, style='Control.TFrame')
        scan_type_frame.grid(row=2, column=1, sticky=tk.W, padx=5, pady=5)

        ttk.Radiobutton(scan_type_frame, text="TCP Connect", variable=self.scan_type_var,
                       value="TCP").pack(side=tk.LEFT, padx=5)
        ttk.Radiobutton(scan_type_frame, text="UDP", variable=self.scan_type_var,
                       value="UDP").pack(side=tk.LEFT, padx=5)

        # Host discovery option
        self.host_discovery_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(control_frame, text="Perform host discovery first",
                       variable=self.host_discovery_var).grid(
            row=3, column=1, sticky=tk.W, padx=5, pady=5)

        # Thread count
        ttk.Label(control_frame, text="Threads:", style='Normal.TLabel').grid(
            row=4, column=0, sticky=tk.W, pady=5)
        self.threads_var = tk.IntVar(value=100)
        threads_spinbox = ttk.Spinbox(control_frame, from_=1, to=500,
                                      textvariable=self.threads_var, width=10)
        threads_spinbox.grid(row=4, column=1, sticky=tk.W, padx=5, pady=5)

        # Buttons
        button_frame = ttk.Frame(control_frame, style='Control.TFrame')
        button_frame.grid(row=5, column=0, columnspan=3, pady=10)

        self.scan_button = ttk.Button(button_frame, text="Start Scan",
                                      command=self.start_scan,
                                      style='Action.TButton', width=15)
        self.scan_button.pack(side=tk.LEFT, padx=5)

        self.stop_button = ttk.Button(button_frame, text="Stop Scan",
                                     command=self.stop_scan,
                                     style='Action.TButton', width=15,
                                     state=tk.DISABLED)
        self.stop_button.pack(side=tk.LEFT, padx=5)

        self.export_button = ttk.Button(button_frame, text="Export Results",
                                       command=self.export_results,
                                       style='Action.TButton', width=15)
        self.export_button.pack(side=tk.LEFT, padx=5)

        self.clear_button = ttk.Button(button_frame, text="Clear Results",
                                      command=self.clear_results,
                                      style='Action.TButton', width=15)
        self.clear_button.pack(side=tk.LEFT, padx=5)

        # Make column 1 expandable
        control_frame.columnconfigure(1, weight=1)

    def create_progress_section(self, parent):
        """Create progress bar and status label"""
        progress_frame = ttk.Frame(parent, style='Main.TFrame')
        progress_frame.pack(fill=tk.X, pady=(0, 10))

        self.progress_label = ttk.Label(progress_frame, text="Ready to scan",
                                       style='Normal.TLabel')
        self.progress_label.pack(fill=tk.X, pady=2)

        self.progress_bar = ttk.Progressbar(progress_frame, mode='determinate',
                                           length=300)
        self.progress_bar.pack(fill=tk.X, pady=2)

    def create_results_section(self, parent):
        """Create results display with treeview"""
        results_frame = ttk.Frame(parent, style='Main.TFrame')
        results_frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(results_frame, text="Scan Results:", style='Title.TLabel').pack(
            anchor=tk.W, pady=(0, 5))

        # Create treeview with scrollbars
        tree_frame = ttk.Frame(results_frame)
        tree_frame.pack(fill=tk.BOTH, expand=True)

        # Scrollbars
        vsb = ttk.Scrollbar(tree_frame, orient="vertical")
        hsb = ttk.Scrollbar(tree_frame, orient="horizontal")

        # Treeview
        self.results_tree = ttk.Treeview(tree_frame,
                                        columns=('Host', 'Port', 'Protocol',
                                                'State', 'Service', 'Banner'),
                                        show='headings',
                                        yscrollcommand=vsb.set,
                                        xscrollcommand=hsb.set)

        vsb.config(command=self.results_tree.yview)
        hsb.config(command=self.results_tree.xview)

        # Configure columns
        self.results_tree.heading('Host', text='Host')
        self.results_tree.heading('Port', text='Port')
        self.results_tree.heading('Protocol', text='Protocol')
        self.results_tree.heading('State', text='State')
        self.results_tree.heading('Service', text='Service')
        self.results_tree.heading('Banner', text='Banner')

        self.results_tree.column('Host', width=150)
        self.results_tree.column('Port', width=80)
        self.results_tree.column('Protocol', width=80)
        self.results_tree.column('State', width=100)
        self.results_tree.column('Service', width=120)
        self.results_tree.column('Banner', width=300)

        # Grid layout
        self.results_tree.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')

        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)

        # Configure tags for colors
        self.results_tree.tag_configure('open', background='#1a472a')
        self.results_tree.tag_configure('filtered', background='#4a4a1a')
        self.results_tree.tag_configure('closed', background='#3a3a3a')

    def create_status_bar(self, parent):
        """Create status bar at bottom"""
        status_frame = ttk.Frame(parent, style='Control.TFrame', padding=5)
        status_frame.pack(fill=tk.X, side=tk.BOTTOM, pady=(10, 0))

        self.status_label = ttk.Label(status_frame, text="Ready",
                                     style='Normal.TLabel')
        self.status_label.pack(side=tk.LEFT)

        self.stats_label = ttk.Label(status_frame, text="",
                                    style='Normal.TLabel')
        self.stats_label.pack(side=tk.RIGHT)

    def update_progress(self, current, total, message):
        """Update progress bar and label"""
        if total > 0:
            percentage = (current / total) * 100
            self.progress_bar['value'] = percentage
        self.progress_label.config(text=f"{message} ({current}/{total})")
        self.root.update_idletasks()

    def start_scan(self):
        """Start the network scan in a separate thread"""
        if self.is_scanning:
            messagebox.showwarning("Scan in Progress",
                                 "A scan is already running. Please wait or stop it first.")
            return

        # Validate inputs
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showerror("Error", "Please enter a target")
            return

        # Update UI state
        self.is_scanning = True
        self.scan_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        self.clear_results()
        self.status_label.config(text="Scanning...")

        # Update scanner settings
        self.scanner.max_workers = self.threads_var.get()

        # Start scan in separate thread
        self.scan_thread = threading.Thread(target=self.run_scan, daemon=True)
        self.scan_thread.start()

    def run_scan(self):
        """Run the actual scan (called in separate thread)"""
        try:
            target = self.target_entry.get().strip()
            ports = self.ports_entry.get().strip()
            scan_type = self.scan_type_var.get()
            host_discovery = self.host_discovery_var.get()

            # Perform scan
            results = self.scanner.full_scan(
                target=target,
                port_spec=ports,
                scan_type=scan_type,
                host_discovery=host_discovery,
                progress_callback=self.update_progress
            )

            # Update UI with results
            self.root.after(0, self.display_results, results)

        except Exception as e:
            self.root.after(0, messagebox.showerror, "Scan Error", str(e))
        finally:
            self.root.after(0, self.scan_complete)

    def display_results(self, results):
        """Display scan results in the treeview"""
        # Clear existing results
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)

        # Add new results
        for result in results['results']:
            tag = 'open' if result['state'] == 'open' else 'filtered'
            self.results_tree.insert('', tk.END,
                                    values=(result['host'],
                                           result['port'],
                                           result['protocol'],
                                           result['state'],
                                           result['service'],
                                           result['banner']),
                                    tags=(tag,))

        # Update statistics
        stats = (f"Hosts: {results['total_hosts']} | "
                f"Open Ports: {results['open_ports']} | "
                f"Duration: {results['duration']:.2f}s")
        self.stats_label.config(text=stats)

        # Update status
        if self.scanner.stop_scan:
            self.status_label.config(text="Scan stopped by user")
        else:
            self.status_label.config(text="Scan complete")

        # Store results for export
        self.last_results = results

    def scan_complete(self):
        """Called when scan is complete"""
        self.is_scanning = False
        self.scan_button.config(state=tk.NORMAL)
        self.stop_button.config(state=tk.DISABLED)
        self.progress_bar['value'] = 0
        self.progress_label.config(text="Ready to scan")

    def stop_scan(self):
        """Stop the current scan"""
        if self.is_scanning:
            self.scanner.stop()
            self.status_label.config(text="Stopping scan...")
            self.stop_button.config(state=tk.DISABLED)

    def clear_results(self):
        """Clear all results from the treeview"""
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)
        self.stats_label.config(text="")
        self.last_results = None

    def export_results(self):
        """Export scan results to file"""
        if not hasattr(self, 'last_results') or not self.last_results:
            messagebox.showwarning("No Results", "No scan results to export")
            return

        # Ask for file type
        file_type = messagebox.askquestion("Export Format",
                                          "Export as JSON? (No = CSV)")

        if file_type == 'yes':
            self.export_json()
        else:
            self.export_csv()

    def export_json(self):
        """Export results to JSON file"""
        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            initialfile=f"scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )

        if filename:
            try:
                export_data = {
                    'scan_info': {
                        'start_time': self.last_results['start_time'].isoformat(),
                        'end_time': self.last_results['end_time'].isoformat(),
                        'duration': self.last_results['duration'],
                        'total_hosts': self.last_results['total_hosts'],
                        'open_ports': self.last_results['open_ports']
                    },
                    'alive_hosts': self.last_results['alive_hosts'],
                    'results': self.last_results['results']
                }

                with open(filename, 'w') as f:
                    json.dump(export_data, f, indent=2)

                messagebox.showinfo("Success", f"Results exported to {filename}")
            except Exception as e:
                messagebox.showerror("Export Error", str(e))

    def export_csv(self):
        """Export results to CSV file"""
        filename = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            initialfile=f"scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        )

        if filename:
            try:
                with open(filename, 'w', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(['Host', 'Port', 'Protocol', 'State',
                                   'Service', 'Banner'])

                    for result in self.last_results['results']:
                        writer.writerow([
                            result['host'],
                            result['port'],
                            result['protocol'],
                            result['state'],
                            result['service'],
                            result['banner']
                        ])

                messagebox.showinfo("Success", f"Results exported to {filename}")
            except Exception as e:
                messagebox.showerror("Export Error", str(e))

    def on_closing(self):
        """Handle window closing"""
        if self.is_scanning:
            if messagebox.askokcancel("Quit",
                                     "A scan is in progress. Do you want to quit?"):
                self.scanner.stop()
                self.root.destroy()
        else:
            self.root.destroy()


def main():
    """Main entry point"""
    root = tk.Tk()
    app = NetworkScannerGUI(root)
    root.mainloop()


if __name__ == '__main__':
    main()
