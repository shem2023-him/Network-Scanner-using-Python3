import tkinter as tk
from tkinter import ttk, messagebox
import threading

class ScannerGUI:
    def __init__(self):
        # Initialize main window
        self.root = tk.Tk()
        self.root.title("CyberSec Scanner v1.0")
        self.root.geometry("900x700")
        
        # Use a simple, reliable background
        self.root.configure(bg='#f0f0f0')
        
        # Make window resizable
        self.root.minsize(800, 600)
        
        # Initialize scanner
        self.scanner = None
        
        # Setup UI
        self.setup_ui()
    
    def setup_ui(self):
        """Create the GUI layout - focusing on structure not styling"""
        # Create main container with padding
        self.main_frame = ttk.Frame(self.root, padding="20")
        self.main_frame.pack(fill="both", expand=True)
        
        # Title
        title_label = tk.Label(
            self.main_frame,
            text="🔒 Network Security Scanner",
            font=('Helvetica', 20, 'bold'),
            bg='#f0f0f0'
        )
        title_label.pack(pady=20)
        
        # Input Frame
        self.create_input_frame()
        
        # Results area
        self.create_results_area()
        
        # Progress bar
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(
            self.main_frame,
            variable=self.progress_var,
            maximum=100,
            mode='determinate',
            length=400
        )
        self.progress_bar.pack(pady=20)
        
        # Status label
        self.status_label = tk.Label(
            self.main_frame,
            text="Status: Ready to scan",
            font=('Helvetica', 10),
            bg='#f0f0f0',
            fg='blue'
        )
        self.status_label.pack()
    
    def create_input_frame(self):
        """Create input controls"""
        input_frame = ttk.LabelFrame(
            self.main_frame, 
            text="Scan Configuration",
            padding="15"
        )
        input_frame.pack(fill="x", pady=10)
        
        # IP Address input - Row 0
        ip_label = ttk.Label(input_frame, text="Target IP/Hostname:")
        ip_label.grid(row=0, column=0, padx=10, pady=10, sticky="w")
        
        self.ip_entry = ttk.Entry(input_frame, width=40)
        self.ip_entry.grid(row=0, column=1, padx=10, pady=10)
        self.ip_entry.insert(0, "scanme.nmap.org")
        
        # Port range - Row 1
        port_label = ttk.Label(input_frame, text="Port Range:")
        port_label.grid(row=1, column=0, padx=10, pady=10, sticky="w")
        
        port_frame = ttk.Frame(input_frame)
        port_frame.grid(row=1, column=1, padx=10, pady=10, sticky="w")
        
        self.start_port = ttk.Entry(port_frame, width=8)
        self.start_port.pack(side="left", padx=5)
        self.start_port.insert(0, "1")
        
        ttk.Label(port_frame, text="to").pack(side="left", padx=5)
        
        self.end_port = ttk.Entry(port_frame, width=8)
        self.end_port.pack(side="left", padx=5)
        self.end_port.insert(0, "100")
        
        # Scan Type - Row 2
        type_label = ttk.Label(input_frame, text="Scan Type:")
        type_label.grid(row=2, column=0, padx=10, pady=10, sticky="w")
        
        type_frame = ttk.Frame(input_frame)
        type_frame.grid(row=2, column=1, padx=10, pady=10, sticky="w")
        
        self.scan_type = tk.StringVar(value="tcp")
        ttk.Radiobutton(type_frame, text="TCP", variable=self.scan_type, value="tcp").pack(side="left", padx=5)
        ttk.Radiobutton(type_frame, text="UDP", variable=self.scan_type, value="udp").pack(side="left", padx=5)
        
        # Scan button - Row 3
        self.scan_button = ttk.Button(
            input_frame,
            text="▶ Start Scan",
            command=self.start_scan_thread,
            width=20
        )
        self.scan_button.grid(row=3, column=0, columnspan=2, pady=20)
    
    def create_results_area(self):
        """Create area to display scan results"""
        results_frame = ttk.LabelFrame(
            self.main_frame, 
            text="Scan Results",
            padding="10"
        )
        results_frame.pack(fill="both", expand=True, pady=10)
        
        # Create treeview (table) for results
        columns = ('Port', 'Status', 'Service', 'Protocol')
        self.results_tree = ttk.Treeview(results_frame, columns=columns, show='headings')
        
        # Define headings
        for col in columns:
            self.results_tree.heading(col, text=col)
            self.results_tree.column(col, width=100)
        
        # Add scrollbar
        scrollbar = ttk.Scrollbar(
            results_frame, 
            orient="vertical", 
            command=self.results_tree.yview
        )
        self.results_tree.configure(yscrollcommand=scrollbar.set)
        
        # Pack treeview and scrollbar
        self.results_tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
    
    def start_scan_thread(self):
        """Start scan in separate thread"""
        # Get values from inputs
        target = self.ip_entry.get()
        start = self.start_port.get()
        end = self.end_port.get()
        
        # Basic validation
        if not target:
            messagebox.showerror("Error", "Please enter a target IP/hostname")
            return
        
        # Update UI
        self.status_label.config(text=f"Scanning {target}...", fg="orange")
        self.progress_var.set(30)
        
        # For now, just show a message
        messagebox.showinfo(
            "Scan Info", 
            f"Would scan:\nTarget: {target}\nPorts: {start}-{end}\nType: {self.scan_type.get()}"
        )
        
        # Simulate completion
        self.status_label.config(text="Scan completed!", fg="green")
        self.progress_var.set(100)
        
        # Add some sample results
        self.add_sample_results()
    
    def add_sample_results(self):
        """Add some sample results to the table"""
        # Clear existing items
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)
        
        # Add sample data
        samples = [
            (22, 'Open', 'SSH', 'TCP'),
            (80, 'Open', 'HTTP', 'TCP'),
            (443, 'Open', 'HTTPS', 'TCP'),
            (21, 'Closed', 'FTP', 'TCP'),
            (25, 'Filtered', 'SMTP', 'TCP')
        ]
        
        for port, status, service, protocol in samples:
            self.results_tree.insert('', 'end', values=(port, status, service, protocol))
    
    def run(self):
        """Start the GUI main loop"""
        self.root.mainloop()