#*Socket programming*
#socker.AF_INET- means internet address family uses IPv4
#socket.SOCK_STREAM- means TCP protocol
#connect_ex()- attempts a connection, returns 0 if unsuccessful
#timeout- how long to wait for a response (used one second)

import socket
import subprocess
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
import time

class NetworkScanner:
    def __init__(self):
        self.results = []
        self.scan_progress = 0
        self.is_scanning = False
        
    def validate_ip(self, ip):
        """Validate IP address format"""
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    def validate_port_range(self, start_port, end_port):
        """Validate port range is sensible"""
        try:
            start = int(start_port)
            end = int(end_port)
            if 1 <= start <= 65535 and 1 <= end <= 65535:
                if start <= end:
                    return True, start, end
            return False, None, None
        except ValueError:
            return False, None, None
    
    def scan_port(self, target_ip, port, timeout=1):
        """Scan a single port"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                result = sock.connect_ex((target_ip, port))
                
                if result == 0:
                    service = self.get_service_name(port)
                    return {
                        'port': port,
                        'status': 'open',
                        'service': service,
                        'protocol': 'tcp'
                    }
        except socket.timeout:
            # Port is filtered or firewall blocked
            return {
                'port': port,
                'status': 'filtered',
                'service': 'Unknown',
                'protocol': 'tcp'
            }
        except socket.error as e:
            # Network error
            return {
                'port': port,
                'status': 'error',
                'service': 'Error',
                'protocol': 'tcp',
                'error': str(e)
            }
        except Exception as e:
            # Any other error
            return {
                'port': port,
                'status': 'error',
                'service': 'Error',
                'protocol': 'tcp',
                'error': str(e)
            }
        return None
    
    def get_service_name(self, port):
        """Get common service name for port"""
        common_ports = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            8080: 'HTTP-Alt',
            8443: 'HTTPS-Alt',
            27017: 'MongoDB',
            6379: 'Redis'
        }
        return common_ports.get(port, 'Unknown')
    
    def scan_ports_range(self, target_ip, start_port, end_port, max_threads=50):
        """Scan a range of ports using threading"""
        self.results = []
        self.is_scanning = True
        open_ports = []
        
        # Validate inputs
        if not self.validate_ip(target_ip):
            raise ValueError(f"Invalid IP address: {target_ip}")
        
        is_valid, start, end = self.validate_port_range(start_port, end_port)
        if not is_valid:
            raise ValueError(f"Invalid port range: {start_port}-{end_port}")
        
        total_ports = end - start + 1
        print(f"Scanning {target_ip} from port {start} to {end} ({total_ports} ports)...")
        
        try:
            with ThreadPoolExecutor(max_workers=max_threads) as executor:
                # Submit all port scans to the thread pool
                future_to_port = {
                    executor.submit(self.scan_port, target_ip, port): port 
                    for port in range(start, end + 1)
                }
                
                # Process results as they complete
                for i, future in enumerate(as_completed(future_to_port)):
                    if not self.is_scanning:
                        break  # Stop if scanning was cancelled
                    
                    port = future_to_port[future]
                    try:
                        result = future.result()
                        if result:
                            self.results.append(result)
                            if result['status'] == 'open':
                                open_ports.append(result)
                    except Exception as e:
                        print(f"Error scanning port {port}: {e}")
                    
                    # Update progress
                    self.scan_progress = (i + 1) / total_ports * 100
        
        except KeyboardInterrupt:
            print("\nScan interrupted by user")
            self.is_scanning = False
        
        self.is_scanning = False
        return self.results, open_ports
    
    def get_banner(self, target_ip, port, timeout=2):
        """Try to get banner/service version from open port"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect((target_ip, port))
                
                # Try to receive some data (banner)
                sock.send(b'\r\n')
                banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                
                return banner[:200]  # Limit banner length
        except:
            return ""
    
    def stop_scan(self):
        """Stop the current scan"""
        self.is_scanning = False