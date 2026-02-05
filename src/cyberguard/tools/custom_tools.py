"""
Custom tools for Cyberguard agents to read and analyze log files.
Updated to detect Multi-Vector Attacks: Brute Force, SQL Injection, and Port Scanning.
"""
import csv
import json
import re
from pathlib import Path
from typing import List, Dict
from collections import Counter
from crewai.tools import tool


@tool("Read Security Logs")
def read_security_logs(file_path: str = "data/simulation_logs.csv") -> str:
    """
    Read and parse security log files.
    Returns formatted log data as a string for analysis.
    
    Args:
        file_path: Path to the CSV log file (default: data/simulation_logs.csv)
    
    Returns:
        Formatted string containing all log entries
    """
    try:
        logs = []
        with open(file_path, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                logs.append(row)
        
        # Format for easy analysis
        output = f"Total log entries: {len(logs)}\n\n"
        output += "Log Entries:\n"
        output += "-" * 80 + "\n"
        
        for log in logs:
            output += f"Time: {log.get('timestamp', 'N/A')} | "
            output += f"IP: {log.get('ip_address', 'N/A')} | "
            output += f"User: {log.get('user', 'N/A')} | "
            output += f"Status: {log.get('status', 'N/A')} | "
            output += f"Endpoint: {log.get('endpoint', 'N/A')}\n"
        
        return output
    
    except FileNotFoundError:
        return f"Error: Log file not found at {file_path}"
    except Exception as e:
        return f"Error reading logs: {str(e)}"


@tool("Analyze Log Anomalies")
def analyze_log_anomalies(file_path: str = "data/simulation_logs.csv") -> str:
    """
    Scans the log file for three specific attack vectors:
    1. Brute Force: Same IP failing login > 5 times.
    2. SQL Injection: URLs containing suspicious SQL syntax (UNION, SELECT, OR 1=1).
    3. Port Scanning: Same IP hitting > 3 unique non-existent pages (404).
    
    Args:
        file_path: Path to the CSV log file.
        
    Returns:
        A detailed threat report listing suspicious IPs and the attack type.
    """
    try:
        logs = []
        with open(file_path, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                logs.append(row)

        report = "--- 🛡️ AUTOMATED THREAT ANALYSIS REPORT 🛡️ ---\n"
        report += f"Total Logs Scanned: {len(logs)}\n"
        report += "=" * 50 + "\n"
        
        # --- 1. DETECT BRUTE FORCE ATTACKS ---
        # Logic: Filter logs for 'Failed_Login' and count occurrences per IP.
        failed_logins = [log['ip_address'] for log in logs if 'Failed_Login' in log['status']]
        failure_counts = Counter(failed_logins)
        
        brute_force_ips = [ip for ip, count in failure_counts.items() if count > 5]
        
        if brute_force_ips:
            report += "\n🚨 [HIGH SEVERITY] Brute Force Attacks Detected:\n"
            for ip in brute_force_ips:
                report += f"   • IP: {ip} - {failure_counts[ip]} failed login attempts.\n"
        else:
            report += "\n✅ No Brute Force attacks detected.\n"

        # --- 2. DETECT SQL INJECTION (SQLi) ---
        # Logic: Use Regex to find SQL syntax in the 'endpoint' field.
        sqli_patterns = r"(UNION\s+SELECT|OR\s+1=1|DROP\s+TABLE|--|%27|\;|\'|\")"
        sqli_attacks = set()
        
        for log in logs:
            endpoint = log.get('endpoint', '')
            if re.search(sqli_patterns, endpoint, re.IGNORECASE):
                sqli_attacks.add(f"IP: {log['ip_address']} -> Payload: {endpoint}")
        
        if sqli_attacks:
            report += "\n🔥 [CRITICAL SEVERITY] SQL Injection Attempts Detected:\n"
            for attack in sqli_attacks:
                report += f"   • {attack}\n"
        else:
            report += "\n✅ No SQL Injection attempts detected.\n"

        # --- 3. DETECT PORT SCANNING / RECONNAISSANCE ---
        # Logic: Find IPs that have triggered '404_Not_Found' on > 3 DIFFERENT endpoints.
        scanner_tracker = {} # Dictionary to track {IP: Set_of_Endpoints}
        
        for log in logs:
            if '404' in log.get('status', ''):
                ip = log['ip_address']
                endpoint = log['endpoint']
                
                if ip not in scanner_tracker:
                    scanner_tracker[ip] = set()
                scanner_tracker[ip].add(endpoint)
        
        # Filter for IPs that scanned more than 3 unique paths
        active_scanners = {ip: paths for ip, paths in scanner_tracker.items() if len(paths) > 3}
        
        if active_scanners:
            report += "\n👀 [MEDIUM SEVERITY] Web Vulnerability Scanning Detected:\n"
            for ip, paths in active_scanners.items():
                report += f"   • IP: {ip} scanned {len(paths)} unique endpoints (e.g., {list(paths)[:2]}...)\n"
        else:
            report += "\n✅ No Port Scanners detected.\n"

        report += "\n" + "=" * 50
        return report

    except FileNotFoundError:
        return f"ERROR: Log file not found at {file_path}"
    except Exception as e:
        return f"ERROR analyzing logs: {str(e)}"


@tool("Check Threat Database")
def check_threat_database(ip_address: str, db_path: str = "data/threat_db.json") -> str:
    """
    Check if an IP address exists in the threat intelligence database.
    
    Args:
        ip_address: The IP address to check
        db_path: Path to threat database JSON file
    
    Returns:
        Threat intelligence information for the IP
    """
    try:
        with open(db_path, 'r') as f:
            threat_db = json.load(f)
        
        if ip_address in threat_db:
            info = threat_db[ip_address]
            output = f"THREAT INTELLIGENCE FOUND for {ip_address}:\n"
            output += f"Reputation: {info.get('reputation', 'Unknown')}\n"
            output += f"Location: {info.get('location', 'Unknown')}\n"
            
            if 'type' in info:
                output += f"Threat Type: {info['type']}\n"
            if 'confidence' in info:
                output += f"Confidence: {info['confidence']}%\n"
            
            return output
        else:
            return f"IP {ip_address} not found in threat database. No threat intelligence available."
    
    except FileNotFoundError:
        return f"ERROR: Threat database not found at {db_path}"
    except Exception as e:
        return f"ERROR checking threat database: {str(e)}"


@tool("Get All Threat Intelligence")
def get_all_threat_intelligence(db_path: str = "data/threat_db.json") -> str:
    """
    Get complete threat intelligence database contents.
    
    Args:
        db_path: Path to threat database JSON file
    
    Returns:
        Complete threat database information
    """
    try:
        with open(db_path, 'r') as f:
            threat_db = json.load(f)
        
        output = "THREAT INTELLIGENCE DATABASE\n"
        output += "=" * 80 + "\n\n"
        
        for ip, info in threat_db.items():
            output += f"IP: {ip}\n"
            for key, value in info.items():
                output += f"  {key.title()}: {value}\n"
            output += "\n"
        
        return output
    
    except FileNotFoundError:
        return f"ERROR: Threat database not found at {db_path}"
    except Exception as e:
        return f"ERROR getting threat intelligence: {str(e)}"