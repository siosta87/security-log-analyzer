import re
from collections import Counter
import json
import urllib.request
import urllib.error

# Configuration
LOG_FILE = "auth_mock.log"
FAILED_THRESHOLD = 5  # Flag IPs with >= 5 failed logins

def get_ip_geolocation(ip):
    """
    Safely queries a public Geo-IP API.
    Includes a local fallback database for offline/corp proxy environments.
    """
    # 1. Local Threat Intel Fallback (safe & immediate)
    local_threat_intel = {
        "185.72.33.10": {"country": "Russia", "city": "Moscow", "org": "Malicious Host Inc."},
        "192.168.1.50": {"country": "Internal Network", "city": "Local Subnet", "org": "Google Corp LAN"},
        "192.168.1.12": {"country": "Internal Network", "city": "Local Subnet", "org": "Google Corp LAN"},
        "192.168.1.15": {"country": "Internal Network", "city": "Local Subnet", "org": "Google Corp LAN"}
    }
    
    # Skip geolocation for local/RFC1918 private IPs
    if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("127."):
        return local_threat_intel.get(ip, {"country": "Private Range", "city": "Unknown", "org": "LAN"})

    # 2. Live secure HTTPS request to public API
    url = f"https://ipapi.co/{ip}/json/"
    try:
        # Set a short 3-second timeout so the script doesn't hang behind proxies
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=3) as response:
            data = json.loads(response.read().decode())
            if "error" not in data:
                return {
                    "country": data.get("country_name", "Unknown"),
                    "city": data.get("city", "Unknown"),
                    "org": data.get("org", "Unknown")
                }
    except (urllib.error.URLError, Exception):
        # If blocked by corporate proxy or rate-limited, fall back to mock intelligence
        pass

    # Return local database record, or a default generic structure
    return local_threat_intel.get(ip, {"country": "Unknown (Proxy Blocked)", "city": "Unknown", "org": "Unknown"})


def analyze_logs():
    failed_attempts = []
    suspicious_commands = []
    
    # Regular expressions for threat hunting
    failed_pattern = r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) - \S+ - LOGIN_FAILED - ([\d\.]+)"
    command_pattern = r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) - (\S+) - COMMAND_EXEC - ([\d\.]+) - (.*)"
    
    with open(LOG_FILE, "r") as file:
        for line in file:
            # Check for failed logins
            failed_match = re.search(failed_pattern, line)
            if failed_match:
                failed_attempts.append(failed_match.group(2))
                
            # Check for privilege escalations (e.g., sudo usage)
            command_match = re.search(command_pattern, line)
            if command_match:
                timestamp, user, ip, command = command_match.groups()
                if "sudo" in command or "su -" in command:
                    suspicious_commands.append({
                        "timestamp": timestamp,
                        "user": user,
                        "ip": ip,
                        "command": command
                    })

    # Aggregate brute-force metrics
    failed_counts = Counter(failed_attempts)
    alerts = []
    
    print("=" * 70)
    print("🛡️  ENHANCED SECURITY LOG ANALYSIS REPORT (WITH GEO-IP CONTEXT)")
    print("=" * 70)
    
    # Brute Force Detection
    print("\n[!] Scanning for Brute-Force Activity...")
    brute_force_detected = False
    for ip, count in failed_counts.items():
        if count >= FAILED_THRESHOLD:
            # 💡 New: Integrate the Geo-IP context lookup
            geo_info = get_ip_geolocation(ip)
            location_str = f"{geo_info['city']}, {geo_info['country']} ({geo_info['org']})"
            
            print(f"⚠️  ALERT: Potential Brute-Force detected from IP: {ip}")
            print(f"    └─ Source Count: {count} failed attempts")
            print(f"    └─ Geolocation:  {location_str}")
            
            alerts.append({
                "type": "Brute-Force", 
                "source_ip": ip, 
                "details": f"{count} failed attempts",
                "location": geo_info
            })
            brute_force_detected = True
    if not brute_force_detected:
        print("✅ No brute-force patterns detected.")

    # Privilege Escalation Detection
    print("\n[!] Scanning for Suspicious Privileged Activity...")
    if suspicious_commands:
        for cmd in suspicious_commands:
            geo_info = get_ip_geolocation(cmd['ip'])
            print(f"⚠️  ALERT: High-privilege command run by '{cmd['user']}'!")
            print(f"    └─ Command:     {cmd['command']}")
            print(f"    └─ Source Host: {cmd['ip']} [{geo_info['org']}]")
            
            alerts.append({
                "type": "Privilege Escalation", 
                "user": cmd["user"], 
                "command": cmd["command"],
                "source_ip": cmd["ip"]
            })
    else:
        print("✅ No suspicious privileged actions detected.")
        
    # Output structured JSON report for SIEM integration
    with open("security_report.json", "w") as out:
        json.dump(alerts, out, indent=4)
    print("\n[+] Structured SIEM context report saved to 'security_report.json'")

if __name__ == "__main__":
    analyze_logs()

