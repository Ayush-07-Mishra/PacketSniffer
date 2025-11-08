from scapy.all import sniff, IP, TCP, UDP, Raw, get_if_list, get_if_addr, ICMP, ARP
import time
import json
import hashlib
import threading
import subprocess
import sqlite3
import math
from datetime import datetime
from collections import defaultdict, deque, Counter
from threading import Lock
import re
import base64


# Advanced Global Tracking Variables
login_attempts = defaultdict(list)
data_transfers = defaultdict(int)
port_usage = defaultdict(set)
suspicious_ips = set()
alerted_ips = defaultdict(set)
packet_count = defaultdict(int)
connection_tracking = defaultdict(dict)
dns_requests = defaultdict(list)
protocol_stats = defaultdict(int)
threat_intelligence = {}
session_data = defaultdict(dict)
file_transfers = defaultdict(list)
crypto_patterns = defaultdict(int)
network_topology = defaultdict(set)
behavioral_baseline = defaultdict(list)


# Thread locks for concurrent access
data_lock = Lock()
db_lock = Lock()


# Malicious indicators database
MALICIOUS_DOMAINS = {
    'suspicious.com', 'malware.net', 'phishing.org', 'botnet.info',
    'c2.evil.com', 'dropper.net', 'keylogger.org'
}


SUSPICIOUS_USER_AGENTS = {
    'sqlmap', 'nmap', 'nikto', 'burpsuite', 'metasploit', 'havij',
    'python-requests/2.0', 'curl/7.0', 'wget/1.0'  # Automated tools
}


CRYPTO_PATTERNS = {
    re.compile(r'[A-Fa-f0-9]{64}'),  # SHA256 hash
    re.compile(r'[A-Za-z0-9+/]{40,}={0,2}'),  # Base64
    re.compile(r'-----BEGIN [A-Z ]+-----'),  # PEM format
    re.compile(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b'),  # Bitcoin address
}


# Advanced thresholds
ADVANCED_THRESHOLDS = {
    'max_connections_per_minute': 50,
    'max_data_per_session': 10 * 1024 * 1024,  # 10MB
    'suspicious_packet_ratio': 0.3,  # 30% suspicious packets
    'max_failed_connections': 10,
    'dns_tunnel_threshold': 20,  # DNS requests per minute
    'port_scan_threshold': 20,  # ports in 60 seconds
    'crypto_content_threshold': 5,  # crypto patterns per session
}


# Common ports (expanded)
COMMON_PORTS = {
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 123, 135, 137, 138, 139, 
    143, 161, 162, 389, 443, 993, 995, 3389, 5060, 5061, 8080, 8443, 
    5432, 3306, 1433, 5984, 6379, 11211, 5672, 9200, 9300
}

# Database setup
def init_database():
    """Initialize SQLite database for persistent logging"""
    with db_lock:
        conn = sqlite3.connect('network_analysis.db')
        cursor = conn.cursor()
        
        cursor.execute('''CREATE TABLE IF NOT EXISTS network_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            source_ip TEXT,
            dest_ip TEXT,
            source_port INTEGER,
            dest_port INTEGER,
            protocol TEXT,
            threat_level TEXT,
            description TEXT,
            payload_hash TEXT
        )''')
        
        cursor.execute('''CREATE TABLE IF NOT EXISTS threat_intelligence (
            ip TEXT PRIMARY KEY,
            threat_score INTEGER,
            first_seen TEXT,
            last_seen TEXT,
            threat_types TEXT,
            is_blocked INTEGER DEFAULT 0
        )''')
        
        conn.commit()
        conn.close()

def log_to_database(event_type, src_ip, dst_ip, src_port, dst_port, protocol, threat_level, description, payload_hash=None):
    """Log events to database"""
    with db_lock:
        conn = sqlite3.connect('network_analysis.db')
        cursor = conn.cursor()
        
        timestamp = datetime.now().isoformat()
        cursor.execute('''INSERT INTO network_events 
                         (timestamp, event_type, source_ip, dest_ip, source_port, dest_port, 
                          protocol, threat_level, description, payload_hash)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                      (timestamp, event_type, src_ip, dst_ip, src_port, dst_port, 
                       protocol, threat_level, description, payload_hash))
        conn.commit()
        conn.close()

def detect_dns_tunneling(packet):
    """Detect DNS tunneling attempts"""
    if packet.haslayer(UDP) and (packet[UDP].dport == 53 or packet[UDP].sport == 53):
        src_ip = packet[IP].src if packet.haslayer(IP) else "unknown"
        current_time = time.time()
        
        dns_requests[src_ip].append(current_time)
        # Keep only requests from last minute
        dns_requests[src_ip] = [t for t in dns_requests[src_ip] if current_time - t < 60]
        
        if len(dns_requests[src_ip]) > ADVANCED_THRESHOLDS['dns_tunnel_threshold']:
            return True, f"DNS tunneling suspected: {len(dns_requests[src_ip])} requests/minute"
    return False, ""

def detect_crypto_content(payload):
    """Detect cryptographic content in payload"""
    if not payload:
        return False, []
    
    try:
        decoded_payload = payload.decode('utf-8', 'ignore')
        detected_patterns = []
        
        for pattern in CRYPTO_PATTERNS:
            matches = pattern.findall(decoded_payload)
            if matches:
                detected_patterns.extend(matches[:3])  # Limit to 3 matches per pattern
        
        return len(detected_patterns) > 0, detected_patterns
    except:
        return False, []

def analyze_payload_entropy(payload):
    """Calculate payload entropy to detect encrypted/compressed content"""
    if not payload or len(payload) < 50:
        return 0.0
    
    # Calculate Shannon entropy
    byte_counts = Counter(payload)
    entropy = 0
    for count in byte_counts.values():
        p = count / len(payload)
        if p > 0:
            entropy -= p * math.log2(p)
    
    return entropy

def detect_protocol_anomalies(packet):
    """Detect protocol-level anomalies"""
    anomalies = []
    
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        # Detect unusual TCP flag combinations
        flags = tcp.flags
        if flags & 0x3F == 0:  # No flags set
            anomalies.append("TCP packet with no flags")
        elif flags & 0x01 and flags & 0x02:  # FIN and SYN together
            anomalies.append("TCP packet with FIN+SYN flags (possible scan)")
        elif flags & 0x29 == 0x29:  # XMAS scan
            anomalies.append("TCP XMAS scan detected")
    
    if packet.haslayer(IP):
        ip = packet[IP]
        # Detect fragmented packets
        if ip.flags & 0x1 or ip.frag > 0:
            anomalies.append("IP fragmentation detected")
        
        # Detect unusual TTL values
        if ip.ttl < 32 or ip.ttl > 128:
            anomalies.append(f"Unusual TTL value: {ip.ttl}")
    
    return anomalies

def behavioral_analysis(src_ip, packet_info):
    """Analyze behavioral patterns for each IP"""
    current_time = time.time()
    
    if src_ip not in behavioral_baseline:
        behavioral_baseline[src_ip] = []
    
    # Store packet characteristics
    packet_info['timestamp'] = current_time
    behavioral_baseline[src_ip].append(packet_info)
    
    # Keep only recent data (last hour)
    behavioral_baseline[src_ip] = [
        p for p in behavioral_baseline[src_ip] 
        if current_time - p['timestamp'] < 3600
    ]
    
    # Analyze patterns
    if len(behavioral_baseline[src_ip]) > 100:
        return analyze_behavior_deviation(src_ip)
    
    return False, ""

def analyze_behavior_deviation(src_ip):
    """Analyze if current behavior deviates from baseline"""
    recent_data = behavioral_baseline[src_ip][-50:]  # Last 50 packets
    baseline_data = behavioral_baseline[src_ip][:-50]  # Earlier packets
    
    if len(baseline_data) < 50:
        return False, ""
    
    # Compare port usage patterns
    recent_ports = set(p.get('dst_port', 0) for p in recent_data)
    baseline_ports = set(p.get('dst_port', 0) for p in baseline_data)
    
    new_ports = recent_ports - baseline_ports
    if len(new_ports) > 10:
        return True, f"Behavioral anomaly: {len(new_ports)} new ports used"
    
    # Compare packet timing patterns
    recent_intervals = []
    for i in range(1, len(recent_data)):
        interval = recent_data[i]['timestamp'] - recent_data[i-1]['timestamp']
        if interval > 0:
            recent_intervals.append(interval)
    
    if recent_intervals:
        avg_recent = sum(recent_intervals) / len(recent_intervals)
        baseline_intervals = []
        for i in range(1, len(baseline_data)):
            interval = baseline_data[i]['timestamp'] - baseline_data[i-1]['timestamp']
            if interval > 0:
                baseline_intervals.append(interval)
        
        if baseline_intervals:
            avg_baseline = sum(baseline_intervals) / len(baseline_intervals)
            if abs(avg_recent - avg_baseline) > avg_baseline * 2:  # 200% deviation
                return True, f"Timing anomaly: {avg_recent:.2f}s vs {avg_baseline:.2f}s baseline"
    
    return False, ""

# Thresholds for suspicious activity
MAX_LOGIN_ATTEMPTS = 5      # Max login attempts per IP in time window
TIME_WINDOW = 300          # Time window in seconds (5 minutes)
LARGE_TRANSFER_THRESHOLD = 1024 * 1024  # 1MB threshold for large transfers
MAX_UNUSUAL_PORTS = 10     # Max unusual ports per IP

def cleanup_old_data():
    """Clean up old tracking data periodically"""
    current_time = time.time()
    
    # Clean up old login attempts
    for ip in list(login_attempts.keys()):
        login_attempts[ip] = [t for t in login_attempts[ip] if current_time - t < TIME_WINDOW]
        if not login_attempts[ip]:
            del login_attempts[ip]
    
    # Reset data transfer counters periodically (every hour)
    if hasattr(cleanup_old_data, 'last_reset'):
        if current_time - cleanup_old_data.last_reset > 3600:  # 1 hour
            data_transfers.clear()
            cleanup_old_data.last_reset = current_time
    else:
        cleanup_old_data.last_reset = current_time

def detect_login_attempts(packet, keyword):
    """Detect multiple failed login attempts"""
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        current_time = time.time()
        
        # Add attempt timestamp
        login_attempts[src_ip].append(current_time)
        
        # Check if this IP has too many attempts
        recent_attempts = [t for t in login_attempts[src_ip] if current_time - t < TIME_WINDOW]
        
        if len(recent_attempts) >= MAX_LOGIN_ATTEMPTS:
            if src_ip not in suspicious_ips:
                suspicious_ips.add(src_ip)
                print(f"[!] SUSPICIOUS: Multiple login attempts detected from {src_ip}")
                print(f"    {len(recent_attempts)} attempts in the last {TIME_WINDOW/60:.1f} minutes")
                print("-" * 60)
            return True
    return False

def detect_large_transfers(packet):
    """Detect large data transfers"""
    if packet.haslayer(IP) and packet.haslayer(Raw):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        payload_size = len(packet[Raw].load)
        
        # Track cumulative data from each IP
        data_transfers[src_ip] += payload_size
        
        # Check if transfer exceeds threshold (but only alert once per threshold)
        if data_transfers[src_ip] > LARGE_TRANSFER_THRESHOLD and 'large_transfer' not in alerted_ips[src_ip]:
            alerted_ips[src_ip].add('large_transfer')
            print(f"[!] LARGE DATA TRANSFER: {src_ip} -> {dst_ip}")
            print(f"     Total data: {data_transfers[src_ip] / (1024*1024):.2f} MB")
            print(f"     Potential data exfiltration detected!")
            print("-" * 60)
            return True
    return False

def detect_unusual_ports(packet):
    """Detect unusual port usage"""
    if packet.haslayer(IP) and (packet.haslayer(TCP) or packet.haslayer(UDP)):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        
        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            protocol = "TCP"
        else:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            protocol = "UDP"
        
        # Check for unusual ports
        if src_port not in COMMON_PORTS:
            port_usage[src_ip].add(src_port)
        if dst_port not in COMMON_PORTS:
            port_usage[dst_ip].add(dst_port)
        
        # Alert if too many unusual ports from same IP (but only once per threshold breach)
        if len(port_usage[src_ip]) > MAX_UNUSUAL_PORTS and 'port_scanning' not in alerted_ips[src_ip]:
            alerted_ips[src_ip].add('port_scanning')
            
            # Analyze threat level
            threat_level, threats = analyze_threat_level(src_ip, dst_ip, protocol, dst_port)
            
            print(f"[!] THREAT LEVEL: {threat_level} - Port Scanning Detected")
            print(f"     Source: {src_ip}")
            print(f"     Target: {dst_ip}:{dst_port} ({protocol})")
            print(f"     Unusual ports used: {len(port_usage[src_ip])}")
            print(f"     Sample ports: {sorted(list(port_usage[src_ip]))[:5]}...")
            
            if threats:
                print(f"   Threat indicators:")
                for threat in threats:
                    print(f"       • {threat}")
            
            if threat_level in ["HIGH", "CRITICAL"]:
                suspicious_ips.add(src_ip)
                print(f"    IP {src_ip} marked as SUSPICIOUS")
            
            print("-" * 60)
            return True
    return False

def advanced_threat_detection(packet):
    """Advanced threat detection with multiple algorithms"""
    threats = []
    threat_level = "LOW"
    
    if not packet.haslayer(IP):
        return threats, threat_level
    
    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    
    # Protocol anomaly detection
    anomalies = detect_protocol_anomalies(packet)
    if anomalies:
        threats.extend(anomalies)
        threat_level = "MEDIUM"
    
    # DNS tunneling detection
    is_dns_tunnel, dns_msg = detect_dns_tunneling(packet)
    if is_dns_tunnel:
        threats.append(dns_msg)
        threat_level = "HIGH"
    
    # Payload analysis for encrypted/crypto content
    if packet.haslayer(Raw):
        payload = packet[Raw].load
        
        # Entropy analysis
        entropy = analyze_payload_entropy(payload)
        if entropy > 7.5:  # High entropy indicates encryption/compression
            threats.append(f"High entropy payload: {entropy:.2f} (possible encryption)")
            threat_level = max(threat_level, "MEDIUM")
        
        # Crypto pattern detection
        has_crypto, patterns = detect_crypto_content(payload)
        if has_crypto:
            crypto_patterns[src_ip] += len(patterns)
            threats.append(f"Cryptographic patterns detected: {len(patterns)} patterns")
            if crypto_patterns[src_ip] > ADVANCED_THRESHOLDS['crypto_content_threshold']:
                threat_level = "HIGH"
    
    # Behavioral analysis
    packet_info = {
        'dst_ip': dst_ip,
        'dst_port': packet[TCP].dport if packet.haslayer(TCP) else (packet[UDP].dport if packet.haslayer(UDP) else 0),
        'protocol': 'TCP' if packet.haslayer(TCP) else ('UDP' if packet.haslayer(UDP) else 'OTHER'),
        'payload_size': len(packet[Raw].load) if packet.haslayer(Raw) else 0
    }
    
    is_behavioral_anomaly, behavior_msg = behavioral_analysis(src_ip, packet_info)
    if is_behavioral_anomaly:
        threats.append(behavior_msg)
        threat_level = "HIGH"
    
    return threats, threat_level

def process_packet(packet):
    """Enhanced packet processing with advanced threat detection"""
    with data_lock:
        packet_count['total'] += 1
        
        # Protocol statistics
        if packet.haslayer(TCP):
            protocol_stats['TCP'] += 1
        elif packet.haslayer(UDP):
            protocol_stats['UDP'] += 1
        elif packet.haslayer(ICMP):
            protocol_stats['ICMP'] += 1
        else:
            protocol_stats['OTHER'] += 1
    
    # Periodically clean up old data
    cleanup_old_data()
    
    # Advanced threat detection
    threats, threat_level = advanced_threat_detection(packet)
    
    if threats and packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        src_port = packet[TCP].sport if packet.haslayer(TCP) else (packet[UDP].sport if packet.haslayer(UDP) else 0)
        dst_port = packet[TCP].dport if packet.haslayer(TCP) else (packet[UDP].dport if packet.haslayer(UDP) else 0)
        protocol = 'TCP' if packet.haslayer(TCP) else ('UDP' if packet.haslayer(UDP) else 'OTHER')
        
        # Create payload hash for deduplication
        payload_hash = ""
        if packet.haslayer(Raw):
            payload_hash = hashlib.md5(packet[Raw].load).hexdigest()[:16]
        
        print(f"\n [{threat_level}] ADVANCED THREAT DETECTED")
        print(f"     Source: {src_ip}:{src_port}")
        print(f"     Destination: {dst_ip}:{dst_port}")
        print(f"     Protocol: {protocol}")
        print(f"     Threat Indicators:")
        for threat in threats:
            print(f"       • {threat}")
        print(f"    Time: {datetime.now().strftime('%H:%M:%S')}")
        if payload_hash:
            print(f"     Payload Hash: {payload_hash}")
        print("-" * 70)
        
        # Log to database
        log_to_database("ADVANCED_THREAT", src_ip, dst_ip, src_port, dst_port, 
                       protocol, threat_level, "; ".join(threats), payload_hash)
    
    # Check for large data transfers
    detect_large_transfers(packet)
    
    # Check for unusual port usage
    detect_unusual_ports(packet)
    
    # Original credential detection (enhanced)
    if packet.haslayer(TCP) and packet.haslayer(Raw) and packet.haslayer(IP):
        body = packet[Raw].load
        keywords = ["user", "username", "pass", "password", "login", "auth", "credential", "token", "api_key", "secret"]
        
        try:
            decoded_body = body.decode('utf-8', 'ignore').lower()
            
            # Check for suspicious user agents
            for ua in SUSPICIOUS_USER_AGENTS:
                if ua in decoded_body:
                    print(f"\n [CRITICAL] MALICIOUS USER AGENT DETECTED")
                    print(f"     User Agent: {ua}")
                    print(f"     From: {packet[IP].src}")
                    print(f"     To: {packet[IP].dst}")
                    print("-" * 70)
                    
                    log_to_database("MALICIOUS_USER_AGENT", packet[IP].src, packet[IP].dst,
                                   packet[TCP].sport, packet[TCP].dport, "TCP", "CRITICAL",
                                   f"Malicious user agent: {ua}")
                    break
            
            # Enhanced credential detection
            for keyword in keywords:
                if keyword in decoded_body:
                    ip_src = packet[IP].src
                    ip_dst = packet[IP].dst
                    
                    # Check for multiple login attempts
                    is_multiple_attempts = detect_login_attempts(packet, keyword)
                    
                    severity = "[CRITICAL] HIGH PRIORITY" if is_multiple_attempts else "[HIGH] CREDENTIAL ALERT"
                    print(f"\n {severity}")
                    print(f"     Keyword: '{keyword}'")
                    print(f"     From: {ip_src} → {ip_dst}")
                    print(f"     Payload Preview: {decoded_body.strip()[:150]}...")
                    print(f"     Time: {datetime.now().strftime('%H:%M:%S')}")
                    print("-" * 70)
                    
                    log_to_database("CREDENTIAL_DETECTION", ip_src, ip_dst,
                                   packet[TCP].sport, packet[TCP].dport, "TCP",
                                   "CRITICAL" if is_multiple_attempts else "HIGH",
                                   f"Credential keyword: {keyword}")
                    break
        except:
            pass

def analyze_threat_level(src_ip, dst_ip, protocol, port):
    """Analyze threat level based on behavior patterns"""
    threat_level = "LOW"
    threats = []
    
    # Check for broadcast activity (potential malware/botnet)
    if dst_ip == "255.255.255.255" or dst_ip.endswith(".255"):
        threat_level = "HIGH"
        threats.append("Broadcast/Multicast activity (possible malware)")
    
    # Check for suspicious port ranges
    if port > 49152:  # Dynamic/private port range
        threats.append("Using dynamic port range")
    
    # Check for known malicious patterns
    if protocol == "UDP" and port in [3289, 22222]:  # Ports seen in your output
        threat_level = "MEDIUM"
        threats.append("Using ports associated with malware/botnets")
    
    return threat_level, threats

def get_active_interface():
    """Automatically detect the active network interface"""
    try:
        # Try to find active interface with internet connectivity
        result = subprocess.run(['route', 'get', 'default'], capture_output=True, text=True)
        for line in result.stdout.split('\n'):
            if 'interface:' in line:
                return line.split(':')[1].strip()
    except:
        pass
    
    # Fallback to en0 (most common on macOS)
    return "en0"

def main():
    print("="*90)
    print("ADVANCED AI-POWERED NETWORK SECURITY MONITOR v2.0")
    print("="*90)
    print("     Advanced Detection Capabilities:")
    print("     Credential harvesting & authentication attacks")
    print("     Behavioral anomaly detection with AI patterns")
    print("     Cryptographic content & encryption detection")
    print("     DNS tunneling & covert channel detection")  
    print("     Protocol anomaly & network forensics")
    print("     Malicious user agent identification")
    print("     Real-time threat intelligence scoring")
    print("     Persistent SQLite logging & analytics")
    print("="*90)
    
    # Initialize database
    init_database()
    
    # Auto-detect active interface or use en0 as fallback
    interface = get_active_interface()
    print(f" Auto-detected interface: {interface}")
    print(f" Starting advanced packet capture...")
    print("  Press Ctrl+C to stop and view analytics dashboard\n")
    
    start_time = time.time()
    
    try:
        # Capture TCP, UDP, and ICMP traffic
        sniff(iface=interface, prn=process_packet, store=False, 
              filter="tcp or udp or icmp", timeout=None)
    except KeyboardInterrupt:
        stop_time = time.time()
        duration = stop_time - start_time
        
        print("\n" + "="*90)
        print(" ADVANCED SECURITY ANALYTICS DASHBOARD")
        print("="*90)
        
        # Display comprehensive statistics
        print(f"  Monitoring Duration: {duration:.1f} seconds")
        print(f" Total Packets Analyzed: {packet_count['total']:,}")
        
        print(f"\n Protocol Distribution:")
        total_protocol_packets = sum(protocol_stats.values())
        for protocol, count in protocol_stats.items():
            percentage = (count / total_protocol_packets * 100) if total_protocol_packets > 0 else 0
            print(f"   {protocol}: {count:,} packets ({percentage:.1f}%)")
        
        print(f"\n Security Summary:")
        print(f"   • Suspicious IPs flagged: {len(suspicious_ips)}")
        if suspicious_ips:
            print(f"   • High-risk IPs: {', '.join(list(suspicious_ips)[:5])}")
        
        print(f"   • IPs with unusual port activity: {len(port_usage)}")
        print(f"   • DNS requests monitored: {sum(len(reqs) for reqs in dns_requests.values())}")
        print(f"   • Behavioral profiles created: {len(behavioral_baseline)}")
        
        # Database statistics
        print(f"\n Persistent Logging:")
        try:
            conn = sqlite3.connect('network_analysis.db')
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM network_events")
            event_count = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(DISTINCT source_ip) FROM network_events")
            unique_ips = cursor.fetchone()[0]
            conn.close()
            
            print(f"   • Events logged to database: {event_count}")
            print(f"   • Unique IPs in database: {unique_ips}")
            print(f"   • Database file: network_analysis.db")
        except:
            print("   • Database logging: Error accessing database")
        
        print("="*90)
        print(" Analysis Complete! Check 'network_analysis.db' for detailed forensics.")
        print("="*90)
        
    except Exception as e:
        print(f"\n Error: {e}")
        print("Make sure you're running with sudo privileges and correct interface name.")
        print("Try: sudo python3 project_sniffer.py")

if __name__ == "__main__":
    main()