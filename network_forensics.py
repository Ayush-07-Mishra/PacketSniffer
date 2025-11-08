#!/usr/bin/env python3
"""
Advanced Network Forensics & Analytics Dashboard
Companion tool for the Advanced Network Security Monitor
"""

import sqlite3
import json
import matplotlib.pyplot as plt
import pandas as pd
from datetime import datetime, timedelta
from collections import defaultdict, Counter
import argparse
import requests
import ipaddress

# --- New Configuration Section ---
# For AbuseIPDB, you need a free API key.
# Get one from https://www.abuseipdb.com/account/api
ABUSEIPDB_API_KEY = "41074815cabfae5e7a74dd6de49779a75f627e02b1615d04fcfaa7ace8d209fbe1227ab89dab6e2d"
ABUSEIPDB_API_URL = "https://api.abuseipdb.com/api/v2/check"


def geolocate_ip(ip):
    """
    Geolocates a public IP address using the ip-api.com API.
    """
    try:
        # Skip lookup for private, reserved, or loopback addresses
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_multicast or addr.is_loopback or addr.is_unspecified:
            return "Private/Local Network"
    except ValueError:
        return "Invalid IP Address"

    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        response.raise_for_status()
        data = response.json()
        if data['status'] == 'success':
            country = data.get('country', 'N/A')
            city = data.get('city', 'N/A')
            isp = data.get('isp', 'N/A')
            return f"{city}, {country} (ISP: {isp})"
        else:
            return "Geolocation failed"
    except requests.exceptions.RequestException as e:
        return f"API request error: {e}"


def check_ip_reputation(ip):
    """
    Checks IP reputation using the AbuseIPDB API.
    """
    if not ABUSEIPDB_API_KEY:
        return "AbuseIPDB API key not configured."

    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_multicast or addr.is_loopback or addr.is_unspecified:
            return "Private/Local IP (not checked)"
    except ValueError:
        return "Invalid IP Address"

    headers = {
        'Accept': 'application/json',
        'Key': ABUSEIPDB_API_KEY
    }
    params = {
        'ipAddress': ip,
        'maxAgeInDays': '90'
    }
    try:
        response = requests.get(ABUSEIPDB_API_URL, headers=headers, params=params, timeout=5)
        response.raise_for_status()
        data = response.json().get('data', {})
        if data.get('abuseConfidenceScore', 0) > 0:
            score = data['abuseConfidenceScore']
            usage = data.get('usageType', 'N/A')
            return f"[!] MALICIOUS (Score: {score}%) - {usage}"
        else:
            return "Reputation: Clean"
    except requests.exceptions.RequestException as e:
        return f"API request error: {e}"


class NetworkForensics:
    def __init__(self, db_path='network_analysis.db'):
        self.db_path = db_path
        
    def get_connection(self):
        return sqlite3.connect(self.db_path)
    
    def generate_threat_timeline(self):
        """Generate timeline of threats"""
        conn = self.get_connection()
        df = pd.read_sql_query("""
            SELECT timestamp, threat_level, event_type, source_ip, dest_ip
            FROM network_events 
            ORDER BY timestamp
        """, conn)
        conn.close()
        
        if df.empty:
            print("📊 No data available for timeline analysis")
            return
        
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        
        # Group by hour and threat level
        df['hour'] = df['timestamp'].dt.floor('H')
        timeline = df.groupby(['hour', 'threat_level']).size().unstack(fill_value=0)
        
        # Plot timeline
        fig, ax = plt.subplots(figsize=(12, 6))
        timeline.plot(kind='bar', stacked=True, ax=ax, 
                     color={'LOW': 'green', 'MEDIUM': 'orange', 'HIGH': 'red', 'CRITICAL': 'darkred'})
        plt.title('Threat Activity Timeline')
        plt.xlabel('Time (Hours)')
        plt.ylabel('Number of Threats')
        plt.xticks(rotation=45)
        plt.tight_layout()
        plt.savefig('threat_timeline.png', dpi=300, bbox_inches='tight')
        print("📈 Threat timeline saved as: threat_timeline.png")
    
    def analyze_top_threats(self, limit=10):
        """Analyze top threatening IPs"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT source_ip, COUNT(*) as threat_count, 
                   GROUP_CONCAT(DISTINCT threat_level) as threat_levels,
                   GROUP_CONCAT(DISTINCT event_type) as event_types,
                   MIN(timestamp) as first_seen,
                   MAX(timestamp) as last_seen
            FROM network_events 
            WHERE threat_level IN ('HIGH', 'CRITICAL')
            GROUP BY source_ip 
            ORDER BY threat_count DESC 
            LIMIT ?
        """, (limit,))
        
        results = cursor.fetchall()
        conn.close()
        
        if not results:
            print("🛡️  No high-priority threats found")
            return
        
        print(f"\n🎯 TOP {limit} THREATENING IP ADDRESSES")
        print("="*80)
        for i, (ip, count, levels, types, first, last) in enumerate(results, 1):
            print(f"{i:2d}. IP: {ip}")
            print(f"    💥 Threat Count: {count}")
            print(f"    ⚠️  Threat Levels: {levels}")
            print(f"    🔍 Event Types: {types}")
            print(f"    🕒 First Seen: {first}")
            print(f"    🕒 Last Seen: {last}")
            print("-" * 60)
    
    def protocol_analysis(self):
        """Analyze protocol distribution"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT protocol, threat_level, COUNT(*) as count
            FROM network_events 
            GROUP BY protocol, threat_level
            ORDER BY count DESC
        """)
        
        results = cursor.fetchall()
        conn.close()
        
        if not results:
            print("📊 No protocol data available")
            return
        
        print("\n📡 PROTOCOL THREAT ANALYSIS")
        print("="*60)
        
        protocol_stats = defaultdict(lambda: defaultdict(int))
        for protocol, threat_level, count in results:
            protocol_stats[protocol][threat_level] = count
        
        for protocol, threats in protocol_stats.items():
            total = sum(threats.values())
            print(f"\n{protocol} Protocol ({total} events):")
            for level, count in threats.items():
                percentage = (count / total) * 100
                print(f"  {level}: {count} ({percentage:.1f}%)")
    
    def generate_network_map(self):
        """Generate network communication map"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT source_ip, dest_ip, COUNT(*) as connection_count,
                   MAX(threat_level) as max_threat_level
            FROM network_events 
            WHERE source_ip != dest_ip
            GROUP BY source_ip, dest_ip
            HAVING connection_count > 5
            ORDER BY connection_count DESC
            LIMIT 20
        """)
        
        results = cursor.fetchall()
        conn.close()
        
        if not results:
            print("🗺️  No significant network connections found")
            return
        
        print("\n🗺️  NETWORK COMMUNICATION MAP (Top 20)")
        print("="*70)
        
        for src, dst, count, threat in results:
            threat_emoji = "🔴" if threat == "CRITICAL" else "🟠" if threat == "HIGH" else "🟡" if threat == "MEDIUM" else "🟢"
            print(f"{threat_emoji} {src} → {dst} ({count} connections) [{threat}]")
    
    def export_report(self, filename='network_forensics_report.json'):
        """Export comprehensive forensics report"""
        conn = self.get_connection()
        
        # Get all events
        events_df = pd.read_sql_query("SELECT * FROM network_events ORDER BY timestamp", conn)
        
        # Get threat intelligence
        threat_df = pd.read_sql_query("SELECT * FROM threat_intelligence", conn)
        
        conn.close()
        
        if events_df.empty:
            print("📊 No data available for export")
            return
        
        # Create comprehensive report
        report = {
            'report_generated': datetime.now().isoformat(),
            'total_events': len(events_df),
            'unique_source_ips': events_df['source_ip'].nunique(),
            'unique_dest_ips': events_df['dest_ip'].nunique(),
            'threat_level_distribution': events_df['threat_level'].value_counts().to_dict(),
            'event_type_distribution': events_df['event_type'].value_counts().to_dict(),
            'protocol_distribution': events_df['protocol'].value_counts().to_dict(),
            'top_10_source_ips': events_df['source_ip'].value_counts().head(10).to_dict(),
            'top_10_dest_ips': events_df['dest_ip'].value_counts().head(10).to_dict(),
            'hourly_activity': events_df.groupby(pd.to_datetime(events_df['timestamp']).dt.hour).size().to_dict()
        }
        
        # Save report
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"📄 Forensics report exported to: {filename}")
        print(f"   📊 Total events analyzed: {report['total_events']}")
        print(f"   🌐 Unique source IPs: {report['unique_source_ips']}")
        print(f"   🎯 Unique destination IPs: {report['unique_dest_ips']}")

def main():
    parser = argparse.ArgumentParser(description='Advanced Network Forensics & Analytics')
    parser.add_argument('--timeline', action='store_true', help='Generate threat timeline')
    parser.add_argument('--threats', type=int, default=10, help='Analyze top N threatening IPs')
    parser.add_argument('--protocols', action='store_true', help='Analyze protocol distribution')
    parser.add_argument('--network-map', action='store_true', help='Generate network communication map')
    parser.add_argument('--export', type=str, help='Export forensics report to file')
    parser.add_argument('--all', action='store_true', help='Run all analyses')
    parser.add_argument('--enrich', type=str, help="Get geolocation and reputation data for a single IP address.")
    parser.add_argument('--check-api', action='store_true', help="Check if the AbuseIPDB API key is working.")

    args = parser.parse_args()

    forensics = NetworkForensics()

    if args.check_api:
        print("🔍 Checking AbuseIPDB API key...")
        if not ABUSEIPDB_API_KEY:
            print("❌ FAILURE: AbuseIPDB API key is not set in the script.")
            return
        
        # Use a well-known, non-threatening IP for the check
        test_ip = "8.8.8.8" 
        reputation = check_ip_reputation(test_ip)
        
        if "API request error" in reputation or "Invalid API key" in reputation:
            print(f"❌ FAILURE: API check failed. Response: {reputation}")
        else:
            print("✅ SUCCESS: API key is working correctly.")
            print(f"   Test IP ({test_ip}) Reputation: {reputation}")
        return


    if args.all:
        print("🔍 Running complete forensics analysis...")
        forensics.analyze_top_threats(args.threats)
        forensics.protocol_analysis()
        forensics.generate_network_map()
        if args.export or True:  # Default export when running all
            # Enhance the top IPs report with geolocation data
            print("\n--- Top 10 Source IPs (with Geolocation) ---")
            # This part is illustrative. A full implementation would fetch this data.
            # For now, we just call the function to show how it would work.
            # A real implementation would integrate this into the analysis functions.
            conn = forensics.get_connection()
            df = pd.read_sql_query("SELECT source_ip, COUNT(*) as count FROM network_events GROUP BY source_ip ORDER BY count DESC LIMIT 10", conn)
            conn.close()
            for index, row in df.iterrows():
                ip = row['source_ip']
                count = row['count']
                location = geolocate_ip(ip)
                print(f"  {ip:<18} | {count:<5} | {location}")

            forensics.export_report(args.export or 'network_forensics_report.json')
        try:
            forensics.generate_threat_timeline()
        except ImportError:
            print("📊 Timeline visualization requires matplotlib and pandas")
            print("Install with: pip3 install matplotlib pandas")
    else:
        if args.threats:
            forensics.analyze_top_threats(args.threats)
        if args.protocols:
            forensics.protocol_analysis()
        if args.network_map:
            forensics.generate_network_map()
        if args.timeline:
            forensics.generate_threat_timeline()
        if args.export:
            forensics.export_report(args.export)
        if args.enrich:
            ip_to_check = args.enrich
            print(f"--- Enrichment Report for {ip_to_check} ---")
            print(f"  [+] Geolocation: {geolocate_ip(ip_to_check)}")
            print(f"  [+] Reputation: {check_ip_reputation(ip_to_check)}")
            print("--- End of Report ---")

if __name__ == "__main__":
    main()
