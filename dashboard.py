from flask import Flask, render_template, send_from_directory
import sqlite3
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import io
import base64
from datetime import datetime
import requests
import ipaddress
import networkx as nx
import plotly.graph_objects as go
import plotly.express as px
from collections import defaultdict
import json

app = Flask(__name__)

DB_PATH = 'network_analysis.db'

# Modern dark theme for charts with Gen-Z colors
plt.style.use('dark_background')
VIBRANT_COLORS = ['#00f5d4', '#ff006e', '#8338ec', '#ffbe0b', '#fb5607', '#3a86ff']
plt.rcParams['axes.prop_cycle'] = plt.cycler(color=VIBRANT_COLORS)
plt.rcParams['figure.facecolor'] = '#0d1117'
plt.rcParams['axes.facecolor'] = '#161b22'

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def generate_plot(df, plot_type='pie', title='', xlabel='', ylabel=''):
    """Generates a modern styled plot with better clarity and labels."""
    if df.empty:
        return None
    
    # Adjust figure size based on chart type for better visibility
    if plot_type == 'line':
        fig, ax = plt.subplots(figsize=(14, 6))  # Wider for timeline
    elif plot_type == 'barh':
        fig, ax = plt.subplots(figsize=(12, 8))  # Taller for horizontal bars
    else:
        fig, ax = plt.subplots(figsize=(12, 7))
        
    fig.patch.set_facecolor('#0d1117')
    ax.set_facecolor('#161b22')
    
    if plot_type == 'pie':
        # Create pie chart with better label positioning
        explode = [0.08 if i == 0 else 0.02 for i in range(len(df))]  # Explode slices more
        
        wedges, texts, autotexts = ax.pie(
            df, 
            labels=None,  # We'll add custom labels
            autopct=lambda pct: f'{pct:.1f}%\n({int(pct/100.*df.sum())} events)' if pct > 3 else '',
            startangle=140,  # Better starting angle to separate slices
            colors=VIBRANT_COLORS,
            textprops={'fontsize': 11, 'weight': 'bold'},
            explode=explode,
            shadow=True,
            pctdistance=0.75  # Move percentage labels closer to center
        )
        
        # Style the percentage text
        for autotext in autotexts:
            autotext.set_color('black')
            autotext.set_fontsize(11)
            autotext.set_weight('bold')
        
        # Add labels with lines connecting to slices
        ax.legend(wedges, [f'{label}\n{int(value):,} events' for label, value in zip(df.index, df.values)],
                  title="Threat Levels",
                  loc="center left",
                  bbox_to_anchor=(1, 0, 0.5, 1),
                  fontsize=12,
                  title_fontsize=13,
                  framealpha=0.9,
                  facecolor='#161b22',
                  edgecolor='#00f5d4',
                  labelcolor='white')
        
        ax.axis('equal')
        
    elif plot_type == 'bar':
        bars = ax.bar(range(len(df)), df.values, color=VIBRANT_COLORS[:len(df)], 
                      edgecolor='white', linewidth=1.5, alpha=0.9)
        # Add value labels on top of bars
        for i, (bar, value) in enumerate(zip(bars, df.values)):
            height = bar.get_height()
            ax.text(bar.get_x() + bar.get_width()/2., height,
                   f'{int(value):,}',
                   ha='center', va='bottom', color='white', fontsize=12, fontweight='bold')
        
        ax.set_xticks(range(len(df)))
        # Make labels more readable with better rotation and size
        ax.set_xticklabels(df.index, rotation=30, ha='right', color='white', fontsize=13, fontweight='600')
        ax.set_ylabel(ylabel if ylabel else 'Event Count', color='#00f5d4', fontsize=14, fontweight='bold')
        ax.tick_params(colors='white', labelsize=12, pad=8)
        ax.spines['bottom'].set_color('#00f5d4')
        ax.spines['left'].set_color('#00f5d4')
        ax.spines['top'].set_visible(False)
        ax.spines['right'].set_visible(False)
        ax.grid(axis='y', alpha=0.2, color='#30363d', linestyle='--')
        # Add more bottom margin for labels
        plt.subplots_adjust(bottom=0.15)
        
    elif plot_type == 'line':
        line = ax.plot(df.index, df.values, color='#00f5d4', linewidth=4, marker='o', 
                      markersize=10, markerfacecolor='#ff006e', markeredgecolor='white', 
                      markeredgewidth=2.5, label='Threat Events')
        
        # Add value labels only on significant points to avoid clutter
        max_labels = 8
        if len(df) > max_labels:
            # Show labels only for every nth point
            step = len(df) // max_labels
            for i, (x, y) in enumerate(zip(df.index, df.values)):
                if i % step == 0 or i == len(df) - 1:  # Show first, last, and every nth
                    ax.annotate(f'{int(y)}', xy=(i, y), xytext=(0, 10), 
                               textcoords='offset points', ha='center', 
                               color='white', fontsize=10, fontweight='bold',
                               bbox=dict(boxstyle='round,pad=0.3', facecolor='#161b22', 
                                       edgecolor='#00f5d4', alpha=0.8))
        else:
            # Show all labels if not too many points
            for i, (x, y) in enumerate(zip(df.index, df.values)):
                ax.annotate(f'{int(y)}', xy=(i, y), xytext=(0, 10), 
                           textcoords='offset points', ha='center', 
                           color='white', fontsize=10, fontweight='bold',
                           bbox=dict(boxstyle='round,pad=0.3', facecolor='#161b22', 
                                   edgecolor='#00f5d4', alpha=0.8))
        
        ax.fill_between(range(len(df)), df.values, alpha=0.3, color='#00f5d4')
        ax.grid(True, alpha=0.2, color='#30363d', linestyle='--', linewidth=1)
        ax.set_ylabel(ylabel if ylabel else 'Number of Threats', color='#00f5d4', fontsize=13, fontweight='bold')
        ax.set_xlabel(xlabel if xlabel else 'Time', color='#00f5d4', fontsize=13, fontweight='bold')
        
        # Better X-axis label management
        if len(df) > 15:
            # Show only every nth label to avoid clutter
            step = max(1, len(df) // 10)
            tick_positions = list(range(0, len(df), step))
            if len(df) - 1 not in tick_positions:
                tick_positions.append(len(df) - 1)  # Always show last
            ax.set_xticks(tick_positions)
            ax.set_xticklabels([df.index[i] for i in tick_positions], rotation=45, ha='right', fontsize=10)
        else:
            ax.set_xticks(range(len(df)))
            ax.set_xticklabels(df.index, rotation=45, ha='right', fontsize=10)
        
        ax.tick_params(colors='white', labelsize=11)
        ax.spines['bottom'].set_color('#00f5d4')
        ax.spines['left'].set_color('#00f5d4')
        ax.spines['top'].set_visible(False)
        ax.spines['right'].set_visible(False)
        ax.legend(loc='upper left', framealpha=0.8, facecolor='#161b22', 
                 edgecolor='#00f5d4', fontsize=11)
        
    elif plot_type == 'barh':
        bars = ax.barh(range(len(df)), df.values, color=VIBRANT_COLORS[:len(df)], 
                      edgecolor='white', linewidth=1.5, alpha=0.9)
        # Add value labels at end of bars
        for i, (bar, value) in enumerate(zip(bars, df.values)):
            width = bar.get_width()
            ax.text(width, bar.get_y() + bar.get_height()/2.,
                   f'  {int(value):,} events',
                   ha='left', va='center', color='white', fontsize=11, fontweight='bold')
        
        ax.set_yticks(range(len(df)))
        ax.set_yticklabels(df.index, color='white', fontsize=12)
        ax.set_xlabel(xlabel if xlabel else 'Event Count', color='#00f5d4', fontsize=13, fontweight='bold')
        ax.tick_params(colors='white', labelsize=11)
        ax.invert_yaxis()
        ax.spines['bottom'].set_color('#00f5d4')
        ax.spines['left'].set_color('#00f5d4')
        ax.spines['top'].set_visible(False)
        ax.spines['right'].set_visible(False)
        ax.grid(axis='x', alpha=0.2, color='#30363d', linestyle='--')

    ax.set_title(title, color='#00f5d4', fontsize=20, fontweight='bold', pad=20)
    plt.tight_layout()
    
    # Save plot to a memory buffer with higher DPI for better quality
    buf = io.BytesIO()
    plt.savefig(buf, format='png', facecolor='#0d1117', edgecolor='none', bbox_inches='tight', dpi=120)
    buf.seek(0)
    img_str = base64.b64encode(buf.read()).decode('utf-8')
    plt.close(fig)
    return img_str

def generate_network_graph(events_df):
    """
    Generates an interactive 3D network attack graph showing IP relationships.
    Shows who attacks whom with threat-based coloring and sizing.
    """
    if events_df.empty:
        return None
    
    # Build directed graph (source -> destination)
    G = nx.DiGraph()
    
    # Track attack statistics per IP
    ip_stats = defaultdict(lambda: {
        'total_attacks': 0,
        'threat_level': 'LOW',
        'event_types': set(),
        'protocols': set(),
        'is_source': False,
        'is_dest': False
    })
    
    # Add edges with weights (number of connections)
    edge_weights = defaultdict(int)
    
    for _, row in events_df.iterrows():
        src = row['source_ip']
        dst = row['dest_ip']
        threat = row['threat_level']
        event_type = row['event_type']
        protocol = row['protocol']
        
        # Track edge weights
        edge_weights[(src, dst)] += 1
        
        # Update source IP stats
        ip_stats[src]['total_attacks'] += 1
        ip_stats[src]['is_source'] = True
        ip_stats[src]['event_types'].add(event_type)
        ip_stats[src]['protocols'].add(protocol)
        if threat == 'CRITICAL' or (threat == 'HIGH' and ip_stats[src]['threat_level'] != 'CRITICAL'):
            ip_stats[src]['threat_level'] = threat
        elif threat == 'HIGH' and ip_stats[src]['threat_level'] == 'MEDIUM':
            ip_stats[src]['threat_level'] = threat
        elif threat == 'MEDIUM' and ip_stats[src]['threat_level'] == 'LOW':
            ip_stats[src]['threat_level'] = threat
        
        # Update destination IP stats
        ip_stats[dst]['is_dest'] = True
        ip_stats[dst]['protocols'].add(protocol)
    
    # Add edges to graph
    for (src, dst), weight in edge_weights.items():
        G.add_edge(src, dst, weight=weight)
    
    # Generate 3D layout using spring layout
    pos = nx.spring_layout(G, dim=3, k=0.5, iterations=50, seed=42)
    
    # Prepare node data
    node_x, node_y, node_z = [], [], []
    node_text = []
    node_color = []
    node_size = []
    
    # Color mapping for threat levels
    threat_colors = {
        'CRITICAL': '#ff006e',  # Hot pink
        'HIGH': '#fb5607',      # Orange
        'MEDIUM': '#ffbe0b',    # Yellow
        'LOW': '#00f5d4'        # Cyan
    }
    
    for node in G.nodes():
        x, y, z = pos[node]
        node_x.append(x)
        node_y.append(y)
        node_z.append(z)
        
        stats = ip_stats[node]
        
        # Create hover text with detailed info
        role = []
        if stats['is_source']:
            role.append("Attacker")
        if stats['is_dest']:
            role.append("Target")
        role_str = " & ".join(role) if role else "Node"
        
        hover_info = f"<b>{node}</b><br>"
        hover_info += f"Role: {role_str}<br>"
        hover_info += f"Threat Level: {stats['threat_level']}<br>"
        hover_info += f"Total Attacks: {stats['total_attacks']}<br>"
        hover_info += f"Event Types: {', '.join(list(stats['event_types'])[:3])}<br>"
        hover_info += f"Protocols: {', '.join(stats['protocols'])}"
        
        node_text.append(hover_info)
        
        # Color by threat level
        node_color.append(threat_colors.get(stats['threat_level'], '#00f5d4'))
        
        # Size by number of attacks (normalize between 10 and 50)
        size = min(10 + stats['total_attacks'] * 2, 50)
        node_size.append(size)
    
    # Prepare edge data (attack connections)
    edge_x, edge_y, edge_z = [], [], []
    edge_text = []
    
    for src, dst in G.edges():
        x0, y0, z0 = pos[src]
        x1, y1, z1 = pos[dst]
        
        # Add edge line (start -> end)
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])
        edge_z.extend([z0, z1, None])
    
    # Create Plotly 3D scatter plot for edges
    edge_trace = go.Scatter3d(
        x=edge_x, y=edge_y, z=edge_z,
        mode='lines',
        line=dict(color='rgba(125, 125, 125, 0.3)', width=2),
        hoverinfo='none',
        showlegend=False
    )
    
    # Create Plotly 3D scatter plot for nodes
    node_trace = go.Scatter3d(
        x=node_x, y=node_y, z=node_z,
        mode='markers+text',
        marker=dict(
            size=node_size,
            color=node_color,
            line=dict(color='#ffffff', width=1),
            opacity=0.9
        ),
        text=[ip.split('.')[-1] for ip in G.nodes()],  # Show last octet as label
        textposition="top center",
        textfont=dict(size=8, color='#ffffff'),
        hovertext=node_text,
        hoverinfo='text',
        showlegend=False
    )
    
    # Create legend traces for threat levels
    legend_traces = []
    for threat_level, color in threat_colors.items():
        legend_traces.append(go.Scatter3d(
            x=[None], y=[None], z=[None],
            mode='markers',
            marker=dict(size=10, color=color),
            name=threat_level,
            showlegend=True
        ))
    
    # Create figure
    fig = go.Figure(data=[edge_trace, node_trace] + legend_traces)
    
    # Update layout with dark theme
    fig.update_layout(
        title=dict(
            text="🕸️ Network Attack Graph - 3D Interactive Visualization",
            font=dict(size=20, color='#00f5d4', family='Inter, sans-serif'),
            x=0.5,
            xanchor='center'
        ),
        showlegend=True,
        legend=dict(
            title=dict(text="Threat Levels", font=dict(size=14, color='#ffffff')),
            bgcolor='rgba(13, 17, 23, 0.8)',
            bordercolor='#00f5d4',
            borderwidth=2,
            font=dict(size=12, color='#ffffff')
        ),
        scene=dict(
            xaxis=dict(showbackground=False, showgrid=False, showticklabels=False, title=''),
            yaxis=dict(showbackground=False, showgrid=False, showticklabels=False, title=''),
            zaxis=dict(showbackground=False, showgrid=False, showticklabels=False, title=''),
            bgcolor='#0d1117'
        ),
        paper_bgcolor='#0d1117',
        plot_bgcolor='#0d1117',
        hovermode='closest',
        margin=dict(l=0, r=0, b=0, t=60),
        height=800
    )
    
    # Convert to HTML
    graph_html = fig.to_html(full_html=False, include_plotlyjs='cdn', config={
        'displayModeBar': True,
        'displaylogo': False,
        'modeBarButtonsToRemove': ['pan3d', 'lasso3d', 'select3d']
    })
    
    return graph_html

def geolocate_ip(ip):
    """
    Geolocates a public IP address using the ip-api.com API.
    Caches results to avoid repeated lookups.
    """
    if not hasattr(geolocate_ip, "cache"):
        geolocate_ip.cache = {}

    if ip in geolocate_ip.cache:
        return geolocate_ip.cache[ip]

    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_multicast or addr.is_loopback or addr.is_unspecified:
            result = "Private/Local Network"
            geolocate_ip.cache[ip] = result
            return result
    except ValueError:
        return "Invalid IP Address"

    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=2)
        response.raise_for_status()
        data = response.json()
        if data['status'] == 'success':
            country = data.get('country', 'N/A')
            city = data.get('city', 'N/A')
            result = f"{city}, {country}"
        else:
            result = "Geolocation Failed"
        geolocate_ip.cache[ip] = result
        return result
    except requests.exceptions.RequestException:
        result = "Geolocation API Error"
        geolocate_ip.cache[ip] = result
        return result

@app.route('/')
def dashboard():
    conn = get_db_connection()
    
    # --- Summary ---
    try:
        events_df = pd.read_sql_query("SELECT * FROM network_events", conn)
    except:
        conn.close()
        return "<h1>No data in network_analysis.db yet. Start the sniffer first.</h1>"
    
    if events_df.empty:
        conn.close()
        return "<h1>No data in network_analysis.db yet. Start the sniffer first.</h1>"

    summary = {
        'report_generated': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'total_events': len(events_df),
        'unique_source_ips': events_df['source_ip'].nunique(),
        'threat_distribution': events_df['threat_level'].value_counts().to_dict(),
        'protocol_distribution': events_df['protocol'].value_counts().to_dict(),
    }

    # --- Top 10 Source IPs with Geolocation ---
    top_ips_df = events_df['source_ip'].value_counts().head(10).reset_index()
    top_ips_df.columns = ['ip', 'count']
    
    top_ips_data = {}
    for index, row in top_ips_df.iterrows():
        ip = row['ip']
        top_ips_data[ip] = {
            'count': row['count'],
            'location': geolocate_ip(ip)
        }

    # --- Recent Events ---
    recent_events_df = events_df.sort_values(by='timestamp', ascending=False).head(20)
    recent_events = recent_events_df.to_dict('records')

    conn.close()
    
    return render_template('index.html', summary=summary, top_ips=top_ips_data, recent_events=recent_events)

@app.route('/graphs')
def graphs():
    conn = get_db_connection()
    
    try:
        events_df = pd.read_sql_query("SELECT * FROM network_events", conn)
    except:
        conn.close()
        return "<h1>No data available for graphs. Start the sniffer first.</h1>"
    
    if events_df.empty:
        conn.close()
        return "<h1>No data available for graphs yet.</h1>"

    charts = {}
    
    # Threat Level Distribution (Pie Chart with counts)
    threat_dist = events_df['threat_level'].value_counts()
    charts['threat_levels'] = generate_plot(threat_dist, 'pie', '🔥 Threat Level Distribution')

    # Protocol Distribution (Bar Chart)
    protocol_dist = events_df['protocol'].value_counts()
    charts['protocols'] = generate_plot(protocol_dist, 'bar', '📡 Network Protocol Distribution', 
                                       xlabel='Protocol Type', ylabel='Number of Events')
    
    # Threats Over Time (Line Chart with better formatting)
    events_df['timestamp'] = pd.to_datetime(events_df['timestamp'])
    hourly_threats = events_df.set_index('timestamp').resample('H').size()
    # Format datetime index for better readability
    hourly_threats.index = hourly_threats.index.strftime('%m-%d %H:%M')
    charts['threats_over_time'] = generate_plot(hourly_threats, 'line', 
                                                '📈 Threat Activity Timeline (Hourly)',
                                                xlabel='Date & Time (Hour)',
                                                ylabel='Threats Detected')
    
    # Top Event Types (Horizontal Bar Chart)
    event_types = events_df['event_type'].value_counts().head(10)
    charts['event_types'] = generate_plot(event_types, 'barh', '🎯 Top 10 Threat Event Types',
                                         xlabel='Number of Occurrences')

    conn.close()
    
    return render_template('graphs.html', charts=charts)

@app.route('/network-graph')
def network_graph():
    """Interactive 3D network attack graph visualization"""
    conn = get_db_connection()
    
    try:
        events_df = pd.read_sql_query("SELECT * FROM network_events", conn)
    except:
        conn.close()
        return "<h1>No data available yet. Start the sniffer first.</h1>"
    
    if events_df.empty:
        conn.close()
        return "<h1>No data available yet. Start the sniffer first.</h1>"
    
    # Generate network graph
    network_graph_html = generate_network_graph(events_df)
    
    # Get summary statistics
    summary = {
        'total_connections': len(events_df),
        'unique_sources': events_df['source_ip'].nunique(),
        'unique_destinations': events_df['dest_ip'].nunique(),
        'threat_distribution': events_df['threat_level'].value_counts().to_dict(),
    }
    
    conn.close()
    
    return render_template('network_graph.html', 
                         network_graph=network_graph_html,
                         summary=summary)

if __name__ == '__main__':
    print("="*50)
    print("🛡️ Starting Network Security Dashboard...")
    print("🌍 Open your browser and go to: http://127.0.0.1:5000")
    print("📊 Network Graph: http://127.0.0.1:5000/network-graph")
    print("="*50)
    app.run(debug=True)
