# 🛡️ Advanced Network Packet Sniffer - Technical Report

## 📋 Table of Contents
1. [Project Overview](#project-overview)
2. [System Architecture](#system-architecture)
3. [Core Technologies](#core-technologies)
4. [How It Works](#how-it-works)
5. [Key Features Implementation](#key-features-implementation)
6. [3D Network Graph Visualization](#3d-network-graph-visualization)
7. [Database Schema](#database-schema)
8. [Web Dashboard Architecture](#web-dashboard-architecture)
9. [Security Analysis Algorithms](#security-analysis-algorithms)

---

## 🎯 Project Overview

This project is a **real-time network security monitoring system** that captures and analyzes network traffic to detect potential security threats. It consists of three main components:

1. **Packet Sniffer** (`project_sniffer.py`) - Captures and analyzes network packets in real-time
2. **Forensics Tool** (`network_forensics.py`) - Performs post-capture analysis and generates reports
3. **Web Dashboard** (`dashboard.py`) - Visualizes security data through an interactive web interface with **3D network attack graph**

---

## 🏗️ System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    NETWORK TRAFFIC                          │
└──────────────────┬──────────────────────────────────────────┘
                   │
                   ▼
┌─────────────────────────────────────────────────────────────┐
│              PACKET SNIFFER (project_sniffer.py)            │
│  - Captures packets using Scapy                             │
│  - Analyzes threat patterns                                 │
│  - Stores events in SQLite database                         │
└──────────────────┬──────────────────────────────────────────┘
                   │
                   ▼
┌─────────────────────────────────────────────────────────────┐
│              SQLite DATABASE (network_analysis.db)          │
│  - network_events table                                     │
│  - threat_intelligence table                                │
└──────────────────┬──────────────────────────────────────────┘
                   │
        ┌──────────┴──────────┐
        ▼                     ▼
┌──────────────────┐  ┌──────────────────────────┐
│  FORENSICS TOOL  │  │  WEB DASHBOARD           │
│  (CLI Reports)   │  │  - 2D Charts             │
└──────────────────┘  │  - 3D Network Graph ⭐   │
                      │  - Interactive Analysis  │
                      └──────────────────────────┘
```│  (CLI Reports)   │  │  (Web Interface) │
└──────────────────┘  └──────────────────┘
```

---

## 🔧 Core Technologies

### 1. **Scapy** (Network Packet Manipulation)
- **Purpose**: Low-level network packet capture and analysis
- **What it does**:
  - Captures raw network packets from the network interface
  - Decodes packets into layers (IP, TCP, UDP, ICMP, etc.)
  - Extracts packet headers and payloads
  - Filters traffic by protocol
- **Why we use it**: Provides programmatic access to network traffic without needing specialized hardware

```python
# Example: Scapy captures packets in real-time
sniff(iface=interface, prn=process_packet, filter="tcp or udp or icmp")
```

### 2. **SQLite3** (Database)
- **Purpose**: Persistent storage of security events
- **What it does**:
  - Stores detected threats with timestamps
  - Maintains threat intelligence data
  - Enables historical analysis
  - Allows complex queries for forensics
- **Why we use it**: Lightweight, serverless, and perfect for local data storage

**Database Tables:**
```sql
network_events:
- id (Primary Key)
- timestamp
- event_type
- source_ip
- dest_ip
- source_port
- dest_port
- protocol
- threat_level
- description
- payload_hash
```

### 3. **Flask** (Web Framework)
- **Purpose**: Powers the web-based dashboard
- **What it does**:
  - Creates HTTP routes (`/` for dashboard, `/graphs` for analytics)
  - Serves HTML templates with dynamic data
  - Handles real-time data refresh
  - Manages web server operations
- **Why we use it**: Lightweight Python web framework, easy to learn and deploy

```python
@app.route('/')
def dashboard():
    # Fetches data from database
    # Renders HTML template with data
    return render_template('index.html', data=data)
```

### 4. **Pandas** (Data Analysis)
- **Purpose**: Data manipulation and analysis
- **What it does**:
  - Loads database records into DataFrames (spreadsheet-like structures)
  - Performs aggregations (counting events, grouping by IP, etc.)
  - Filters and sorts data
  - Generates statistics for reports
- **Why we use it**: Makes complex data operations simple with one-line commands

```python
# Example: Count events by threat level
threat_distribution = events_df['threat_level'].value_counts()
```

### 5. **Matplotlib** (Data Visualization)
- **Purpose**: Creates charts and graphs
- **What it does**:
  - Generates pie charts (threat level distribution)
  - Creates bar charts (protocol distribution)
  - Draws line graphs (threats over time)
  - Customizes colors, labels, and styling
- **Why we use it**: Industry-standard Python plotting library with extensive customization

```python
# Example: Create a pie chart
plt.pie(data, labels=labels, autopct='%1.1f%%', colors=colors)
```

### 6. **Requests** (HTTP Client)
- **Purpose**: Makes API calls to external services
- **What it does**:
  - Calls IP geolocation API (ip-api.com)
  - Calls threat intelligence API (AbuseIPDB)
  - Fetches real-time data from web services
  - Handles HTTP requests/responses
- **Why we use it**: Simple, elegant HTTP library for Python

```python
# Example: Get IP geolocation
response = requests.get(f"http://ip-api.com/json/{ip}")
location = response.json()
```

### 7. **NetworkX** (Graph Analysis) ⭐ NEW
- **Purpose**: Network graph construction and analysis
- **What it does**:
  - Builds directed graphs (attack source → target)
  - Calculates network relationships between IPs
  - Generates 3D graph layouts using spring layout algorithm
  - Analyzes network topology (who attacks whom)
- **Why we use it**: Industry-standard library for complex network analysis

```python
# Example: Build attack graph
G = nx.DiGraph()
G.add_edge(source_ip, dest_ip, weight=connection_count)
pos = nx.spring_layout(G, dim=3, k=0.5, iterations=50)
```

### 8. **Plotly** (Interactive 3D Visualization) ⭐ NEW
- **Purpose**: Creates interactive, web-based 3D visualizations
- **What it does**:
  - Renders 3D scatter plots with rotation/zoom/pan
  - Creates interactive network graphs viewable in browser
  - Supports hover tooltips with detailed information
  - Generates production-quality visualizations
- **Why we use it**: Best-in-class library for interactive scientific visualizations

```python
# Example: Create 3D network graph
fig = go.Figure(data=[edge_trace, node_trace])
fig.update_layout(scene=dict(bgcolor='#0d1117'))
graph_html = fig.to_html()
```

---

## 🕸️ 3D Network Graph Visualization

### What Is It?
The **Network Attack Graph** is an **interactive 3D visualization** that shows relationships between IP addresses in your network. It answers the question: **"Who is attacking whom?"**

### How It Works:

#### Step 1: Graph Construction
```python
# Build directed graph from network events
G = nx.DiGraph()

for event in network_events:
    source = event['source_ip']
    destination = event['dest_ip']
    
    # Add edge: source → destination
    G.add_edge(source, destination, weight=num_connections)
```

#### Step 2: Layout Generation
- Uses **Spring Layout Algorithm** (force-directed)
- IPs with many connections are pushed apart
- Connected IPs are pulled together
- Creates natural clustering of related IPs

```python
# Generate 3D positions for each IP
pos = nx.spring_layout(G, dim=3, k=0.5, iterations=50, seed=42)
# Returns: {ip_address: (x, y, z)}
```

#### Step 3: Visual Encoding

**Node (IP Address) Properties:**
- **Size**: Larger nodes = more attack activity
- **Color**: Threat level coding
  - 🔴 **Pink (#ff006e)**: CRITICAL threats
  - 🟠 **Orange (#fb5607)**: HIGH threats
  - 🟡 **Yellow (#ffbe0b)**: MEDIUM threats
  - 🔵 **Cyan (#00f5d4)**: LOW threats
- **Position**: 3D space coordinates (x, y, z)
- **Label**: Shows last octet of IP (e.g., ".42")

**Edge (Connection) Properties:**
- **Lines**: Connect source → destination
- **Width**: Thicker = more connections
- **Color**: Semi-transparent gray

#### Step 4: Interactive Features

When you open the graph:
- **Rotate**: Click and drag to spin the 3D graph
- **Zoom**: Scroll wheel to zoom in/out
- **Pan**: Right-click and drag to move view
- **Hover**: See detailed IP info (threat level, attack count, protocols)

### Technical Implementation:

```python
def generate_network_graph(events_df):
    # 1. Build graph structure
    G = nx.DiGraph()
    
    # 2. Track IP statistics
    for _, event in events_df.iterrows():
        src, dst = event['source_ip'], event['dest_ip']
        G.add_edge(src, dst)
        
        # Track: threat level, attack count, protocols
        ip_stats[src]['total_attacks'] += 1
        ip_stats[src]['threat_level'] = max_threat(event)
    
    # 3. Generate 3D layout
    pos = nx.spring_layout(G, dim=3)
    
    # 4. Create Plotly traces
    edge_trace = go.Scatter3d(
        x=[x0, x1], y=[y0, y1], z=[z0, z1],
        mode='lines', line=dict(color='gray')
    )
    
    node_trace = go.Scatter3d(
        x=node_x, y=node_y, z=node_z,
        mode='markers+text',
        marker=dict(size=node_sizes, color=node_colors)
    )
    
    # 5. Create figure
    fig = go.Figure(data=[edge_trace, node_trace])
    
    # 6. Return as HTML
    return fig.to_html()
```

### What You Can Learn From It:

1. **Attack Patterns**: See which IPs are attackers (many outgoing connections)
2. **Attack Targets**: Identify popular targets (many incoming connections)
3. **Network Clusters**: Groups of related IPs attacking together
4. **Threat Hotspots**: Areas with lots of red/orange nodes
5. **Isolated Threats**: Single IPs causing trouble

### Use Cases:

- **Faculty Presentation**: Rotate the 3D graph to wow the audience! 🎓
- **Security Analysis**: Identify coordinated attacks from multiple sources
- **Network Mapping**: Understand your network topology visually
- **Incident Response**: Quickly spot unusual connection patterns

---

## 📊 Web Dashboard Architecture (Updated)

### Dashboard Pages:

1. **Main Dashboard** (`/`)
   - Summary statistics cards
   - Top 10 threatening IPs with geolocation
   - Recent 20 security events
   - Buttons to: Charts page, **3D Network Graph** ⭐

2. **Charts Page** (`/graphs`)
   - Threats over time (line chart)
   - Threat level distribution (pie chart)
   - Protocol distribution (bar chart)
   - Top event types (horizontal bar chart)
   - Button to: **3D Network Graph** ⭐

3. **3D Network Graph** (`/network-graph`) ⭐ **NEW**
   - Interactive 3D attack visualization
   - Network statistics summary
   - Instructions panel
   - Threat level legend
   - Auto-refresh every 30 seconds

### Backend Routes:

```python
@app.route('/')
def dashboard():
    # Main landing page
    
@app.route('/graphs')
def graphs():
    # 2D charts (Matplotlib)
    
@app.route('/network-graph')  # ⭐ NEW
def network_graph():
    # 3D interactive graph (Plotly + NetworkX)
    graph_html = generate_network_graph(events_df)
    return render_template('network_graph.html', network_graph=graph_html)
```

### Chart Generation Process:

**For 2D Charts (Matplotlib):**
```python
1. Query data from SQLite
   ↓
2. Load into Pandas DataFrame
   ↓
3. Aggregate/analyze (value_counts(), resample(), etc.)
   ↓
4. Create Matplotlib figure
   ↓
5. Customize styling (colors, labels, fonts)
   ↓
6. Save to memory buffer (BytesIO)
   ↓
7. Encode as Base64 string
   ↓
8. Embed in HTML: <img src="data:image/png;base64,{data}">
```

**For 3D Graph (Plotly):** ⭐ NEW
```python
1. Query network events from SQLite
   ↓
2. Build NetworkX directed graph
   ↓
3. Calculate 3D layout positions
   ↓
4. Create Plotly 3D scatter traces
   ↓
5. Apply threat-based styling
   ↓
6. Generate interactive HTML with Plotly.js
   ↓
7. Embed directly in template: {{ network_graph | safe }}
```

---

## 🎨 Graph Algorithms Used

### Spring Layout Algorithm (Force-Directed)

**Purpose**: Positions nodes in 3D space to minimize edge crossings

**How it works**:
1. Treat nodes as charged particles (repel each other)
2. Treat edges as springs (pull connected nodes together)
3. Simulate physics for 50 iterations
4. Reach equilibrium where forces balance

**Parameters**:
- `dim=3`: Generate 3D positions (x, y, z)
- `k=0.5`: Optimal distance between nodes
- `iterations=50`: Number of physics simulation steps
- `seed=42`: Random seed for reproducible layouts

### Threat Level Aggregation

```python
# Determine node color based on highest threat level
if any_event_is_CRITICAL:
    node_color = 'pink'
elif any_event_is_HIGH:
    node_color = 'orange'
elif any_event_is_MEDIUM:
    node_color = 'yellow'
else:
    node_color = 'cyan'
```

### Node Sizing Algorithm

```python
# Size proportional to attack activity
size = min(10 + total_attacks * 2, 50)
# min size: 10, max size: 50
# More attacks = bigger node (capped at 50)
```

---

## 🚀 Deployment Flow (Updated)

```bash
# Terminal 1: Start packet capture
sudo python3 project_sniffer.py

# Terminal 2: Start web dashboard
python3 dashboard.py

# Browser: View dashboard
http://127.0.0.1:5000              # Main dashboard
http://127.0.0.1:5000/graphs       # 2D charts
http://127.0.0.1:5000/network-graph  # 3D graph ⭐ NEW
```

---

## 📝 Technical Specifications (Updated)

- **Programming Language**: Python 3.8+
- **Database**: SQLite 3
- **Web Server**: Flask development server (port 5000)
- **Supported Protocols**: TCP, UDP, ICMP, ARP
- **Supported Platforms**: macOS, Linux, Windows (with admin/sudo privileges)
- **Network Interface**: Wi-Fi (en0) or Ethernet (en1)
- **Visualization Libraries**: Matplotlib (2D), Plotly (3D) ⭐, NetworkX (graphs) ⭐

---

## 🔬 Future Technical Enhancements

1. **Machine Learning**: Train models on captured data for AI-based threat detection
2. **Distributed Architecture**: Support multiple sensors feeding central dashboard
3. **Real-time WebSocket Updates**: Remove page refresh requirement ⭐
4. **Geographic 3D Globe**: Show attacks on 3D Earth map ⭐
5. **Time-lapse Animation**: Replay attacks over time in 3D ⭐
6. **Graph Clustering**: Auto-detect attack groups using community detection algorithms
7. **Packet Replay**: Save and replay suspicious packet sequences
8. **Advanced Filtering**: BPF (Berkeley Packet Filter) syntax support

---

*This technical report provides a comprehensive overview of the system architecture, technologies, and implementation details of the Advanced Network Packet Sniffer project, including the cutting-edge 3D Network Attack Graph visualization.*

  - Calls IP geolocation API (ip-api.com)
  - Calls threat intelligence API (AbuseIPDB)
  - Fetches real-time data from web services
  - Handles HTTP requests/responses
- **Why we use it**: Simple, elegant HTTP library for Python

```python
# Example: Get IP geolocation
response = requests.get(f"http://ip-api.com/json/{ip}")
location = response.json()
```

---

## ⚙️ How It Works

### Phase 1: Packet Capture (Real-Time)

1. **Interface Detection**
   ```python
   # Auto-detects active network interface
   interface = get_active_interface()  # e.g., "en0" on Mac
   ```

2. **Packet Sniffing**
   ```python
   # Scapy captures packets in real-time
   sniff(iface="en0", prn=process_packet, filter="tcp or udp")
   ```

3. **Packet Processing**
   - Each captured packet is passed to `process_packet()` function
   - Packet headers are extracted (source IP, destination IP, ports, protocol)
   - Payload is analyzed for suspicious content

### Phase 2: Threat Detection

The sniffer uses multiple detection algorithms running simultaneously:

#### 1. **Login Attempt Detection**
- **How it works**: Monitors for keywords like "password", "login", "auth" in packet payloads
- **Tracking**: Counts attempts per IP address
- **Threshold**: Flags IPs with 5+ login attempts in 5 minutes
- **Use case**: Detects brute force attacks

```python
if "password" in payload:
    login_attempts[source_ip].append(current_time)
    if len(login_attempts[source_ip]) >= 5:
        # ALERT: Multiple login attempts
```

#### 2. **Port Scanning Detection**
- **How it works**: Tracks number of unique destination ports per source IP
- **Threshold**: Flags IPs connecting to 10+ unusual ports
- **Use case**: Detects reconnaissance activity

```python
port_usage[source_ip].add(destination_port)
if len(port_usage[source_ip]) > 10:
    # ALERT: Port scanning detected
```

#### 3. **DNS Tunneling Detection**
- **How it works**: Counts DNS requests (port 53) per IP per minute
- **Threshold**: Flags IPs making 20+ DNS requests/minute
- **Use case**: Detects covert data exfiltration through DNS

```python
dns_requests[source_ip].append(current_time)
if len(dns_requests[source_ip]) > 20:
    # ALERT: Possible DNS tunneling
```

#### 4. **Payload Entropy Analysis**
- **How it works**: Calculates Shannon entropy of packet payload
- **Formula**: `entropy = -Σ(p * log2(p))` where p is byte frequency
- **Threshold**: Entropy > 7.5 indicates encryption/compression
- **Use case**: Detects encrypted malicious payloads

```python
entropy = analyze_payload_entropy(payload)
if entropy > 7.5:
    # ALERT: High entropy (possible encryption)
```

#### 5. **Protocol Anomaly Detection**
- **Checks**:
  - Unusual TCP flag combinations (e.g., SYN+FIN together)
  - Abnormal TTL values (< 32 or > 128)
  - IP fragmentation
  - XMAS scan patterns
- **Use case**: Detects network scanning tools

#### 6. **Behavioral Analysis**
- **How it works**: Builds a baseline of normal activity per IP
- **Tracking**: Records packet timing patterns, port usage over time
- **Detection**: Flags 200%+ deviation from baseline
- **Use case**: Detects anomalous behavior changes

### Phase 3: Data Storage

All detected events are logged to SQLite database:

```python
def log_to_database(event_type, src_ip, dst_ip, ...):
    cursor.execute('''INSERT INTO network_events VALUES (...)''')
    conn.commit()
```

---

## 🎨 Web Dashboard Architecture

### Frontend (HTML/CSS)
- **Technology**: Pure HTML5 + CSS3 (no JavaScript frameworks)
- **Design**: Modern "Gen-Z" dark theme with glassmorphism
- **Features**:
  - Auto-refresh every 5 seconds (`<meta http-equiv="refresh" content="5">`)
  - Responsive grid layout (CSS Grid + Flexbox)
  - Gradient text effects
  - Animated hover states

### Backend (Flask)
- **Route 1**: `/` (Main Dashboard)
  - Queries database for summary stats
  - Gets top 10 threatening IPs
  - Fetches geolocation for public IPs
  - Displays recent 20 events

- **Route 2**: `/graphs` (Graphical Analysis)
  - Generates 4 charts dynamically
  - Converts charts to Base64-encoded PNG images
  - Embeds images directly in HTML

### Chart Generation Process

```python
1. Query data from SQLite
   ↓
2. Load into Pandas DataFrame
   ↓
3. Aggregate/analyze (value_counts(), resample(), etc.)
   ↓
4. Create Matplotlib figure
   ↓
5. Customize styling (colors, labels, fonts)
   ↓
6. Save to memory buffer (BytesIO)
   ↓
7. Encode as Base64 string
   ↓
8. Embed in HTML: <img src="data:image/png;base64,{data}">
```

---

## 📊 IP Geolocation & Threat Intelligence

### IP Geolocation (ip-api.com)
- **Purpose**: Identifies geographic location of IP addresses
- **Process**:
  1. Extract IP from network event
  2. Check if private/local (skip API call)
  3. Send HTTP GET request to `ip-api.com/json/{ip}`
  4. Parse JSON response for city, country, ISP
  5. Cache result to avoid repeated lookups
- **Rate Limit**: 45 requests/minute (free tier)

### Threat Intelligence (AbuseIPDB)
- **Purpose**: Checks if IP is on known malicious actors database
- **Process**:
  1. Make authenticated API request with API key
  2. Receive abuse confidence score (0-100%)
  3. Flag IPs with score > 0 as malicious
- **Rate Limit**: 1000 requests/day (free tier)

---

## 🔐 Security Thresholds

| Detection Type | Threshold | Time Window | Severity |
|----------------|-----------|-------------|----------|
| Login Attempts | 5 attempts | 5 minutes | CRITICAL |
| Port Scanning | 10 ports | 60 seconds | MEDIUM |
| DNS Tunneling | 20 requests | 60 seconds | HIGH |
| Data Transfer | 10 MB | Session | HIGH |
| Payload Entropy | > 7.5 | Per packet | MEDIUM |
| Behavioral Deviation | 200% | 1 hour | HIGH |

---

## 📈 Performance Optimizations

1. **Caching**: IP geolocation results cached in memory
2. **Threading**: Uses thread locks for concurrent database access
3. **Data Cleanup**: Old tracking data removed periodically (every hour)
4. **Efficient Queries**: Database indexes on timestamp and source_ip
5. **Lazy Loading**: Charts generated only when graphs page is accessed

---

## 🚀 Deployment Flow

```bash
# Terminal 1: Start packet capture
sudo python3 project_sniffer.py

# Terminal 2: Start web dashboard
python3 dashboard.py

# Browser: View dashboard
http://127.0.0.1:5000
```

---

## 🎓 Key Learning Outcomes

1. **Network Security**: Understanding packet structure, protocols, and attack patterns
2. **Python Programming**: Advanced data structures, threading, database operations
3. **Web Development**: Full-stack development with Flask, HTML/CSS
4. **Data Analysis**: Using Pandas and Matplotlib for security analytics
5. **System Integration**: Connecting multiple components (capture → storage → visualization)

---

## 📝 Technical Specifications

- **Programming Language**: Python 3.8+
- **Database**: SQLite 3
- **Web Server**: Flask development server (port 5000)
- **Supported Protocols**: TCP, UDP, ICMP, ARP
- **Supported Platforms**: macOS, Linux, Windows (with admin/sudo privileges)
- **Network Interface**: Wi-Fi (en0) or Ethernet (en1)

---

## 🔬 Future Technical Enhancements

1. **Machine Learning**: Train models on captured data for AI-based threat detection
2. **Distributed Architecture**: Support multiple sensors feeding central dashboard
3. **Real-time Alerts**: WebSocket integration for instant notifications
4. **Packet Replay**: Save and replay suspicious packet sequences
5. **Advanced Filtering**: BPF (Berkeley Packet Filter) syntax support

---

*This technical report provides a comprehensive overview of the system architecture, technologies, and implementation details of the Advanced Network Packet Sniffer project.*
