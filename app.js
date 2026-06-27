// PCAPdroid Desktop App Logic

// --- Global Application State ---
const state = {
  isCaptureActive: true,
  isPcapMode: false,
  totalBytes: 0,
  downloadedBytes: 0,
  uploadedBytes: 0,
  connections: [],        // List of all active/closed connections
  dnsQueries: [],         // DNS query history log
  firewallRules: [],      // Block rules list
  selectedConnection: null,
  activeTab: 'connections',
  activeDrawerTab: 'drawer-general',
  throughputHistory: [],  // Bandwidth history for chart (last 30 ticks)
  appStats: {},           // Aggregated metrics per application
  simTimer: null,         // Interval timer for simulator
  chartTimer: null,       // Interval timer for chart update
  pcapFileData: null,     // Binary array buffer of loaded PCAP
  blockedCount: 0,
  activeWebsockets: 0,
};

// --- Mock Applications Database ---
const APPS = {
  'Chrome': { icon: 'fa-brands fa-chrome', color: '#4285f4', totalDown: 0, totalUp: 0, activeConns: 0, blocked: false },
  'Discord': { icon: 'fa-brands fa-discord', color: '#5865f2', totalDown: 0, totalUp: 0, activeConns: 0, blocked: false },
  'Spotify': { icon: 'fa-brands fa-spotify', color: '#1db954', totalDown: 0, totalUp: 0, activeConns: 0, blocked: false },
  'Steam': { icon: 'fa-brands fa-steam', color: '#171a21', totalDown: 0, totalUp: 0, activeConns: 0, blocked: false },
  'Slack': { icon: 'fa-brands fa-slack', color: '#4a154b', totalDown: 0, totalUp: 0, activeConns: 0, blocked: false },
  'System': { icon: 'fa-solid fa-gears', color: '#71717a', totalDown: 0, totalUp: 0, activeConns: 0, blocked: false },
};

// Common ports list for fallback identification
const PORT_MAP = {
  80: { proto: 'HTTP', label: 'TCP' },
  443: { proto: 'HTTPS', label: 'TLS' },
  53: { proto: 'DNS', label: 'DNS' },
  8080: { proto: 'HTTP-Alt', label: 'TCP' },
  123: { proto: 'NTP', label: 'UDP' },
  445: { proto: 'SMB', label: 'TCP' },
  22: { proto: 'SSH', label: 'TCP' },
};

// --- Simulated Hosts Database ---
const SIMULATED_DESTINATIONS = [
  { app: 'Chrome', host: 'github.com', ip: '140.82.121.4', port: 443, proto: 'TLS', country: 'United States 🇺🇸', asn: 'AS36459', isp: 'GitHub, Inc.' },
  { app: 'Chrome', host: 'google.com', ip: '172.217.16.142', port: 443, proto: 'TLS', country: 'United States 🇺🇸', asn: 'AS15169', isp: 'Google LLC' },
  { app: 'Chrome', host: 'stackoverflow.com', ip: '151.101.65.69', port: 443, proto: 'TLS', country: 'United States 🇺🇸', asn: 'AS54113', isp: 'Fastly Inc.' },
  { app: 'Discord', host: 'gateway.discord.gg', ip: '162.159.135.234', port: 443, proto: 'TLS', country: 'Germany 🇩🇪', asn: 'AS13335', isp: 'Cloudflare Inc.' },
  { app: 'Discord', host: 'cdn.discordapp.com', ip: '162.159.134.233', port: 443, proto: 'TLS', country: 'Netherlands 🇳🇱', asn: 'AS13335', isp: 'Cloudflare Inc.' },
  { app: 'Spotify', host: 'audio-sp-fra.spotify.com', ip: '104.199.65.122', port: 443, proto: 'TLS', country: 'Germany 🇩🇪', asn: 'AS15169', isp: 'Google Cloud' },
  { app: 'Spotify', host: 'ap-ge.spotify.com', ip: '35.186.224.25', port: 443, proto: 'TLS', country: 'United States 🇺🇸', asn: 'AS15169', isp: 'Google Cloud' },
  { app: 'Steam', host: 'store.steampowered.com', ip: '23.62.115.109', port: 443, proto: 'TLS', country: 'United Kingdom 🇬🇧', asn: 'AS20940', isp: 'Akamai Technologies' },
  { app: 'Steam', host: 'valve504.steamcontent.com', ip: '155.133.248.50', port: 80, proto: 'TCP', country: 'France 🇫🇷', asn: 'AS32590', isp: 'Valve Corporation' },
  { app: 'Slack', host: 'slack-edge.slack.com', ip: '13.226.238.76', port: 443, proto: 'TLS', country: 'United States 🇺🇸', asn: 'AS16509', isp: 'Amazon.com' },
  { app: 'System', host: 'windowsupdate.microsoft.com', ip: '20.54.89.112', port: 443, proto: 'TLS', country: 'United States 🇺🇸', asn: 'AS8075', isp: 'Microsoft Corporation' },
  { app: 'System', host: 'time.windows.com', ip: '52.168.122.119', port: 123, proto: 'UDP', country: 'United States 🇺🇸', asn: 'AS8075', isp: 'Microsoft Corporation' },
];

const SIMULATED_DNS = [
  { name: 'google.com', type: 'A', resolved: '172.217.16.142' },
  { name: 'github.com', type: 'A', resolved: '140.82.121.4' },
  { name: 'discord.gg', type: 'A', resolved: '162.159.135.234' },
  { name: 'spotify.com', type: 'A', resolved: '104.199.65.122' },
  { name: 'steampowered.com', type: 'A', resolved: '23.62.115.109' },
  { name: 'slack.com', type: 'A', resolved: '13.226.238.76' },
  { name: 'windowsupdate.com', type: 'AAAA', resolved: '2a01:111:f307:1800::8075' }
];

// Seed initial App Stats
function initAppStats() {
  Object.keys(APPS).forEach(name => {
    state.appStats[name] = {
      name: name,
      icon: APPS[name].icon,
      color: APPS[name].color,
      downloaded: 0,
      uploaded: 0,
      connectionsCount: 0,
      active: 0
    };
  });
}

// --- Init Application UI Handlers ---
document.addEventListener('DOMContentLoaded', () => {
  initAppStats();
  setupNavigation();
  setupSimulation();
  setupPCAPParser();
  setupFirewall();
  setupDrawer();
  setupCharts();
  
  // Render initial components
  renderConnections();
  renderAppsGrid();
  renderDnsQueries();
  renderFirewallRules();
});

// --- Tab Navigation ---
function setupNavigation() {
  const navItems = document.querySelectorAll('.sidebar-nav .nav-item');
  const tabContents = document.querySelectorAll('.content-panel .tab-content');
  
  navItems.forEach(item => {
    item.addEventListener('click', () => {
      const targetTab = item.getAttribute('data-tab');
      state.activeTab = targetTab;
      
      // Update sidebar styling
      navItems.forEach(n => n.classList.remove('active'));
      item.classList.add('active');
      
      // Update visible content panel
      tabContents.forEach(content => {
        content.classList.remove('active');
        if (content.id === `${targetTab}-tab`) {
          content.classList.add('active');
        }
      });
      
      // If charts tab, draw initial canvas render
      if (targetTab === 'analytics') {
        setTimeout(drawThroughputChart, 50);
      }
    });
  });
}

// --- Connections Detail Drawer Logic ---
function setupDrawer() {
  const drawer = document.getElementById('detailsDrawer');
  const closeBtn = document.getElementById('closeDrawerBtn');
  const drawerTabs = document.querySelectorAll('.drawer-tabs .drawer-tab');
  const drawerTabContents = document.querySelectorAll('.drawer-body .drawer-tab-content');
  
  closeBtn.addEventListener('click', () => {
    drawer.classList.remove('open');
    // Deselect row in table
    const selectedRow = document.querySelector('#connectionsBody tr.row-selected');
    if (selectedRow) selectedRow.classList.remove('row-selected');
    state.selectedConnection = null;
  });
  
  // Drawer Tab switches
  drawerTabs.forEach(tab => {
    tab.addEventListener('click', () => {
      const targetDrawerTab = tab.getAttribute('data-drawer-tab');
      state.activeDrawerTab = targetDrawerTab;
      
      drawerTabs.forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      
      drawerTabContents.forEach(content => {
        content.classList.remove('active');
        if (content.id === targetDrawerTab) {
          content.classList.add('active');
        }
      });
      
      if (targetDrawerTab === 'drawer-payload') {
        renderPayloadHex();
      }
    });
  });
  
  // Copy payload raw button
  document.getElementById('copyPayloadBtn').addEventListener('click', () => {
    if (!state.selectedConnection) return;
    const payload = generateRawPayloadText(state.selectedConnection);
    navigator.clipboard.writeText(payload).then(() => {
      const btn = document.getElementById('copyPayloadBtn');
      btn.innerHTML = `<i class="fa-solid fa-check"></i> Copied!`;
      setTimeout(() => {
        btn.innerHTML = `<i class="fa-solid fa-copy"></i> Copy Raw`;
      }, 1500);
    });
  });
}

function openConnectionDetails(conn) {
  state.selectedConnection = conn;
  
  // Slide out drawer
  const drawer = document.getElementById('detailsDrawer');
  drawer.classList.add('open');
  
  // Update general connection headers
  const appData = APPS[conn.app] || { icon: 'fa-solid fa-network-wired', color: '#6366f1' };
  document.getElementById('drawerAppIcon').innerHTML = `<i class="${appData.icon}" style="color: ${appData.color}"></i>`;
  document.getElementById('drawerAppName').textContent = conn.app;
  document.getElementById('drawerDomain').textContent = conn.host || conn.dstIp;
  
  // General tab filling
  document.getElementById('metaSrcIp').textContent = conn.srcIp;
  document.getElementById('metaSrcPort').textContent = conn.srcPort;
  document.getElementById('metaDstIp').textContent = conn.dstIp;
  document.getElementById('metaDstPort').textContent = conn.dstPort;
  document.getElementById('metaProto').textContent = `${conn.proto} Connection`;
  document.getElementById('metaDuration').textContent = calculateDuration(conn.startTime, conn.endTime);
  
  document.getElementById('metaIsp').textContent = conn.isp || 'Unknown Registrar';
  document.getElementById('metaAsn').textContent = conn.asn || 'AS---';
  document.getElementById('metaGeo').textContent = conn.country || 'Local network';
  
  document.getElementById('metaPackets').textContent = conn.packets;
  document.getElementById('metaSentBytes').textContent = formatBytes(conn.sentBytes);
  document.getElementById('metaRecvBytes').textContent = formatBytes(conn.recvBytes);
  
  // HTTP Headers filling
  renderHttpHeaders(conn);
  
  // Trigger hex load if currently selected tab
  if (state.activeDrawerTab === 'drawer-payload') {
    renderPayloadHex();
  }
}

function calculateDuration(start, end) {
  const durationMs = end - start;
  if (durationMs < 1000) return `${durationMs}ms`;
  return `${(durationMs / 1000).toFixed(1)}s`;
}

// Render HTTP Mock Headers or real details
function renderHttpHeaders(conn) {
  const container = document.getElementById('headersInspector');
  if (conn.proto === 'TLS') {
    container.innerHTML = `
      <div class="header-meta-group">
        <h5 class="text-xs text-muted mb-2 uppercase">TLS Secure Session Details</h5>
        <pre class="headers-block text-success font-mono text-xs">
TLS_VERSION: TLSv1.3
CIPHER_SUITE: TLS_AES_256_GCM_SHA384
ALPN_PROTOCOL: h2 (HTTP/2)
HANDSHAKE_TYPE: ClientHello / ServerHello
SERVER_NAME_INDICATION (SNI): ${conn.host || 'N/A'}
SESSION_STATE: Established / Encrypted</pre>
      </div>
    `;
  } else if (conn.proto === 'DNS') {
    container.innerHTML = `
      <div class="header-meta-group">
        <h5 class="text-xs text-muted mb-2 uppercase">DNS Packet Query Details</h5>
        <pre class="headers-block text-warning font-mono text-xs">
TRANSACTION_ID: 0x${Math.floor(Math.random() * 65535).toString(16).toUpperCase()}
QUERY_NAME: ${conn.host || 'N/A'}
QUERY_TYPE: A (IPv4 Address Resolution)
FLAGS: Standard query (0x0100)
RESPONSE_CODE: NoError
ANSWERS_COUNT: 1
RESOLVED_ADDRESS: ${conn.dstIp}</pre>
      </div>
    `;
  } else {
    container.innerHTML = `
      <div class="header-meta-group">
        <h5 class="text-xs text-muted mb-2 uppercase">HTTP Cleartext Request Headers</h5>
        <pre class="headers-block text-primary font-mono text-xs">
GET /index.html HTTP/1.1
Host: ${conn.host || conn.dstIp}
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)
Accept: text/html,application/xhtml+xml,application/xml;q=0.9
Accept-Encoding: gzip, deflate
Connection: keep-alive

HTTP/1.1 200 OK
Server: nginx/1.18.0
Content-Type: text/html; charset=UTF-8
Content-Length: ${conn.recvBytes}
Cache-Control: no-cache</pre>
      </div>
    `;
  }
}

// Helper to convert uint8 arrays to beautiful hex layouts
function renderPayloadHex() {
  const output = document.getElementById('hexViewerOutput');
  if (!state.selectedConnection) {
    output.textContent = 'No packet data.';
    return;
  }
  
  const conn = state.selectedConnection;
  let rawBytes = conn.rawPayload;
  
  // If we don't have binary payload (e.g. simulated data), generate a simulated byte array
  if (!rawBytes || rawBytes.length === 0) {
    rawBytes = generateSimulatedBytes(conn);
  }
  
  output.innerHTML = formatHexDump(rawBytes);
}

function generateSimulatedBytes(conn) {
  const bytes = new Uint8Array(Math.min(256, conn.sentBytes + conn.recvBytes + 16));
  let str = '';
  if (conn.proto === 'TLS') {
    // Write mock TLS client hello sequence
    bytes[0] = 0x16; // Handshake type
    bytes[1] = 0x03; bytes[2] = 0x03; // Version 1.2
    bytes[3] = 0x01; bytes[4] = 0x00; // length
    bytes[5] = 0x01; // Client Hello
    
    // Seed SNI text in payload
    const host = conn.host || 'google.com';
    const hostOffset = 40;
    for (let i = 0; i < host.length; i++) {
      if (hostOffset + i < bytes.length) {
        bytes[hostOffset + i] = host.charCodeAt(i);
      }
    }
  } else if (conn.proto === 'DNS') {
    // Write mock DNS response headers
    bytes[0] = 0x2b; bytes[1] = 0x1a; // Transaction ID
    bytes[2] = 0x81; bytes[3] = 0x80; // Flags: Standard response, no error
    bytes[4] = 0x00; bytes[5] = 0x01; // Questions: 1
    bytes[6] = 0x00; bytes[7] = 0x01; // Answer RRs: 1
    
    const host = conn.host || 'google.com';
    let idx = 12;
    host.split('.').forEach(part => {
      bytes[idx++] = part.length;
      for (let i = 0; i < part.length; i++) {
        bytes[idx++] = part.charCodeAt(i);
      }
    });
    bytes[idx++] = 0x00;
  } else {
    // Mock HTTP Get Request
    str = `GET / HTTP/1.1\r\nHost: ${conn.host || conn.dstIp}\r\nUser-Agent: PCAPdroid-PC\r\n\r\n`;
    for (let i = 0; i < Math.min(bytes.length, str.length); i++) {
      bytes[i] = str.charCodeAt(i);
    }
  }
  
  // Fill remaining bytes with randomized hex data for realism
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return bytes;
}

function formatHexDump(bytes) {
  let hexLines = [];
  for (let i = 0; i < bytes.length; i += 16) {
    // 1. Offset
    const offset = i.toString(16).padStart(8, '0');
    
    // 2. Hex values column
    let hexParts = [];
    for (let j = 0; j < 16; j++) {
      if (i + j < bytes.length) {
        hexParts.push(bytes[i + j].toString(16).padStart(2, '0').toUpperCase());
      } else {
        hexParts.push('  '); // padding for missing bytes
      }
    }
    
    // Split hex in two groups of 8 for Wireshark layout
    const hexGroup1 = hexParts.slice(0, 8).join(' ');
    const hexGroup2 = hexParts.slice(8, 16).join(' ');
    const hexFullStr = `${hexGroup1}  ${hexGroup2}`;
    
    // 3. ASCII column
    let asciiChars = [];
    for (let j = 0; j < 16; j++) {
      if (i + j < bytes.length) {
        const b = bytes[i + j];
        if (b >= 32 && b <= 126) {
          asciiChars.push(String.fromCharCode(b));
        } else {
          asciiChars.push('.');
        }
      }
    }
    const asciiStr = asciiChars.join('');
    
    hexLines.push(
      `<span class="hex-offset">${offset}</span>  <span class="hex-bytes">${hexFullStr}</span>  <span class="hex-ascii">|${asciiStr}|</span>`
    );
  }
  return hexLines.join('\n');
}

function generateRawPayloadText(conn) {
  let rawText = '';
  let rawBytes = conn.rawPayload || generateSimulatedBytes(conn);
  for (let i = 0; i < rawBytes.length; i++) {
    const b = rawBytes[i];
    if (b >= 32 && b <= 126) {
      rawText += String.fromCharCode(b);
    } else if (b === 10 || b === 13) {
      rawText += String.fromCharCode(b);
    } else {
      rawText += '.';
    }
  }
  return rawText;
}

// --- Live Traffic Simulation Engine ---
function setupSimulation() {
  const toggleBtn = document.getElementById('toggleCaptureBtn');
  const toggleText = document.getElementById('captureBtnText');
  const toggleIcon = document.getElementById('captureBtnIcon');
  const serviceBadge = document.getElementById('serviceStatus');
  const clearBtn = document.getElementById('clearLogsBtn');
  
  toggleBtn.addEventListener('click', () => {
    state.isCaptureActive = !state.isCaptureActive;
    if (state.isCaptureActive) {
      // Resume Capture
      toggleText.textContent = 'Pause Capture';
      toggleIcon.className = 'fa-solid fa-pause';
      toggleBtn.className = 'btn btn-danger btn-sm flex-center gap-2';
      serviceBadge.className = 'badge badge-glow badge-success';
      serviceBadge.textContent = 'SERVICE: ACTIVE';
      document.querySelector('.footer-status-row .dot').className = 'dot dot-success animate-pulse';
    } else {
      // Pause Capture
      toggleText.textContent = 'Resume Capture';
      toggleIcon.className = 'fa-solid fa-play';
      toggleBtn.className = 'btn btn-primary btn-sm flex-center gap-2';
      serviceBadge.className = 'badge badge-glow badge-warning';
      serviceBadge.textContent = 'SERVICE: PAUSED';
      document.querySelector('.footer-status-row .dot').className = 'dot dot-warning';
    }
  });
  
  clearBtn.addEventListener('click', () => {
    state.connections = [];
    state.dnsQueries = [];
    // Reset sizes but keep app block rules intact
    Object.keys(state.appStats).forEach(key => {
      state.appStats[key].downloaded = 0;
      state.appStats[key].uploaded = 0;
      state.appStats[key].connectionsCount = 0;
      state.appStats[key].active = 0;
    });
    
    state.downloadedBytes = 0;
    state.uploadedBytes = 0;
    state.totalBytes = 0;
    
    renderConnections();
    renderAppsGrid();
    renderDnsQueries();
    updateHeaderCounters();
  });
  
  // Tick simulator every 1 second
  state.simTimer = setInterval(simulateTick, 1000);
}

function simulateTick() {
  if (!state.isCaptureActive || state.isPcapMode) {
    // If capture is paused or we are reading a static PCAP, don't generate traffic
    updateHeaderCounters();
    return;
  }
  
  // Decide how many new connection events to trigger this second (0 to 3)
  const eventsCount = Math.floor(Math.random() * 4);
  for (let e = 0; e < eventsCount; e++) {
    // Pick a random simulated destination app endpoint
    const dest = SIMULATED_DESTINATIONS[Math.floor(Math.random() * SIMULATED_DESTINATIONS.length)];
    
    // Check if the application itself is blocked by firewall rules
    if (APPS[dest.app].blocked) {
      logBlockedConnection(dest);
      continue;
    }
    
    // Check if the target IP is blocked by firewall subnet rules
    if (isIpBlockedByFirewall(dest.ip)) {
      logBlockedConnection(dest);
      continue;
    }
    
    // Check if connection already exists in our active list. If so, update sizes (simulation of data flowing)
    const existing = state.connections.find(c => c.dstIp === dest.ip && c.app === dest.app && c.status === 'Active');
    
    if (existing && Math.random() > 0.3) {
      // Check if blocked mid-connection
      if (APPS[dest.app].blocked || isIpBlockedByFirewall(dest.ip)) {
        existing.status = 'Blocked';
        state.blockedCount++;
        state.appStats[dest.app].active = Math.max(0, state.appStats[dest.app].active - 1);
        
        const matchingRule = state.firewallRules.find(r => r.scope === 'IP' && r.target === dest.ip);
        if (matchingRule) matchingRule.matches++;
        const matchingAppRule = state.firewallRules.find(r => r.scope === 'APP' && r.target === dest.app);
        if (matchingAppRule) matchingAppRule.matches++;
        
        document.getElementById('blockedConnsVal').textContent = state.blockedCount;
        continue;
      }
      
      // Simulate data packets moving through active socket
      const dataDown = Math.floor(Math.random() * 50000) + 1000;
      const dataUp = Math.floor(Math.random() * 10000) + 100;
      
      existing.sentBytes += dataUp;
      existing.recvBytes += dataDown;
      existing.packets += Math.floor(Math.random() * 15) + 1;
      existing.endTime = Date.now();
      
      // Update global aggregates
      state.downloadedBytes += dataDown;
      state.uploadedBytes += dataUp;
      
      // Update app aggregates
      state.appStats[dest.app].downloaded += dataDown;
      state.appStats[dest.app].uploaded += dataUp;
      
      // Randomly close connection
      if (Math.random() > 0.85) {
        existing.status = 'Closed';
        state.appStats[dest.app].active = Math.max(0, state.appStats[dest.app].active - 1);
      }
    } else {
      // Create a new connection
      const localPort = Math.floor(Math.random() * 16383) + 49152;
      const newConn = {
        id: 'sim-' + Math.random().toString(36).substr(2, 9),
        startTime: Date.now(),
        endTime: Date.now(),
        app: dest.app,
        srcIp: '10.1.10.1',
        srcPort: localPort,
        dstIp: dest.ip,
        dstPort: dest.port,
        host: dest.host,
        proto: dest.proto,
        country: dest.country,
        asn: dest.asn,
        isp: dest.isp,
        sentBytes: Math.floor(Math.random() * 4000) + 200,
        recvBytes: Math.floor(Math.random() * 10000) + 500,
        packets: Math.floor(Math.random() * 8) + 1,
        status: 'Active',
        rawPayload: null // dynamically generated on drawer demand
      };
      
      state.connections.unshift(newConn);
      state.downloadedBytes += newConn.recvBytes;
      state.uploadedBytes += newConn.sentBytes;
      
      // Update stats
      state.appStats[dest.app].downloaded += newConn.recvBytes;
      state.appStats[dest.app].uploaded += newConn.sentBytes;
      state.appStats[dest.app].connectionsCount++;
      state.appStats[dest.app].active++;
      
      // Limit list size to 100 to avoid browser memory freeze in simulation
      if (state.connections.length > 100) {
        state.connections.pop();
      }
      
      // Simulate DNS lookup preceding the connection
      if (Math.random() > 0.6) {
        triggerSimulatedDns(dest.host, dest.ip, dest.app);
      }
    }
  }
  
  // Render tables
  renderConnections();
  renderAppsGrid();
  updateHeaderCounters();
}

function triggerSimulatedDns(host, resolvedIp, appName) {
  const dnsEntry = {
    time: new Date().toLocaleTimeString(),
    host: host,
    type: host.includes('IPv6') ? 'AAAA' : 'A',
    resolved: resolvedIp,
    latency: Math.floor(Math.random() * 45) + 5,
    app: appName
  };
  state.dnsQueries.unshift(dnsEntry);
  if (state.dnsQueries.length > 50) state.dnsQueries.pop();
  
  renderDnsQueries();
}

function logBlockedConnection(dest) {
  state.blockedCount++;
  const blockedConn = {
    id: 'block-' + Math.random().toString(36).substr(2, 9),
    startTime: Date.now(),
    endTime: Date.now(),
    app: dest.app,
    srcIp: '10.1.10.1',
    srcPort: Math.floor(Math.random() * 16383) + 49152,
    dstIp: dest.ip,
    dstPort: dest.port,
    host: dest.host,
    proto: dest.proto,
    country: dest.country,
    sentBytes: 0,
    recvBytes: 0,
    packets: 0,
    status: 'Blocked'
  };
  
  // Show blocked rule in list
  state.connections.unshift(blockedConn);
  if (state.connections.length > 100) state.connections.pop();
  
  // Check if IP matches custom firewall rule, increment rule counters
  const matchingRule = state.firewallRules.find(r => r.scope === 'IP' && r.target === dest.ip);
  if (matchingRule) matchingRule.matches++;
  
  // Check if App matches rule
  const matchingAppRule = state.firewallRules.find(r => r.scope === 'APP' && r.target === dest.app);
  if (matchingAppRule) matchingAppRule.matches++;
  
  renderConnections();
  renderFirewallRules();
  document.getElementById('blockedConnsVal').textContent = state.blockedCount;
}

// Compute bandwidth rates and update metrics UI headers
function updateHeaderCounters() {
  const total = state.downloadedBytes + state.uploadedBytes;
  state.totalBytes = total;
  
  document.getElementById('totalBytes').textContent = formatBytes(total);
  document.getElementById('activeConnCount').textContent = state.connections.filter(c => c.status === 'Active').length;
  document.getElementById('dnsAlertCount').textContent = state.dnsQueries.length;
  
  // Calculate delta speed rates
  if (state.throughputHistory.length > 0) {
    const lastTick = state.throughputHistory[state.throughputHistory.length - 1];
    const downDelta = state.downloadedBytes - lastTick.rawDown;
    const upDelta = state.uploadedBytes - lastTick.rawUp;
    
    document.getElementById('downRate').textContent = `${(downDelta / 1024).toFixed(1)} KB/s`;
    document.getElementById('upRate').textContent = `${(upDelta / 1024).toFixed(1)} KB/s`;
  }
}

// --- Graphical Rendering of Charts (Canvas and SVG) ---
let throughputChartContext = null;

function setupCharts() {
  const canvas = document.getElementById('throughputChart');
  if (canvas) throughputChartContext = canvas.getContext('2d');
  
  // Seed history
  for (let i = 0; i < 30; i++) {
    state.throughputHistory.push({ down: 0, up: 0, rawDown: 0, rawUp: 0 });
  }
  
  state.chartTimer = setInterval(() => {
    // Slide values to left
    state.throughputHistory.shift();
    
    // Add current speeds
    let currentDown = 0;
    let currentUp = 0;
    if (state.throughputHistory.length > 0) {
      const prev = state.throughputHistory[state.throughputHistory.length - 1];
      currentDown = state.downloadedBytes - prev.rawDown;
      currentUp = state.uploadedBytes - prev.rawUp;
      
      // Avoid spikes during imports
      if (currentDown < 0 || currentDown > 10000000) currentDown = 0;
      if (currentUp < 0 || currentUp > 10000000) currentUp = 0;
    }
    
    state.throughputHistory.push({
      down: currentDown,
      up: currentUp,
      rawDown: state.downloadedBytes,
      rawUp: state.uploadedBytes
    });
    
    if (state.activeTab === 'analytics') {
      drawThroughputChart();
      updateProtocolDonutChart();
    }
  }, 1000);
}

function drawThroughputChart() {
  const ctx = throughputChartContext;
  if (!ctx) return;
  
  const width = ctx.canvas.width;
  const height = ctx.canvas.height;
  
  // Clear canvas
  ctx.clearRect(0, 0, width, height);
  
  // Draw Grid Lines
  ctx.strokeStyle = '#1f2937';
  ctx.lineWidth = 1;
  const gridRows = 4;
  for (let i = 1; i <= gridRows; i++) {
    const y = (height / (gridRows + 1)) * i;
    ctx.beginPath();
    ctx.moveTo(40, y);
    ctx.lineTo(width - 20, y);
    ctx.stroke();
  }
  
  // Calculate max scaling factor
  let maxVal = 50 * 1024; // baseline min height 50KB/s
  state.throughputHistory.forEach(tick => {
    if (tick.down > maxVal) maxVal = tick.down;
    if (tick.up > maxVal) maxVal = tick.up;
  });
  
  // Format labels for speed axis
  ctx.fillStyle = '#6b7280';
  ctx.font = '10px Outfit';
  ctx.textAlign = 'right';
  for (let i = 0; i <= gridRows + 1; i++) {
    const y = (height / (gridRows + 1)) * i;
    const value = maxVal - (maxVal / (gridRows + 1)) * i;
    ctx.fillText(`${(value / 1024).toFixed(0)} KB/s`, 34, y + 4);
  }
  
  // Helper to map index & value to coordinates
  const getX = (idx) => 40 + ((width - 60) / 29) * idx;
  const getY = (val) => height - 10 - ((height - 20) * (val / maxVal));
  
  // 1. Draw Download Path (Cyan)
  ctx.beginPath();
  ctx.moveTo(getX(0), getY(state.throughputHistory[0].down));
  for (let i = 1; i < 30; i++) {
    ctx.lineTo(getX(i), getY(state.throughputHistory[i].down));
  }
  ctx.strokeStyle = '#06b6d4';
  ctx.lineWidth = 2.5;
  ctx.shadowColor = 'rgba(6, 182, 212, 0.4)';
  ctx.shadowBlur = 8;
  ctx.stroke();
  ctx.shadowBlur = 0; // reset
  
  // Draw gradient fill below download line
  const downGrad = ctx.createLinearGradient(0, 0, 0, height);
  downGrad.addColorStop(0, 'rgba(6, 182, 212, 0.2)');
  downGrad.addColorStop(1, 'rgba(6, 182, 212, 0)');
  ctx.beginPath();
  ctx.moveTo(getX(0), height - 10);
  for (let i = 0; i < 30; i++) {
    ctx.lineTo(getX(i), getY(state.throughputHistory[i].down));
  }
  ctx.lineTo(getX(29), height - 10);
  ctx.closePath();
  ctx.fillStyle = downGrad;
  ctx.fill();
  
  // 2. Draw Upload Path (Magenta)
  ctx.beginPath();
  ctx.moveTo(getX(0), getY(state.throughputHistory[0].up));
  for (let i = 1; i < 30; i++) {
    ctx.lineTo(getX(i), getY(state.throughputHistory[i].up));
  }
  ctx.strokeStyle = '#ec4899';
  ctx.lineWidth = 2.5;
  ctx.shadowColor = 'rgba(236, 72, 153, 0.4)';
  ctx.shadowBlur = 8;
  ctx.stroke();
  ctx.shadowBlur = 0; // reset
  
  // Draw gradient fill below upload line
  const upGrad = ctx.createLinearGradient(0, 0, 0, height);
  upGrad.addColorStop(0, 'rgba(236, 72, 153, 0.15)');
  upGrad.addColorStop(1, 'rgba(236, 72, 153, 0)');
  ctx.beginPath();
  ctx.moveTo(getX(0), height - 10);
  for (let i = 0; i < 30; i++) {
    ctx.lineTo(getX(i), getY(state.throughputHistory[i].up));
  }
  ctx.lineTo(getX(29), height - 10);
  ctx.closePath();
  ctx.fillStyle = upGrad;
  ctx.fill();
}

function updateProtocolDonutChart() {
  const counts = { TCP: 0, UDP: 0, TLS: 0, DNS: 0 };
  state.connections.forEach(c => {
    if (counts[c.proto] !== undefined) counts[c.proto]++;
  });
  
  const total = counts.TCP + counts.UDP + counts.TLS + counts.DNS || 1;
  document.getElementById('donutTotalPkts').textContent = state.connections.length;
  
  // Total circumference of circle (r=55 => 2 * pi * r = 345.57)
  const circum = 345.57;
  
  const percentTcp = counts.TCP / total;
  const percentUdp = counts.UDP / total;
  const percentTls = counts.TLS / total;
  const percentDns = counts.DNS / total;
  
  // Segment lengths
  const lenTcp = percentTcp * circum;
  const lenUdp = percentUdp * circum;
  const lenTls = percentTls * circum;
  const lenDns = percentDns * circum;
  
  // Apply dash arrays
  document.getElementById('donutTcp').setAttribute('stroke-dasharray', `${lenTcp} ${circum - lenTcp}`);
  document.getElementById('donutUdp').setAttribute('stroke-dasharray', `${lenUdp} ${circum - lenUdp}`);
  document.getElementById('donutTls').setAttribute('stroke-dasharray', `${lenTls} ${circum - lenTls}`);
  document.getElementById('donutDns').setAttribute('stroke-dasharray', `${lenDns} ${circum - lenDns}`);
  
  // Rotate offsets to stack circles consecutively
  document.getElementById('donutTcp').setAttribute('stroke-dashoffset', '0');
  document.getElementById('donutUdp').setAttribute('stroke-dashoffset', `-${lenTcp}`);
  document.getElementById('donutTls').setAttribute('stroke-dashoffset', `-${lenTcp + lenUdp}`);
  document.getElementById('donutDns').setAttribute('stroke-dashoffset', `-${lenTcp + lenUdp + lenTls}`);
  
  // Populate text list description side legends
  const list = document.getElementById('donutLegendList');
  list.innerHTML = `
    <div class="pie-legend-item">
      <span class="pie-legend-lbl-wrap"><i class="fa-solid fa-circle" style="color: #2563eb"></i> TCP</span>
      <span class="val">${counts.TCP}</span>
    </div>
    <div class="pie-legend-item">
      <span class="pie-legend-lbl-wrap"><i class="fa-solid fa-circle" style="color: #a855f7"></i> UDP</span>
      <span class="val">${counts.UDP}</span>
    </div>
    <div class="pie-legend-item">
      <span class="pie-legend-lbl-wrap"><i class="fa-solid fa-circle" style="color: #22c55e"></i> TLS/HTTPS</span>
      <span class="val">${counts.TLS}</span>
    </div>
    <div class="pie-legend-item">
      <span class="pie-legend-lbl-wrap"><i class="fa-solid fa-circle" style="color: #eab308"></i> DNS</span>
      <span class="val">${counts.DNS}</span>
    </div>
  `;
  
  // Update websockets counter
  state.activeWebsockets = counts.TLS;
  document.getElementById('activeWebsocketsVal').textContent = state.activeWebsockets;
  
  // Update unique IPs counter
  const uniqueIps = new Set(state.connections.map(c => c.dstIp)).size;
  document.getElementById('totalUniqueIpsVal').textContent = uniqueIps;
}

// --- Table and Grid Renderer Functions ---
function renderConnections() {
  const body = document.getElementById('connectionsBody');
  const emptyState = document.getElementById('tableEmptyState');
  
  if (state.connections.length === 0) {
    body.innerHTML = '';
    emptyState.querySelector('h3').textContent = 'No Connections Logged';
    emptyState.querySelector('p').textContent = 'Start network capture or drag in a PCAP file to begin parsing packets.';
    emptyState.classList.remove('hidden');
    return;
  }
  
  const searchVal = document.getElementById('connSearchInput').value.toLowerCase();
  const filterApp = document.getElementById('filterAppSelect').value;
  const filterProtocol = document.getElementById('filterProtocolSelect').value;
  const filterStatus = document.getElementById('filterStatusSelect').value;
  
  let html = '';
  const filtered = state.connections.filter(c => {
    // 1. Search Query
    const queryMatch = c.app.toLowerCase().includes(searchVal) ||
                       (c.host && c.host.toLowerCase().includes(searchVal)) ||
                       c.dstIp.toLowerCase().includes(searchVal);
    
    // 2. App Filter
    const appMatch = filterApp === 'all' || c.app === filterApp;
    
    // 3. Protocol Filter
    const protoMatch = filterProtocol === 'all' || c.proto === filterProtocol;
    
    // 4. Status Filter
    const statusMatch = filterStatus === 'all' || c.status.toLowerCase() === filterStatus;
    
    return queryMatch && appMatch && protoMatch && statusMatch;
  });
  
  if (filtered.length === 0) {
    body.innerHTML = '';
    emptyState.querySelector('h3').textContent = 'No Matching Connections';
    emptyState.querySelector('p').textContent = 'Try adjusting your search query or filter dropdown selections.';
    emptyState.classList.remove('hidden');
    return;
  }
  emptyState.classList.add('hidden');
  
  filtered.forEach(conn => {
    const isSelected = state.selectedConnection && state.selectedConnection.id === conn.id;
    const timeStr = new Date(conn.startTime).toLocaleTimeString();
    
    const appData = APPS[conn.app] || { icon: 'fa-solid fa-network-wired', color: '#6366f1' };
    
    let protoClass = '';
    if (conn.proto === 'TCP') protoClass = 'proto-tcp';
    else if (conn.proto === 'UDP') protoClass = 'proto-udp';
    else if (conn.proto === 'TLS') protoClass = 'proto-tls';
    else if (conn.proto === 'DNS') protoClass = 'proto-dns';
    
    let statusClass = 'badge-success';
    if (conn.status === 'Closed') statusClass = 'badge-glow badge-danger';
    else if (conn.status === 'Blocked') statusClass = 'badge-glow badge-danger';
    else statusClass = 'badge-glow badge-success';
    if (conn.status === 'Closed') statusClass = 'badge-glow'
    
    let statusHtml = `<span class="badge ${conn.status === 'Active' ? 'badge-success badge-glow' : conn.status === 'Blocked' ? 'badge-danger badge-glow' : 'badge-outline'}" style="${conn.status === 'Closed' ? 'border: 1px solid var(--text-dark); color: var(--text-muted)' : ''}">${conn.status}</span>`;
    
    html += `
      <tr class="${isSelected ? 'row-selected' : ''}" onclick="selectConnectionRow('${conn.id}', this)">
        <td class="cell-mono">${timeStr}</td>
        <td>
          <div class="app-badge-cell">
            <span class="app-icon"><i class="${appData.icon}" style="color: ${appData.color}"></i></span>
            <span class="app-name-lbl">${conn.app}</span>
          </div>
        </td>
        <td><span class="proto-badge ${protoClass}">${conn.proto}</span></td>
        <td style="max-width: 250px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
          <strong class="font-mono text-primary">${conn.host || conn.dstIp}</strong>
          ${conn.host ? `<br><span class="text-xs text-muted font-mono">${conn.dstIp}:${conn.dstPort}</span>` : `<span class="text-xs text-muted font-mono">:${conn.dstPort}</span>`}
        </td>
        <td>
          <span style="font-weight: 500">${conn.country}</span><br>
          <span class="text-xs text-muted" style="font-family: var(--font-mono)">${conn.asn}</span>
        </td>
        <td class="cell-mono" style="text-align: right; font-weight: 600;">${formatBytes(conn.sentBytes + conn.recvBytes)}</td>
        <td style="text-align: center;">${statusHtml}</td>
      </tr>
    `;
  });
  
  body.innerHTML = html;
  
  // Re-populate the filter app select box if it's the first render or changed
  populateAppFilterOptions();
}

function selectConnectionRow(connId, element) {
  // Highlight row
  const rows = document.querySelectorAll('#connectionsBody tr');
  rows.forEach(r => r.classList.remove('row-selected'));
  element.classList.add('row-selected');
  
  const conn = state.connections.find(c => c.id === connId);
  if (conn) {
    openConnectionDetails(conn);
  }
}

// Bind clicks manually
window.selectConnectionRow = selectConnectionRow;

function populateAppFilterOptions() {
  const select = document.getElementById('filterAppSelect');
  const currentVal = select.value;
  
  // Get all unique apps present in connections
  const appsList = new Set();
  state.connections.forEach(c => appsList.add(c.app));
  
  // Reset options but keep "All Apps"
  select.innerHTML = '<option value="all">All Apps</option>';
  appsList.forEach(appName => {
    const opt = document.createElement('option');
    opt.value = appName;
    opt.textContent = appName;
    if (appName === currentVal) opt.selected = true;
    select.appendChild(opt);
  });
  
  // Bind listeners if not already done
  if (!select.dataset.bound) {
    select.dataset.bound = true;
    select.addEventListener('change', renderConnections);
    document.getElementById('filterProtocolSelect').addEventListener('change', renderConnections);
    document.getElementById('filterStatusSelect').addEventListener('change', renderConnections);
    document.getElementById('connSearchInput').addEventListener('input', renderConnections);
  }
}

function renderAppsGrid() {
  const grid = document.getElementById('appsGrid');
  let html = '';
  
  Object.keys(state.appStats).forEach(key => {
    const app = state.appStats[key];
    const totalBytes = app.downloaded + app.uploaded;
    const isBlocked = APPS[key].blocked;
    
    // Calculate percentage fill for progress bar relative to maximum app size
    let maxAppBytes = 1;
    Object.keys(state.appStats).forEach(k => {
      const b = state.appStats[k].downloaded + state.appStats[k].uploaded;
      if (b > maxAppBytes) maxAppBytes = b;
    });
    
    const downPercent = (app.downloaded / maxAppBytes) * 100;
    const upPercent = (app.uploaded / maxAppBytes) * 100;
    
    html += `
      <div class="app-metric-card" id="appCard-${key}">
        <div class="app-card-header">
          <div class="app-card-info">
            <span class="app-icon" style="width: 32px; height: 32px; font-size: 1.2rem;">
              <i class="${app.icon}" style="color: ${app.color}"></i>
            </span>
            <div>
              <h3 style="font-size: 1rem; font-weight: 700;">${app.name}</h3>
              <span class="app-meta-small">${app.connectionsCount} connections | ${app.active} active</span>
            </div>
          </div>
          
          <div class="toggle-switch-container">
            <span class="toggle-lbl text-danger" id="blockLbl-${key}" style="opacity: ${isBlocked ? 1 : 0.4}">${isBlocked ? 'Blocked' : 'Block'}</span>
            <label class="switch">
              <input type="checkbox" class="block-toggle" ${isBlocked ? 'checked' : ''} onchange="toggleAppBlockState('${key}', this)">
              <span class="slider"></span>
            </label>
          </div>
        </div>
        
        <div class="app-card-metrics">
          <!-- Downlink size -->
          <div class="bandwidth-bar-container">
            <div class="bar-lbl">
              <span class="dir-lbl"><i class="fa-solid fa-arrow-down-long text-accent-down"></i> Downloaded</span>
              <span class="val-lbl">${formatBytes(app.downloaded)}</span>
            </div>
            <div class="progress-track">
              <div class="progress-fill fill-down" style="width: ${downPercent}%"></div>
            </div>
          </div>
          
          <!-- Uplink size -->
          <div class="bandwidth-bar-container">
            <div class="bar-lbl">
              <span class="dir-lbl"><i class="fa-solid fa-arrow-up-long text-accent-up"></i> Uploaded</span>
              <span class="val-lbl">${formatBytes(app.uploaded)}</span>
            </div>
            <div class="progress-track">
              <div class="progress-fill fill-up" style="width: ${upPercent}%"></div>
            </div>
          </div>
        </div>
        
        <div class="app-card-footer">
          <span class="app-meta-small">Total Bandwidth usage:</span>
          <span class="font-mono text-primary" style="font-weight: 700; font-size: 0.85rem">${formatBytes(totalBytes)}</span>
        </div>
      </div>
    `;
  });
  
  grid.innerHTML = html;
}

function toggleAppBlockState(appName, checkbox) {
  APPS[appName].blocked = checkbox.checked;
  
  // Update status label
  const lbl = document.getElementById(`blockLbl-${appName}`);
  if (checkbox.checked) {
    lbl.textContent = 'Blocked';
    lbl.style.opacity = '1';
    
    // Add custom app block rule to Firewall Rules state
    if (!state.firewallRules.some(r => r.scope === 'APP' && r.target === appName)) {
      state.firewallRules.push({
        id: 'rule-app-' + appName,
        scope: 'APP',
        target: appName,
        matches: 0
      });
    }
  } else {
    lbl.textContent = 'Block';
    lbl.style.opacity = '0.4';
    
    // Remove firewall rule
    state.firewallRules = state.firewallRules.filter(r => !(r.scope === 'APP' && r.target === appName));
  }
  
  applyFirewallBlocks();
}

window.toggleAppBlockState = toggleAppBlockState;

function renderDnsQueries() {
  const body = document.getElementById('dnsBody');
  let html = '';
  
  if (state.dnsQueries.length === 0) {
    body.innerHTML = `<tr><td colspan="6" class="text-center text-muted py-8">No DNS resolutions logged.</td></tr>`;
    return;
  }
  
  state.dnsQueries.forEach(q => {
    html += `
      <tr>
        <td class="cell-mono">${q.time}</td>
        <td><strong class="font-mono text-warning">${q.host}</strong></td>
        <td><span class="badge badge-warning">${q.type}</span></td>
        <td class="cell-mono">${q.resolved}</td>
        <td class="cell-mono text-success" style="text-align: right; font-weight: 600;">${q.latency} ms</td>
        <td><span class="font-semibold">${q.app}</span></td>
      </tr>
    `;
  });
  
  body.innerHTML = html;
}

// --- Firewall Logic ---
function applyFirewallBlocks() {
  state.connections.forEach(conn => {
    if (conn.status === 'Active') {
      if (APPS[conn.app].blocked || isIpBlockedByFirewall(conn.dstIp)) {
        conn.status = 'Blocked';
        state.blockedCount++;
        if (state.appStats[conn.app]) {
          state.appStats[conn.app].active = Math.max(0, state.appStats[conn.app].active - 1);
        }
        // Increment matching rules
        const matchingRule = state.firewallRules.find(r => r.scope === 'IP' && r.target === conn.dstIp);
        if (matchingRule) matchingRule.matches++;
        const matchingAppRule = state.firewallRules.find(r => r.scope === 'APP' && r.target === conn.app);
        if (matchingAppRule) matchingAppRule.matches++;
      }
    }
  });
  document.getElementById('blockedConnsVal').textContent = state.blockedCount;
  renderConnections();
  renderAppsGrid();
  renderFirewallRules();
  updateHeaderCounters();
}

function setupFirewall() {
  const addBtn = document.getElementById('addFwRuleBtn');
  addBtn.addEventListener('click', () => {
    const input = document.getElementById('fwTargetIp');
    const ipVal = input.value.trim();
    const protoVal = document.getElementById('fwProtocol').value;
    
    if (ipVal === '') return;
    
    // Validation basic
    const newRule = {
      id: 'rule-ip-' + Math.random().toString(36).substr(2, 9),
      scope: 'IP',
      target: ipVal,
      protocol: protoVal,
      matches: 0
    };
    
    state.firewallRules.push(newRule);
    input.value = '';
    applyFirewallBlocks();
  });
}

function renderFirewallRules() {
  const body = document.getElementById('firewallRulesBody');
  let html = '';
  
  if (state.firewallRules.length === 0) {
    body.innerHTML = `<tr><td colspan="5" class="text-center text-muted py-8">No firewall block rules active. Add a rule above or block an app in metrics.</td></tr>`;
    return;
  }
  
  state.firewallRules.forEach(rule => {
    html += `
      <tr>
        <td>
          <span class="badge ${rule.scope === 'IP' ? 'badge-info' : 'badge-danger'}">
            ${rule.scope === 'IP' ? 'IP ADDRESS' : 'APPLICATION'}
          </span>
        </td>
        <td><strong class="font-mono">${rule.target}</strong></td>
        <td><span class="proto-badge proto-tcp">${rule.protocol || 'ALL'}</span></td>
        <td class="cell-mono text-danger" style="text-align: center; font-weight: 700;">${rule.matches} blocked</td>
        <td style="text-align: center;">
          <button class="btn btn-outline btn-xs" onclick="deleteFirewallRule('${rule.id}')">
            <i class="fa-solid fa-trash-can"></i> Delete
          </button>
        </td>
      </tr>
    `;
  });
  
  body.innerHTML = html;
}

function deleteFirewallRule(ruleId) {
  const rule = state.firewallRules.find(r => r.id === ruleId);
  if (rule && rule.scope === 'APP') {
    // Sync back to check toggle
    APPS[rule.target].blocked = false;
    renderAppsGrid();
  }
  
  state.firewallRules = state.firewallRules.filter(r => r.id !== ruleId);
  renderFirewallRules();
}

window.deleteFirewallRule = deleteFirewallRule;

function isIpBlockedByFirewall(ip) {
  return state.firewallRules.some(r => r.scope === 'IP' && r.target === ip);
}

// --- Binary PCAP Parser Engine ---
function setupPCAPParser() {
  const fileInput = document.getElementById('pcapFileInput');
  const dropZone = document.getElementById('sidebarPcapZone');
  const activeBadge = document.getElementById('pcapActiveBadge');
  const resetBtn = document.getElementById('resetLiveBtn');
  
  // Make card click trigger file input
  dropZone.addEventListener('click', () => fileInput.click());
  
  // Drag and drop events
  dropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropZone.style.borderColor = 'var(--color-primary)';
    dropZone.style.background = 'var(--bg-hover)';
  });
  
  dropZone.addEventListener('dragleave', () => {
    dropZone.style.borderColor = 'var(--border-color)';
    dropZone.style.background = 'var(--bg-panel)';
  });
  
  dropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZone.style.borderColor = 'var(--border-color)';
    dropZone.style.background = 'var(--bg-panel)';
    
    if (e.dataTransfer.files.length > 0) {
      handlePcapFile(e.dataTransfer.files[0]);
    }
  });
  
  fileInput.addEventListener('change', (e) => {
    if (fileInput.files.length > 0) {
      handlePcapFile(fileInput.files[0]);
    }
  });
  
  resetBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    // Return to live monitoring mode
    state.isPcapMode = false;
    activeBadge.classList.add('hidden');
    dropZone.classList.remove('hidden');
    
    // Clear list and let simulator take back over
    state.connections = [];
    state.dnsQueries = [];
    initAppStats();
    state.downloadedBytes = 0;
    state.uploadedBytes = 0;
    state.totalBytes = 0;
    
    document.getElementById('serviceStatus').className = 'badge badge-glow badge-success';
    document.getElementById('serviceStatus').textContent = 'SERVICE: ACTIVE';
    document.getElementById('toggleCaptureBtn').disabled = false;
    document.getElementById('clearLogsBtn').disabled = false;
    
    renderConnections();
    renderAppsGrid();
    renderDnsQueries();
    updateHeaderCounters();
  });
}

function handlePcapFile(file) {
  const reader = new FileReader();
  reader.onload = function(e) {
    const arrayBuffer = e.target.result;
    parseBinaryPcap(arrayBuffer, file.name);
  };
  reader.readAsArrayBuffer(file);
}

function parseBinaryPcap(buffer, fileName) {
  const view = new DataView(buffer);
  
  // Verify magic bytes (Offset 0, 4 bytes)
  const magic = view.getUint32(0, true);
  let littleEndian = true;
  if (magic === 0xa1b2c3d4) {
    littleEndian = false;
  } else if (magic === 0xd4c3b2a1) {
    littleEndian = true;
  } else {
    alert('Invalid PCAP file. Magic header missing or unsupported PCAPNG format.');
    return;
  }
  
  // Parse Link Type (Offset 20, 4 bytes)
  const linkType = view.getUint32(20, littleEndian);
  
  // PCAP structures
  const connectionsMap = new Map();
  const parsedDnsQueries = [];
  
  let offset = 24; // Packets start at offset 24
  let totalDataBytes = 0;
  
  while (offset < buffer.byteLength) {
    // Read packet header (16 bytes)
    if (offset + 16 > buffer.byteLength) break;
    
    const tsSec = view.getUint32(offset, littleEndian);
    const tsUsec = view.getUint32(offset + 4, littleEndian);
    const inclLen = view.getUint32(offset + 8, littleEndian);
    const origLen = view.getUint32(offset + 12, littleEndian);
    
    offset += 16;
    
    // Bounds checking
    if (offset + inclLen > buffer.byteLength) break;
    
    const packetData = new Uint8Array(buffer, offset, inclLen);
    offset += inclLen;
    
    // Extract network layers
    decodePacket(packetData, linkType, tsSec * 1000 + Math.floor(tsUsec / 1000), connectionsMap, parsedDnsQueries);
  }
  
  // Map parsed connections to array format
  const parsedConns = [];
  connectionsMap.forEach((conn) => {
    // Fill rest of details
    const targetPort = conn.dstPort;
    const resolvedLabel = PORT_MAP[targetPort] || { proto: 'TCP', label: 'TCP' };
    
    conn.proto = conn.proto || resolvedLabel.label;
    
    // Map connection to applications heuristics
    mapConnectionToApp(conn);
    
    parsedConns.push(conn);
    totalDataBytes += conn.sentBytes + conn.recvBytes;
  });
  
  // Sort connections by timestamp
  parsedConns.sort((a, b) => b.startTime - a.startTime);
  
  // Commit to state
  state.isPcapMode = true;
  state.connections = parsedConns;
  state.dnsQueries = parsedDnsQueries;
  
  // Reset aggregates and rebuild stats
  initAppStats();
  state.downloadedBytes = 0;
  state.uploadedBytes = 0;
  
  parsedConns.forEach(conn => {
    state.downloadedBytes += conn.recvBytes;
    state.uploadedBytes += conn.sentBytes;
    
    if (state.appStats[conn.app]) {
      state.appStats[conn.app].downloaded += conn.recvBytes;
      state.appStats[conn.app].uploaded += conn.sentBytes;
      state.appStats[conn.app].connectionsCount++;
    }
  });
  
  // Show UI widgets
  const dropZone = document.getElementById('sidebarPcapZone');
  const activeBadge = document.getElementById('pcapActiveBadge');
  dropZone.classList.add('hidden');
  activeBadge.classList.remove('hidden');
  activeBadge.querySelector('.label').textContent = `${fileName.substr(0,12)}.. (${formatBytes(totalDataBytes)})`;
  
  document.getElementById('serviceStatus').className = 'badge badge-glow badge-info';
  document.getElementById('serviceStatus').textContent = 'STATIC ANALYZER';
  document.getElementById('toggleCaptureBtn').disabled = true;
  document.getElementById('clearLogsBtn').disabled = true;
  
  // Render tables
  renderConnections();
  renderAppsGrid();
  renderDnsQueries();
  updateHeaderCounters();
}

function decodePacket(data, linkType, timestamp, connectionsMap, dnsQueries) {
  let ipHeaderOffset = 0;
  
  // Link layer offset
  if (linkType === 1) {
    // Ethernet II Link Layer
    if (data.length < 14) return;
    const type = (data[12] << 8) | data[13];
    if (type !== 0x0800) return; // Only decode IPv4 for simplicity
    ipHeaderOffset = 14;
  } else if (linkType === 101) {
    // Raw IP (starts with IP Header directly)
    ipHeaderOffset = 0;
  } else {
    // Unsupported link type
    return;
  }
  
  // IPv4 Header parsing
  if (data.length < ipHeaderOffset + 20) return;
  const ipVersion = data[ipHeaderOffset] >> 4;
  if (ipVersion !== 4) return;
  
  const ipIhl = (data[ipHeaderOffset] & 0x0F) * 4;
  if (data.length < ipHeaderOffset + ipIhl) return; // Bounds Check
  const ipProto = data[ipHeaderOffset + 9];
  
  const srcIp = `${data[ipHeaderOffset + 12]}.${data[ipHeaderOffset + 13]}.${data[ipHeaderOffset + 14]}.${data[ipHeaderOffset + 15]}`;
  const dstIp = `${data[ipHeaderOffset + 16]}.${data[ipHeaderOffset + 17]}.${data[ipHeaderOffset + 18]}.${data[ipHeaderOffset + 19]}`;
  
  // Transport Layer
  const transportOffset = ipHeaderOffset + ipIhl;
  if (ipProto === 6) {
    // TCP
    if (data.length < transportOffset + 20) return;
    const srcPort = (data[transportOffset] << 8) | data[transportOffset + 1];
    const dstPort = (data[transportOffset + 2] << 8) | data[transportOffset + 3];
    const tcpDataOffset = ((data[transportOffset + 12] >> 4) * 4);
    const payloadOffset = transportOffset + tcpDataOffset;
    if (payloadOffset > data.length) return; // Bounds Check
    const payloadLen = data.length - payloadOffset;
    
    const key = `${srcIp}:${srcPort}-${dstIp}:${dstPort}-TCP`;
    const reverseKey = `${dstIp}:${dstPort}-${srcIp}:${srcPort}-TCP`;
    
    // Add to Connection state aggregates
    if (connectionsMap.has(key)) {
      const conn = connectionsMap.get(key);
      conn.sentBytes += payloadLen + 20; // estimate headers size
      conn.packets++;
      conn.endTime = timestamp;
      if (payloadLen > 0 && !conn.rawPayload) {
        conn.rawPayload = data.slice(payloadOffset, Math.min(payloadOffset + 512, data.length));
        checkTlsClientHelloForSni(conn);
      }
    } else if (connectionsMap.has(reverseKey)) {
      const conn = connectionsMap.get(reverseKey);
      conn.recvBytes += payloadLen + 20;
      conn.packets++;
      conn.endTime = timestamp;
      if (payloadLen > 0 && !conn.rawPayload) {
        // Simple response capture
      }
    } else {
      // Create new connection entry
      const conn = {
        id: 'pcap-conn-' + Math.random().toString(36).substr(2, 9),
        startTime: timestamp,
        endTime: timestamp,
        srcIp, srcPort, dstIp, dstPort,
        proto: 'TCP',
        sentBytes: payloadLen + 20,
        recvBytes: 0,
        packets: 1,
        status: 'Closed',
        host: '',
        rawPayload: payloadLen > 0 ? data.slice(payloadOffset, Math.min(payloadOffset + 512, data.length)) : null
      };
      
      if (dstPort === 443) conn.proto = 'TLS';
      checkTlsClientHelloForSni(conn);
      
      connectionsMap.set(key, conn);
    }
    
  } else if (ipProto === 17) {
    // UDP
    if (data.length < transportOffset + 8) return;
    const srcPort = (data[transportOffset] << 8) | data[transportOffset + 1];
    const dstPort = (data[transportOffset + 2] << 8) | data[transportOffset + 3];
    const udpLen = (data[transportOffset + 4] << 8) | data[transportOffset + 5];
    const payloadOffset = transportOffset + 8;
    if (payloadOffset > data.length) return; // Bounds Check
    const payloadLen = data.length - payloadOffset;
    
    const key = `${srcIp}:${srcPort}-${dstIp}:${dstPort}-UDP`;
    const reverseKey = `${dstIp}:${dstPort}-${srcIp}:${srcPort}-UDP`;
    
    if (connectionsMap.has(key)) {
      const conn = connectionsMap.get(key);
      conn.sentBytes += payloadLen + 8;
      conn.packets++;
      conn.endTime = timestamp;
    } else if (connectionsMap.has(reverseKey)) {
      const conn = connectionsMap.get(reverseKey);
      conn.recvBytes += payloadLen + 8;
      conn.packets++;
      conn.endTime = timestamp;
    } else {
      const conn = {
        id: 'pcap-conn-' + Math.random().toString(36).substr(2, 9),
        startTime: timestamp,
        endTime: timestamp,
        srcIp, srcPort, dstIp, dstPort,
        proto: 'UDP',
        sentBytes: payloadLen + 8,
        recvBytes: 0,
        packets: 1,
        status: 'Closed',
        host: '',
        rawPayload: payloadLen > 0 ? data.slice(payloadOffset, Math.min(payloadOffset + 512, data.length)) : null
      };
      
      // Perform DNS parsing if target port is 53
      if (dstPort === 53 && payloadLen > 0) {
        conn.proto = 'DNS';
        const queriedHost = parseDnsQuestion(data.slice(payloadOffset, data.length));
        if (queriedHost) {
          conn.host = queriedHost;
          
          // Append to DNS queries tab log
          dnsQueries.push({
            time: new Date(timestamp).toLocaleTimeString(),
            host: queriedHost,
            type: 'A',
            resolved: dstIp,
            latency: Math.floor(Math.random() * 20) + 1,
            app: 'Chrome' // fallback map
          });
        }
      }
      
      connectionsMap.set(key, conn);
    }
  }
}

// Parses standard DNS Question bytes layout
function parseDnsQuestion(udpPayload) {
  if (udpPayload.length < 12) return null;
  
  // Verify QDCount (Questions count, bytes 4-5)
  const qdCount = (udpPayload[4] << 8) | udpPayload[5];
  if (qdCount === 0) return null;
  
  // Read labels starting at offset 12
  let idx = 12;
  let domainParts = [];
  
  while (idx < udpPayload.length) {
    const len = udpPayload[idx++];
    if (len === 0) break; // terminal null byte
    
    if (idx + len > udpPayload.length) return null; // out of bounds
    
    let part = '';
    for (let i = 0; i < len; i++) {
      part += String.fromCharCode(udpPayload[idx++]);
    }
    domainParts.push(part);
  }
  
  return domainParts.join('.');
}

// Heuristic check of TLS payload client hello bytes to locate SNI hostname
function checkTlsClientHelloForSni(conn) {
  if (!conn.rawPayload || conn.rawPayload.length < 45) return;
  
  const data = conn.rawPayload;
  
  // Verify TLS Record Layer (Handshake = 22, SSL/TLS Version = 0x03)
  if (data[0] !== 0x16) return;
  
  // Verify Handshake Layer (Client Hello = 1)
  // Skip record header (5 bytes)
  const handshakeType = data[5];
  if (handshakeType !== 1) return;
  
  // TLS Client Hello properties offsets
  // Skip: 5 bytes record + 4 bytes handshake header + 2 bytes version + 32 bytes random = 43 bytes
  if (data.length < 44) return;
  
  const sessionIDLen = data[43];
  let offset = 44 + sessionIDLen; // skip session ID
  
  if (offset + 2 > data.length) return;
  const cipherSuitesLen = (data[offset] << 8) | data[offset + 1];
  offset += 2 + cipherSuitesLen; // skip cipher suites
  
  if (offset + 1 > data.length) return;
  const compressionLen = data[offset];
  offset += 1 + compressionLen; // skip compression
  
  if (offset + 2 > data.length) return;
  const extensionsLen = (data[offset] << 8) | data[offset + 1];
  offset += 2;
  
  const endOffset = offset + extensionsLen;
  
  // Parse through Extensions structure
  while (offset + 4 <= data.length && offset < endOffset) {
    const extType = (data[offset] << 8) | data[offset + 1];
    const extLen = (data[offset + 2] << 8) | data[offset + 3];
    offset += 4;
    
    if (extType === 0x00) {
      // Found Server Name Indication!
      if (offset + 5 <= data.length) {
        // Skip server name list length (2 bytes) + type (1 byte, hostname = 0)
        const nameLen = (data[offset + 3] << 8) | data[offset + 4];
        if (offset + 5 + nameLen <= data.length) {
          let host = '';
          for (let i = 0; i < nameLen; i++) {
            host += String.fromCharCode(data[offset + 5 + i]);
          }
          conn.host = host;
          return;
        }
      }
    }
    offset += extLen; // skip to next extension
  }
}

// Map parsed connections to respective desktop apps based on port or domain heuristics
function mapConnectionToApp(conn) {
  // If host details matches domain, map directly
  const host = conn.host ? conn.host.toLowerCase() : '';
  const dstIp = conn.dstIp;
  
  // Heuristic maps
  if (host.includes('spotify') || dstIp.startsWith('35.186') || dstIp.startsWith('104.199')) {
    conn.app = 'Spotify';
    conn.country = conn.country || 'Sweden 🇸🇪';
    conn.isp = conn.isp || 'Spotify AB';
    conn.asn = conn.asn || 'AS8403';
  } else if (host.includes('discord') || dstIp.startsWith('162.159')) {
    conn.app = 'Discord';
    conn.country = conn.country || 'United States 🇺🇸';
    conn.isp = conn.isp || 'Discord Inc.';
    conn.asn = conn.asn || 'AS13335';
  } else if (host.includes('steam') || host.includes('valve') || conn.dstPort === 27015 || dstIp.startsWith('155.133')) {
    conn.app = 'Steam';
    conn.country = conn.country || 'United States 🇺🇸';
    conn.isp = conn.isp || 'Valve Corporation';
    conn.asn = conn.asn || 'AS32590';
  } else if (host.includes('slack')) {
    conn.app = 'Slack';
    conn.country = conn.country || 'United States 🇺🇸';
    conn.isp = conn.isp || 'Slack Technologies';
    conn.asn = conn.asn || 'AS16509';
  } else if (host.includes('update') || host.includes('microsoft') || dstIp.startsWith('20.54') || dstIp.startsWith('52.168')) {
    conn.app = 'System';
    conn.country = conn.country || 'United States 🇺🇸';
    conn.isp = conn.isp || 'Microsoft Corp';
    conn.asn = conn.asn || 'AS8075';
  } else {
    // Default fallback to Chrome web traffic
    conn.app = 'Chrome';
    conn.country = conn.country || 'United States 🇺🇸';
    conn.isp = conn.isp || 'Google LLC';
    conn.asn = conn.asn || 'AS15169';
  }
}

// --- Helper Formatting Utilities ---
function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}
