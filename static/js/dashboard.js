/**
 * SENTINELNET IDS: DASHBOARD CONTROLLER & SOCKET ENGINE
 * Manages real-time WebSockets, Chart.js integrations, AJAX APIs, and DOM layouts.
 */

document.addEventListener('DOMContentLoaded', function () {
    console.log("[SentinelNet] Front-end controller active.");

    // Determine current view from container ID
    const dashboardView = document.getElementById('dashboard-view-container');
    const alertsView = document.getElementById('alerts-view-container');
    const settingsView = document.getElementById('settings-view-container');

    // Shared references for Chart.js instances
    let throughputChart = null;
    let attackTypeChart = null;
    let protocolChart = null;

    // --- SOUND NOTIFICATION HELPER ---
    function playAlertSound() {
        try {
            const context = new (window.AudioContext || window.webkitAudioContext)();
            const osc = context.createOscillator();
            const gain = context.createGain();
            
            osc.type = 'sawtooth';
            osc.frequency.setValueAtTime(150, context.currentTime); // Low warning frequency
            osc.frequency.exponentialRampToValueAtTime(300, context.currentTime + 0.15);
            
            gain.gain.setValueAtTime(0.15, context.currentTime);
            gain.gain.exponentialRampToValueAtTime(0.01, context.currentTime + 0.35);
            
            osc.connect(gain);
            gain.connect(context.destination);
            
            osc.start();
            osc.stop(context.currentTime + 0.4);
        } catch (e) {
            // AudioContext blocker fallback
        }
    }

    // --- INITIALIZE CHARTS ---
    if (dashboardView) {
        initDashboardCharts();
        fetchAnalyticsData();
        // Periodically refresh charts & top tables every 5 seconds
        setInterval(fetchAnalyticsData, 5000);
    }

    function initDashboardCharts() {
        if (typeof Chart === 'undefined') {
            console.warn("[SentinelNet Warning] Chart.js was not loaded. Analytics charts will be bypassed.");
            return;
        }
        const throughputCtx = document.getElementById('throughputChart')?.getContext('2d');
        const attackCtx = document.getElementById('attackTypeChart')?.getContext('2d');
        const protocolCtx = document.getElementById('protocolChart')?.getContext('2d');

        // Chart styling variables
        const chartGridColor = 'rgba(210, 220, 240, 0.05)';
        const chartLabelColor = '#8a99ad';

        // 1. Throughput line chart
        if (throughputCtx) {
            throughputChart = new Chart(throughputCtx, {
                type: 'line',
                data: {
                    labels: [],
                    datasets: [{
                        label: 'Packets / Min',
                        data: [],
                        borderColor: '#00f2fe',
                        backgroundColor: 'rgba(0, 242, 254, 0.06)',
                        borderWidth: 2,
                        fill: true,
                        tension: 0.4
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: { grid: { color: chartGridColor }, ticks: { color: chartLabelColor } },
                        y: { grid: { color: chartGridColor }, ticks: { color: chartLabelColor } }
                    }
                }
            });
        }

        // 2. Attack distribution bar chart
        if (attackCtx) {
            attackTypeChart = new Chart(attackCtx, {
                type: 'bar',
                data: {
                    labels: [],
                    datasets: [{
                        data: [],
                        backgroundColor: ['#ff003c', '#ff5a00', '#ffb300', '#00f2fe', '#8a2be2'],
                        borderWidth: 0,
                        borderRadius: 4
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: { grid: { display: false }, ticks: { color: chartLabelColor } },
                        y: { grid: { color: chartGridColor }, ticks: { color: chartLabelColor } }
                    }
                }
            });
        }

        // 3. Protocol donut chart
        if (protocolCtx) {
            protocolChart = new Chart(protocolCtx, {
                type: 'doughnut',
                data: {
                    labels: ['TCP', 'UDP', 'ICMP'],
                    datasets: [{
                        data: [0, 0, 0],
                        backgroundColor: ['rgba(0, 242, 254, 0.85)', 'rgba(46, 204, 113, 0.85)', 'rgba(241, 196, 15, 0.85)'],
                        borderColor: '#111827',
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            position: 'right',
                            labels: { color: chartLabelColor, boxWidth: 12, font: { family: 'Outfit' } }
                        }
                    },
                    cutout: '70%'
                }
            });
        }
    }

    // --- FETCH & UPDATE ANALYTICS DATA ---
    function fetchAnalyticsData() {
        fetch('/api/analytics')
            .then(res => res.json())
            .then(json => {
                if (json.status === 'success') {
                    updateDashboardUI(json.data);
                }
            })
            .catch(err => console.error("[Analytics fetch failure]", err));
    }

    function updateDashboardUI(data) {
        // 1. Update Core Card statistics
        document.getElementById('total-alerts-card').innerText = Number(data.total_alerts).toLocaleString();
        document.getElementById('total-packets-card').innerText = Number(data.total_packets).toLocaleString();
        
        // Bytes converter
        let bytes = data.total_bytes;
        let formattedBytes = "0 B";
        if (bytes > 1048576) formattedBytes = (bytes / 1048576).toFixed(2) + " MB";
        else if (bytes > 1024) formattedBytes = (bytes / 1024).toFixed(2) + " KB";
        else if (bytes > 0) formattedBytes = bytes + " B";
        
        document.getElementById('total-data-card').innerText = formattedBytes;

        // Threat rating adjustment
        const threatRatingBadge = document.getElementById('security-rating-badge');
        const ratingText = document.getElementById('security-rating-text');
        
        if (data.total_alerts === 0) {
            threatRatingBadge.className = 'status-dot';
            ratingText.innerText = "SECURE";
            ratingText.style.color = 'var(--color-success)';
        } else {
            // Find if any alert is CRITICAL/HIGH
            let hasCritical = false;
            let hasHigh = false;
            for (const [key, val] of Object.entries(data.severities)) {
                if (key.toUpperCase() === 'CRITICAL' && val > 0) hasCritical = true;
                if (key.toUpperCase() === 'HIGH' && val > 0) hasHigh = true;
            }
            
            if (hasCritical) {
                threatRatingBadge.className = 'status-dot pulsing bg-danger';
                ratingText.innerText = "COMPROMISED";
                ratingText.style.color = 'var(--color-danger)';
            } else if (hasHigh) {
                threatRatingBadge.className = 'status-dot bg-warning';
                ratingText.innerText = "ATTACK DETECTED";
                ratingText.style.color = 'var(--color-warning)';
            } else {
                threatRatingBadge.className = 'status-dot bg-info';
                ratingText.innerText = "WARNINGS PRESENT";
                ratingText.style.color = 'var(--color-secondary)';
            }
        }

        // 2. Update Charts
        if (throughputChart && data.timeline) {
            const labels = data.timeline.map(item => item.timestamp.split(' ')[1].slice(0, 5));
            const packetCounts = data.timeline.map(item => item.packet_count);
            
            throughputChart.data.labels = labels;
            throughputChart.data.datasets[0].data = packetCounts;
            throughputChart.update();
        }

        if (attackTypeChart && data.attack_types) {
            const labels = Object.keys(data.attack_types);
            const counts = Object.values(data.attack_types);
            
            attackTypeChart.data.labels = labels;
            attackTypeChart.data.datasets[0].data = counts;
            attackTypeChart.update();
        }

        if (protocolChart && data.protocols) {
            protocolChart.data.datasets[0].data = [
                data.protocols.TCP || 0,
                data.protocols.UDP || 0,
                data.protocols.ICMP || 0
            ];
            protocolChart.update();
        }

        // 3. Update Top Suspicious IPs table
        const topIpsTable = document.getElementById('top-ips-tbody');
        if (topIpsTable) {
            if (data.top_ips.length === 0) {
                topIpsTable.innerHTML = `<tr><td colspan="3" class="text-center text-muted py-3">No suspicious IPs recorded yet.</td></tr>`;
            } else {
                topIpsTable.innerHTML = data.top_ips.map((ip, idx) => `
                    <tr>
                        <td class="mono-font">${idx + 1}</td>
                        <td class="mono-font text-info">${ip.source_ip}</td>
                        <td class="mono-font text-end font-weight-bold text-danger">${ip.count} Threats</td>
                    </tr>
                `).join('');
            }
        }
    }

    // --- REAL-TIME WEBSOCKET (SOCKET.IO) CLIENT ---
    if (dashboardView) {
        if (typeof io === 'undefined') {
            console.error("[SentinelNet Error] Socket.IO client library was not loaded. Real-time stream is disabled.");
            return;
        }
        const socket = io();

        // 1. WebSocket sync on initial connection
        socket.on('initialize_dashboard', function (payload) {
            console.log("[SocketIO] Synced threat data from server.");
            updateDashboardUI(payload.analytics);

            const timeline = document.getElementById('threats-timeline');
            if (timeline) {
                if (payload.recent_alerts.length === 0) {
                    timeline.innerHTML = `
                        <div id="no-alerts-placeholder" class="empty-placeholder">
                            <i class="fas fa-shield-alt text-success"></i>
                            <span>No security threats logged. System running clean.</span>
                        </div>
                    `;
                } else {
                    timeline.innerHTML = payload.recent_alerts.map(alert => renderAlertCard(alert)).join('');
                }
            }
        });

        // 2. Incoming packets stream handler
        const packetStreamBody = document.getElementById('packet-stream-tbody');
        let localPacketCounter = 0;
        
        socket.on('new_packet', function (pkt) {
            if (!packetStreamBody) return;
            
            // Remove empty placeholder if present
            const placeholder = document.getElementById('no-packets-placeholder');
            if (placeholder) placeholder.remove();

            localPacketCounter++;
            
            // Build the row elements
            const tr = document.createElement('tr');
            tr.className = 'packet-list-item';
            
            const timeStr = pkt.timestamp.split(' ')[1];
            const protoClass = pkt.protocol.toLowerCase();
            
            tr.innerHTML = `
                <td class="mono-font text-muted">${timeStr}</td>
                <td class="mono-font text-info">${pkt.src_ip}</td>
                <td class="mono-font text-success">${pkt.dst_ip}</td>
                <td><span class="protocol-badge ${protoClass}">${pkt.protocol}</span></td>
                <td class="mono-font text-end">${pkt.size} B</td>
                <td class="text-truncate text-muted" style="max-width: 250px;" title="${pkt.info}">${pkt.info}</td>
            `;

            // Append row and limit list size to prevent lag (max 40 items)
            packetStreamBody.insertBefore(tr, packetStreamBody.firstChild);
            if (packetStreamBody.children.length > 40) {
                packetStreamBody.removeChild(packetStreamBody.lastChild);
            }
        });

        // 3. Incoming intrusion alerts handler
        socket.on('new_alert', function (alert) {
            const timeline = document.getElementById('threats-timeline');
            if (!timeline) return;

            // Remove empty placeholder
            const placeholder = document.getElementById('no-alerts-placeholder');
            if (placeholder) placeholder.remove();

            // Insert alert card at top of timeline
            const alertCardHTML = renderAlertCard(alert);
            timeline.insertAdjacentHTML('afterbegin', alertCardHTML);
            
            // Limit timeline to 15 recent alerts
            if (timeline.children.length > 15) {
                timeline.removeChild(timeline.lastChild);
            }

            // Play defensive sound cue and trigger visual refresh
            playAlertSound();
            fetchAnalyticsData();
        });
    }

    function renderAlertCard(alert) {
        const severity = alert.severity.toLowerCase();
        const severityClass = severity === 'critical' ? 'critical' : '';
        const protocolBadge = alert.protocol.toLowerCase();
        
        return `
            <div class="threat-alert-card ${severityClass}" data-alert-id="${alert.id}">
                <div class="alert-header">
                    <span class="alert-title text-danger">
                        <i class="fas fa-exclamation-triangle"></i> ${alert.attack_type}
                    </span>
                    <span class="alert-time">${alert.timestamp.split(' ')[1]}</span>
                </div>
                <div class="alert-body">
                    ${alert.description}
                </div>
                <div class="alert-footer">
                    <span>Severity: <span class="severity-badge ${severity}">${alert.severity}</span></span>
                    <span>Src: <strong class="mono-font text-info">${alert.source_ip}</strong></span>
                    <span>Dst: <strong class="mono-font text-success">${alert.destination_ip}</strong></span>
                    <span>Proto: <span class="protocol-badge ${protocolBadge} py-0 px-1 font-size-xs">${alert.protocol}</span></span>
                </div>
            </div>
        `;
    }

    // --- ALERTS VIEWS: FILTERING & EXPORTS ---
    if (alertsView) {
        const searchInput = document.getElementById('alerts-search-input');
        const severityFilter = document.getElementById('alerts-severity-filter');
        const attackTypeFilter = document.getElementById('alerts-type-filter');
        const alertsTbody = document.getElementById('alerts-tbody');
        const clearBtn = document.getElementById('btn-clear-db');

        // Initial logs loading
        fetchLogs();

        // Bind filter event listeners
        if (searchInput) searchInput.addEventListener('input', debounce(fetchLogs, 400));
        if (severityFilter) severityFilter.addEventListener('change', fetchLogs);
        if (attackTypeFilter) attackTypeFilter.addEventListener('change', fetchLogs);

        if (clearBtn) {
            clearBtn.addEventListener('click', function () {
                if (confirm("CRITICAL WARNING: Are you sure you want to permanently delete all logged security alerts from the database? This action cannot be undone.")) {
                    fetch('/api/alerts/clear', { method: 'POST' })
                        .then(res => res.json())
                        .then(json => {
                            if (json.status === 'success') {
                                alert("Database history purged successfully.");
                                fetchLogs();
                            }
                        })
                        .catch(err => alert("Failed to clear database logs."));
                }
            });
        }

        function fetchLogs() {
            let url = '/api/alerts?limit=150';
            if (searchInput && searchInput.value) url += `&search=${encodeURIComponent(searchInput.value)}`;
            if (severityFilter && severityFilter.value) url += `&severity=${encodeURIComponent(severityFilter.value)}`;
            if (attackTypeFilter && attackTypeFilter.value) url += `&attack_type=${encodeURIComponent(attackTypeFilter.value)}`;

            fetch(url)
                .then(res => res.json())
                .then(json => {
                    if (json.status === 'success') {
                        renderLogsTable(json.data);
                    }
                })
                .catch(err => console.error("[Logs API error]", err));
        }

        function renderLogsTable(logs) {
            if (!alertsTbody) return;

            if (logs.length === 0) {
                alertsTbody.innerHTML = `<tr><td colspan="7" class="text-center text-muted py-5"><i class="fas fa-folder-open d-block font-size-xl mb-2 opacity-5"></i>No matches found in security databases.</td></tr>`;
                return;
            }

            alertsTbody.innerHTML = logs.map(log => `
                <tr>
                    <td class="mono-font text-muted font-size-sm">${log.timestamp}</td>
                    <td><span class="severity-badge ${log.severity.toLowerCase()}">${log.severity}</span></td>
                    <td class="mono-font text-danger">${log.attack_type}</td>
                    <td class="mono-font text-info">${log.source_ip}</td>
                    <td class="mono-font text-success">${log.destination_ip}</td>
                    <td><span class="protocol-badge ${log.protocol.toLowerCase()}">${log.protocol}</span></td>
                    <td class="text-secondary">${log.description}</td>
                </tr>
            `).join('');
        }
    }

    // --- SYSTEM SETTINGS & SIMULATION COMMAND PANEL ---
    if (settingsView) {
        const settingsForm = document.getElementById('settings-config-form');
        const simulatorToggle = document.getElementById('simulator-toggle-checkbox');
        const triggerButtons = document.querySelectorAll('.btn-trigger');

        // Bind settings saving event
        if (settingsForm) {
            settingsForm.addEventListener('submit', function (e) {
                e.preventDefault();

                const formData = {
                    sniff_interface: document.getElementById('sniff_interface')?.value,
                    threshold_syn_flood: document.getElementById('threshold_syn_flood')?.value,
                    threshold_port_scan: document.getElementById('threshold_port_scan')?.value,
                    threshold_icmp_flood: document.getElementById('threshold_icmp_flood')?.value,
                    email_alerts_enabled: document.getElementById('email_alerts_enabled')?.checked ? 'true' : 'false',
                    email_recipient: document.getElementById('email_recipient')?.value,
                    smtp_host: document.getElementById('smtp_host')?.value,
                    smtp_port: document.getElementById('smtp_port')?.value,
                    smtp_user: document.getElementById('smtp_user')?.value,
                    smtp_pass: document.getElementById('smtp_pass')?.value
                };

                saveConfigParameters(formData);
            });
        }

        // Handle direct simulator switch toggle
        if (simulatorToggle) {
            simulatorToggle.addEventListener('change', function () {
                const simulatorMode = simulatorToggle.checked ? 'true' : 'false';
                saveConfigParameters({ simulator_mode: simulatorMode });
            });
        }

        function saveConfigParameters(data) {
            fetch('/api/settings/update', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(data)
            })
            .then(res => res.json())
            .then(json => {
                if (json.status === 'success') {
                    // Visual feedback
                    const alertBox = document.getElementById('settings-success-alert');
                    if (alertBox) {
                        alertBox.classList.remove('d-none');
                        alertBox.innerText = json.message;
                        setTimeout(() => alertBox.classList.add('d-none'), 4000);
                    }
                } else {
                    alert("Failed to update configurations: " + json.message);
                }
            })
            .catch(err => alert("Server error on updating parameters."));
        }

        // Bind interactive simulated attack buttons
        triggerButtons.forEach(btn => {
            btn.addEventListener('click', function () {
                const attackType = btn.getAttribute('data-attack');
                
                // Visual button loading state
                const origHTML = btn.innerHTML;
                btn.innerHTML = `<i class="fas fa-spinner fa-spin text-danger"></i> Bursting...`;
                btn.disabled = true;

                fetch('/api/simulator/attack', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ attack_type: attackType })
                })
                .then(res => res.json())
                .then(json => {
                    if (json.status === 'success') {
                        setTimeout(() => {
                            btn.innerHTML = origHTML;
                            btn.disabled = false;
                        }, 1200); // 1.2s cooldown
                    } else {
                        alert("Simulation denied: " + json.message);
                        btn.innerHTML = origHTML;
                        btn.disabled = false;
                    }
                })
                .catch(err => {
                    alert("Simulator network timeout.");
                    btn.innerHTML = origHTML;
                    btn.disabled = false;
                });
            });
        });
    }

    // --- DEBOUNCE UTILITY FUNCTION ---
    function debounce(func, wait) {
        let timeout;
        return function executedFunction(...args) {
            const later = () => {
                clearTimeout(timeout);
                func(...args);
            };
            clearTimeout(timeout);
            timeout = setTimeout(later, wait);
        };
    }
});
