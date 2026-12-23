let liveTimer = null;
let isLiveRunning = false;
let attackChart = null;
let protocolChart = null;
let activeIncidentId = null;

function switchSection(name) {
    document.querySelectorAll('.nav-item').forEach(el => {
        el.classList.toggle('active', el.dataset.section === name);
    });
    document.querySelectorAll('.section').forEach(sec => {
        sec.classList.toggle('active', sec.id === `sec-${name}`);
    });
    if (name === 'history') loadHistory();
    if (name === 'analytics') loadAnalytics();
    if (name === 'incidents') loadIncidents();
    if (name === 'live') loadInterfaces();
}

document.querySelectorAll('button.nav-item[data-section]').forEach(btn => {
    btn.addEventListener('click', () => switchSection(btn.dataset.section));
});

function formatRate(bps) {
    if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
    if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
    return `${Math.round(bps)} B/s`;
}

async function loadInterfaces() {
    const res = await fetch('/api/interfaces');
    const nics = await res.json();
    const sel = document.getElementById('nicSelect');
    const current = sel.value;
    sel.innerHTML = '<option value="ALL">All Interfaces</option>';
    const tbody = document.getElementById('nic-body');
    tbody.innerHTML = '';

    nics.forEach(n => {
        const opt = document.createElement('option');
        opt.value = n.name;
        opt.textContent = `${n.name} (${n.ipv4})`;
        sel.appendChild(opt);

        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td class="mono">${n.name}</td>
            <td class="mono">${n.ipv4}</td>
            <td>${n.is_up ? '<span class="badge-normal">UP</span>' : '<span class="badge-threat">DOWN</span>'}</td>
            <td class="mono">${n.bytes_sent.toLocaleString()}</td>
            <td class="mono">${n.bytes_recv.toLocaleString()}</td>
        `;
        tbody.appendChild(tr);
    });
    if (current) sel.value = current;
}

async function pollRealMonitor() {
    const iface = document.getElementById('nicSelect').value || 'ALL';
    const persist = document.getElementById('persistCheckbox').checked;
    const res = await fetch(`/api/real-monitor/tick?interface=${encodeURIComponent(iface)}&persist=${persist}`);
    const data = await res.json();

    document.getElementById('live-sockets').textContent = data.total_active_sockets;
    document.getElementById('live-tx').textContent = formatRate(data.total_tx_rate_bps);
    document.getElementById('live-rx').textContent = formatRate(data.total_rx_rate_bps);

    const tbody = document.getElementById('real-flows-body');
    tbody.innerHTML = '';
    data.flows.forEach(f => {
        const badge = f.is_threat
            ? `<span class="badge-threat">${f.prediction}</span>`
            : `<span class="badge-normal">${f.prediction}</span>`;
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td class="mono">${f.timestamp}</td>
            <td class="mono">${f.src_ip}</td>
            <td class="mono">${f.dst_ip}</td>
            <td>${f.protocol}</td>
            <td class="mono">${f.socket_status}</td>
            <td class="mono">${f.pid || '-'}</td>
            <td>${badge}</td>
            <td class="mono">${f.confidence}%</td>
        `;
        tbody.appendChild(tr);
    });
}

document.getElementById('liveToggleBtn').addEventListener('click', async (e) => {
    isLiveRunning = !isLiveRunning;
    if (isLiveRunning) {
        e.target.textContent = '⏹ Stop Real Monitor';
        await loadInterfaces();
        await pollRealMonitor();
        liveTimer = setInterval(pollRealMonitor, 2000);
    } else {
        e.target.textContent = '▶ Start Real Monitor';
        if (liveTimer) clearInterval(liveTimer);
    }
});

document.getElementById('detectForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = Object.fromEntries(new FormData(e.target).entries());
    const res = await fetch('/api/detect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
    });
    const out = await res.json();
    const box = document.getElementById('detectResult');
    if (out.status === 'success') {
        const r = out.result;
        box.innerHTML = `Verdict: <strong>${r.prediction}</strong> | Confidence: <strong>${r.confidence}%</strong> | Severity: <strong>${r.severity}</strong> (${r.scan_id})`;
    }
});

document.getElementById('csvForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const res = await fetch('/api/detect-csv', { method: 'POST', body: fd });
    const out = await res.json();
    const box = document.getElementById('csvResult');
    if (out.status === 'success') {
        const threats = out.results.filter(x => x.is_threat).length;
        box.innerHTML = `Processed <strong>${out.count}</strong> flows — Threats found: <strong>${threats}</strong>.`;
    } else {
        box.innerHTML = `<span style="color:#f87171;">${out.message}</span>`;
    }
});

async function loadHistory() {
    const res = await fetch('/api/history');
    const rows = await res.json();
    const tbody = document.getElementById('history-body');
    tbody.innerHTML = rows.map(r => `
        <tr>
            <td class="mono">${r.scan_id}</td>
            <td class="mono">${r.timestamp}</td>
            <td>${r.source_mode}</td>
            <td class="mono">${r.src_ip}</td>
            <td class="mono">${r.dst_ip}</td>
            <td>${r.protocol}</td>
            <td>${r.prediction}</td>
            <td class="mono">${r.confidence}%</td>
            <td>${r.severity}</td>
        </tr>
    `).join('');
}

async function loadAnalytics() {
    const res = await fetch('/api/analytics');
    const data = await res.json();

    if (attackChart) attackChart.destroy();
    if (protocolChart) protocolChart.destroy();

    attackChart = new Chart(document.getElementById('attackChart'), {
        type: 'bar',
        data: {
            labels: Object.keys(data.by_attack),
            datasets: [{ label: 'Count', data: Object.values(data.by_attack), backgroundColor: '#38bdf8' }],
        },
        options: { responsive: true, maintainAspectRatio: false },
    });

    protocolChart = new Chart(document.getElementById('protocolChart'), {
        type: 'doughnut',
        data: {
            labels: Object.keys(data.by_protocol),
            datasets: [{ data: Object.values(data.by_protocol), backgroundColor: ['#10b981', '#f59e0b', '#ef4444'] }],
        },
        options: { responsive: true, maintainAspectRatio: false },
    });
}

document.getElementById('trainForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = Object.fromEntries(new FormData(e.target).entries());
    const res = await fetch('/api/train', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
    });
    const out = await res.json();
    document.getElementById('trainResult').innerHTML =
        `Model retrained on <strong>${out.samples}</strong> samples — Accuracy: <strong>${out.accuracy}%</strong>`;
});

async function loadIncidents() {
    const dateVal = document.getElementById('incFilterDate').value;
    const fromVal = document.getElementById('incFilterFrom').value;
    const toVal = document.getElementById('incFilterTo').value;
    const qVal = document.getElementById('incFilterQuery').value.trim();

    const params = new URLSearchParams();
    if (dateVal) params.set('date', dateVal);
    if (fromVal) params.set('time_from', fromVal);
    if (toVal) params.set('time_to', toVal);
    if (qVal) params.set('q', qVal);

    const url = params.toString() ? `/api/incidents?${params.toString()}` : '/api/incidents';
    const res = await fetch(url);
    const rows = await res.json();
    const tbody = document.getElementById('incidents-body');

    if (!rows.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="muted" style="text-align:center;padding:18px;">No incidents match the selected filters.</td></tr>';
        return;
    }

    tbody.innerHTML = rows.map(r => `
        <tr>
            <td class="mono">${r.scan_id}</td>
            <td class="mono">${r.timestamp}</td>
            <td class="mono">${r.src_ip}</td>
            <td>${r.prediction}</td>
            <td>${r.severity}</td>
            <td>${r.incident_status}</td>
            <td class="action-cell">
                <button class="btn btn-secondary" onclick="viewIncident(${r.id})">View Details</button>
                <button class="btn btn-ok" onclick="resolveIncident(${r.id})">Mark Resolved</button>
            </td>
        </tr>
    `).join('');
}

function clearIncidentFilters() {
    document.getElementById('incFilterDate').value = '';
    document.getElementById('incFilterFrom').value = '';
    document.getElementById('incFilterTo').value = '';
    document.getElementById('incFilterQuery').value = '';
    loadIncidents();
}

async function viewIncident(id) {
    const res = await fetch(`/api/incidents/${id}`);
    if (!res.ok) return;
    const r = await res.json();
    activeIncidentId = r.id;

    document.getElementById('modal-scan-id').textContent = `Incident ${r.scan_id}`;
    document.getElementById('modal-sub').textContent = `${r.timestamp} · ${r.src_ip}`;
    document.getElementById('modal-severity-badge').textContent = `${r.severity} severity`;
    document.getElementById('modal-status-badge').textContent = r.incident_status;
    document.getElementById('modal-status-badge').className =
        r.incident_status === 'Resolved' ? 'badge-normal' : 'badge-threat';

    document.getElementById('det-time').textContent = r.timestamp;
    document.getElementById('det-src').textContent = r.src_ip;
    document.getElementById('det-dst').textContent = r.dst_ip;
    document.getElementById('det-threat').textContent = r.prediction;
    document.getElementById('det-severity').textContent = r.severity;
    document.getElementById('det-ml').textContent = `${r.prediction} (${r.confidence}%)`;
    document.getElementById('det-net').textContent =
        `Protocol: ${r.protocol} | Src Bytes: ${r.src_bytes} | Dst Bytes: ${r.dst_bytes} | State: ${r.socket_status || 'N/A'} | PID: ${r.pid || 0} | Source: ${r.source_mode}`;
    document.getElementById('modal-notes').value = r.notes || '';

    document.getElementById('incidentModal').classList.remove('hidden');
}

function closeIncidentModal() {
    document.getElementById('incidentModal').classList.add('hidden');
    activeIncidentId = null;
}

async function saveIncidentNotes() {
    if (!activeIncidentId) return;
    const notes = document.getElementById('modal-notes').value;
    await fetch(`/api/incidents/${activeIncidentId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ notes }),
    });
    await loadIncidents();
    closeIncidentModal();
}

async function resolveFromModal() {
    if (!activeIncidentId) return;
    const notes = document.getElementById('modal-notes').value || 'Resolved after investigation';
    await fetch(`/api/incidents/${activeIncidentId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ incident_status: 'Resolved', notes }),
    });
    await loadIncidents();
    closeIncidentModal();
}

async function resolveIncident(id) {
    await fetch(`/api/incidents/${id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ incident_status: 'Resolved', notes: 'Resolved in SOC console' }),
    });
    loadIncidents();
}
