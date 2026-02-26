// FedGuard Dashboard JavaScript

document.addEventListener('DOMContentLoaded', () => {
    loadDashboard();
});

async function loadDashboard() {
    try {
        // Load summary
        const summaryRes = await fetch('/api/summary');
        const summary = await summaryRes.json();
        renderSummary(summary);
        
        // Load reports
        const reportsRes = await fetch('/api/reports');
        const reports = await reportsRes.json();
        renderReports(reports);
        renderCharts(summary);
        
        // Load trends
        const trendsRes = await fetch('/api/trends');
        const trends = await trendsRes.json();
        renderTrendChart(trends);
    } catch (err) {
        console.error('Failed to load dashboard:', err);
        showError('Failed to load dashboard data');
    }
}

function renderSummary(summary) {
    const container = document.getElementById('summary');
    container.innerHTML = `
        <div class="card">
            <h3>Total Reports</h3>
            <div class="value">${summary.total_reports}</div>
        </div>
        <div class="card compliant">
            <h3>Compliant</h3>
            <div class="value">${summary.compliant_count}</div>
        </div>
        <div class="card at-risk">
            <h3>At Risk</h3>
            <div class="value">${summary.at_risk_count}</div>
        </div>
        <div class="card non-compliant">
            <h3>Non-Compliant</h3>
            <div class="value">${summary.non_compliant_count}</div>
        </div>
        <div class="card">
            <h3>Avg Score</h3>
            <div class="value">${Math.round(summary.average_score)}</div>
        </div>
    `;
}

function renderCharts(summary) {
    // Status chart
    const statusChart = document.getElementById('statusChart');
    const total = summary.compliant_count + summary.at_risk_count + summary.non_compliant_count;
    statusChart.innerHTML = `
        <div class="bar-item">
            <div class="bar-label">Compliant</div>
            <div class="bar">
                <div class="bar-fill compliant" style="width: ${(summary.compliant_count/total*100)||0}%"></div>
            </div>
            <div class="bar-value">${summary.compliant_count}</div>
        </div>
        <div class="bar-item">
            <div class="bar-label">At Risk</div>
            <div class="bar">
                <div class="bar-fill at-risk" style="width: ${(summary.at_risk_count/total*100)||0}%"></div>
            </div>
            <div class="bar-value">${summary.at_risk_count}</div>
        </div>
        <div class="bar-item">
            <div class="bar-label">Non-Compliant</div>
            <div class="bar">
                <div class="bar-fill non-compliant" style="width: ${(summary.non_compliant_count/total*100)||0}%"></div>
            </div>
            <div class="bar-value">${summary.non_compliant_count}</div>
        </div>
    `;
    
    // Severity chart
    const severityChart = document.getElementById('severityChart');
    const severities = summary.findings_by_severity || {};
    const sevTotal = Object.values(severities).reduce((a,b) => a+b, 0);
    
    severityChart.innerHTML = ['critical', 'high', 'medium', 'low'].map(sev => {
        const count = severities[sev] || 0;
        return `
            <div class="bar-item">
                <div class="bar-label">${sev.charAt(0).toUpperCase() + sev.slice(1)}</div>
                <div class="bar">
                    <div class="bar-fill ${sev}" style="width: ${sevTotal ? (count/sevTotal*100) : 0}%"></div>
                </div>
                <div class="bar-value">${count}</div>
            </div>
        `;
    }).join('');
}

function renderReports(reports) {
    const tbody = document.querySelector('#reportsTable tbody');
    tbody.innerHTML = reports.map(r => `
        <tr>
            <td><strong>${r.project}</strong></td>
            <td><span class="status-badge ${r.status}">${r.status}</span></td>
            <td class="score ${r.score >= 80 ? 'high' : r.score >= 50 ? 'medium' : 'low'}">${r.score}</td>
            <td>${r.files_scanned}</td>
            <td>${r.findings ? r.findings.length : 0}</td>
            <td>${new Date(r.timestamp).toLocaleDateString()}</td>
        </tr>
    `).join('');
}

function renderTrendChart(trends) {
    const canvas = document.getElementById('trendCanvas');
    const ctx = canvas.getContext('2d');
    
    // Set canvas size
    canvas.width = canvas.offsetWidth;
    canvas.height = canvas.offsetHeight;
    
    const w = canvas.width;
    const h = canvas.height;
    const padding = 40;
    
    // Clear
    ctx.clearRect(0, 0, w, h);
    
    // Draw grid
    ctx.strokeStyle = '#e0e0e0';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 5; i++) {
        const y = padding + (h - 2 * padding) * i / 5;
        ctx.beginPath();
        ctx.moveTo(padding, y);
        ctx.lineTo(w - padding, y);
        ctx.stroke();
    }
    
    // Draw score line
    if (trends.length > 0) {
        ctx.strokeStyle = '#3949ab';
        ctx.lineWidth = 3;
        ctx.beginPath();
        
        trends.forEach((t, i) => {
            const x = padding + (w - 2 * padding) * i / (trends.length - 1);
            const y = h - padding - (h - 2 * padding) * (t.score / 100);
            if (i === 0) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
        });
        ctx.stroke();
        
        // Draw points
        ctx.fillStyle = '#3949ab';
        trends.forEach((t, i) => {
            const x = padding + (w - 2 * padding) * i / (trends.length - 1);
            const y = h - padding - (h - 2 * padding) * (t.score / 100);
            ctx.beginPath();
            ctx.arc(x, y, 5, 0, Math.PI * 2);
            ctx.fill();
        });
        
        // Labels
        ctx.fillStyle = '#666';
        ctx.font = '12px sans-serif';
        ctx.textAlign = 'center';
        trends.forEach((t, i) => {
            const x = padding + (w - 2 * padding) * i / (trends.length - 1);
            ctx.fillText(t.date.slice(5), x, h - 10);
        });
    }
}

function showError(msg) {
    document.body.innerHTML = `
        <div style="text-align: center; padding: 100px; color: #c62828;">
            <h2>Error</h2>
            <p>${msg}</p>
            <button onclick="location.reload()">Retry</button>
        </div>
    `;
}