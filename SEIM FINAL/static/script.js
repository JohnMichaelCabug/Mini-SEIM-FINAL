async function fetchLogs() {
    const res = await fetch('/logs');
    const data = await res.json();

    const logList = document.getElementById('logs');
    const totalEvents = document.getElementById('total-events');
    const recordsCount = document.getElementById('records-count');
    const highSeverity = document.getElementById('high-severity');
    const cleanEvents = document.getElementById('clean-events');

    if (!logList) return;

    logList.innerHTML = "";

    if (data.length === 0) {
        logList.innerHTML = `
            <div class="no-alerts">
                <span class="icon">✓</span>
                NO LOGS YET
            </div>
        `;
    }

    data.slice().reverse().forEach(log => {
        const div = document.createElement('div');
        div.className = 'log-row';

        div.innerHTML = `
            <span class="timestamp">${log.timestamp}</span>
            <span class="event">${log.event}</span>
            <span><span class="sev sev-${log.severity}">${log.severity}</span></span>
            <span class="src">${log.source}</span>
            <span class="desc">${log.description}</span>
        `;

        logList.appendChild(div);
    });

    const highCount = data.filter(log => log.severity === "HIGH").length;
    const lowCount = data.filter(log => log.severity === "LOW").length;

    totalEvents.textContent = data.length;
    recordsCount.textContent = `${data.length} RECORDS`;
    highSeverity.textContent = highCount;
    cleanEvents.textContent = lowCount;
}


async function fetchAlerts() {
    const res = await fetch('/alerts');
    const data = await res.json();

    const alertList = document.getElementById('alerts');
    const activeAlerts = document.getElementById('active-alerts');
    const alertsCount = document.getElementById('alerts-count');

    if (!alertList) return;

    alertList.innerHTML = "";

    if (data.length === 0) {
        alertList.innerHTML = `
            <div class="no-alerts">
                <span class="icon">✓</span>
                NO THREATS DETECTED<br>ALL SYSTEMS SECURE
            </div>
        `;
    }

    data.slice().reverse().forEach(alert => {
        const div = document.createElement('div');
        div.className = 'alert-card';

        div.innerHTML = `
            <div class="alert-top">
                <div class="alert-event">
                    <span>🚨</span> ${alert.event}
                </div>
                <span class="alert-sev">${alert.severity}</span>
            </div>
            <div class="alert-ts">${alert.timestamp}</div>
            <div class="alert-desc">${alert.description}</div>
            <div class="alert-source">SRC: ${alert.source}</div>
        `;

        alertList.appendChild(div);
    });

    activeAlerts.textContent = data.length;
    alertsCount.textContent = data.length > 0 ? `${data.length} ACTIVE` : "CLEAR";
}


setInterval(() => {
    fetchLogs();
    fetchAlerts();
}, 3000);