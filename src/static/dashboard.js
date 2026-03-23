// instances Chart.js — conservées pour pouvoir les détruire avant recréation
let tlChart     = null;
let sevChart    = null;

// cache des alertes et filtre actif
let allAlerts   = [];
let activeFilter = 'ALL';

// ordre d'affichage des sévérités dans le tableau
const SEV_ORDER = { CRITICAL:0, HIGH:1, MEDIUM:2, LOW:3 };

// timestamp initial dans la topbar
document.getElementById('ts-now').textContent = new Date().toLocaleString('fr-FR');


// ── filtres tableau ──
document.querySelectorAll('.filter-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    activeFilter = btn.dataset.sev;
    renderTable(allAlerts, activeFilter);
  });
});


// ── toast ──
function showToast(msg, type = 'ok') {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = `toast ${type} show`;
  setTimeout(() => t.classList.remove('show'), 3000);
}


// ── run pipeline : appel POST /run → Flask exécute le pipeline Python ──
async function runPipeline() {
  const btn  = document.getElementById('run-btn');
  const icon = document.getElementById('run-icon');

  // passe le bouton en état chargement
  btn.disabled = true;
  icon.innerHTML = `
    <circle cx="12" cy="12" r="9" stroke="currentColor" stroke-width="2" fill="none"
      stroke-dasharray="28" stroke-dashoffset="28">
      <animateTransform attributeName="transform" type="rotate"
        from="0 12 12" to="360 12 12" dur="0.8s" repeatCount="indefinite"/>
    </circle>`;

  try {
    const res  = await fetch('/run', { method: 'POST' });
    const data = await res.json();

    if (!data.ok) throw new Error(data.error);

    updateKPIs(data.stats);
    updateCharts(data.timeline, data.stats);
    allAlerts = data.alerts;
    renderTable(allAlerts, activeFilter);
    showToast(`✓ Pipeline terminé — ${data.stats.total_alerts} alertes`, 'ok');

  } catch (e) {
    showToast('Erreur : ' + e.message, 'err');
  } finally {
    // remet le bouton en état normal dans tous les cas
    btn.disabled = false;
    icon.innerHTML = '<polygon points="5,3 19,12 5,21"/>';
  }
}


// ── mise à jour des 5 KPIs ──
function updateKPIs(s) {
  document.getElementById('kpi-events').textContent   = s.total_events;
  document.getElementById('kpi-critical').textContent = s.critical;
  document.getElementById('kpi-high').textContent     = s.high;
  document.getElementById('kpi-medium').textContent   = s.medium;
  document.getElementById('kpi-ips').textContent      = s.ext_ips;
  document.getElementById('ts-now').textContent       = s.ran_at;
}


// ── mise à jour des deux graphiques ──
function updateCharts(timeline, s) {
  const minutes  = timeline.map(t => t.minute);
  const failed   = timeline.map(t => t.Failed   || 0);
  const accepted = timeline.map(t => t.Accepted || 0);

  // destroy() obligatoire sinon Chart.js superpose les instances
  if (tlChart) tlChart.destroy();
  tlChart = new Chart(document.getElementById('timelineChart'), {
    type: 'bar',
    data: {
      labels: minutes,
      datasets: [
        { label:'Échecs',  data:failed,   backgroundColor:'rgba(245,166,35,.65)', borderRadius:2 },
        { label:'Succès',  data:accepted, backgroundColor:'rgba(232,69,69,.85)',  borderRadius:2 },
      ]
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { labels: { color:'#567090', font:{ size:11 } } } },
      scales: {
        x: { ticks:{ color:'#567090', font:{ size:10 } }, grid:{ color:'#1a2d42' } },
        y: { ticks:{ color:'#567090', font:{ size:10 } }, grid:{ color:'#1a2d42' } },
      }
    }
  });

  // donut sévérités
  if (sevChart) sevChart.destroy();
  sevChart = new Chart(document.getElementById('sevChart'), {
    type: 'doughnut',
    data: {
      labels: ['Critical','High','Medium'],
      datasets: [{
        data: [s.critical, s.high, s.medium],
        backgroundColor: ['#e84545','#f5a623','#f0c040'],
        borderColor: '#162030', borderWidth: 3, hoverOffset: 5,
      }]
    },
    options: { responsive:true, maintainAspectRatio:false, cutout:'68%', plugins:{ legend:{ display:false } } }
  });

  // compteurs texte + barres de progression
  const total = s.total_alerts || 1;
  document.getElementById('sev-total').textContent    = s.total_alerts;
  document.getElementById('sev-badge').textContent    = s.total_alerts + ' alertes';
  document.getElementById('tl-badge').textContent     = timeline.length + ' minutes';
  document.getElementById('cnt-critical').textContent = s.critical;
  document.getElementById('cnt-high').textContent     = s.high;
  document.getElementById('cnt-medium').textContent   = s.medium;
  document.getElementById('bar-critical').style.width = (s.critical / total * 100) + '%';
  document.getElementById('bar-high').style.width     = (s.high     / total * 100) + '%';
  document.getElementById('bar-medium').style.width   = (s.medium   / total * 100) + '%';
}


// ── rendu du tableau avec filtre actif ──
function renderTable(alerts, filter) {
  const filtered = filter === 'ALL' ? alerts : alerts.filter(a => a.severity === filter);
  document.getElementById('alert-count').textContent = filtered.length + ' résultats';

  const tbody = document.getElementById('alert-tbody');
  tbody.innerHTML = '';

  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7"><div class="empty-state"><div class="icon">✓</div>Aucune alerte pour ce filtre</div></td></tr>';
    return;
  }

  // tri Critical → High → Medium
  filtered.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);

  filtered.forEach(a => {
    const ts = new Date(a.timestamp).toLocaleTimeString('fr-FR');
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><span class="sev-badge sev-${a.severity}">${a.severity}</span></td>
      <td><span class="id-mono">${a.id}</span></td>
      <td><span class="ip-mono">${a.ip}</span></td>
      <td><span class="rule-tag">${a.rule}</span></td>
      <td><span class="rule-tag">${a.method}</span></td>
      <td class="detail-cell">${a.detail}</td>
      <td><span class="id-mono">${ts}</span></td>
    `;
    tbody.appendChild(tr);
  });
}