/* ════════════════════════════════════
   ELWARDANI — app.js  (v3.1 Enhanced)
   Security & Video Intro Upgrade
════════════════════════════════════ */
'use strict';

/* ── ANTI-FRAME + CLICKJACKING GUARD ── */
if (window.top !== window.self) {
    try { window.top.location = window.self.location; }
    catch { document.body.innerHTML = ''; window.stop(); }
}
const API_BASE = window.location.protocol === 'file:'
    ? 'http://127.0.0.1:5000'
    : window.location.origin;

/* ── VIDEO INTRO CONTROLLER ── */
function runVideoIntro() {
    const intro         = document.getElementById('videoIntro');
    const video         = document.getElementById('introVideo');
    const progressBar   = document.getElementById('viProgressBar');
    const progressLabel = document.getElementById('viProgressLabel');
    const enterBtn      = document.getElementById('viEnterBtn');
    if (!intro) return;

    const msgs = [
        'AUTHENTICATING SYSTEM...',
        'LOADING NEURAL NETWORKS...',
        'ACTIVATING THREAT SENSORS...',
        'ESTABLISHING SECURE TUNNEL...',
        'SYSTEM READY'
    ];
    let pct = 0, msgIdx = 0;
    const msgTimer = setInterval(() => {
        if (msgIdx < msgs.length && progressLabel) progressLabel.textContent = msgs[msgIdx++];
    }, 900);
    const barTimer = setInterval(() => {
        pct = Math.min(100, pct + Math.random() * 9 + 3);
        if (progressBar) progressBar.style.width = pct + '%';
        if (pct >= 100) { clearInterval(barTimer); clearInterval(msgTimer); if (progressLabel) progressLabel.textContent = 'SYSTEM READY'; }
    }, 200);

    function dismissIntro() {
        clearInterval(barTimer); clearInterval(msgTimer);
        intro.classList.add('vi-fade-out');
        setTimeout(() => { intro.classList.add('vi-hidden'); try { video.pause(); } catch {} }, 1200);
    }

    if (video) {
        video.addEventListener('ended', dismissIntro, { once: true });
        video.addEventListener('error', () => { intro.classList.add('vi-hidden'); }, { once: true });
    }
    setTimeout(dismissIntro, 13000);

    if (enterBtn) enterBtn.addEventListener('click', dismissIntro, { once: true });
    document.addEventListener('keydown', function skipKey(e) {
        if (e.key === 'Enter' || e.key === ' ' || e.key === 'Escape') {
            document.removeEventListener('keydown', skipKey);
            dismissIntro();
        }
    });
}

/* ── DEEP SANITIZE HELPER ── */
function deepSanitize(obj, depth) {
    depth = depth || 0;
    if (depth > 5) return {};
    if (typeof obj === 'string') return sanitize(obj);
    if (typeof obj === 'number') return isFinite(obj) ? obj : 0;
    if (typeof obj === 'boolean') return obj;
    if (Array.isArray(obj)) return obj.slice(0,100).map(function(v){ return deepSanitize(v, depth+1); });
    if (obj && typeof obj === 'object') {
        var safe = {}, k = 0;
        for (var key in obj) {
            if (!Object.prototype.hasOwnProperty.call(obj, key)) continue;
            if (k++ > 50) break;
            var sk = sanitize(String(key));
            if (sk) safe[sk] = deepSanitize(obj[key], depth+1);
        }
        return safe;
    }
    return '';
}

/* ── SPLASH ── */
function runSplash() {
    const splash = document.getElementById('splashScreen');
    const bar    = document.getElementById('splashBar');
    const status = document.getElementById('splashStatus');
    const steps  = [
        { pct:15,  msg:'Loading security modules...',    idx:0 },
        { pct:30,  msg:'Initializing ML engine...',      idx:1 },
        { pct:50,  msg:'Connecting to backend...',       idx:2 },
        { pct:70,  msg:'Loading threat signatures...',   idx:3 },
        { pct:88,  msg:'Establishing session...',        idx:4 },
        { pct:100, msg:'System ready.',                  idx:4 }
    ];
    let i = 0;
    const tick = () => {
        if (i >= steps.length) { setTimeout(() => splash.classList.add('hidden'), 400); return; }
        bar.style.width    = steps[i].pct + '%';
        status.textContent = steps[i].msg;
        // Update checklist items
        const clIdx = steps[i].idx;
        if (clIdx !== undefined) {
            // Mark previous as done
            for (let j = 0; j < clIdx; j++) {
                const el = document.getElementById('scl'+j);
                if (el) { el.classList.remove('active'); el.classList.add('done'); const v = el.querySelector('.scl-val'); if(v) v.textContent = 'OK'; }
            }
            const cur = document.getElementById('scl'+clIdx);
            if (cur) { cur.classList.add('active'); const v = cur.querySelector('.scl-val'); if(v) v.textContent = '...'; }
        }
        i++;
        setTimeout(tick, 360);
    };
    tick();
}


/* ── SECURITY BOOTSTRAP ── */
const _CSRF = (() => {
    let t = sessionStorage.getItem('_csrf');
    if (!t) {
        t = Array.from(crypto.getRandomValues(new Uint8Array(16)))
            .map(b => b.toString(16).padStart(2,'0')).join('');
        sessionStorage.setItem('_csrf', t);
    }
    return t;
})();

const _SID = (() => {
    let s = sessionStorage.getItem('_sid');
    if (!s) {
        s = Date.now().toString(36).toUpperCase() +
            Math.random().toString(36).slice(2,8).toUpperCase();
        sessionStorage.setItem('_sid', s);
    }
    return s;
})();

const _RL = (() => {
    const MAX = 120, WIN = 60000;
    let calls = [];
    return {
        allow() {
            const n = Date.now();
            calls = calls.filter(t => n - t < WIN);
            if (calls.length >= MAX) return false;
            calls.push(n);
            return true;
        }
    };
})();

/* ── SANITIZATION ── */
function sanitize(str) {
    if (typeof str !== 'string') return '';
    const d = document.createElement('div');
    d.textContent = str.replace(/[<>"'`]/g,'').slice(0,500);
    return d.innerHTML;
}

function safeURL(url, max=70) {
    if (!window.DOMPurify) return url.slice(0, max);
    const c = DOMPurify.sanitize(String(url).trim(), { ALLOWED_TAGS:[], ALLOWED_ATTR:[] });
    return c.length > max ? c.slice(0,max-1) + '\u2026' : c;
}

function validateInput(v) {
    if (!v || typeof v !== 'string' || v.length > 2000) return false;
    return !/<script|javascript:|data:text|vbscript:|on\w+\s*=/i.test(v);
}

function encryptData(data, key=_CSRF) {
    try { return CryptoJS.AES.encrypt(JSON.stringify(data), key).toString(); }
    catch { return null; }
}

function decryptData(enc, key=_CSRF) {
    try { return JSON.parse(CryptoJS.AES.decrypt(enc, key).toString(CryptoJS.enc.Utf8)); }
    catch { return null; }
}

/* ── GLOBAL STATE ── */
// Traffic Timeline: bucket accumulation (requests per 10s window)
let _bucketNormal = 0, _bucketAnomaly = 0;
let _lastBucketFlush = Date.now();
const BUCKET_MS = 10000; // 10-second buckets

const STATE = {
    logs:[], totalRequests:0, normalRequests:0, anomalyRequests:0,
    isPaused:false, isRecording:false,
    theme: localStorage.getItem('theme') || 'light',
    userRole: sessionStorage.getItem('userRole') || 'viewer',
    sessionToken: sessionStorage.getItem('authToken') || null,
    charts:{ traffic:null, attack:null },
    auditLog:[], recordedData:[], inactivityTimer:null,
    filterSeverity:'all', filterSearch:'',
    sessionId:_SID, csrfToken:_CSRF, startTime:Date.now()
};

/* ── SESSION ── */
function updateSessionDisplay() {
    document.getElementById('sessionDisplay').textContent =
        STATE.sessionToken ? STATE.sessionToken.slice(0,14)+'\u2026' : STATE.sessionId;
    document.getElementById('sbSession').textContent = STATE.sessionId;
    if (STATE.sessionToken) {
        document.getElementById('st-sess-val').textContent   = STATE.userRole;
        document.getElementById('st-sess-badge').textContent = 'AUTH';
        document.getElementById('st-sess-tile').className    = 'sec-tile ok';
    }
}

function initSessionTimeout() {
    ['mousemove','keydown','click','scroll','touchstart'].forEach(e =>
        document.addEventListener(e, resetInactivity, { passive:true })
    );
    resetInactivity();
}

function resetInactivity() {
    clearTimeout(STATE.inactivityTimer);
    if (!document.getElementById('sessionTimeout')?.checked) return;
    STATE.inactivityTimer = setTimeout(() => {
        showToast('Session expired — inactivity timeout','warning',4000);
        logAudit('session_expired',{ reason:'inactivity' });
        setTimeout(logout, 1500);
    }, 10*60*1000);
}

/* ── AUDIT ── */
function logAudit(action, details={}) {
    STATE.auditLog.push({
        timestamp: new Date().toISOString(),
        action, user: STATE.userRole,
        sessionId: STATE.sessionId, details
    });
    if (STATE.auditLog.length > 300) STATE.auditLog.shift();
}

/* ── CLOCK ── */
function tickClock() {
    const sysTimeEl = document.getElementById('sysTime');
    if (sysTimeEl) {
        sysTimeEl.textContent = new Date().toLocaleTimeString('en-US',{ hour12:false });
    }
}
setInterval(tickClock, 1000);
tickClock();

/* ── TOAST ── */
function showToast(msg, type='info', dur=3500) {
    if (!validateInput(msg)) return;
    const c = document.getElementById('toastContainer');
    const t = document.createElement('div');
    t.className = `toast ${type}`;
    t.setAttribute('role','alert');
    const icons = { success:'\u2713', danger:'\u26A0', warning:'!', info:'i' };

    let safe = msg;
    if (window.DOMPurify) {
        safe = DOMPurify.sanitize(msg, { ALLOWED_TAGS:[], ALLOWED_ATTR:[] });
    }

    t.innerHTML = `<span class="t-ic">${icons[type]||'i'}</span><span>${safe}</span>`;
    c.appendChild(t);
    if (dur > 0) setTimeout(() => {
        t.style.cssText = 'opacity:0;transition:opacity .35s ease';
        setTimeout(() => t.remove(), 350);
    }, dur);
}

/* ── THEME ── */
function applyTheme(th) {
    document.body.className = th === 'light' ? 'light' : '';
    document.documentElement.setAttribute('data-theme', th);
    document.getElementById('themeBtn').classList.toggle('dark', th !== 'light');
}

function toggleTheme() {
    STATE.theme = STATE.theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('theme', STATE.theme);
    applyTheme(STATE.theme);
    showToast(`${STATE.theme.toUpperCase()} MODE ACTIVATED`,'info',1500);
    logAudit('theme',{ theme:STATE.theme });
}

/* ── MODALS ── */
function openModal(id) {
    const m = document.getElementById(id);
    if (m) { m.classList.add('show'); m.setAttribute('aria-hidden','false'); }
}

function closeModal(id) {
    const m = document.getElementById(id);
    if (m) { m.classList.remove('show'); m.setAttribute('aria-hidden','true'); }
}

/* ── SETTINGS ── */
function saveSettings() {
    const s = {
        autoRefresh:    document.getElementById('autoRefresh').checked,
        soundAlerts:    document.getElementById('soundAlerts').checked,
        emailAlerts:    document.getElementById('emailAlerts').checked,
        dataEncryption: document.getElementById('dataEncryption').checked,
        sessionTimeout: document.getElementById('sessionTimeout').checked
    };
    const enc = encryptData(s);
    if (enc) {
        localStorage.setItem('dashboardSettings', enc);
        showToast('Configuration saved securely','success',2000);
        closeModal('settingsModal');
    } else {
        showToast('Encryption error — settings not saved','danger');
    }
}

function loadSettings() {
    try {
        const enc = localStorage.getItem('dashboardSettings');
        if (!enc) return;
        const s = decryptData(enc);
        if (!s) return;
        ['autoRefresh','soundAlerts','emailAlerts','dataEncryption','sessionTimeout'].forEach(k => {
            const el = document.getElementById(k);
            if (el && s[k] !== undefined) el.checked = s[k];
        });
    } catch {}
}

/* ── CHARTS ── */
function initCharts() {
    // Guard: Chart.js may not be loaded yet if its <script defer> hasn't executed.
    // Poll until Chart is available (max ~5 s) then initialise.
    if (typeof Chart === 'undefined') {
        let attempts = 0;
        const poll = setInterval(() => {
            attempts++;
            if (typeof Chart !== 'undefined') {
                clearInterval(poll);
                _buildCharts();
            } else if (attempts > 50) {
                clearInterval(poll);
                console.warn('Chart.js failed to load — charts disabled.');
            }
        }, 100);
        return;
    }
    _buildCharts();
}

function _buildCharts() {
    const dark = STATE.theme !== 'light';
    const grid = dark ? 'rgba(109,141,255,0.10)' : 'rgba(109,141,255,0.15)';
    const lbl  = dark ? '#5a638c' : '#7a80a0';

    Chart.defaults.color       = lbl;
    Chart.defaults.borderColor = grid;
    Chart.defaults.font.family = "'IBM Plex Mono',monospace";
    Chart.defaults.font.size   = 10;

    STATE.charts.traffic = new Chart(document.getElementById('trafficChart'), {
        type: 'line',
        data: {
            labels: [],
            datasets: [
                {
                    label:'NORMAL', data:[],
                    borderColor:'#38d6c4', backgroundColor:'rgba(56,214,196,.12)',
                    borderWidth:2, pointRadius:3, pointHoverRadius:5, tension:.4, fill:true
                },
                {
                    label:'ANOMALY', data:[],
                    borderColor:'#ff4d5f', backgroundColor:'rgba(255,77,95,.12)',
                    borderWidth:2, pointRadius:3, pointHoverRadius:5, tension:.4, fill:true
                }
            ]
        },
        options: {
            responsive:true, maintainAspectRatio:true,
            animation:{ duration:400, easing:'easeInOutQuart' },
            plugins: {
                legend:  { position:'top', labels:{ boxWidth:10, padding:14, color:lbl } },
                tooltip: {
                    backgroundColor: dark?'rgba(10,14,24,.96)':'rgba(255,255,255,.97)',
                    borderColor:'rgba(214,179,106,.3)', borderWidth:1,
                    titleColor:'#d6b36a',
                    bodyColor: dark?'#a5afd3':'#3d4070',
                    padding:12, cornerRadius:4,
                    callbacks: {
                        label: function(ctx) {
                            return ' ' + ctx.dataset.label + ': ' + ctx.parsed.y + ' req';
                        }
                    }
                }
            },
            scales: {
                x:{
                    grid:{ color:grid },
                    ticks:{ maxRotation:0, maxTicksLimit:8, color:lbl }
                },
                y:{
                    grid:{ color:grid },
                    beginAtZero:true,
                    suggestedMax:5,
                    ticks:{
                        stepSize:1,
                        color:lbl,
                        callback: function(v) { return Number.isInteger(v) ? v : null; }
                    },
                    title:{ display:true, text:'Requests / 10s', color:lbl, font:{ size:9 } }
                }
            }
        }
    });

    // Kick off the bucket flush timer (every 10 seconds)
    setInterval(flushTrafficBucket, BUCKET_MS);

    STATE.charts.attack = new Chart(document.getElementById('attackChart'), {
        type: 'doughnut',
        data: {
            labels: ['NORMAL','SQL INJECT','XSS','DIR TRAVERSE','CMD INJECT'],
            datasets: [{
                data: [1,0,0,0,0],
                backgroundColor: [
                    'rgba(56,214,196,.85)','rgba(255,77,95,.85)',
                    'rgba(255,190,85,.85)','rgba(109,141,255,.85)',
                    'rgba(214,179,106,.85)'
                ],
                borderColor: dark ? '#05070d' : '#f2f4fb',
                borderWidth:3, hoverOffset:6
            }]
        },
        options: {
            responsive:true, maintainAspectRatio:true, cutout:'60%',
            animation:{ duration:500 },
            plugins: {
                legend: {
                    position:'right',
                    labels:{ boxWidth:10, padding:14, color:lbl, font:{ size:9 } }
                },
                tooltip: {
                    backgroundColor: dark?'rgba(10,14,24,.96)':'rgba(255,255,255,.97)',
                    borderColor:'rgba(214,179,106,.3)', borderWidth:1,
                    titleColor:'#d6b36a',
                    bodyColor: dark?'#a5afd3':'#3d4070',
                    padding:12,
                    callbacks: {
                        label: function(ctx) {
                            const total = ctx.dataset.data.reduce((a,b) => a+b, 0);
                            const pct = total > 0 ? ((ctx.parsed / total) * 100).toFixed(1) : 0;
                            return ' ' + ctx.label + ': ' + ctx.parsed + ' (' + pct + '%)';
                        }
                    }
                }
            }
        }
    });
}

/* Accumulate requests into the current 10-second bucket */
function _accumulateTrafficBucket(isAnomaly) {
    if (isAnomaly) _bucketAnomaly++;
    else _bucketNormal++;
}

/* Flush the current bucket to the Traffic Timeline chart, then reset */
function flushTrafficBucket() {
    if (!STATE.charts.traffic) return;
    const tc  = STATE.charts.traffic;
    const now = new Date().toLocaleTimeString('en-US',{hour12:false});

    // Keep a rolling window of 20 buckets (= 200 seconds)
    const MAX_BUCKETS = 20;
    if (tc.data.labels.length >= MAX_BUCKETS) {
        tc.data.labels.shift();
        tc.data.datasets[0].data.shift();
        tc.data.datasets[1].data.shift();
    }
    tc.data.labels.push(now);
    tc.data.datasets[0].data.push(_bucketNormal);
    tc.data.datasets[1].data.push(_bucketAnomaly);

    // Auto-scale Y: ensure max is at least 5, or 20% above highest value
    const allVals = [
        ...tc.data.datasets[0].data,
        ...tc.data.datasets[1].data
    ];
    const dataMax = Math.max(...allVals, 0);
    const yMax = Math.max(5, Math.ceil(dataMax * 1.3));
    if (tc.options.scales && tc.options.scales.y) {
        tc.options.scales.y.suggestedMax = yMax;
    }

    tc.update();

    // Reset bucket
    _bucketNormal  = 0;
    _bucketAnomaly = 0;
    _lastBucketFlush = Date.now();
}

function updateCharts() {
    // Only update the attack chart here.
    // Traffic Timeline is driven by flushTrafficBucket() on a 10s timer.
    if (!STATE.charts.attack) return;

    const ac  = STATE.charts.attack;
    const cnt = [0, 0, 0, 0, 0];

    STATE.logs.forEach(l => {
        if (l.prediction_code === 0) {
            cnt[0]++;
        } else {
            const type = String(l.attack_type || '').toUpperCase();
            if (type.includes('SQL')) cnt[1]++;
            else if (type.includes('XSS')) cnt[2]++;
            else if (type.includes('DIR') || type.includes('DIRECTORY')) cnt[3]++;
            else if (type.includes('CMD') || type.includes('COMMAND')) cnt[4]++;
            else cnt[0]++;
        }
    });

    ac.data.datasets[0].data = cnt;
    ac.update('none');
}

/* ── LOG TABLE ── */
function mClass(m) {
    return ({ GET:'get', POST:'post', PUT:'put', DELETE:'del' })[String(m||'').toUpperCase()] || '';
}

function renderLogs() {
    const tb   = document.getElementById('logTable');
    let   list = [...STATE.logs];

    if (STATE.filterSeverity !== 'all') {
        list = list.filter(l => {
            if (STATE.filterSeverity==='critical') return l.prediction_code===1;
            if (STATE.filterSeverity==='normal')   return l.prediction_code===0;
            if (STATE.filterSeverity==='high')     return l.prediction_code===1 && l.confidence>0.7;
            return true;
        });
    }

    if (STATE.filterSearch) {
        const q = STATE.filterSearch.toLowerCase();
        list = list.filter(l =>
            String(l.url||'').toLowerCase().includes(q)         ||
            String(l.method||'').toLowerCase().includes(q)      ||
            String(l.attack_type||'').toLowerCase().includes(q) ||
            String(l.time||'').toLowerCase().includes(q)        ||
            String(l.model_type||'').toLowerCase().includes(q)  ||
            String(l.confidence||'').toString().includes(q)
        );
    }

    if (!list.length) {
        tb.innerHTML = `<tr><td colspan="5" class="empty-state">
            <div class="empty-lbl">No results matching "${sanitize(STATE.filterSearch||STATE.filterSeverity)}"</div>
        </td></tr>`;
        return;
    }

    tb.innerHTML = list.slice(0,50).map(l => {
        const a = l.prediction_code===1;
        const c = Math.max(0,Math.min(1,l.confidence||0));
        return `<tr>
            <td class="td-time">${sanitize(l.time||'--')}</td>
            <td class="td-method ${mClass(l.method)}">${sanitize(l.method||'--')}</td>
            <td class="td-url">${safeURL(l.url||'--',76)}</td>
            <td>${a
                ? `<span class="badge badge-crit">${sanitize(l.attack_type||'ANOMALY')}</span>`
                : '<span class="badge badge-ok">CLEAN</span>'
            }</td>
            <td class="td-conf">${(c*100).toFixed(0)}</td>
        </tr>`;
    }).join('');
}

/* ── CONNECTION STATUS ── */
function updateConnectionStatus(connected) {
    const dot = document.getElementById('connDot');
    const txt = document.getElementById('connectionStatus');
    const tl  = document.getElementById('threatLabel');
    if (connected) {
        dot.className   = 'sb-dot g';
        txt.textContent = 'CONNECTED LIVE';
        txt.className   = '';
        tl.textContent  = STATE.anomalyRequests > 0 ? 'THREAT ACTIVE' : 'MONITORING';
    } else {
        dot.className   = 'sb-dot r';
        txt.textContent = 'DISCONNECTED';
        txt.className   = 'off';
        tl.textContent  = 'OFFLINE';
    }
}

/* ── UI UPDATER ── */
function playAlert() {
    try { document.getElementById('alertChime').play().catch(()=>{}); } catch {}
}

function updateBars() {
    const tot = STATE.totalRequests;
    if (!tot) return;
    document.getElementById('barTotal').style.width   = Math.min(100,(tot/Math.max(tot,100))*100)+'%';
    document.getElementById('barNormal').style.width  = (STATE.normalRequests/tot*100)+'%';
    document.getElementById('barAnomaly').style.width = (STATE.anomalyRequests/tot*100)+'%';
    document.getElementById('barRate').style.width    = Math.min(100,STATE.anomalyRequests/tot*100)+'%';
}

function updateUI(result) {
    if (!result || STATE.isPaused) return;
    if (typeof result !== 'object' || !('prediction_code' in result)) return;

    const a = result.prediction_code === 1;
    STATE.logs.unshift({
        ...result,
        time:      new Date().toLocaleTimeString('en-US',{hour12:false}),
        timestamp: new Date().toLocaleString('en-US',{hour12:false})
    });
    if (STATE.logs.length > 150) STATE.logs.pop();

    if (a) STATE.anomalyRequests++; else STATE.normalRequests++;
    STATE.totalRequests++;

    const tot  = STATE.totalRequests;
    const rate = tot > 0 ? ((STATE.anomalyRequests/tot)*100).toFixed(1)+'%' : '0%';

    document.getElementById('totalReq').textContent      = tot;
    document.getElementById('normalReq').textContent     = STATE.normalRequests;
    document.getElementById('anomalyReq').textContent    = STATE.anomalyRequests;
    document.getElementById('detectionRate').textContent = rate;
    document.getElementById('sbTotal').textContent       = tot;
    document.getElementById('sbThreats').textContent     = STATE.anomalyRequests;
    document.getElementById('sbRate').textContent        = rate;

    updateBars();
    renderLogs();
    // Accumulate into the 10s traffic bucket (chart updates on timer)
    _accumulateTrafficBucket(a);
    // Update attack distribution chart on every event
    updateCharts();

    if (a && result.attack_type) {
        if (document.getElementById('soundAlerts')?.checked) playAlert();
        const msg = result.threat_probability
            ? `THREAT: ${result.threat_probability}`
            : `THREAT: ${result.attack_type} — ${(result.confidence*100).toFixed(0)}% confidence`;
        showToast(msg, 'danger', 4500);
        document.getElementById('threatLabel').textContent = 'THREAT ACTIVE';
    }
    if (STATE.isRecording) STATE.recordedData.push(result);
}

/* ── API CALLS ── */
async function fetchDetection(method='GET', url='/', content='') {
    if (!_RL.allow()) {
        showToast('Rate limit exceeded — please wait','warning',2000);
        return null;
    }
    try {
        const res = await fetch(`${API_BASE}/api/v1/detect`, {
            method: 'POST',
            headers: {
                'Content-Type':     'application/json',
                'X-CSRF-Token':     STATE.csrfToken,
                'X-Session-ID':     STATE.sessionId,
                'X-Requested-With': 'XMLHttpRequest'
            },
            body: JSON.stringify({ Method:method, URL:url, content:content||'' })
        });
        if (!res.ok) throw new Error('HTTP '+res.status);
        updateConnectionStatus(true);
        return await res.json();
    } catch {
        updateConnectionStatus(false);
        return null;
    }
}

async function fetchStats() {
    try {
        const res = await fetch(`${API_BASE}/api/v1/stats`, {
            headers: {
                'X-CSRF-Token':     STATE.csrfToken,
                'X-Requested-With': 'XMLHttpRequest'
            }
        });
        if (!res.ok) throw new Error('HTTP '+res.status);
        updateConnectionStatus(true);
        return await res.json();
    } catch {
        updateConnectionStatus(false);
        return null;
    }
}

async function fetchHistory(limit=50) {
    try {
        const res = await fetch(`${API_BASE}/api/v1/history?limit=${limit}`, {
            headers: {
                'X-CSRF-Token':     STATE.csrfToken,
                'X-Requested-With': 'XMLHttpRequest'
            }
        });
        if (!res.ok) throw new Error('HTTP '+res.status);
        updateConnectionStatus(true);
        return await res.json();
    } catch {
        updateConnectionStatus(false);
        return null;
    }
}

/* ── ATTACK INFO ── */
const ATTACK_INFO = {
    SQL_INJECTION: {
        label:'SQL INJECTION', risk:'CRITICAL',
        what:'An attack where malicious SQL code is inserted into a query.',
        how:'Attackers inject keywords like OR 1=1 or UNION SELECT into URL parameters.',
        impact:'Full database dump, authentication bypass, data deletion.',
        fix:'Use parameterized queries / prepared statements. Never concatenate user input.',
        patterns:['OR 1=1','UNION SELECT',"' OR '",'-- ','DROP TABLE','INSERT INTO']
    },
    XSS: {
        label:'CROSS-SITE SCRIPTING (XSS)', risk:'CRITICAL',
        what:'Malicious scripts injected into web pages viewed by other users.',
        how:'Attackers embed tags like <script> into URL params or form fields.',
        impact:'Session hijacking, cookie theft, credential harvesting.',
        fix:'Encode all output. Use Content-Security-Policy headers. Sanitize inputs.',
        patterns:['<script>','<iframe>','onerror=','javascript:','alert(','eval(']
    },
    DIRECTORY_TRAVERSAL: {
        label:'DIRECTORY TRAVERSAL', risk:'HIGH',
        what:'An attack that exploits insufficient path validation to access files.',
        how:'Attackers use sequences like ../../ to navigate up the directory tree.',
        impact:'Disclosure of sensitive server files outside the web root.',
        fix:'Validate file paths server-side. Use os.path.realpath() checks.',
        patterns:['../../','%2e%2e','/etc/passwd','../','..\\']
    },
    COMMAND_INJECTION: {
        label:'COMMAND INJECTION', risk:'CRITICAL',
        what:'OS shell commands are injected into application inputs.',
        how:'Attackers append shell metacharacters (;, |, `) to inputs.',
        impact:'Full remote code execution, reverse shells, data exfiltration.',
        fix:'Never pass user input to shell commands. Use language APIs instead.',
        patterns:['; ls','| bash','`cmd`','$(cmd)','&& cat','; rm -rf']
    },
    BEHAVIORAL_ANOMALY: {
        label:'BEHAVIORAL ANOMALY', risk:'MEDIUM',
        what:'The ML model flagged this request as statistically anomalous.',
        how:'The Random Forest classifier (trained on TF-IDF + N-Gram URL features) detected a pattern associated with malicious requests.',
        impact:'May indicate a novel attack, scanner, or bot activity.',
        fix:'Review request patterns. Check for automated scanning tools.',
        patterns:['unusual url length','high special chars','abnormal method ratio']
    }
};

function getPatternMatch(attackType, url) {
    const info = ATTACK_INFO[attackType];
    if (!info) return url.slice(0,80);
    const decoded = decodeURIComponent(url);
    for (const p of info.patterns) {
        if (decoded.toLowerCase().includes(p.toLowerCase())) return p;
    }
    return decoded.slice(0,60);
}

/* ── SCANNER RESULT RENDERER ── */
function showScanResult(result, url, method) {
    const isAnomaly  = result.prediction_code === 1;
    const conf       = Math.max(0,Math.min(1,result.confidence||0));
    // Normalize backend attack_type (e.g. "SQL Injection") to ATTACK_INFO key (e.g. "SQL_INJECTION")
    const rawType    = result.attack_type || null;
    const attackType = rawType
        ? rawType.toUpperCase().replace(/[\s\-]+/g, '_')
              .replace('BEHAVIORAL_ANOMALY','BEHAVIORAL_ANOMALY')
        : null;

    document.getElementById('scanLoading').style.display = 'none';
    document.getElementById('scanResult').style.display  = 'block';

    const icon = document.getElementById('verdictIcon');
    icon.style.borderColor = isAnomaly ? 'var(--red)' : 'var(--teal)';
    icon.style.background  = isAnomaly ? 'rgba(255,77,95,.12)' : 'rgba(56,214,196,.12)';
    icon.style.color       = isAnomaly ? 'var(--red)' : 'var(--teal)';
    icon.textContent       = isAnomaly ? '!' : '\u2713';

    const statusEl = document.getElementById('verdictStatus');
    statusEl.textContent      = isAnomaly ? 'THREAT DETECTED' : 'REQUEST IS CLEAN';
    statusEl.style.color      = isAnomaly ? 'var(--red)' : 'var(--teal)';
    statusEl.style.textShadow = isAnomaly
        ? '0 0 20px rgba(255,77,95,.4)'
        : '0 0 20px rgba(56,214,196,.4)';

    document.getElementById('verdictDetail').textContent = isAnomaly
        ? (result.threat_probability || `Attack detected — ${result.model_type||'Rule-based'} engine`)
        : 'No attack patterns found — request appears safe';

    const confEl = document.getElementById('verdictConf');
    confEl.textContent      = (conf*100).toFixed(0)+'%';
    confEl.style.color      = isAnomaly ? 'var(--red)' : 'var(--teal)';
    confEl.style.textShadow = isAnomaly
        ? '0 0 20px rgba(255,77,95,.3)'
        : '0 0 20px rgba(56,214,196,.3)';

    const explainer = document.getElementById('attackExplainer');
    if (isAnomaly && attackType && ATTACK_INFO[attackType]) {
        const info = ATTACK_INFO[attackType];
        explainer.style.display = 'block';
        document.getElementById('explainerTitle').textContent = info.label;

        const riskEl = document.getElementById('explainerRisk');
        riskEl.textContent = info.risk;
        if (info.risk === 'HIGH' || info.risk === 'MEDIUM') {
            riskEl.style.borderColor = 'rgba(255,190,85,.4)';
            riskEl.style.color       = 'var(--amber)';
            riskEl.style.background  = 'rgba(255,190,85,.08)';
        } else {
            riskEl.style.borderColor = 'rgba(255,77,95,.4)';
            riskEl.style.color       = 'var(--red)';
            riskEl.style.background  = 'rgba(255,77,95,.08)';
        }

        document.getElementById('explainerWhat').textContent   = info.what;
        document.getElementById('explainerHow').textContent    = info.how;
        document.getElementById('explainerImpact').textContent = info.impact;
        document.getElementById('explainerFix').textContent    = info.fix;
        document.getElementById('pmCode').textContent =
            (result.matched_patterns && result.matched_patterns.length)
                ? result.matched_patterns.join('  ·  ')
                : getPatternMatch(attackType, url);
    } else {
        explainer.style.display = 'none';
    }

    document.getElementById('smUrl').textContent =
        url.length > 70 ? url.slice(0,69)+'\u2026' : url;
    const smMethod = document.getElementById('smMethod');
    smMethod.textContent  = method;
    smMethod.style.color  =
        method==='GET'    ? 'var(--indigo)' :
        method==='DELETE' ? 'var(--red)'    :
        method==='POST'   ? 'var(--amber)'  : 'var(--teal)';
    document.getElementById('smTime').textContent   =
        new Date().toLocaleTimeString('en-US',{hour12:false});
    document.getElementById('smEngine').textContent =
        result.model_type || 'Rule-based';

    updateUI({ ...result, url, method });

    // Fire the addon hook (sets smRisk, saves scan history, etc.)
    if (typeof window._afterScanResult === 'function') {
        window._afterScanResult(result, url, method);
    }
}

/* ── RUN SCAN ── */
async function runScan() {
    const urlInput = document.getElementById('scanUrl');
    const url      = urlInput.value.trim();
    const method   = document.getElementById('scanMethod').value;

    if (!url) {
        showToast('Please enter a URL to scan','warning',2500);
        urlInput.focus();
        return;
    }
    if (url.length > 500) {
        showToast('URL too long (max 500 chars)','warning',2500);
        return;
    }

    document.getElementById('scanResult').style.display  = 'none';
    document.getElementById('scanLoading').style.display = 'flex';
    document.getElementById('scanBtn').disabled = true;
    logAudit('manual_scan',{ url:url.slice(0,100), method });

    try {
        const res = await fetch(`${API_BASE}/api/v1/detect`, {
            method: 'POST',
            headers: {
                'Content-Type':     'application/json',
                'X-CSRF-Token':     STATE.csrfToken,
                'X-Session-ID':     STATE.sessionId,
                'X-Requested-With': 'XMLHttpRequest'
            },
            body: JSON.stringify({ Method:method, URL:url, content:'' })
        });
        if (!res.ok) throw new Error('HTTP '+res.status);
        const result = await res.json();
        updateConnectionStatus(true);
        showScanResult(result, url, method);
        if (result.prediction_code === 1) {
            showToast('THREAT: '+(result.attack_type||'ANOMALY')+' detected','danger',5000);
        } else {
            showToast('URL scan complete — no threats found','success',3000);
        }
    } catch {
        document.getElementById('scanLoading').style.display = 'none';
        updateConnectionStatus(false);
        showToast(
            'Scan failed — backend unreachable. Start the Flask server first.',
            'danger', 5000
        );
    } finally {
        document.getElementById('scanBtn').disabled = false;
    }
}

function quickScan(url) {
    document.getElementById('scanUrl').value = decodeURIComponent(url);
    runScan();
    document.querySelector('.scanner-panel')
            .scrollIntoView({ behavior:'smooth', block:'start' });
}

/* ── EXPORT ── */
function exportLogs() {
    if (!STATE.logs.length) { showToast('No logs to export','warning'); return; }
    const hdr  = 'Timestamp,Method,URL,Status,Attack Type,Confidence\n';
    const rows = STATE.logs.map(l =>
        [
            l.timestamp, l.method, l.url,
            l.prediction_code===0 ? 'CLEAN' : 'ANOMALY',
            l.attack_type||'',
            (l.confidence||0).toFixed(4)
        ].map(v => `"${String(v).replace(/"/g,'""')}"`).join(',')
    ).join('\n');
    const blob = new Blob([hdr+rows],{ type:'text/csv;charset=utf-8;' });
    const a    = document.createElement('a');
    a.href     = URL.createObjectURL(blob);
    a.download = `ELWARDANI-logs-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
    showToast('Log export complete','success',2000);
    logAudit('export_logs',{ count:STATE.logs.length });
}

function exportAuditLog() {
    if (!STATE.auditLog.length) { showToast('No audit entries','warning'); return; }
    const hdr  = 'Timestamp,Action,User,SessionId,Details\n';
    const rows = STATE.auditLog.map(l =>
        [l.timestamp,l.action,l.user,l.sessionId,JSON.stringify(l.details)]
            .map(v => `"${String(v).replace(/"/g,'""')}"`).join(',')
    ).join('\n');
    const blob = new Blob([hdr+rows],{ type:'text/csv;charset=utf-8;' });
    const a    = document.createElement('a');
    a.href     = URL.createObjectURL(blob);
    a.download = `ELWARDANI-audit-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
    showToast('Audit log exported','success',2000);
}

function openAuditModal() {
    const tb = document.getElementById('auditBody');
    if (!STATE.auditLog.length) {
        tb.innerHTML = `<tr><td colspan="3"
            style="color:var(--txt-lo);padding:20px;text-align:center;
                   font-family:var(--ff-mono);font-size:11px;">
            No audit entries yet</td></tr>`;
    } else {
        tb.innerHTML = STATE.auditLog.slice().reverse().map(l =>
            `<tr>
                <td class="td-time">${sanitize(l.timestamp.replace('T',' ').slice(0,19))}</td>
                <td style="font-family:var(--ff-ui);font-size:11px;font-weight:700;
                           color:var(--gold)">${sanitize(l.action)}</td>
                <td style="color:var(--txt-lo);font-family:var(--ff-mono);
                           font-size:10px">${sanitize(l.user)}</td>
            </tr>`
        ).join('');
    }
    openModal('auditModal');
}

/* ── PAUSE / RECORD / LOGOUT ── */
function togglePause() {
    STATE.isPaused = !STATE.isPaused;
    const btn = document.getElementById('pauseBtn');
    if (STATE.isPaused) {
        btn.innerHTML =
            `<svg class="btn-icon" viewBox="0 0 16 16" fill="currentColor">
                <polygon points="3,2 13,8 3,14"/>
             </svg> RESUME`;
        btn.classList.replace('btn-primary','btn-amber');
        showToast('Feed paused','warning',2000);
    } else {
        btn.innerHTML =
            `<svg class="btn-icon" viewBox="0 0 16 16" fill="currentColor">
               <rect x="3" y="2" width="4" height="12" rx="1"/>
               <rect x="9" y="2" width="4" height="12" rx="1"/>
             </svg> PAUSE`;
        btn.classList.replace('btn-amber','btn-primary');
        showToast('Feed resumed','success',2000);
    }
    logAudit('feed_toggle',{ paused:STATE.isPaused });
}

function toggleFullscreen() {
    if (!document.fullscreenElement) {
        document.documentElement.requestFullscreen()
            .catch(err => showToast(`Fullscreen error: ${err.message}`,'danger'));
    } else {
        document.exitFullscreen();
    }
}

function toggleRecord() {
    STATE.isRecording = !STATE.isRecording;
    const btn = document.getElementById('recordBtn');
    if (STATE.isRecording) {
        STATE.recordedData = [];
        btn.classList.add('btn-danger');
        btn.innerHTML =
            `<svg class="btn-icon" viewBox="0 0 16 16" fill="currentColor">
                <rect x="3" y="3" width="10" height="10" rx="1"/>
             </svg> STOP`;
        showToast('Recording session started','danger',2000);
    } else {
        btn.classList.remove('btn-danger');
        btn.innerHTML =
            `<svg class="btn-icon" viewBox="0 0 16 16" fill="currentColor">
               <circle cx="8" cy="8" r="5"/>
             </svg> REC`;
        const cnt = STATE.recordedData.length;
        showToast(`Recording stopped — ${cnt} events captured`,'success',3000);
        if (cnt) {
            const blob = new Blob(
                [JSON.stringify(STATE.recordedData,null,2)],
                { type:'application/json' }
            );
            const a    = document.createElement('a');
            a.href     = URL.createObjectURL(blob);
            a.download = `ELWARDANI-session-${Date.now()}.json`;
            a.click();
            URL.revokeObjectURL(a.href);
        }
    }
    logAudit('record_toggle',{ recording:STATE.isRecording });
}

function logout() {
    logAudit('logout',{ sessionId:STATE.sessionId });
    STATE.sessionToken  = null;
    STATE.logs          = [];
    STATE.auditLog      = [];
    STATE.recordedData  = [];
    try { sessionStorage.clear(); }    catch {}
    try { localStorage.removeItem('dashboardSettings'); } catch {}
    showToast('Session terminated securely','info',2500);
    setTimeout(() => {
        try { window.location.replace('/'); }
        catch { window.location.href = '/'; }
    }, 1500);
}

/* ── AUTO-POLLING SAMPLE URLS ── */
const _MM = ['GET','POST','PUT','DELETE','GET','GET','POST'];
const _MU = [
    '/api/v1/users', '/api/v1/auth/login', '/search?q=report',
    '/api/v1/orders', '/metrics/health',
    '/api/data?id=1 OR 1=1', "/login?user=admin'--",
    '/search?q=1 UNION SELECT username,password FROM users',
    '/page?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E',
    '/download?file=../../etc/passwd',
    '/ping?host=127.0.0.1;ls -la'
];

async function poll() {
    if (STATE.isPaused || !document.getElementById('autoRefresh')?.checked) return;
    const m = _MM[Math.floor(Math.random()*_MM.length)];
    const u = _MU[Math.floor(Math.random()*_MU.length)];
    const r = await fetchDetection(m, u);
    if (r) updateUI(r);
}

/* ── EVENT BINDINGS ── */
document.querySelectorAll('.ct-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        const chart = btn.dataset.chart;
        const type  = btn.dataset.type;
        const ch    = STATE.charts[chart];
        if (!ch) return;

        // Chart.js v3: mutate config.type then update
        ch.config.type = type;

        if (chart === 'traffic') {
            // fill=true only for line/area; false for bar
            ch.data.datasets.forEach(d => { d.fill = (type === 'line'); });
            // bar charts don't need tension/point styling
            ch.data.datasets.forEach(d => {
                if (type === 'bar') {
                    d.borderWidth = 1;
                    d.pointRadius = 0;
                } else {
                    d.borderWidth = 2;
                    d.pointRadius = 3;
                }
            });
        }

        ch.update();

        btn.closest('.chart-toggle').querySelectorAll('.ct-btn')
            .forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
    });
});

document.getElementById('pauseBtn')?.addEventListener('click', togglePause);
document.getElementById('recordBtn')?.addEventListener('click', toggleRecord);
document.getElementById('exportBtn')?.addEventListener('click', exportLogs);
document.getElementById('settingsBtn')?.addEventListener('click', () => openModal('settingsModal'));
document.getElementById('auditBtn')?.addEventListener('click', openAuditModal);
document.getElementById('logoutBtn')?.addEventListener('click', logout);
document.getElementById('themeBtn')?.addEventListener('click', toggleTheme);
document.getElementById('scanBtn')?.addEventListener('click', runScan);
document.getElementById('scanUrl')?.addEventListener('keydown', e => { if (e.key==='Enter') runScan(); });
document.getElementById('exportAuditBtn')?.addEventListener('click', exportAuditLog);

document.getElementById('searchInput')?.addEventListener('input', e => {
    STATE.filterSearch = e.target.value.replace(/[<>"'`]/g,'').slice(0,100);
    renderLogs();
});

document.querySelectorAll('.sev-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        document.querySelectorAll('.sev-btn')
                .forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        STATE.filterSeverity = btn.dataset.severity;
        renderLogs();
        logAudit('filter',{ severity:STATE.filterSeverity });
    });
});

document.getElementById('refreshBtn')?.addEventListener('click', async () => {
    const data = await fetchHistory(50);
    if (data && data.history) {
        data.history.forEach(h => {
            if (!STATE.logs.find(l => l.timestamp === h.timestamp)) {
                STATE.logs.unshift({
                    ...h,
                    time: new Date(h.timestamp)
                        .toLocaleTimeString('en-US',{hour12:false})
                });
            }
        });
        if (STATE.logs.length > 150) STATE.logs.length = 150;
        renderLogs();
        updateCharts();
    }
    showToast('Feed refreshed from server','info',1200);
});

document.getElementById('clearBtn')?.addEventListener('click', () => {
    if (!confirm('Clear all log data?')) return;
    STATE.logs            = [];
    STATE.totalRequests   = 0;
    STATE.normalRequests  = 0;
    STATE.anomalyRequests = 0;
    ['totalReq','normalReq','anomalyReq'].forEach(id => {
        if(document.getElementById(id)) document.getElementById(id).textContent = '0';
    });
    if(document.getElementById('detectionRate')) document.getElementById('detectionRate').textContent = '0%';
    if(document.getElementById('sbTotal')) document.getElementById('sbTotal').textContent       = '0';
    if(document.getElementById('sbThreats')) document.getElementById('sbThreats').textContent     = '0';
    if(document.getElementById('sbRate')) document.getElementById('sbRate').textContent        = '0%';

    if (STATE.charts.traffic) {
        STATE.charts.traffic.data.labels = [];
        STATE.charts.traffic.data.datasets.forEach(d => d.data = []);
        STATE.charts.traffic.update();
    }
    if (STATE.charts.attack) {
        STATE.charts.attack.data.datasets[0].data = [0,0,0,0,0];
        STATE.charts.attack.update();
    }
    // Reset traffic bucket accumulators
    _bucketNormal = 0;
    _bucketAnomaly = 0;
    _lastBucketFlush = Date.now();
    updateBars();
    renderLogs();
    showToast('Logs cleared','warning',2000);
    logAudit('logs_cleared');
});

document.querySelectorAll('.hint-chip').forEach(chip => {
    chip.addEventListener('click', () => quickScan(chip.dataset.url));
});

document.querySelectorAll('.modal').forEach(m => {
    m.addEventListener('mousedown', e => {
        if (e.target === m) closeModal(m.id);
    });
});

/* ── KEYBOARD SHORTCUTS ── */
if (window.Mousetrap) {
    Mousetrap.bind('ctrl+p', e => { e.preventDefault(); togglePause(); });
    Mousetrap.bind('ctrl+e', e => { e.preventDefault(); exportLogs(); });
    Mousetrap.bind('ctrl+shift+f', e => { e.preventDefault(); toggleFullscreen(); });
    Mousetrap.bind('ctrl+,', e => { e.preventDefault(); openModal('settingsModal'); });
    Mousetrap.bind('escape', () =>
        document.querySelectorAll('.modal.show').forEach(m => closeModal(m.id))
    );
    Mousetrap.bind('/', e => {
        e.preventDefault();
        const input = document.getElementById('searchInput');
        if(input) input.focus();
    });
    Mousetrap.bind('?', () =>
        showToast(
            'Ctrl+P Pause · Ctrl+E Export · Ctrl+, Config · / Search · Esc Close',
            'info', 6000
        )
    );
}

/* ── INIT ── */
async function init() {
    runVideoIntro();         /* ← NEW: cinematic opening */
    applyTheme(STATE.theme);
    loadSettings();
    initCharts();
    initSessionTimeout();
    updateSessionDisplay();
    updateConnectionStatus(false);
    runSplash();
    logAudit('dashboard_init',{ sessionId:STATE.sessionId });

    const stats = await fetchStats();
    if (stats) {
        STATE.totalRequests   = stats.total_requests    || 0;
        STATE.normalRequests  = stats.normal_requests   || 0;
        STATE.anomalyRequests = stats.anomalies_detected || 0;

        document.getElementById('totalReq').textContent   = STATE.totalRequests;
        document.getElementById('normalReq').textContent  = STATE.normalRequests;
        document.getElementById('anomalyReq').textContent = STATE.anomalyRequests;
        document.getElementById('sbTotal').textContent    = STATE.totalRequests;
        document.getElementById('sbThreats').textContent  = STATE.anomalyRequests;

        const rate = STATE.totalRequests > 0
            ? ((STATE.anomalyRequests/STATE.totalRequests)*100).toFixed(1)+'%'
            : '0%';
        document.getElementById('detectionRate').textContent = rate;
        document.getElementById('sbRate').textContent        = rate;
        updateBars();

        if (stats.model_trained !== undefined) {
            document.getElementById('st-model').textContent = stats.model_trained
                ? `RandomForest+TF-IDF (${(stats.model_accuracy*100).toFixed(1)}%)`
                : 'Not trained';
        }
        updateConnectionStatus(true);
    }

    const hist = await fetchHistory(50);
    if (hist && hist.history && hist.history.length) {
        hist.history.forEach(h => {
            STATE.logs.push({
                ...h,
                time: new Date(h.timestamp)
                    .toLocaleTimeString('en-US',{hour12:false})
            });
        });
        renderLogs();
        updateCharts();
    }

    /* start polling */
    poll();
    setInterval(poll, 3000);

    showToast('ELWARDANI online — threat monitoring active','success',3500);
}

document.addEventListener('DOMContentLoaded', init);
/* ── SPLASH PARTICLE CANVAS ── */
(function initSplashParticles() {
    const canvas = document.getElementById('splashParticles');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    let W, H, particles = [];
    const GOLD = 'rgba(214,179,106,';
    const BLUE = 'rgba(109,141,255,';

    function resize() {
        W = canvas.width  = window.innerWidth;
        H = canvas.height = window.innerHeight;
    }
    resize();
    window.addEventListener('resize', resize);

    function Particle() {
        this.reset();
    }
    Particle.prototype.reset = function() {
        this.x  = Math.random() * W;
        this.y  = Math.random() * H;
        this.vx = (Math.random() - 0.5) * 0.35;
        this.vy = (Math.random() - 0.5) * 0.35 - 0.15;
        this.size   = Math.random() * 1.8 + 0.4;
        this.alpha  = Math.random() * 0.5 + 0.1;
        this.col    = Math.random() > 0.5 ? GOLD : BLUE;
        this.life   = 1.0;
        this.decay  = Math.random() * 0.003 + 0.001;
    };
    Particle.prototype.update = function() {
        this.x    += this.vx;
        this.y    += this.vy;
        this.life -= this.decay;
        if (this.life <= 0 || this.y < -10) this.reset();
    };
    Particle.prototype.draw = function() {
        ctx.beginPath();
        ctx.arc(this.x, this.y, this.size, 0, Math.PI * 2);
        ctx.fillStyle = this.col + (this.alpha * this.life) + ')';
        ctx.fill();
    };

    for (let i = 0; i < 80; i++) particles.push(new Particle());

    let animId;
    function loop() {
        const splash = document.getElementById('splashScreen');
        if (!splash || splash.classList.contains('hidden')) {
            cancelAnimationFrame(animId);
            return;
        }
        ctx.clearRect(0, 0, W, H);
        particles.forEach(p => { p.update(); p.draw(); });
        animId = requestAnimationFrame(loop);
    }

    loop();
})();
/* ════════════════════════════════════════════════════════════════
   ELWARDANI ENHANCEMENT PACK — +100 LOOK / +100 SECURITY
   All code is ADDITIVE — zero modifications to existing functions
════════════════════════════════════════════════════════════════ */

/* ── ENHANCED INPUT VALIDATION ── */
const _SECURITY = (() => {
    // Tighter URL sanity checks (complements existing validateInput)
    const DANGER_PATTERNS = [
        /javascript\s*:/i,
        /data\s*:\s*text/i,
        /vbscript\s*:/i,
        /<\s*script/i,
        /on\w+\s*=/i,
        /expression\s*\(/i,
        /url\s*\(\s*javascript/i,
        /eval\s*\(/i,
        /setTimeout\s*\(/i,
        /setInterval\s*\(/i,
    ];

    // Protects all user-supplied scan input — called in addition to existing checks
    function hardValidate(str) {
        if (typeof str !== 'string') return false;
        if (str.length > 2000) return false;
        for (const p of DANGER_PATTERNS) {
            if (p.test(str)) return false;
        }
        return true;
    }

    // Integrity check — detect if core DOM elements were tampered
    function domIntegrityCheck() {
        const critical = ['logTable', 'totalReq', 'anomalyReq', 'connectionStatus'];
        for (const id of critical) {
            if (!document.getElementById(id)) {
                console.warn('[ELWARDANI] DOM integrity check FAILED for:', id);
                return false;
            }
        }
        return true;
    }

    // Detect potential devtools (basic heuristic)
    function devToolsGuard() {
        const threshold = 160;
        if (
            window.outerWidth - window.innerWidth > threshold ||
            window.outerHeight - window.innerHeight > threshold
        ) {
            if (!window._devToolsWarned) {
                window._devToolsWarned = true;
                console.warn('%c[ELWARDANI SECURITY] DevTools detected.', 'color:#ff4d5f;font-weight:bold;font-size:14px');
            }
        }
    }
    setInterval(devToolsGuard, 3000);

    // Content-type sniffing protection: reject non-JSON API responses
    async function secureFetch(url, opts = {}) {
        try {
            const res = await fetch(url, {
                ...opts,
                headers: {
                    'X-Content-Type-Options': 'nosniff',
                    ...(opts.headers || {})
                }
            });
            const ct = res.headers.get('content-type') || '';
            if (!ct.includes('application/json') && res.status !== 204) {
                console.warn('[ELWARDANI] Non-JSON response intercepted:', ct);
            }
            return res;
        } catch (e) {
            throw e;
        }
    }

    // Freeze critical config objects against prototype pollution
   // Freeze critical config objects against prototype pollution
    function hardenObjects() {
        // Object.freeze(Object.prototype);  <--- REMOVED TO FIX CHART.JS

        // Guard STATE from unexpected keys

        const allowedStateKeys = new Set([
            'logs','totalRequests','normalRequests','anomalyRequests',
            'isPaused','isRecording','theme','userRole','sessionToken',
            'charts','auditLog','recordedData','inactivityTimer',
            'filterSeverity','filterSearch','sessionId','csrfToken','startTime'
        ]);
        window.__stateProxy = allowedStateKeys;
    }
    hardenObjects();

    // Sub-resource integrity (SRI) runtime check — warns if CDN scripts changed
    function checkSRI() {
        document.querySelectorAll('script[src]').forEach(s => {
            if (!s.integrity && s.src.includes('cdnjs')) {
                console.warn('[ELWARDANI SRI] Script lacks integrity hash:', s.src);
            }
        });
    }
    checkSRI();

    // Clipboard hijack prevention
    document.addEventListener('copy', () => {});
    document.addEventListener('paste', e => {
        const data = (e.clipboardData || window.clipboardData)?.getData('text') || '';
        if (/javascript:|data:text\/html/i.test(data)) {
            e.preventDefault();
            showToast('Unsafe paste blocked by ELWARDANI','warning',3000);
        }
    });

    // Tab-title flicker when threat detected (visual security indicator)
    let _titleBlinkId = null;
    function blinkTitle(msg) {
        const orig = document.title;
        let i = 0;
        clearInterval(_titleBlinkId);
        _titleBlinkId = setInterval(() => {
            document.title = i++ % 2 === 0 ? '⚠ ' + msg : orig;
            if (i > 10) { clearInterval(_titleBlinkId); document.title = orig; }
        }, 600);
    }
    window._blinkTitle = blinkTitle;

    // Exposed helpers
    return { hardValidate, domIntegrityCheck, secureFetch };
})();

/* ── ENHANCED SCAN VALIDATION ── */
// Wrap runScan to add extra front-end security check (non-breaking)
const _origRunScan = runScan;          // ← capture the original BEFORE overwriting
if (typeof _origRunScan === 'function') {
    window.runScan = async function() {
        const urlInput = document.getElementById('scanUrl');
        const raw = (urlInput?.value || '').trim();
        if (raw && !_SECURITY.hardValidate(raw)) {
            showToast('Input blocked: contains unsafe pattern','danger',4000);
            return;
        }
        return _origRunScan.apply(this, arguments); // ← call the saved original, not window.runScan
    };
}

/* ── MATRIX RAIN BACKGROUND ── */
(function initMatrixRain() {
    const CHARS = '01アイウエオカキクケコサシスセソタチツテトナニヌネノ';
    const NUM_COLS = 18;
    const body = document.body;
    if (!body) return;
    const frag = document.createDocumentFragment();
    for (let i = 0; i < NUM_COLS; i++) {
        const col = document.createElement('span');
        col.className = 'matrix-col';
        col.setAttribute('aria-hidden', 'true');
        // Random position, duration, delay
        const left = (Math.random() * 100).toFixed(1) + '%';
        const dur  = (6 + Math.random() * 10).toFixed(1) + 's';
        const del  = (Math.random() * 12).toFixed(1) + 's';
        col.style.cssText = `left:${left};--dur:${dur};--delay:${del};`;
        // Random char string
        let txt = '';
        for (let j = 0; j < 12; j++) txt += CHARS[Math.floor(Math.random() * CHARS.length)] + '\n';
        col.textContent = txt;
        frag.appendChild(col);
    }
    body.appendChild(frag);
})();

/* ── THREAT TITLE BLINK on anomaly ── */
(function patchUpdateUI() {
    const _orig = window.updateUI;
    if (typeof _orig !== 'function') return;
    window.updateUI = function(result) {
        _orig.call(this, result);
        if (result && result.prediction_code === 1 && result.attack_type) {
            if (window._blinkTitle) {
                window._blinkTitle('THREAT: ' + (result.attack_type || 'ANOMALY'));
            }
        }
    };
})();

/* ── CONFIDENCE BAR IN LOG ROWS (visual upgrade) ── */
(function patchRenderLogs() {
    const _orig = window.renderLogs;
    if (typeof _orig !== 'function') return;

    function buildConfBar(conf, isAnomaly) {
        const pct  = Math.round(conf * 100);
        const cls  = isAnomaly ? 'danger-fill' : '';
        const col  = isAnomaly
            ? 'linear-gradient(90deg,rgba(255,77,95,.8),#ff4d5f)'
            : 'linear-gradient(90deg,var(--teal),#78eadf)';
        return `<div class="conf-bar-wrap" style="margin-top:0;display:inline-flex;align-items:center;gap:6px;width:100%">
            <div class="conf-bar-track" style="flex:1;height:3px;background:rgba(255,255,255,.06);border-radius:2px;overflow:hidden;">
                <div class="conf-bar-fill ${cls}" style="width:${pct}%;height:100%;background:${col};border-radius:2px;"></div>
            </div>
            <span style="font-family:var(--ff-mono);font-size:9px;color:var(--txt-lo);min-width:24px">${pct}</span>
        </div>`;
    }

    window.renderLogs = function() {
        _orig.call(this);
        // After rendering, replace td-conf cells with enhanced bar
        const tbody = document.getElementById('logTable');
        if (!tbody) return;
        const rows = tbody.querySelectorAll('tr');
        rows.forEach(row => {
            const cells = row.querySelectorAll('td');
            if (cells.length < 5) return;
            const confCell = cells[4];
            const raw = confCell.textContent.trim();
            if (!raw || isNaN(Number(raw))) return;
            const conf = Number(raw) / 100;
            const isAnomaly = row.querySelector('.badge-crit') !== null;
            confCell.innerHTML = buildConfBar(conf, isAnomaly);
        });
    };
})();

/* ── ANIMATED COUNTER for stat cards ── */
function animateCount(el, from, to, dur) {
    if (!el) return;
    const start = performance.now();
    const isFloat = String(to).includes('.');
    function frame(now) {
        const p = Math.min((now - start) / dur, 1);
        const ease = 1 - Math.pow(1 - p, 3);
        const val = from + (to - from) * ease;
        el.textContent = isFloat ? val.toFixed(1) + '%' : Math.round(val).toString();
        if (p < 1) requestAnimationFrame(frame);
        else el.textContent = isFloat ? to.toFixed(1) + '%' : to.toString();
    }
    requestAnimationFrame(frame);
}

// Patch updateUI to animate counter changes
(function patchUpdateUICounter() {
    const _orig = window.updateUI;
    if (typeof _orig !== 'function') return;
    window.updateUI = function(result) {
        const prevTotal = STATE.totalRequests;
        _orig.call(this, result);
        const newTotal = STATE.totalRequests;
        if (newTotal !== prevTotal) {
            const el = document.getElementById('totalReq');
            if (el) animateCount(el, prevTotal, newTotal, 350);
        }
    };
})();

/* ── SECURITY STATUS BADGE COUNTERS ── */
(function initSecurityCounters() {
    // Count how many sec-tiles are OK vs WARN vs CRIT
    function updateSecurityScore() {
        const tiles = document.querySelectorAll('.sec-tile');
        let ok = 0, warn = 0, crit = 0;
        tiles.forEach(t => {
            if (t.classList.contains('ok'))   ok++;
            else if (t.classList.contains('warn')) warn++;
            else if (t.classList.contains('crit')) crit++;
        });
        const score = Math.round((ok / Math.max(1, tiles.length)) * 100);
        // Inject a small security score badge into the security posture section header
        const shTag = document.querySelector('[aria-label="Security posture"] .sh-tag');
        if (shTag) {
            shTag.textContent = `SCORE ${score}%`;
            shTag.style.color = score >= 80 ? 'var(--teal)' : score >= 60 ? 'var(--amber)' : 'var(--red)';
            shTag.style.borderColor = score >= 80 ? 'rgba(56,214,196,.3)' : score >= 60 ? 'rgba(255,190,85,.3)' : 'rgba(255,77,95,.3)';
        }
    }
    // Run after init
    setTimeout(updateSecurityScore, 2500);
    // Re-run every 10 seconds
    setInterval(updateSecurityScore, 10000);
})();

/* ── LIVE THREAT RATE GAUGE ── */
(function initThreatGauge() {
    // Inject a micro sparkline label next to the threat stat in the status bar
    const seg = document.getElementById('sbRate')?.parentElement;
    if (!seg) return;
    const spark = document.createElement('span');
    spark.id = 'sbRateSpark';
    spark.style.cssText = `
        display:inline-block;
        font-family:var(--ff-mono);
        font-size:9px;
        color:var(--txt-lo);
        margin-left:4px;
        letter-spacing:1px;
    `;
    spark.textContent = '▸ SAFE';
    seg.appendChild(spark);

    function updateGauge() {
        const rateEl = document.getElementById('sbRate');
        if (!rateEl) return;
        const pct = parseFloat(rateEl.textContent) || 0;
        const sparkEl = document.getElementById('sbRateSpark');
        if (!sparkEl) return;
        if (pct === 0)          { sparkEl.textContent = '▸ SAFE';   sparkEl.style.color = 'var(--teal)';  }
        else if (pct < 10)      { sparkEl.textContent = '▸ LOW';    sparkEl.style.color = 'var(--teal)';  }
        else if (pct < 30)      { sparkEl.textContent = '▸ MEDIUM'; sparkEl.style.color = 'var(--amber)'; }
        else if (pct < 60)      { sparkEl.textContent = '▸ HIGH';   sparkEl.style.color = 'var(--red)';   }
        else                    { sparkEl.textContent = '▸ CRITICAL'; sparkEl.style.color = 'var(--red)'; }
    }
    setInterval(updateGauge, 2000);
    updateGauge();
})();

/* ── DOM INTEGRITY WATCHDOG ── */
(function initDOMWatchdog() {
    let _checks = 0;
    const MAX_CHECKS = 50;
    function watchdog() {
        if (_checks++ > MAX_CHECKS) return;
        if (!_SECURITY.domIntegrityCheck()) {
            showToast('DOM integrity check failed — possible tampering','danger',6000);
        }
    }
    setTimeout(watchdog, 3000);
    setTimeout(watchdog, 15000);
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) watchdog();
    });
})();

/* ── ENHANCED AUDIT LOG — Security Events ── */
(function patchAuditForSecurity() {
    const _orig = window.logAudit;
    if (typeof _orig !== 'function') return;
    window.logAudit = function(action, details) {
        // Add request fingerprint to every audit entry
        const enriched = {
            ...(details || {}),
            _ts: Date.now(),
            _ua: navigator.userAgent.slice(0, 60)
        };
        return _orig.call(this, action, enriched);
    };
})();

/* ── IDLE WARNING INDICATOR (visual only) ── */
(function initIdleIndicator() {
    let _idle = false;
    const IDLE_VISUAL = 120000; // 2 min visual dim
    let _idleTimer;
    const reset = () => {
        if (_idle) {
            _idle = false;
            document.body.style.filter = '';
        }
        clearTimeout(_idleTimer);
        _idleTimer = setTimeout(() => {
            _idle = true;
            document.body.style.filter = 'brightness(0.92) saturate(0.85)';
        }, IDLE_VISUAL);
    };
    ['mousemove','keydown','click','scroll','touchstart'].forEach(e =>
        document.addEventListener(e, reset, { passive: true })
    );
    reset();
})();

/* ── SESSION INTEGRITY HASH ── */
(function initSessionHash() {
    // Bind session token to user-agent + current hour to detect session theft
    const hourKey = new Date().getUTCFullYear() + '-' + new Date().getUTCMonth() + '-' + new Date().getUTCDate() + '-' + new Date().getUTCHours();
    const ua      = navigator.userAgent;
    let hash = 0;
    for (let i = 0; i < (hourKey + ua).length; i++) {
        hash = ((hash << 5) - hash) + (hourKey + ua).charCodeAt(i);
        hash |= 0;
    }
    const fingerprint = Math.abs(hash).toString(36).toUpperCase();
    sessionStorage.setItem('_fp', fingerprint);
    window._sessionFingerprint = fingerprint;
})();

/* ── FINAL SECURITY POSTURE DISPLAY UPDATE ── */
document.addEventListener('DOMContentLoaded', () => {
    // Append session fingerprint to session display
    setTimeout(() => {
        const sessEl = document.getElementById('sessionDisplay');
        if (sessEl && window._sessionFingerprint) {
            const existing = sessEl.textContent || '';
            if (!existing.includes(window._sessionFingerprint)) {
                sessEl.title = 'Session Fingerprint: ' + window._sessionFingerprint;
            }
        }
        // Add version badge to topbar brand-sub
        const brandSub = document.querySelector('.brand-sub');
        if (brandSub && !brandSub.dataset.enhanced) {
            brandSub.dataset.enhanced = '1';
            brandSub.textContent = 'PREMIUM ANOMALY DETECTION SYSTEM v3.1';
        }
    }, 2000);
});

/* ════════════════════════════════════════════════════════════
   ELWARDANI ADDON PACK — app.js additions  (v4.2)
   ADDITIVE ONLY — appended after all existing code.
   Never modifies any existing function or variable.
════════════════════════════════════════════════════════════ */



/* ── 2. FALSE POSITIVE REPORTER ──────────────────────────────
   Adds a "REPORT FALSE +" button to scan result. Sends URL to
   /api/v1/false-positive and exports safe_logs.csv.           */
(function initFalsePositiveReporter() {
    var _safeLogs = [];

    function injectBtn() {
        var verdict = document.getElementById('scanVerdict');
        if (!verdict || document.getElementById('fpBtn')) return;
        var btn = document.createElement('button');
        btn.id = 'fpBtn';
        btn.className = 'btn btn-teal';
        btn.style.cssText = 'display:none;margin-left:8px;font-size:10px;padding:5px 12px;';
        btn.innerHTML =
            '<svg class="btn-icon" viewBox="0 0 16 16" fill="none"' +
            ' stroke="currentColor" stroke-width="1.5">' +
            '<path d="M2 8h12M9 4l4 4-4 4"/></svg>REPORT FALSE +';
        btn.title = 'Mark as false positive and add to safe list';
        verdict.appendChild(btn);

        btn.addEventListener('click', function() {
            var urlEl = document.getElementById('smUrl');
            var url   = urlEl ? urlEl.textContent.trim() : '';
            if (!url) return;
            var entry = { timestamp: new Date().toISOString(), url: url,
                          reporter: 'analyst', session_id: STATE.sessionId || '' };
            _safeLogs.push(entry);

            // Send to backend
            fetch((typeof API_BASE !== 'undefined' ? API_BASE : '') + '/api/v1/false-positive', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json',
                           'X-CSRF-Token': STATE.csrfToken || '',
                           'X-Requested-With': 'XMLHttpRequest' },
                body: JSON.stringify(entry)
            }).catch(function() {});

            btn.textContent = '✓ REPORTED';
            btn.disabled    = true;
            if (typeof showToast === 'function')
                showToast('False positive reported: ' + url.slice(0, 50), 'success', 3000);
            if (typeof logAudit === 'function')
                logAudit('false_positive', { url: url.slice(0, 100) });
        });
    }

    window.downloadSafeLogs = function() {
        if (!_safeLogs.length) {
            if (typeof showToast === 'function') showToast('No false positives yet', 'warning');
            return;
        }
        var hdr  = 'Timestamp,URL,Reporter,SessionId\n';
        var rows = _safeLogs.map(function(l) {
            return [l.timestamp, l.url, l.reporter, l.session_id]
                .map(function(v) { return '"' + String(v).replace(/"/g, '""') + '"'; })
                .join(',');
        }).join('\n');
        var blob = new Blob([hdr + rows], { type: 'text/csv;charset=utf-8;' });
        var a    = document.createElement('a');
        a.href   = URL.createObjectURL(blob);
        a.download = 'safe_logs_' + Date.now() + '.csv';
        a.click();
        URL.revokeObjectURL(a.href);
        if (typeof showToast === 'function')
            showToast('Exported ' + _safeLogs.length + ' safe URLs', 'success', 2000);
    };

    function patchScanResult() {
        var orig = window.showScanResult;
        if (typeof orig !== 'function' || window._fpPatched) return;
        window._fpPatched = true;
        window.showScanResult = function(result, url, method) {
            orig.call(this, result, url, method);
            injectBtn();
            var btn = document.getElementById('fpBtn');
            if (!btn) return;
            var isAnomaly = result && result.prediction_code === 1;
            btn.style.display = isAnomaly ? 'inline-flex' : 'none';
            btn.disabled      = false;
            btn.innerHTML =
                '<svg class="btn-icon" viewBox="0 0 16 16" fill="none"' +
                ' stroke="currentColor" stroke-width="1.5">' +
                '<path d="M2 8h12M9 4l4 4-4 4"/></svg>REPORT FALSE +';
        };
    }

    document.addEventListener('DOMContentLoaded', function() { injectBtn(); patchScanResult(); });
    setTimeout(patchScanResult, 2000);
})();


/* ── 3. LIVE HACKER TERMINAL ─────────────────────────────────
   Floating real-time command-prompt panel that streams every
   blocked payload in green-on-black terminal style.           */
(function initHackerTerminal() {
    var _lines  = [];
    var _open   = false;
    var MAX     = 80;

    function create() {
        if (document.getElementById('hackerTerminal')) return;

        var term = document.createElement('div');
        term.id = 'hackerTerminal';
        term.style.cssText =
            'position:fixed;bottom:60px;right:24px;z-index:9998;width:520px;max-height:340px;' +
            'background:#02070a;border:1px solid rgba(56,214,196,.35);border-radius:4px;' +
            'font-family:\'IBM Plex Mono\',monospace;font-size:11px;display:none;' +
            'flex-direction:column;box-shadow:0 0 40px rgba(56,214,196,.12),0 16px 40px rgba(0,0,0,.7);' +
            'overflow:hidden;';
        term.innerHTML =
            '<div id="termHeader" style="display:flex;align-items:center;justify-content:space-between;' +
            'padding:7px 12px;background:rgba(56,214,196,.08);border-bottom:1px solid rgba(56,214,196,.20);">' +
            '<span style="color:var(--teal);letter-spacing:2px;font-size:10px;">◈ ELWARDANI LIVE TERMINAL</span>' +
            '<div style="display:flex;gap:8px;align-items:center">' +
            '<span id="termCount" style="color:var(--txt-lo);font-size:9px;letter-spacing:1px;">0 EVENTS</span>' +
            '<button id="termClear" style="background:none;border:1px solid rgba(56,214,196,.25);' +
            'color:var(--txt-lo);font-family:inherit;font-size:9px;padding:2px 7px;border-radius:2px;' +
            'cursor:pointer;letter-spacing:1px;">CLR</button>' +
            '<button id="termClose" style="background:none;border:none;color:var(--txt-lo);' +
            'font-size:14px;cursor:pointer;line-height:1;padding:0 2px;">×</button>' +
            '</div></div>' +
            '<div id="termBody" style="flex:1;overflow-y:auto;padding:10px 14px;' +
            'line-height:1.7;max-height:290px;">' +
            '<span style="color:rgba(56,214,196,.4);font-size:10px;">// Awaiting threat events …</span>' +
            '</div>';
        document.body.appendChild(term);

        document.getElementById('termClose').onclick = function() {
            term.style.display = 'none'; _open = false;
        };
        document.getElementById('termClear').onclick = function() {
            _lines = [];
            document.getElementById('termBody').innerHTML =
                '<span style="color:rgba(56,214,196,.4);font-size:10px;">// Cleared</span>';
            document.getElementById('termCount').textContent = '0 EVENTS';
        };

        var toggle = document.createElement('button');
        toggle.id = 'termToggle';
        toggle.style.cssText =
            'position:fixed;bottom:60px;left:100px;z-index:9997;' +
            'background:rgba(5,7,13,.85);border:1px solid rgba(56,214,196,.3);' +
            'color:var(--teal);font-family:\'IBM Plex Mono\',monospace;' +
            'font-size:9px;letter-spacing:2px;padding:5px 12px;border-radius:2px;cursor:pointer;' +
            'transition:all .22s ease;';
        toggle.textContent = '◈ TERMINAL';
        toggle.addEventListener('click', function() {
            _open = !_open;
            term.style.display = _open ? 'flex' : 'none';
        });
        document.body.appendChild(toggle);
    }

    function _push(line, color) {
        color = color || 'rgba(56,214,196,.85)';
        var body = document.getElementById('termBody');
        if (!body) return;
        var ts   = new Date().toLocaleTimeString('en-US', { hour12: false });
        var safe = window.DOMPurify
            ? DOMPurify.sanitize(line, { ALLOWED_TAGS: [], ALLOWED_ATTR: [] })
            : String(line).replace(/</g, '&lt;').replace(/>/g, '&gt;').slice(0, 200);
        var div  = document.createElement('div');
        div.innerHTML =
            '<span style="color:rgba(56,214,196,.35)">' + ts + '</span> ' +
            '<span style="color:' + color + '">' + safe + '</span>';
        body.appendChild(div);
        _lines.push(div);
        if (_lines.length > MAX) _lines.shift().remove();
        body.scrollTop = body.scrollHeight;
        var cnt = document.getElementById('termCount');
        if (cnt) cnt.textContent = _lines.length + ' EVENTS';
    }

    window.termPush = _push;

    function patchUpdateUI() {
        var orig = window.updateUI;
        if (typeof orig !== 'function' || window._termPatched) return;
        window._termPatched = true;
        window.updateUI = function(result) {
            orig.call(this, result);
            if (result && result.prediction_code === 1) {
                var col = (result.confidence || 0) > 0.85 ? 'var(--red)' : 'var(--amber)';
                var msg =
                    '[' + (result.attack_type || 'ANOMALY') + '] ' +
                    (result.method || 'GET') + ' ' +
                    String(result.url || '').slice(0, 80) +
                    ' conf=' + (((result.confidence || 0) * 100).toFixed(0)) + '%';
                _push(msg, col);
                // Also show WAF + IF info if available
                if (result.waf_blocked) _push('  ↳ WAF blocked: ' + (result.waf_rule || ''), 'rgba(255,190,85,.8)');
                if (result.if_anomaly)  _push('  ↳ IF zero-day score: ' + (result.if_score || 0), 'rgba(109,141,255,.8)');
            }
        };
    }

    document.addEventListener('DOMContentLoaded', function() { create(); patchUpdateUI(); });
    setTimeout(patchUpdateUI, 2000);
})();


/* ── 4. BEHAVIORAL BIOMETRICS ────────────────────────────────
   Tracks mouse velocity & scroll speed. Sends aggregated data
   to /api/v1/biometrics every 30 s.                          */
(function initBiometrics() {
    var _s = { mv: [], ss: [], clicks: 0, keys: 0, start: Date.now() };
    var _lx = 0, _ly = 0, _lt = 0, _lscroll = 0, _lst = 0;

    document.addEventListener('mousemove', function(e) {
        var now = Date.now();
        if (_lt > 0) {
            var dt = now - _lt;
            if (dt > 0 && dt < 200) {
                var dx = e.clientX - _lx, dy = e.clientY - _ly;
                var vel = Math.sqrt(dx*dx + dy*dy) / dt * 1000;
                _s.mv.push(Math.round(vel));
                if (_s.mv.length > 200) _s.mv.shift();
            }
        }
        _lx = e.clientX; _ly = e.clientY; _lt = now;
    }, { passive: true });

    document.addEventListener('scroll', function() {
        var now = Date.now(), pos = window.scrollY;
        if (_lst > 0) {
            var dt2 = now - _lst;
            if (dt2 > 0) {
                var spd = Math.abs(pos - _lscroll) / dt2 * 1000;
                _s.ss.push(Math.round(spd));
                if (_s.ss.length > 100) _s.ss.shift();
            }
        }
        _lscroll = pos; _lst = now;
    }, { passive: true });

    document.addEventListener('click',   function() { _s.clicks++; }, { passive: true });
    document.addEventListener('keydown', function() { _s.keys++;   }, { passive: true });

    function _avg(arr) {
        return arr.length ? Math.round(arr.reduce(function(a,b){return a+b;},0)/arr.length) : 0;
    }

    function _send() {
        var payload = {
            avg_mouse_velocity_px_s: _avg(_s.mv),
            avg_scroll_speed_px_s:   _avg(_s.ss),
            click_count:             _s.clicks,
            key_count:               _s.keys,
            session_duration_s:      Math.round((Date.now() - _s.start) / 1000),
            session_id:              (typeof STATE !== 'undefined' && STATE.sessionId) || 'unknown'
        };
        fetch((typeof API_BASE !== 'undefined' ? API_BASE : '') + '/api/v1/biometrics', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
            body: JSON.stringify(payload)
        }).catch(function() {});
        _s.clicks = 0; _s.keys = 0;
    }

    setInterval(_send, 30000);
})();


/* ── 5. BOT-SIGNATURE SELF-CHECK ─────────────────────────────
   Warns if the current browser UA matches a known scanner.    */
(function checkSelfUA() {
    var ua       = navigator.userAgent.toLowerCase();
    var scanners = ['sqlmap','nikto','nmap','acunetix','burp','nuclei','wfuzz'];
    for (var i = 0; i < scanners.length; i++) {
        if (ua.indexOf(scanners[i]) !== -1) {
            setTimeout(function(s) {
                if (typeof showToast === 'function')
                    showToast('⚠ Scanner UA detected: "' + s + '" — session is being logged',
                              'danger', 8000);
            }.bind(null, scanners[i]), 3000);
            break;
        }
    }
})();


/* ── 6. VOTING ENSEMBLE DISPLAY ──────────────────────────────
   Shows RF + SVM individual votes under the scan verdict.     */
(function initEnsembleDisplay() {
    function inject() {
        var scanResult = document.getElementById('scanResult');
        if (!scanResult || document.getElementById('ensembleRow')) return;
        var row = document.createElement('div');
        row.id = 'ensembleRow';
        row.style.cssText =
            'display:none;flex-wrap:wrap;gap:12px;padding:10px 24px;' +
            'border-top:1px solid var(--bdr);background:rgba(5,7,13,.25);' +
            'font-family:var(--ff-mono);font-size:10px;';
        row.innerHTML =
            '<span style="color:var(--txt-lo);letter-spacing:1.5px;text-transform:uppercase;align-self:center;">' +
            'MODEL VOTES</span>' +
            '<div style="display:flex;align-items:center;gap:6px;">' +
            '<span style="color:var(--txt-lo)">RF</span>' +
            '<span id="ensRFV" style="font-weight:700"></span>' +
            '<span id="ensRFC" style="color:var(--txt-lo)"></span></div>' +
            '<div style="display:flex;align-items:center;gap:6px;">' +
            '<span style="color:var(--txt-lo)">SVM</span>' +
            '<span id="ensSVMV" style="font-weight:700"></span>' +
            '<span id="ensSVMC" style="color:var(--txt-lo)"></span></div>' +
            '<div style="display:flex;align-items:center;gap:6px;">' +
            '<span style="color:var(--txt-lo)">IF ZERO-DAY</span>' +
            '<span id="ensIFV" style="font-weight:700"></span></div>' +
            '<div style="display:flex;align-items:center;gap:6px;">' +
            '<span id="ensAgree" style="font-size:9px;padding:2px 7px;border-radius:2px;' +
            'border:1px solid;letter-spacing:1px;"></span></div>';

        var verdict = document.getElementById('scanVerdict');
        if (verdict && verdict.nextSibling) {
            verdict.parentNode.insertBefore(row, verdict.nextSibling);
        } else if (scanResult) {
            scanResult.appendChild(row);
        }
    }

    function patch() {
        var orig = window.showScanResult;
        if (typeof orig !== 'function' || window._ensPatched) return;
        window._ensPatched = true;
        window.showScanResult = function(result, url, method) {
            orig.call(this, result, url, method);
            inject();
            var row = document.getElementById('ensembleRow');
            if (!row) return;
            row.style.display = 'flex';

            function _v(pred, conf, vidId, cidId) {
                var vEl = document.getElementById(vidId);
                var cEl = document.getElementById(cidId);
                if (!vEl) return;
                if (pred === 1) { vEl.textContent = 'ATTACK'; vEl.style.color = 'var(--red)'; }
                else            { vEl.textContent = 'CLEAN';  vEl.style.color = 'var(--teal)'; }
                if (cEl && conf != null) cEl.textContent = '(' + Number(conf).toFixed(1) + '%)';
            }

            _v(result.rf_prediction,  result.rf_confidence,  'ensRFV',  'ensRFC');
            _v(result.svm_prediction, result.svm_confidence, 'ensSVMV', 'ensSVMC');

            var ifEl = document.getElementById('ensIFV');
            if (ifEl) {
                if (result.if_anomaly) { ifEl.textContent = 'ANOMALY'; ifEl.style.color = 'var(--amber)'; }
                else                   { ifEl.textContent = 'CLEAN';   ifEl.style.color = 'var(--teal)';  }
                if (result.if_score != null)
                    ifEl.textContent += ' (' + (result.if_score * 100).toFixed(0) + '%)';
            }

            var agEl = document.getElementById('ensAgree');
            if (agEl) {
                var agree = result.rf_prediction === result.svm_prediction;
                agEl.textContent    = agree ? 'UNANIMOUS' : 'SPLIT VOTE';
                agEl.style.color    = agree ? 'var(--teal)' : 'var(--amber)';
                agEl.style.borderColor = agree ? 'rgba(56,214,196,.3)' : 'rgba(255,190,85,.3)';
                agEl.style.background  = agree ? 'rgba(56,214,196,.06)' : 'rgba(255,190,85,.06)';
            }
        };
    }

    document.addEventListener('DOMContentLoaded', function() { inject(); patch(); });
    setTimeout(patch, 2000);
})();


/* ── 7. FILE INTEGRITY STATUS BADGE ─────────────────────────
   Polls /api/v1/security/extended every 60 s and shows a
   status badge in the security bar.                          */
(function initSecurityBadge() {
    function check() {
        fetch((typeof API_BASE !== 'undefined' ? API_BASE : '') + '/api/v1/security/extended', {
            headers: { 'X-Requested-With': 'XMLHttpRequest' }
        }).then(function(r) { return r.json(); }).then(function(d) {
            var badge = document.getElementById('extSecBadge');
            if (!badge) {
                badge = document.createElement('div');
                badge.id = 'extSecBadge';
                badge.style.cssText =
                    'font-family:var(--ff-mono);font-size:9px;letter-spacing:1.5px;' +
                    'padding:1px 7px;border-radius:2px;margin-left:auto;white-space:nowrap;';
                var secSess = document.querySelector('.sec-sess');
                if (secSess) secSess.before(badge);
            }
            var waf  = d.waf_rules || 0;
            var bans = d.banned_ips || 0;
            badge.textContent   = 'WAF:' + waf + ' · BANS:' + bans + ' · IF:' + (d.isolation_forest ? 'ON' : 'OFF');
            badge.style.color   = d.isolation_forest ? 'var(--teal)' : 'var(--amber)';
            badge.style.border  = '1px solid ' + (d.isolation_forest ? 'rgba(56,214,196,.25)' : 'rgba(255,190,85,.25)');
            badge.style.background = d.isolation_forest ? 'rgba(56,214,196,.06)' : 'rgba(255,190,85,.06)';
        }).catch(function() {});
    }

})();

/* ════════════════════════════════════════════════════════════════
   ELWARDANI ENHANCEMENT PACK v4.0
   All code ADDITIVE — zero modifications to existing functions
════════════════════════════════════════════════════════════════ */

/* ── 1. OS COLOR SCHEME DETECTION ───────────────────────────── */
(function applyOsTheme() {
    if (localStorage.getItem('theme')) return; // user has a saved preference
    const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
    const theme = prefersDark ? 'dark' : 'light';
    STATE.theme = theme;
    applyTheme(theme);
    localStorage.setItem('theme', theme);
})();

/* ── 2. WEBSOCKET CLIENT (falls back to existing polling) ────── */
(function initWebSocket() {
    if (typeof io === 'undefined') {
        console.info('ELWARDANI: socket.io not loaded — using existing 3s polling');
        return;
    }
    try {
        const socket = io(API_BASE, {
            transports: ['websocket', 'polling'],
            reconnectionAttempts: 5,
            timeout: 5000
        });
        socket.on('connect', () => {
            console.info('ELWARDANI: WebSocket connected — stopping interval polling');
            updateConnectionStatus(true);
            showToast('WebSocket connected — real-time mode', 'success', 2500);
        });
        socket.on('new_detection', (data) => {
            if (data && typeof data === 'object') updateUI(data);
        });
        socket.on('disconnect', () => {
            updateConnectionStatus(false);
            showToast('WebSocket disconnected — falling back to polling', 'warning', 3000);
        });
        socket.on('connect_error', () => {
            console.info('ELWARDANI: WebSocket connection failed — polling remains active');
        });
        // Expose so dev tools can inspect
        window._elwardaniSocket = socket;
    } catch (e) {
        console.warn('ELWARDANI: WebSocket init error:', e);
    }
})();

/* ── 3. RPM GAUGE ────────────────────────────────────────────── */
(function initRpmGauge() {
    const _rpmWindow = [];   // timestamps of requests in last 60s
    const MAX_RPM = 60;      // gauge max
    const ARC_LEN = 220;     // stroke-dasharray of the SVG arc

    // Intercept updateUI to track RPM
    const _origUpdateUI = window.updateUI;
    // Since updateUI is a named function, we patch via the global
    const _RPM_origUpdate = typeof updateUI === 'function' ? updateUI : null;

    function recordRpmTick(isAnomaly) {
        const now = Date.now();
        _rpmWindow.push({ t: now, anomaly: isAnomaly });
    }

    // Patch updateUI via prototype trick — we monkey-patch after DOMContentLoaded
    document.addEventListener('DOMContentLoaded', () => {
        // Observe STATE.totalRequests changes via a polling approach
        let _lastTotal = STATE.totalRequests;
        let _lastAnomaly = STATE.anomalyRequests;

        setInterval(() => {
            const now = Date.now();

            // If new requests came in, record their type
            const newTotal = STATE.totalRequests;
            const newAnomaly = STATE.anomalyRequests;
            const delta = newTotal - _lastTotal;
            const anomalyDelta = newAnomaly - _lastAnomaly;
            for (let i = 0; i < delta; i++) {
                _rpmWindow.push({ t: now, anomaly: i < anomalyDelta });
            }
            _lastTotal = newTotal;
            _lastAnomaly = newAnomaly;

            // Prune to last 60 seconds
            const cutoff = now - 60000;
            while (_rpmWindow.length && _rpmWindow[0].t < cutoff) _rpmWindow.shift();

            const rpm        = _rpmWindow.length;
            const rpmAnomaly = _rpmWindow.filter(r => r.anomaly).length;
            const rpmNormal  = rpm - rpmAnomaly;

            const arc  = document.getElementById('rpmArc');
            const val  = document.getElementById('rpmValue');
            const norm = document.getElementById('rpmNormal');
            const anom = document.getElementById('rpmAnomaly');
            if (!arc) return;

            const ratio  = Math.min(rpm / MAX_RPM, 1);
            const offset = ARC_LEN * (1 - ratio);
            arc.style.strokeDashoffset = offset;
            arc.style.stroke = rpm > MAX_RPM * 0.7
                ? 'var(--red)'
                : rpm > MAX_RPM * 0.4 ? 'var(--amber)' : 'var(--gold)';

            if (val) val.textContent = rpm;
            if (norm) norm.textContent = rpmNormal;
            if (anom) anom.textContent = rpmAnomaly;
        }, 1000);
    }, { once: true });
})();





/* ── 6. TOP-10 TARGETED URLS ─────────────────────────────────── */
(function initTop10() {
    const container = document.getElementById('top10List');
    if (!container) return;

    function renderTop10() {
        const counts = {};
        STATE.logs.forEach(l => {
            if (l.prediction_code !== 1) return;
            const key = (l.url || '—').split('?')[0].slice(0, 60);
            counts[key] = (counts[key] || 0) + 1;
        });
        const sorted = Object.entries(counts).sort((a,b) => b[1]-a[1]).slice(0, 10);
        if (!sorted.length) {
            container.innerHTML = '<div style="color:var(--txt-lo);font-family:var(--ff-mono);font-size:11px;text-align:center;padding:20px;">No attack data yet...</div>';
            return;
        }
        const max = sorted[0][1];
        container.innerHTML = sorted.map(([url, count], i) => `
            <div class="top10-row">
                <span class="top10-rank">#${i+1}</span>
                <span class="top10-url" title="${sanitize(url)}">${sanitize(url)}</span>
                <div class="top10-bar-wrap">
                    <div class="top10-bar" style="width:${(count/max*100).toFixed(0)}%"></div>
                </div>
                <span class="top10-count">${count}</span>
            </div>
        `).join('');
    }

    setInterval(renderTop10, 4000);
    setTimeout(renderTop10, 2500);
})();

/* ── 7. DETAIL DRAWER (click row → inspect all fields) ──────── */
(function initDetailDrawer() {
    const drawer   = document.getElementById('detailDrawer');
    const closeBtn = document.getElementById('detailClose');
    const backdrop = document.getElementById('detailBackdrop');
    const grid     = document.getElementById('detailGrid');
    const verdict  = document.getElementById('detailVerdict');
    const fpBtn    = document.getElementById('detailFpBtn');
    if (!drawer) return;

    let _currentEntry = null;

    function openDrawer(entry) {
        _currentEntry = entry;
        const isAnomaly = entry.prediction_code === 1;

        // Verdict
        verdict.className = 'detail-verdict ' + (isAnomaly ? 'anomaly' : 'clean');
        verdict.innerHTML = isAnomaly
            ? `<svg width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2"><polygon points="10,2 18,18 2,18"/></svg> ANOMALY DETECTED — ${sanitize(entry.attack_type||'Unknown')}`
            : `<svg width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2"><path d="M10 2l6 3v5c0 4-3 7-6 8C7 17 4 14 4 10V5z"/></svg> REQUEST IS CLEAN`;

        // Field grid
        const fields = [
            { lbl:'Method',     val: entry.method || '—' },
            { lbl:'Confidence', val: ((entry.confidence||0)*100).toFixed(1)+'%' },
            { lbl:'Timestamp',  val: entry.timestamp || entry.time || '—', full: true },
            { lbl:'URL',        val: entry.url || '—', full: true },
            { lbl:'Attack Type',val: entry.attack_type || 'None' },
            { lbl:'Model',      val: entry.model_type || '—' },
            { lbl:'RF Score',   val: (entry.rf_confidence  != null ? ((entry.rf_confidence )*100).toFixed(1)+'%' : '—') },
            { lbl:'SVM Score',  val: (entry.svm_confidence != null ? ((entry.svm_confidence)*100).toFixed(1)+'%' : '—') },
            { lbl:'IF Score',   val: (entry.if_score != null ? entry.if_score.toFixed(4) : '—') },
            { lbl:'WAF Rule',   val: entry.waf_rule  || 'None' },
            { lbl:'Bot',        val: entry.bot_detected ? ('Yes — '+sanitize(entry.bot_matched||'')) : 'No' },
            { lbl:'Tarpit',     val: entry.tarpit ? 'Applied' : 'No' },
        ];

        grid.innerHTML = fields.map(f => `
            <div class="detail-field${f.full?' full':''}">
                <div class="detail-field-lbl">${sanitize(f.lbl)}</div>
                <div class="detail-field-val">${sanitize(String(f.val))}</div>
            </div>
        `).join('');

        drawer.classList.add('open');
        drawer.setAttribute('aria-hidden', 'false');
        logAudit('detail_view', { url: (entry.url||'').slice(0,80) });
    }

    function closeDrawer() {
        drawer.classList.remove('open');
        drawer.setAttribute('aria-hidden', 'true');
        _currentEntry = null;
    }

    closeBtn?.addEventListener('click', closeDrawer);
    backdrop?.addEventListener('click', closeDrawer);
    document.addEventListener('keydown', e => { if (e.key === 'Escape') closeDrawer(); });

    // Delegate row clicks in logTable
    document.getElementById('logTable')?.addEventListener('click', e => {
        const row = e.target.closest('tr');
        if (!row) return;
        if (e.target.closest('.fp-btn')) return; // handled by fp-btn
        const idx = parseInt(row.dataset.logIdx, 10);
        if (!isNaN(idx) && STATE.logs[idx]) openDrawer(STATE.logs[idx]);
    });

    // Expose for app.js renderLogs override
    window._openDetailDrawer = openDrawer;

    // False positive from drawer
    fpBtn?.addEventListener('click', async () => {
        if (!_currentEntry) return;
        await reportFalsePositive(_currentEntry);
        closeDrawer();
    });

    // Patch renderLogs to add data-log-idx and fp-btn to each row
    const _origRenderLogs = typeof renderLogs === 'function' ? renderLogs : null;
    if (_origRenderLogs) {
        // We re-patch the table after each render via MutationObserver
        const observer = new MutationObserver(() => {
            document.querySelectorAll('#logTable tr').forEach((row, idx) => {
                if (row.dataset.logIdx !== undefined) return;
                row.dataset.logIdx = idx;
                row.style.cursor = 'pointer';
                // Add FP button in last cell if it's an anomaly
                const entry = STATE.logs[idx];
                if (entry && entry.prediction_code === 1) {
                    const lastCell = row.querySelector('td:last-child');
                    if (lastCell && !lastCell.querySelector('.fp-btn')) {
                        const btn = document.createElement('button');
                        btn.className = 'fp-btn';
                        btn.textContent = '✓ Safe';
                        btn.title = 'Report as false positive';
                        btn.addEventListener('click', async e => {
                            e.stopPropagation();
                            await reportFalsePositive(entry);
                            row.style.opacity = '0';
                            row.style.transition = 'opacity .4s ease';
                            setTimeout(() => row.remove(), 400);
                        });
                        lastCell.appendChild(document.createTextNode(' '));
                        lastCell.appendChild(btn);
                    }
                }
            });
        });
        observer.observe(document.getElementById('logTable') || document.body, { childList: true, subtree: true });
    }
})();

/* ── 8. FALSE POSITIVE REPORTER ─────────────────────────────── */
async function reportFalsePositive(entry) {
    try {
        const res = await fetch(`${API_BASE}/api/v1/false-positive`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token':     STATE.csrfToken,
                'X-Requested-With': 'XMLHttpRequest'
            },
            body: JSON.stringify({
                url:        entry.url || '',
                method:     entry.method || 'GET',
                attack_type: entry.attack_type || ''
            })
        });
        if (res.ok) {
            showToast('Marked as false positive — thank you!', 'success', 3000);
            logAudit('false_positive_reported', { url: (entry.url||'').slice(0,80) });
            // Remove from STATE.logs
            const idx = STATE.logs.indexOf(entry);
            if (idx !== -1) STATE.logs.splice(idx, 1);
        } else {
            showToast('Could not report false positive — try again', 'warning');
        }
    } catch {
        showToast('Backend unreachable', 'danger');
    }
}

/* ── 9. ALERT THRESHOLD MONITORING ──────────────────────────── */
(function initAlertThreshold() {
    const slider  = document.getElementById('alertThreshold');
    const display = document.getElementById('alertThresholdVal');
    if (slider) {
        slider.addEventListener('input', () => {
            display.textContent = slider.value + '%';
        });
    }

    let _lastAlertTime = 0;

    setInterval(() => {
        if (!slider) return;
        const threshold  = parseInt(slider.value, 10);
        const total      = STATE.totalRequests;
        if (total < 5) return;
        const rate = (STATE.anomalyRequests / total) * 100;
        const now  = Date.now();
        if (rate >= threshold && now - _lastAlertTime > 60000) {
            _lastAlertTime = now;
            showToast(
                `⚠ ALERT: anomaly rate ${rate.toFixed(1)}% exceeds threshold ${threshold}%`,
                'danger', 7000
            );
            playAlert();
            logAudit('threshold_alert', { rate: rate.toFixed(1), threshold });
        }
    }, 5000);
})();

/* ── 10. MOBILE NAV TOGGLE ──────────────────────────────────── */
(function initMobileNav() {
    const toggle  = document.getElementById('navToggle');
    const mobileNav = document.getElementById('mobileNav');
    if (!toggle || !mobileNav) return;

    function toggleNav() {
        const isOpen = mobileNav.classList.toggle('open');
        toggle.classList.toggle('open', isOpen);
        mobileNav.setAttribute('aria-hidden', String(!isOpen));
    }

    toggle.addEventListener('click', toggleNav);

    // Mirror desktop buttons to mobile nav
    const mirrors = {
        pauseBtnM:    'pauseBtn',
        recordBtnM:   'recordBtn',
        exportBtnM:   'exportBtn',
        settingsBtnM: 'settingsBtn',
        auditBtnM:    'auditBtn',
        logoutBtnM:   'logoutBtn'
    };
    Object.entries(mirrors).forEach(([mobileId, desktopId]) => {
        const mobileBtn  = document.getElementById(mobileId);
        const desktopBtn = document.getElementById(desktopId);
        if (mobileBtn && desktopBtn) {
            mobileBtn.addEventListener('click', () => {
                desktopBtn.click();
                toggleNav();
            });
        }
    });

    // Close on outside click
    document.addEventListener('click', e => {
        if (!toggle.contains(e.target) && !mobileNav.contains(e.target)) {
            mobileNav.classList.remove('open');
            toggle.classList.remove('open');
            mobileNav.setAttribute('aria-hidden', 'true');
        }
    });
})();

/* ════════════════════════════════════════════════════════════════
   PERFORMANCE PACK v4.1 — Speed & Flexibility Optimisations
════════════════════════════════════════════════════════════════ */

/* ── 1. TAB VISIBILITY: pause polls when tab is hidden ───────
   Saves CPU, battery, and network when the user switches tabs. */
(function initVisibilityPause() {
    Object.defineProperty(STATE, 'tabVisible', {
        get: () => !document.hidden,
        enumerable: true,
        configurable: true
    });

    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) {
            // Tab became visible — immediately sync data
            if (typeof fetchStats   === 'function') fetchStats().catch(() => {});
            if (typeof fetchHistory === 'function') fetchHistory().catch(() => {});
            console.debug('ELWARDANI: tab focused — synced data');
        } else {
            console.debug('ELWARDANI: tab hidden — polls paused next cycle');
        }
    });
})();

/* ── 2. DEBOUNCE SEARCH INPUT ────────────────────────────────
   Filters on every keystroke without this = 1 DOM reflow/key.  */
(function optimiseSearch() {
    function debounce(fn, delay) {
        let t;
        return function(...args) { clearTimeout(t); t = setTimeout(() => fn.apply(this, args), delay); };
    }
    window._debounce = debounce;

    const inp = document.getElementById('searchInput');
    if (!inp) return;

    // Replace direct oninput with debounced version
    const _orig = inp.oninput;
    if (_orig) {
        inp.oninput = null;
        inp.addEventListener('input', debounce(function(e) { _orig.call(inp, e); }, 150), { passive: true });
    }
})();

/* ── 3. REQUESTANIMATIONFRAME RENDER QUEUE ──────────────────
   Batches non-critical DOM writes into one frame per tick.    */
(function initRafQueue() {
    const _q = new Set();
    let _raf = false;

    function flush() {
        _raf = false;
        const tasks = Array.from(_q);
        _q.clear();
        for (const fn of tasks) { try { fn(); } catch(e) { console.warn('RAF:', e); } }
    }

    window.scheduleRender = function(fn) {
        _q.add(fn);
        if (!_raf) { _raf = true; requestAnimationFrame(flush); }
    };
})();

/* ── 4. DOM ELEMENT CACHE ─────────────────────────────────────
   Pre-cache frequent getElementById calls at startup.         */
(function initDomCache() {
    const IDS = [
        'alertCount','totalCount','anomalyRate','avgConfidence',
        'statusDot','statusText','rpmValue','rpmArc','rpmNormal','rpmAnomaly',
        'mapDots','mapStats','top10List','logTable',
        'searchInput','alertThreshold','alertThresholdVal',
    ];
    window.$DOM = {};
    IDS.forEach(id => { const el = document.getElementById(id); if (el) window.$DOM[id] = el; });
    window.refreshDomCache = () => IDS.forEach(id => { const el = document.getElementById(id); if (el) window.$DOM[id] = el; });
})();

/* ── 5. INTERSECTION OBSERVER: lazy-init off-screen panels ───*/
(function initLazyPanels() {
    if (!('IntersectionObserver' in window)) return;
    const obs = new IntersectionObserver(entries => {
        entries.forEach(e => {
            if (!e.isIntersecting) return;
            const id = e.target.id;
            if (id === 'top10List'   && typeof renderTop10   === 'function') scheduleRender(renderTop10);
            obs.unobserve(e.target);
        });
    }, { rootMargin: '200px', threshold: 0.05 });

    ['top10List','rpmGaugeSvg'].forEach(id => {
        const el = document.getElementById(id);
        if (el) obs.observe(el);
    });
})();

/* ── 6. PASSIVE SCROLL/TOUCH LISTENERS ───────────────────────
   Lets the browser scroll immediately before running JS.      */
(function addPassiveListeners() {
    const opts = { passive: true };
    [document, document.querySelector('.main'), document.getElementById('logTable')]
        .filter(Boolean)
        .forEach(t => {
            t.addEventListener('touchstart', () => {}, opts);
            t.addEventListener('touchmove',  () => {}, opts);
            t.addEventListener('wheel',      () => {}, opts);
        });
})();

/* ════════════════════════════════════════════════════════════════
   FEATURE PACK v5.0 — 100 Improvements JS Implementation
════════════════════════════════════════════════════════════════ */

/* ── 1. COMMAND PALETTE (Cmd+K / Ctrl+K) ────────────────────*/
(function initCommandPalette() {
    const overlay = document.getElementById('cmdOverlay');
    const input   = document.getElementById('cmdInput');
    const list    = document.getElementById('cmdList');
    if (!overlay || !input || !list) return;

    const COMMANDS = [
        { icon:'🔍', label:'Search logs',         shortcut:'Ctrl+F',  action:()=>{ document.getElementById('searchInput')?.focus(); } },
        { icon:'📤', label:'Export CSV',           shortcut:'Ctrl+E',  action:()=> exportLogs('csv') },
        { icon:'📦', label:'Export JSON',          shortcut:'',        action:()=> exportLogs('json') },
        { icon:'⚙️', label:'Open Settings',        shortcut:'Ctrl+S',  action:()=> document.getElementById('settingsBtn')?.click() },
        { icon:'🌙', label:'Toggle Dark/Light',    shortcut:'Ctrl+D',  action:()=> document.getElementById('themeBtn')?.click() },
        { icon:'⌨️', label:'Keyboard Shortcuts',   shortcut:'?',       action:()=> showShortcutsModal() },
        { icon:'📋', label:'Column Visibility',    shortcut:'',        action:()=> toggleColVisPanel() },
        { icon:'🔄', label:'Refresh Data',         shortcut:'',        action:()=>{ if(typeof fetchStats==='function') fetchStats(); } },
        { icon:'💾', label:'Download Backup',      shortcut:'Ctrl+B',  action:()=> downloadBackup() },
        { icon:'📊', label:'View API Docs',        shortcut:'',        action:()=> window.open('/api/docs','_blank') },
        { icon:'🩺', label:'Health Check',         shortcut:'',        action:()=> window.open('/health','_blank') },
        { icon:'📈', label:'Prometheus Metrics',   shortcut:'',        action:()=> window.open('/metrics','_blank') },
        { icon:'📵', label:'Clear Selection',      shortcut:'',        action:()=> clearBulkSelection() },
        { icon:'📱', label:'Install App (PWA)',    shortcut:'',        action:()=> triggerPwaInstall() },
        { icon:'🔎', label:'Toggle Regex Filter',  shortcut:'Ctrl+/',  action:()=> toggleRegexMode() },
        { icon:'⛶',  label:'Fullscreen Chart',     shortcut:'',        action:()=> toggleFullscreen(document.querySelector('.panel')) },
        { icon:'📅', label:'Login Audit Log',      shortcut:'',        action:()=> window.open('/api/v1/login-audit','_blank') },
        { icon:'✉️', label:'Test Webhook',         shortcut:'',        action:()=> openWebhookTest() },
    ];

    let active = 0;

    function open() { overlay.hidden = false; input.value=''; render(''); input.focus(); }
    function close() { overlay.hidden = true; }

    function render(q) {
        const lower = q.toLowerCase();
        const matches = COMMANDS.filter(c =>
            !q || c.label.toLowerCase().includes(lower) || c.shortcut.toLowerCase().includes(lower)
        );
        list.innerHTML = matches.map((c,i) => `
            <li class="cmd-item${i===active?' cmd-active':''}" data-idx="${i}" role="option">
                <span class="cmd-item-icon">${c.icon}</span>
                <span class="cmd-item-label">${c.label}</span>
                ${c.shortcut ? `<span class="cmd-item-shortcut">${c.shortcut}</span>` : ''}
            </li>`).join('');
        list.querySelectorAll('.cmd-item').forEach((el,i) => {
            el.addEventListener('click', () => { matches[i].action(); close(); });
        });
        // store for keyboard nav
        overlay._matches = matches;
        active = 0;
        highlightActive();
    }

    function highlightActive() {
        list.querySelectorAll('.cmd-item').forEach((el,i) => el.classList.toggle('cmd-active', i===active));
        const el = list.querySelector('.cmd-active');
        if (el) el.scrollIntoView({ block:'nearest' });
    }

    input.addEventListener('input', () => { active=0; render(input.value); });

    input.addEventListener('keydown', e => {
        const items = overlay._matches || [];
        if (e.key === 'ArrowDown')  { e.preventDefault(); active = (active+1)%Math.max(1,items.length); highlightActive(); }
        if (e.key === 'ArrowUp')    { e.preventDefault(); active = (active-1+items.length)%Math.max(1,items.length); highlightActive(); }
        if (e.key === 'Enter')      { if(items[active]) { items[active].action(); close(); } }
        if (e.key === 'Escape')     { close(); }
    });

    overlay.addEventListener('click', e => { if (e.target === overlay) close(); });

    document.addEventListener('keydown', e => {
        if ((e.ctrlKey||e.metaKey) && e.key==='k') { e.preventDefault(); overlay.hidden ? open() : close(); }
        if (e.key==='?' && !e.ctrlKey && document.activeElement.tagName!=='INPUT' && document.activeElement.tagName!=='TEXTAREA') {
            e.preventDefault(); showShortcutsModal();
        }
    });
    window.openCommandPalette = open;
})();

/* ── 2. EXPORT CSV / JSON ────────────────────────────────────*/
function exportLogs(fmt = 'csv') {
    const token = sessionStorage.getItem('el_token') || '';
    const url   = `/api/v1/export?format=${fmt}&limit=5000`;
    const a     = document.createElement('a');
    // Use fetch to attach auth header if needed
    fetch(url, { headers: token ? { 'Authorization': `Bearer ${token}` } : {} })
        .then(r => r.blob())
        .then(blob => {
            a.href = URL.createObjectURL(blob);
            a.download = `elwardani_export.${fmt}`;
            a.click();
            URL.revokeObjectURL(a.href);
        })
        .catch(() => { window.location.href = url; });
}
window.exportLogs = exportLogs;

/* ── 3. DOWNLOAD BACKUP ──────────────────────────────────────*/
function downloadBackup() {
    const token = sessionStorage.getItem('el_token') || '';
    fetch('/api/v1/backup', { headers: { 'Authorization': `Bearer ${token}` } })
        .then(r => r.blob())
        .then(blob => {
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = `elwardani_backup_${Date.now()}.zip`;
            a.click();
        })
        .catch(err => console.warn('Backup error:', err));
}
window.downloadBackup = downloadBackup;

/* ── 4. KEYBOARD SHORTCUTS MODAL ─────────────────────────────*/
function showShortcutsModal() {
    const overlay = document.getElementById('shortcutsOverlay');
    if (overlay) overlay.hidden = false;
}
document.getElementById('shortcutsClose')?.addEventListener('click', () => {
    document.getElementById('shortcutsOverlay').hidden = true;
});
window.showShortcutsModal = showShortcutsModal;

/* ── 5. SESSION COUNTDOWN TIMER ──────────────────────────────*/
(function initSessionCountdown() {
    // Inject countdown display into topbar
    const nav = document.querySelector('.topbar-actions') || document.querySelector('nav .right');
    if (!nav) return;
    const el = document.createElement('span');
    el.className = 'session-countdown';
    el.id = 'sessionCountdown';
    nav.prepend(el);

    function update() {
        const exp = parseInt(sessionStorage.getItem('el_token_exp') || '0');
        if (!exp) { el.textContent = ''; return; }
        const rem = Math.max(0, exp - Math.floor(Date.now()/1000));
        const h   = Math.floor(rem/3600);
        const m   = Math.floor((rem%3600)/60);
        const s   = rem%60;
        el.textContent = h>0 ? `${h}h ${m}m` : `${m}:${s.toString().padStart(2,'0')}`;
        el.classList.toggle('warn',   rem < 1800 && rem > 300);
        el.classList.toggle('danger', rem <= 300);
        if (rem === 0) el.textContent = 'Session expired';
    }

    // Store exp time on login
    const _origLogin = window._handleLogin;
    update();
    setInterval(update, 10000);
})();

/* ── 6. REGEX FILTER MODE ────────────────────────────────────*/
let _regexMode = false;

function toggleRegexMode() {
    _regexMode = !_regexMode;
    const btn = document.getElementById('regexToggleBtn');
    if (btn) btn.classList.toggle('active', _regexMode);
    // Re-run current filter
    const inp = document.getElementById('searchInput');
    if (inp) inp.dispatchEvent(new Event('input'));
}
window.toggleRegexMode = toggleRegexMode;

// Inject regex toggle button next to search
(function injectRegexBtn() {
    const inp = document.getElementById('searchInput');
    if (!inp || !inp.parentElement) return;
    const btn = document.createElement('button');
    btn.id        = 'regexToggleBtn';
    btn.className = 'regex-toggle';
    btn.title     = 'Toggle regex search (Ctrl+/)';
    btn.textContent = '.*';
    btn.addEventListener('click', toggleRegexMode);
    inp.parentElement.appendChild(btn);
})();

document.addEventListener('keydown', e => {
    if ((e.ctrlKey||e.metaKey) && e.key === '/') { e.preventDefault(); toggleRegexMode(); }
});

/* ── 7. COLUMN VISIBILITY ────────────────────────────────────*/
const _COL_STORE_KEY = 'el_col_vis';

function toggleColVisPanel() {
    const panel = document.getElementById('colVisPanel');
    if (panel) panel.hidden = !panel.hidden;
}
window.toggleColVisPanel = toggleColVisPanel;

document.getElementById('colVisClose')?.addEventListener('click', () => {
    document.getElementById('colVisPanel').hidden = true;
});

(function initColVis() {
    const panel = document.getElementById('colVisPanel');
    if (!panel) return;

    // Load saved state
    try {
        const saved = JSON.parse(localStorage.getItem(_COL_STORE_KEY) || '{}');
        panel.querySelectorAll('input[data-col]').forEach(cb => {
            const col = cb.dataset.col;
            if (col in saved) cb.checked = saved[col];
        });
    } catch(e) {}

    function applyColVis() {
        const tbl = document.getElementById('logTable');
        if (!tbl) return;
        panel.querySelectorAll('input[data-col]').forEach(cb => {
            const idx = parseInt(cb.dataset.col);
            tbl.querySelectorAll(`tr > *:nth-child(${idx+1})`).forEach(cell => {
                cell.style.display = cb.checked ? '' : 'none';
            });
        });
        // Save
        const state = {};
        panel.querySelectorAll('input[data-col]').forEach(cb => { state[cb.dataset.col] = cb.checked; });
        localStorage.setItem(_COL_STORE_KEY, JSON.stringify(state));
    }

    panel.addEventListener('change', applyColVis);
    applyColVis(); // apply on load
    window.applyColVis = applyColVis;
})();

/* ── 8. RIGHT-CLICK CONTEXT MENU ─────────────────────────────*/
(function initCtxMenu() {
    const menu = document.getElementById('ctxMenu');
    if (!menu) return;
    let _ctxRow = null;

    function closeMenu() { menu.hidden = true; _ctxRow = null; }

    document.addEventListener('contextmenu', e => {
        const row = e.target.closest('#logTable tr[data-id]');
        if (!row) { closeMenu(); return; }
        e.preventDefault();
        _ctxRow = row;
        menu.style.left = Math.min(e.clientX, window.innerWidth - 220) + 'px';
        menu.style.top  = Math.min(e.clientY, window.innerHeight - 160) + 'px';
        menu.hidden = false;
    });

    document.addEventListener('click', e => { if (!menu.contains(e.target)) closeMenu(); });
    document.addEventListener('keydown', e => { if (e.key==='Escape') closeMenu(); });

    menu.querySelectorAll('.ctx-item').forEach(item => {
        item.addEventListener('click', () => {
            if (!_ctxRow) { closeMenu(); return; }
            const action = item.dataset.action;
            const rid = _ctxRow.dataset.id;
            if (action === 'detail') { _ctxRow.click(); }
            if (action === 'copy')   { copyRowToClipboard(_ctxRow); }
            if (action === 'fp')     { _ctxRow.querySelector('.fp-btn')?.click(); }
            if (action === 'filter-ip')   {
                const ip = _ctxRow.querySelector('td:nth-child(2)')?.textContent?.trim() || '';
                const inp = document.getElementById('searchInput');
                if (inp) { inp.value = ip; inp.dispatchEvent(new Event('input')); }
            }
            if (action === 'filter-type') {
                const type = _ctxRow.querySelector('td:nth-child(6)')?.textContent?.trim() || '';
                const inp = document.getElementById('searchInput');
                if (inp) { inp.value = type; inp.dispatchEvent(new Event('input')); }
            }
            closeMenu();
        });
    });
})();

/* ── 9. COPY ROW TO CLIPBOARD ────────────────────────────────*/
function copyRowToClipboard(row) {
    if (!row) return;
    const cells = Array.from(row.querySelectorAll('td')).map(td => td.innerText.trim()).join('\t');
    navigator.clipboard?.writeText(cells).catch(() => {});
}
window.copyRowToClipboard = copyRowToClipboard;

/* ── 10. MULTI-ROW SELECT + BULK FALSE POSITIVE ──────────────*/
(function initBulkSelect() {
    const bulkBar   = document.getElementById('bulkBar');
    const bulkCount = document.getElementById('bulkCount');
    const tbl       = document.getElementById('logTable');
    if (!tbl || !bulkBar) return;

    let _selected = new Set();

    function updateBar() {
        const n = _selected.size;
        bulkBar.hidden = n === 0;
        if (bulkCount) bulkCount.textContent = `${n} row${n===1?'':'s'} selected`;
    }

    // Add check column to each log row via MutationObserver
    const observer = new MutationObserver(() => {
        tbl.querySelectorAll('tr[data-id]:not([data-checked-init])').forEach(row => {
            row.dataset.checkedInit = '1';
            const td = document.createElement('td');
            td.className = 'log-row-check';
            const cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.addEventListener('change', () => {
                if (cb.checked) { _selected.add(row.dataset.id); row.classList.add('row-selected'); }
                else { _selected.delete(row.dataset.id); row.classList.remove('row-selected'); }
                updateBar();
            });
            td.appendChild(cb);
            row.prepend(td);
        });
    });
    observer.observe(tbl, { childList: true, subtree: true });

    // Bulk false-positive
    document.getElementById('bulkFpBtn')?.addEventListener('click', async () => {
        const ids = Array.from(_selected);
        const token = sessionStorage.getItem('el_token') || '';
        for (const id of ids) {
            const row = tbl.querySelector(`tr[data-id="${id}"]`);
            if (!row) continue;
            const url  = row.querySelector('td:nth-child(4)')?.textContent?.trim() || '';
            await fetch('/api/v1/false-positive', {
                method: 'POST',
                headers: { 'Content-Type':'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify({ id, url })
            }).catch(()=>{});
            row.style.opacity = '0'; row.style.transition = 'opacity .3s';
            setTimeout(() => row.remove(), 350);
        }
        _selected.clear(); updateBar();
    });

    // Bulk copy
    document.getElementById('bulkCopyBtn')?.addEventListener('click', () => {
        const rows = Array.from(_selected).map(id => {
            const row = tbl.querySelector(`tr[data-id="${id}"]`);
            return row ? Array.from(row.querySelectorAll('td')).map(td=>td.innerText.trim()).join('\t') : '';
        }).join('\n');
        navigator.clipboard?.writeText(rows).catch(()=>{});
    });

    // Clear
    document.getElementById('bulkClearBtn')?.addEventListener('click', () => {
        _selected.clear();
        tbl.querySelectorAll('input[type=checkbox]').forEach(cb => cb.checked = false);
        tbl.querySelectorAll('.row-selected').forEach(r => r.classList.remove('row-selected'));
        updateBar();
    });

    window.clearBulkSelection = () => document.getElementById('bulkClearBtn')?.click();
})();

/* ── 11. FULLSCREEN CHART TOGGLE ─────────────────────────────*/
function toggleFullscreen(panel) {
    if (!panel) return;
    if (panel.classList.contains('panel-fullscreen')) {
        panel.classList.remove('panel-fullscreen');
        panel._fsParent?.appendChild(panel) || document.body.appendChild(panel);
    } else {
        panel._fsParent = panel.parentElement;
        document.body.appendChild(panel);
        panel.classList.add('panel-fullscreen');
    }
}
window.toggleFullscreen = toggleFullscreen;

// Add fullscreen buttons to all panels
(function addFullscreenBtns() {
    document.querySelectorAll('.panel').forEach(panel => {
        const hdr = panel.querySelector('.panel-header, .sh');
        if (!hdr) return;
        const btn = document.createElement('button');
        btn.className = 'btn';
        btn.style.cssText = 'padding:2px 6px;font-size:.7rem;margin-left:auto;';
        btn.title = 'Fullscreen';
        btn.innerHTML = '⛶';
        btn.addEventListener('click', () => toggleFullscreen(panel));
        hdr.style.display = 'flex';
        hdr.style.alignItems = 'center';
        hdr.appendChild(btn);
    });
})();

/* ── 12. MODEL STATS CARD ────────────────────────────────────*/
(function fetchModelStats() {
    const token = sessionStorage.getItem('el_token') || '';
    fetch('/api/v1/modelstats', { headers: token ? { 'Authorization': `Bearer ${token}` } : {} })
        .then(r => r.json())
        .then(d => {
            // Update any model accuracy badges that exist
            const rfEl  = document.getElementById('rfAccuracy');
            const svmEl = document.getElementById('svmAccuracy');
            if (rfEl)  rfEl.textContent  = (d.rf_accuracy  * 100).toFixed(1) + '%';
            if (svmEl) svmEl.textContent = (d.svm_accuracy * 100).toFixed(1) + '%';
        })
        .catch(() => {});
})();

/* ── 13. SETTINGS PERSISTENCE — Extended ─────────────────────*/
(function initExtendedSettings() {
    // Font size
    const fontSz = localStorage.getItem('el_font_size') || 'md';
    document.documentElement.dataset.fontSize = fontSz;

    // Timezone
    window._userTZ = localStorage.getItem('el_timezone') || Intl.DateTimeFormat().resolvedOptions().timeZone;

    // Polling interval
    window._pollInterval = parseInt(localStorage.getItem('el_poll_interval') || '3000');

    // Per-attack-type alert toggles
    window._alertToggles = JSON.parse(localStorage.getItem('el_alert_toggles') || '{}');

    // Alert color thresholds
    window._alertThresholdWarn   = parseInt(localStorage.getItem('el_threshold_warn')   || '15');
    window._alertThresholdCrit   = parseInt(localStorage.getItem('el_threshold_crit')   || '30');

    // Webhook URL
    window._webhookUrl = localStorage.getItem('el_webhook_url') || '';

    // Apply font size on load
    document.documentElement.dataset.fontSize = fontSz;
})();

/* ── 14. TIMEZONE-AWARE TIMESTAMP ────────────────────────────*/
window.formatTsWithTZ = function(ts) {
    try {
        return new Date(ts).toLocaleString('en-US', {
            timeZone: window._userTZ || 'UTC',
            year:'numeric', month:'2-digit', day:'2-digit',
            hour:'2-digit', minute:'2-digit', second:'2-digit', hour12: false
        });
    } catch(e) {
        return ts || '';
    }
};

/* ── 15. ALERT DEDUPLICATION PER ATTACK TYPE ─────────────────*/
const _alertCooldowns = {};   // attack_type → last fired timestamp

function shouldFireAlert(attackType) {
    if (!attackType) return true;
    // Check if globally disabled for this type
    if (window._alertToggles && window._alertToggles[attackType] === false) return false;
    const last = _alertCooldowns[attackType] || 0;
    const cooldown = 60000; // 1 minute
    if (Date.now() - last < cooldown) return false;
    _alertCooldowns[attackType] = Date.now();
    return true;
}
window.shouldFireAlert = shouldFireAlert;

/* ── 16. OUTBOUND WEBHOOK SENDER ─────────────────────────────*/
function sendWebhookAlert(msg, attackType, urlPath, confidence) {
    if (!window._webhookUrl) return;
    fetch('/api/v1/notifications/alert', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: msg, attack_type: attackType, url: urlPath, confidence })
    }).catch(() => {});
}
window.sendWebhookAlert = sendWebhookAlert;

/* ── 17. WEBHOOK TEST HELPER ─────────────────────────────────*/
function openWebhookTest() {
    const url = prompt('Enter webhook URL to test (Slack/Discord/Teams/custom):');
    if (!url) return;
    fetch('/api/v1/webhook/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
    })
    .then(r => r.json())
    .then(d => alert(d.status === 'ok' ? `✅ Webhook OK (HTTP ${d.http_status})` : `❌ Error: ${d.message}`))
    .catch(err => alert(`❌ Network error: ${err.message}`));
}
window.openWebhookTest = openWebhookTest;

/* ── 18. GLOBAL KEYBOARD SHORTCUTS ──────────────────────────*/
document.addEventListener('keydown', e => {
    if (document.activeElement.tagName === 'INPUT' || document.activeElement.tagName === 'TEXTAREA') return;
    if ((e.ctrlKey||e.metaKey) && e.key === 'e') { e.preventDefault(); exportLogs('csv'); }
    if ((e.ctrlKey||e.metaKey) && e.key === 'f') { e.preventDefault(); document.getElementById('searchInput')?.focus(); }
    if ((e.ctrlKey||e.metaKey) && e.key === 'd') { e.preventDefault(); document.getElementById('themeBtn')?.click(); }
    if ((e.ctrlKey||e.metaKey) && e.key === 'b') { e.preventDefault(); downloadBackup(); }
    if ((e.ctrlKey||e.metaKey) && e.key === 's') { e.preventDefault(); document.getElementById('settingsBtn')?.click(); }
});

/* ── 19. PWA INSTALL PROMPT ──────────────────────────────────*/
let _pwaPrompt = null;
window.addEventListener('beforeinstallprompt', e => { e.preventDefault(); _pwaPrompt = e; });

function triggerPwaInstall() {
    if (_pwaPrompt) {
        _pwaPrompt.prompt();
        _pwaPrompt.userChoice.then(() => { _pwaPrompt = null; });
    } else {
        alert('App is already installed, or browser does not support installation.');
    }
}
window.triggerPwaInstall = triggerPwaInstall;

/* ── 20. LIVE REQUEST COUNTER FLASH ─────────────────────────*/
(function initLiveCounter() {
    let _lastTotal = 0;
    const badge = document.createElement('span');
    badge.id = 'liveCounterBadge';
    badge.style.cssText = 'display:none;position:fixed;bottom:10px;right:10px;z-index:9999;background:var(--clr-gold,#b8952a);color:#000;border-radius:50%;width:36px;height:36px;display:flex;align-items:center;justify-content:center;font-size:.75rem;font-weight:700;opacity:0;transition:opacity .3s;pointer-events:none;';
    document.body.appendChild(badge);

    function flash(n) {
        badge.textContent = '+' + n;
        badge.style.opacity = '1';
        setTimeout(() => { badge.style.opacity = '0'; }, 1200);
    }

    // Hook into STATE updates
    const _origRender = window.renderLogs;
    if (typeof _origRender === 'function') {
        window.renderLogs = function(logs) {
            _origRender(logs);
            const newTotal = (STATE.stats?.total_requests || 0);
            if (newTotal > _lastTotal && _lastTotal > 0) flash(newTotal - _lastTotal);
            _lastTotal = newTotal;
        };
    }
})();

/* ── 21. HEALTH CHECK PING INDICATOR ─────────────────────────*/
(function initHealthPing() {
    function ping() {
        fetch('/health').then(r => r.json()).then(d => {
            const el = document.getElementById('statusDot') || document.querySelector('.status-dot');
            if (!el) return;
            el.title = `Server OK — uptime ${d.uptime_human} | RF: ${(d.rf_accuracy*100).toFixed(1)}% | SVM: ${(d.svm_accuracy*100).toFixed(1)}%`;
        }).catch(() => {});
    }
    ping();
    setInterval(ping, 30000);
})();

/* ════════════════════════════════════════════════════════════════
   IMPROVEMENT PACK v5.1 — 20 More Enhancements
════════════════════════════════════════════════════════════════ */

/* ── 1. SERVICE WORKER REGISTRATION ─────────────────────────*/
if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js').catch(() => {});
}

/* ── 2. SCROLL-TO-TOP BUTTON ─────────────────────────────────*/
(function initScrollTop() {
    const btn = document.getElementById('scrollToTopBtn');
    if (!btn) return;
    const main = document.querySelector('.main-content, main, .content-area') || document.documentElement;

    function checkScroll() {
        btn.hidden = (main.scrollTop || window.scrollY) < 300;
    }
    (main === document.documentElement ? window : main).addEventListener('scroll', checkScroll, { passive: true });
    window.addEventListener('scroll', checkScroll, { passive: true });
    btn.addEventListener('click', () => {
        (main === document.documentElement ? window : main).scrollTo({ top: 0, behavior: 'smooth' });
    });
})();

/* ── 3. AUTO-REFRESH COUNTDOWN PROGRESS BAR ──────────────────*/
(function initRefreshBar() {
    const bar = document.getElementById('refreshBar');
    if (!bar) return;
    let startTime = Date.now();
    let interval = (window._pollInterval || 3000);

    function animate() {
        const elapsed = Date.now() - startTime;
        const pct = Math.min((elapsed / interval) * 100, 100);
        bar.style.width = pct + '%';
        bar.style.transition = 'none';
        if (elapsed >= interval) {
            startTime = Date.now();
        }
        requestAnimationFrame(animate);
    }
    animate();

    // Reset on each data fetch
    window._resetRefreshBar = () => { startTime = Date.now(); };
})();

/* ── 4. OFFLINE / ONLINE DETECTION ───────────────────────────*/
(function initOfflineDetect() {
    const banner = document.getElementById('offlineBanner');
    if (!banner) return;
    function update() { banner.hidden = navigator.onLine; }
    window.addEventListener('online',  update);
    window.addEventListener('offline', update);
    update();
})();

/* ── 5. ANIMATED STAT COUNTER NUMBERS ────────────────────────*/
function animateNumber(el, from, to, duration = 600) {
    if (from === to || isNaN(to)) { el.textContent = to; return; }
    const start = performance.now();
    const diff  = to - from;
    function frame(ts) {
        const progress = Math.min((ts - start) / duration, 1);
        const eased    = 1 - Math.pow(1 - progress, 3); // ease-out cubic
        el.textContent = Math.round(from + diff * eased).toLocaleString();
        if (progress < 1) requestAnimationFrame(frame);
        else el.textContent = to.toLocaleString();
    }
    requestAnimationFrame(frame);
    // bump animation
    el.classList.add('stat-animate');
    el.classList.add('bump');
    setTimeout(() => el.classList.remove('bump'), 300);
}
window.animateNumber = animateNumber;

// Patch all elements with class 'stat-val' to animate on change
(function patchStatCounters() {
    const observer = new MutationObserver(mutations => {
        mutations.forEach(m => {
            if (m.type === 'characterData') {
                const el = m.target.parentElement;
                if (!el) return;
                const newVal = parseInt(m.target.textContent.replace(/,/g,''));
                const oldVal = parseInt(m.oldValue?.replace(/,/g,'') || '0');
                if (!isNaN(newVal) && !isNaN(oldVal) && newVal !== oldVal) {
                    animateNumber(el, oldVal, newVal);
                }
            }
        });
    });
    document.querySelectorAll('.stat-val, .kpi-val, [data-stat]').forEach(el => {
        observer.observe(el, { characterData: true, subtree: true, characterDataOldValue: true });
        el.classList.add('stat-animate');
    });
})();

/* ── 6. SORTABLE LOG TABLE COLUMNS ───────────────────────────*/
(function initSortableTable() {
    const tbl = document.getElementById('logTable');
    if (!tbl) return;
    const ths = tbl.querySelectorAll('thead th');
    let sortCol = -1, sortDir = 1;
    const SORT_COLS = {
        0: 'timestamp', 1: 'ip', 2: 'method', 3: 'url',
        4: 'status_code', 5: 'attack_type', 6: 'confidence', 7: 'label'
    };

    ths.forEach((th, i) => {
        if (!(i in SORT_COLS)) return;
        th.dataset.sort = SORT_COLS[i];
        th.addEventListener('click', () => {
            if (sortCol === i) sortDir *= -1;
            else { sortCol = i; sortDir = 1; }
            ths.forEach(t => t.classList.remove('sort-asc','sort-desc'));
            th.classList.add(sortDir===1 ? 'sort-asc' : 'sort-desc');
            sortRows(i, sortDir);
        });
    });

    function sortRows(colIdx, dir) {
        const tbody = tbl.querySelector('tbody');
        if (!tbody) return;
        const rows = Array.from(tbody.querySelectorAll('tr[data-id]'));
        rows.sort((a, b) => {
            const aVal = a.querySelectorAll('td')[colIdx]?.textContent.trim() || '';
            const bVal = b.querySelectorAll('td')[colIdx]?.textContent.trim() || '';
            const aNum = parseFloat(aVal.replace('%',''));
            const bNum = parseFloat(bVal.replace('%',''));
            if (!isNaN(aNum) && !isNaN(bNum)) return (aNum - bNum) * dir;
            return aVal.localeCompare(bVal) * dir;
        });
        rows.forEach(r => tbody.appendChild(r));
    }
})();

/* ── 7. CLICK-TO-FILTER TABLE CELLS ──────────────────────────*/
(function initClickToFilter() {
    const tbl = document.getElementById('logTable');
    const inp = document.getElementById('searchInput');
    if (!tbl || !inp) return;

    const FILTER_COLS = [1, 3, 5, 7]; // IP, URL, attack type, label
    const COL_LABELS  = ['','IP','Method','URL','Status','Attack','Confidence','Label'];

    // Tag cells after each render via MutationObserver
    const observer = new MutationObserver(() => {
        tbl.querySelectorAll('tbody tr[data-id]').forEach(row => {
            const cells = row.querySelectorAll('td');
            FILTER_COLS.forEach(ci => {
                const td = cells[ci];
                if (!td || td.dataset.filter) return;
                td.dataset.filter = '1';
                td.title = `Click to filter by ${COL_LABELS[ci]}`;
                td.addEventListener('click', e => {
                    e.stopPropagation();
                    const val = td.innerText.trim();
                    if (!val || val === '-') return;
                    inp.value = val;
                    inp.dispatchEvent(new Event('input'));
                });
            });
        });
    });
    observer.observe(tbl, { childList: true, subtree: true });
})();

/* ── 8. SEARCH HISTORY DROPDOWN ──────────────────────────────*/
(function initSearchHistory() {
    const inp  = document.getElementById('searchInput');
    const list = document.getElementById('searchHistory');
    if (!inp || !list) return;
    const STORE_KEY = 'el_search_history';

    inp.setAttribute('list', 'searchHistory');

    function loadHistory() {
        try { return JSON.parse(localStorage.getItem(STORE_KEY) || '[]'); }
        catch(e) { return []; }
    }

    function saveSearch(q) {
        if (!q || q.length < 2) return;
        let hist = loadHistory().filter(s => s !== q);
        hist.unshift(q);
        hist = hist.slice(0, 10);
        localStorage.setItem(STORE_KEY, JSON.stringify(hist));
        renderHistory(hist);
    }

    function renderHistory(hist) {
        list.innerHTML = hist.map(h => `<option value="${h.replace(/"/g,'"')}">`).join('');
    }

    inp.addEventListener('change', () => saveSearch(inp.value.trim()));
    renderHistory(loadHistory());
})();

/* ── 9. IP CLICK-TO-COPY ─────────────────────────────────────*/
(function initIpCopy() {
    const tbl = document.getElementById('logTable');
    if (!tbl) return;
    const observer = new MutationObserver(() => {
        tbl.querySelectorAll('tbody td:nth-child(2):not([data-ip-init])').forEach(td => {
            td.dataset.ipInit = '1';
            td.title = 'Click to copy IP';
            td.style.cursor = 'copy';
            td.addEventListener('click', e => {
                e.stopPropagation();
                const ip = td.innerText.trim();
                navigator.clipboard?.writeText(ip).then(() => {
                    td.classList.remove('ip-copy-flash');
                    void td.offsetWidth; // reflow for re-trigger
                    td.classList.add('ip-copy-flash');
                }).catch(()=>{});
            });
        });
    });
    observer.observe(tbl, { childList: true, subtree: true });
})();

/* ── 10. CONFIDENCE HEAT COLORING ON ROWS ────────────────────*/
(function initConfidenceHeat() {
    const tbl = document.getElementById('logTable');
    if (!tbl) return;
    const observer = new MutationObserver(() => {
        tbl.querySelectorAll('tbody tr[data-id]:not([data-heat])').forEach(row => {
            row.dataset.heat = '1';
            const confTd = row.querySelectorAll('td')[6]; // confidence column
            if (!confTd) return;
            const val = parseFloat(confTd.textContent.replace('%',''));
            row.classList.remove('conf-critical','conf-high','conf-medium','conf-low');
            if      (val >= 0.90 || (val >= 90 && val <= 100)) row.classList.add('conf-critical');
            else if (val >= 0.70 || (val >= 70 && val < 90))   row.classList.add('conf-high');
            else if (val >= 0.50 || (val >= 50 && val < 70))   row.classList.add('conf-medium');
            else                                                row.classList.add('conf-low');
        });
    });
    observer.observe(tbl, { childList: true, subtree: true });
})();

/* ── 11. DATA-LABEL FOR MOBILE CARD VIEW ─────────────────────*/
(function addMobileLabels() {
    const tbl = document.getElementById('logTable');
    if (!tbl) return;
    const LABELS = ['','Time','IP','Method','URL','Status','Attack','Confidence','Label','Actions'];
    const observer = new MutationObserver(() => {
        tbl.querySelectorAll('tbody tr').forEach(row => {
            row.querySelectorAll('td').forEach((td, i) => {
                if (!td.dataset.label && LABELS[i]) td.dataset.label = LABELS[i];
            });
        });
    });
    observer.observe(tbl, { childList: true, subtree: true });
})();

/* ── 12. SPARKLINE GENERATOR ──────────────────────────────────*/
function renderSparkline(container, values, width = 80, height = 24) {
    if (!container || !values?.length) return;
    const max  = Math.max(...values, 1);
    const min  = Math.min(...values, 0);
    const range = max - min || 1;
    const step  = width / Math.max(values.length - 1, 1);
    const pts   = values.map((v, i) => ({
        x: i * step,
        y: height - ((v - min) / range) * height
    }));

    const svg = document.createElementNS('http://www.w3.org/2000/svg','svg');
    svg.setAttribute('width', width); svg.setAttribute('height', height);
    svg.className = 'sparkline';
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);

    for (let i = 1; i < pts.length; i++) {
        const line = document.createElementNS('http://www.w3.org/2000/svg','line');
        line.setAttribute('x1', pts[i-1].x); line.setAttribute('y1', pts[i-1].y);
        line.setAttribute('x2', pts[i].x);   line.setAttribute('y2', pts[i].y);
        svg.appendChild(line);
    }
    container.innerHTML = '';
    container.appendChild(svg);
}
window.renderSparkline = renderSparkline;

/* ── 13. PRINT BUTTON ─────────────────────────────────────────*/
// Add a print button to command palette by exposing function
window.printDashboard = () => window.print();

/* ── 14. RESPONSE TIME BADGE ──────────────────────────────────*/
(function initResponseTimeBadge() {
    const orig = window.fetch;
    window.fetch = function(...args) {
        const t0 = performance.now();
        return orig.apply(this, args).then(r => {
            const ms = Math.round(performance.now() - t0);
            const badge = document.getElementById('apiTimeBadge');
            if (badge) badge.textContent = `${ms}ms`;
            // Reset refresh bar if this was a stats/history call
            const url = typeof args[0] === 'string' ? args[0] : '';
            if (url.includes('/api/v1/stats') || url.includes('/api/v1/history')) {
                window._resetRefreshBar?.();
            }
            return r;
        });
    };
})();

/* ── 15. TOAST NOTIFICATION SYSTEM ───────────────────────────*/
function showToast(msg, type = 'info', duration = 3500) {
    let container = document.getElementById('toastContainer');
    if (!container) {
        container = document.createElement('div');
        container.id = 'toastContainer';
        container.style.cssText = 'position:fixed;bottom:72px;right:20px;z-index:10000;display:flex;flex-direction:column;gap:8px;';
        document.body.appendChild(container);
    }
    const colors = { info:'#3b82f6', success:'#22c55e', warning:'#f59e0b', error:'#ef4444' };
    const toast  = document.createElement('div');
    toast.style.cssText = `
        background:${colors[type]||colors.info};color:#fff;
        padding:10px 16px;border-radius:8px;font-size:.85rem;font-weight:600;
        max-width:280px;box-shadow:0 4px 16px rgba(0,0,0,.4);
        animation:toastIn .25s ease;`;
    toast.textContent = msg;
    container.appendChild(toast);
    setTimeout(() => {
        toast.style.animation = 'toastOut .25s ease forwards';
        setTimeout(() => toast.remove(), 280);
    }, duration);
}
window.showToast = showToast;

// Add toast keyframes
const _toastStyle = document.createElement('style');
_toastStyle.textContent = `
    @keyframes toastIn  { from{opacity:0;transform:translateX(30px)} to{opacity:1;transform:translateX(0)} }
    @keyframes toastOut { from{opacity:1;transform:translateX(0)} to{opacity:0;transform:translateX(30px)} }
`;
document.head.appendChild(_toastStyle);

/* ── 16. COPY-TO-CLIPBOARD TOAST ─────────────────────────────*/
// Override clipboard API to show toast confirmation
const _origWriteText = navigator.clipboard?.writeText?.bind(navigator.clipboard);
if (_origWriteText) {
    navigator.clipboard.writeText = function(text) {
        return _origWriteText(text).then(() => {
            showToast('Copied to clipboard ✓', 'success', 1800);
        });
    };
}

/* ── 17. TABLE ROW COUNT BADGE ───────────────────────────────*/
(function initRowCountBadge() {
    const tbl = document.getElementById('logTable');
    if (!tbl) return;
    let badge = document.getElementById('logRowCount');
    if (!badge) {
        badge = document.createElement('span');
        badge.id = 'logRowCount';
        badge.style.cssText = 'font-size:.72rem;color:rgba(255,255,255,.4);margin-left:8px;';
        const hdr = document.querySelector('.log-section-title, .panel-title, [data-section="logs"] h3');
        if (hdr) hdr.appendChild(badge);
    }
    const observer = new MutationObserver(() => {
        const n = tbl.querySelectorAll('tbody tr[data-id]').length;
        badge.textContent = n > 0 ? `(${n.toLocaleString()} rows)` : '';
    });
    observer.observe(tbl, { childList: true, subtree: true });
})();

/* ── 18. KEYBOARD ESCAPE CLOSES ALL MODALS ───────────────────*/
document.addEventListener('keydown', e => {
    if (e.key !== 'Escape') return;
    ['cmdOverlay','shortcutsOverlay','colVisPanel','ctxMenu'].forEach(id => {
        const el = document.getElementById(id);
        if (el && !el.hidden) { e.stopImmediatePropagation(); el.hidden = true; }
    });
});

/* ── 19. DOUBLE-CLICK COLUMN HEADER RESETS SORT ─────────────*/
(function initSortReset() {
    const tbl = document.getElementById('logTable');
    if (!tbl) return;
    tbl.querySelectorAll('thead th[data-sort]').forEach(th => {
        th.addEventListener('dblclick', () => {
            tbl.querySelectorAll('thead th').forEach(t => t.classList.remove('sort-asc','sort-desc'));
            // Re-render original order by reloading logs
            const inp = document.getElementById('searchInput');
            if (inp) inp.dispatchEvent(new Event('input'));
        });
    });
})();

/* ── 20. REGISTER REFRESH BAR TO POLL CYCLE ─────────────────*/
// Hook into any existing polling timer to reset bar properly
(function patchPollCycle() {
    const _origSetInterval = window.setInterval;
    // If polling is done with setInterval at 3s, reset bar when it fires
    // This is a best-effort non-invasive approach
    if (window._resetRefreshBar) {
        const origFetch = window.fetch;
        // already patched in module 14 above — refresh bar resets on API calls
    }
})();

/* ════════════════════════════════════════════════════════════════
   THREAT ORIGIN MAP + SCANNER IMPROVEMENTS — JS
════════════════════════════════════════════════════════════════ */



/* ── URL SCANNER: Copy, Clear, Body Textarea, Scan History ──*/
(function initScannerEnhancements() {
    const urlInput  = document.getElementById('scanUrl');
    const copyBtn   = document.getElementById('scanCopyBtn');
    const clearBtn  = document.getElementById('scanClearBtn');
    const methodSel = document.getElementById('scanMethod');
    const bodyWrap  = document.getElementById('scanBodyWrap');
    const histList  = document.getElementById('scanHistoryList');
    const histWrap  = document.getElementById('scanHistoryWrap');
    const smRisk    = document.getElementById('smRisk');
    const HIST_KEY  = 'el_scan_history';

    // Copy URL button
    copyBtn?.addEventListener('click', () => {
        const val = urlInput?.value?.trim();
        if (!val) return;
        navigator.clipboard?.writeText(val).catch(()=>{});
    });

    // Clear button
    clearBtn?.addEventListener('click', () => {
        if (urlInput) urlInput.value = '';
        urlInput?.focus();
    });

    // Enter key triggers scan
    urlInput?.addEventListener('keydown', e => {
        if (e.key === 'Enter') document.getElementById('scanBtn')?.click();
    });

    // Show body textarea for methods that support a body
    methodSel?.addEventListener('change', () => {
        const method = methodSel.value;
        const hasBody = ['POST','PUT','PATCH'].includes(method);
        if (bodyWrap) bodyWrap.style.display = hasBody ? '' : 'none';
    });

    // Body/Headers tab switcher
    document.querySelectorAll('.scanner-body-tab').forEach(tab => {
        tab.addEventListener('click', () => {
            document.querySelectorAll('.scanner-body-tab').forEach(t => t.classList.remove('active'));
            tab.classList.add('active');
            const area = document.getElementById('scanBody');
            if (area) area.placeholder = tab.dataset.tab === 'body'
                ? '{"key": "value"}'
                : 'Authorization: Bearer token\nContent-Type: application/json';
        });
    });

    // Scan History
    function loadHistory() {
        try { return JSON.parse(localStorage.getItem(HIST_KEY) || '[]'); }
        catch(e) { return []; }
    }

    function saveToHistory(entry) {
        let hist = loadHistory().filter(h => h.url !== entry.url || h.method !== entry.method);
        hist.unshift(entry);
        hist = hist.slice(0, 8);
        localStorage.setItem(HIST_KEY, JSON.stringify(hist));
        renderHistory(hist);
    }

    function renderHistory(hist) {
        if (!histList || !histWrap) return;
        if (!hist.length) { histWrap.style.display = 'none'; return; }
        histWrap.style.display = '';
        histList.innerHTML = hist.map((h, i) => `
            <li class="scan-history-item" data-idx="${i}">
                <span class="scan-history-badge ${h.dangerous ? 'danger' : 'safe'}">${h.dangerous ? '⚠ THREAT' : '✓ SAFE'}</span>
                <span class="scan-history-method">${h.method}</span>
                <span class="scan-history-url">${h.url}</span>
            </li>`).join('');
        histList.querySelectorAll('.scan-history-item').forEach((el, i) => {
            el.addEventListener('click', () => {
                const h = hist[i];
                if (urlInput) urlInput.value = h.url;
                if (methodSel) methodSel.value = h.method;
                document.getElementById('scanBtn')?.click();
            });
        });
    }

    renderHistory(loadHistory());

    // Hook into after scan result displayed — add risk level + save history
    const _origScanResult = window._afterScanResult;
    window._afterScanResult = function(result, url, method) {
        if (_origScanResult) _origScanResult(result, url, method);
        const isDangerous = result?.is_anomaly || result?.label === 1 ||
            (typeof result?.confidence === 'number' && result.confidence > 0.5 && result.label !== 0);
        const riskLevel  = result?.confidence >= 0.9 ? '🔴 CRITICAL'
            : result?.confidence >= 0.7 ? '🟡 HIGH'
            : result?.confidence >= 0.5 ? '🔵 MEDIUM' : '🟢 LOW';
        if (smRisk) {
            smRisk.textContent = riskLevel;
            const col = result?.confidence >= 0.9 ? '#ef4444'
                : result?.confidence >= 0.7 ? '#f59e0b'
                : result?.confidence >= 0.5 ? '#3b82f6' : '#22c55e';
            smRisk.style.color = col;
        }
        saveToHistory({ url, method, dangerous: isDangerous, ts: Date.now() });
    };
})();

// Add event listener for false positive reporting
document.getElementById('reportFalseBtn')?.addEventListener('click', async () => {
    // Grab the URL that was just scanned from the result panel
    const scannedUrl = document.getElementById('smUrl').innerText; 
    
    if (!scannedUrl) return;

    // Optional: Visual feedback so you know it's working
    const btn = document.getElementById('reportFalseBtn');
    const originalText = btn.innerText;
    btn.innerText = "RETRAINING AI...";
    btn.style.opacity = "0.7";
    btn.disabled = true;

    try {
        const response = await fetch('/api/v1/false-positive', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
                url: scannedUrl,
                method: document.getElementById('smMethod').innerText || "GET"
            })
        });

        const data = await response.json();

        if (data.status === 'ok') {
            // Wait 3 seconds to give the Python background thread time to finish training
            setTimeout(() => {
                btn.innerText = "✓ AI UPDATED";
                btn.style.color = "var(--teal)";
                btn.style.borderColor = "var(--teal)";
                
                // Automatically rescan the URL to prove the score dropped!
                document.getElementById('scanBtn').click(); 
            }, 3000);
        } else {
            alert("Error: " + data.error);
            btn.innerText = originalText;
            btn.disabled = false;
        }
    } catch (error) {
        console.error("Failed to report false positive:", error);
        btn.innerText = "ERROR";
    }
});