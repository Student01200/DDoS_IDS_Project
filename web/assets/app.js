/* DDoS Sentry - shared front-end client. All data comes from the PHP API (same origin); nothing is hard-coded. */
(function () {
  const API = 'api/';
  let csrf = '';
  const S = window.Sentry = { user: null, settings: null };

  S.esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  S.fmtTime = (epoch) => { const d = new Date(epoch * 1000), p = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`; };
  S.ago = (epoch) => { const s = Math.max(0, Math.floor(Date.now() / 1000 - epoch));
    if (s < 60) return s + ' s ago'; if (s < 3600) return Math.floor(s / 60) + ' min ago';
    if (s < 86400) return Math.floor(s / 3600) + ' h ago'; return Math.floor(s / 86400) + ' d ago'; };
  S.num = (n) => Number(n).toLocaleString('en-US', { maximumFractionDigits: 1 });

  S.api = async (path, opt = {}) => {
    const o = { method: opt.method || 'GET', credentials: 'same-origin', headers: {} };
    if (opt.body !== undefined) { o.body = JSON.stringify(opt.body); o.headers['Content-Type'] = 'application/json'; }
    if (o.method !== 'GET') o.headers['X-CSRF-Token'] = csrf;
    let r;
    try { r = await fetch(API + path, o); } catch (e) { throw Object.assign(new Error('Server unreachable'), { status: 0 }); }
    const ct = r.headers.get('Content-Type') || '';
    const data = ct.includes('json') ? await r.json() : await r.text();
    if (r.status === 401 && !opt.noRedirect) { location.href = 'login.html'; throw Object.assign(new Error('not authenticated'), { status: 401 }); }
    if (!r.ok) throw Object.assign(new Error((data && data.error) || ('HTTP ' + r.status)), { status: r.status });
    return data;
  };

  /* Called by every protected page: loads the session, fills the sidebar, wires logout. */
  S.boot = async (page) => {
    const me = await S.api('me.php');
    S.user = me.user; S.settings = me.settings; csrf = me.csrf;
    const menu = document.querySelector('.sidebar-menu');
    if (menu) {
      const links = { Dashboard: 'dashboard.html', Alerts: 'alerts.html', Reports: 'reports.html', Settings: 'settings.html' };
      menu.querySelectorAll('.sidebar-item').forEach((li) => {
        const a = li.querySelector('a'); const name = a.textContent.trim();
        if (links[name]) a.setAttribute('href', links[name]);
      });
      const out = document.createElement('li'); out.className = 'sidebar-item';
      out.innerHTML = `<a href="#" id="logoutLink"><i class="fa-solid fa-right-from-bracket"></i> Logout (${S.esc(S.user.username)})</a>`;
      menu.appendChild(out);
      out.querySelector('a').addEventListener('click', async (e) => { e.preventDefault();
        try { await S.api('logout.php', { method: 'POST', body: {} }); } catch (_) {}
        location.href = 'login.html'; });
    }
    return me;
  };

  S.toast = (msg, bad) => { let t = document.getElementById('toast');
    if (!t) { t = document.createElement('div'); t.id = 'toast';
      t.style.cssText = 'position:fixed;bottom:22px;right:22px;padding:11px 18px;border-radius:8px;font:600 13px Inter,Cairo,sans-serif;color:#fff;z-index:99;box-shadow:0 8px 24px rgba(0,0,0,.5);transition:opacity .3s';
      document.body.appendChild(t); }
    t.style.background = bad ? '#b91c1c' : '#047857'; t.textContent = msg; t.style.opacity = 1;
    clearTimeout(t._h); t._h = setTimeout(() => (t.style.opacity = 0), 3200); };

  /* polyline path (viewBox 0..w x 0..h) from numeric values */
  S.path = (vals, w, h, max) => { if (!vals.length) return ''; const m = max || Math.max(1, ...vals);
    const step = vals.length > 1 ? w / (vals.length - 1) : w;
    return vals.map((v, i) => `${i ? 'L' : 'M'}${(i * step).toFixed(1)},${(h - (v / m) * (h - 6) - 3).toFixed(1)}`).join(' '); };
  S.niceMax = (m) => { if (m <= 4) return 4; const p = Math.pow(10, Math.floor(Math.log10(m))); return Math.ceil(m / p * 1) * p; };
})();
