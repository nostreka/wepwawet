// One small enhancement layer. Navigation and forms remain normal HTML.
(() => {
  const root = document.documentElement;
  try { root.dataset.theme = localStorage.getItem('wepwawet-theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'); } catch {}
  let refreshing = false;
  async function refresh() {
    if (refreshing || document.hidden) return;
    refreshing = true;
    try {
      const response = await fetch(location.href, {headers: {'Accept': 'text/html'}, credentials: 'same-origin', cache: 'no-store'});
      if (response.redirected || response.status === 401) { location.assign('/session/login?next=' + encodeURIComponent(location.pathname + location.search)); return; }
      if (!response.ok) throw new Error('Readback unavailable');
      const documentNext = new DOMParser().parseFromString(await response.text(), 'text/html');
      const current = document.getElementById('content');
      const next = documentNext.getElementById('content');
      if (!current || !next) throw new Error('Readback unavailable');
      const expanded = new Set([...current.querySelectorAll('details[open]')].map(d => d.querySelector('summary')?.textContent));
      for (const detail of next.querySelectorAll('details')) if (expanded.has(detail.querySelector('summary')?.textContent)) detail.open = true;
      const focused = document.activeElement;
      const key = focused?.getAttribute('href') || focused?.getAttribute('data-copy');
      const y = scrollY;
      current.replaceWith(next);
      if (key) [...next.querySelectorAll('a,button')].find(e => e.getAttribute('href') === key || e.getAttribute('data-copy') === key)?.focus({preventScroll:true});
      scrollTo(0, y);
    } catch {
      const status = document.getElementById('refresh-status');
      if (status) { status.textContent = 'Disconnected · showing the last readback'; status.parentElement.classList.add('disconnected'); }
    } finally { refreshing = false; }
  }
  document.addEventListener('click', async event => {
    const button = event.target.closest('button');
    if (!button) return;
    if (button.hasAttribute('data-theme-toggle')) {
      root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem('wepwawet-theme', root.dataset.theme); } catch {}
    }
    if (button.hasAttribute('data-copy')) {
      try { await navigator.clipboard.writeText(button.dataset.copy); button.textContent = 'Copied'; } catch { button.textContent = 'Select and copy'; }
    }
    if (button.hasAttribute('data-refresh-now')) await refresh();
  });
  document.addEventListener('submit', event => {
    const form = event.target;
    if (!form.matches('[data-execute]')) return;
    const button = form.querySelector('button[type=submit]');
    if (button) { button.disabled = true; button.textContent = 'Submitting…'; }
    const status = form.querySelector('[data-submit-status]');
    if (status) status.textContent = 'Preparing. If the connection is lost, reload this review to find its durable submission.';
  });
  setInterval(() => { if (document.querySelector('main[data-refresh="true"]')) refresh(); }, 10000);
})();
// Keep the current catalog row visible after navigation, without moving
// the page away from the selected operation or a review form.
const selected = document.querySelector('.infra-list a[aria-current]');
if (selected) {
  const list = selected.parentElement;
  list.scrollTop = selected.offsetTop - list.firstElementChild.offsetTop - list.clientHeight / 3;
}
