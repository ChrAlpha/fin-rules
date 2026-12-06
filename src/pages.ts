export interface IndexBundleItem {
  id: string;
  description: string;
  include_categories: string[];
  domain_count: number;
  files: Record<string, string>;
}

export interface IndexEntityItem {
  id: string;
  name: string;
  category: string;
  region: string;
  website?: string;
  domain_count: number;
  files: Record<string, string>;
}

export interface DatasetIndex {
  generated_at: string;
  entity_count: number;
  bundle_count: number;
  bundles: IndexBundleItem[];
  entities: IndexEntityItem[];
}

function escapeJsonForHtml(data: unknown): string {
  return JSON.stringify(data).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
}

export function renderIndexHtml(index: DatasetIndex): string {
  const safeJson = escapeJsonForHtml(index);

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>fin-rules — Open Financial Domain Dataset</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #ffffff;
      --fg: #111827;
      --muted: #6b7280;
      --card: #f9fafb;
      --border: #e5e7eb;
      --accent: #2563eb;
      --accent-fg: #ffffff;
      --badge-bg: #eef2ff;
      --badge-fg: #3730a3;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0b0f19;
        --fg: #f3f4f6;
        --muted: #9ca3af;
        --card: #111827;
        --border: #1f2937;
        --accent: #3b82f6;
        --accent-fg: #ffffff;
        --badge-bg: #1e293b;
        --badge-fg: #93c5fd;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--fg);
      line-height: 1.5;
    }
    .container { max-width: 1040px; margin: 0 auto; padding: 32px 20px 64px; }
    header { margin-bottom: 24px; border-bottom: 1px solid var(--border); padding-bottom: 20px; }
    h1 { margin: 0 0 8px; font-size: 1.75rem; letter-spacing: -0.02em; }
    .subtitle { margin: 0 0 12px; color: var(--muted); font-size: 0.95rem; }
    .stats { display: flex; flex-wrap: wrap; gap: 12px; font-size: 0.85rem; color: var(--muted); }
    .stats code { color: var(--fg); background: var(--card); padding: 2px 6px; border-radius: 4px; border: 1px solid var(--border); }
    .controls {
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      margin: 20px 0;
      align-items: center;
    }
    input[type="search"], select {
      background: var(--card);
      color: var(--fg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 12px;
      font-size: 0.9rem;
    }
    input[type="search"] { flex: 1 1 240px; }
    .formats { display: flex; flex-wrap: wrap; gap: 6px; }
    .fmt-btn {
      background: var(--card);
      color: var(--fg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 6px 10px;
      font-size: 0.82rem;
      cursor: pointer;
    }
    .fmt-btn.active {
      background: var(--accent);
      color: var(--accent-fg);
      border-color: var(--accent);
    }
    h2 { margin: 28px 0 12px; font-size: 1.15rem; }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
      gap: 12px;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .card-head { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; }
    .card-title { font-weight: 600; font-size: 0.95rem; }
    .badge {
      font-size: 0.75rem;
      padding: 2px 7px;
      border-radius: 999px;
      background: var(--badge-bg);
      color: var(--badge-fg);
      white-space: nowrap;
    }
    .desc { font-size: 0.83rem; color: var(--muted); margin: 0; }
    .actions { display: flex; gap: 8px; margin-top: auto; padding-top: 4px; }
    .btn {
      font-size: 0.8rem;
      padding: 5px 10px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--fg);
      text-decoration: none;
      cursor: pointer;
    }
    .btn:hover { border-color: var(--accent); }
    footer {
      margin-top: 48px;
      padding-top: 16px;
      border-top: 1px solid var(--border);
      font-size: 0.82rem;
      color: var(--muted);
    }
    footer a { color: var(--accent); text-decoration: none; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>fin-rules</h1>
      <p class="subtitle">An open, structured, policy-free domain dataset covering global financial institutions, fintech platforms, and payment infrastructure.</p>
      <div class="stats">
        <span>Bundles: <strong id="stat-bundles">0</strong></span>
        <span>Entities: <strong id="stat-entities">0</strong></span>
        <span>Generated: <code id="stat-time">-</code></span>
        <a class="btn" href="./metadata/index.json" target="_blank" rel="noopener">metadata/index.json</a>
      </div>
    </header>

    <div class="controls">
      <input id="search" type="search" placeholder="Filter bundles or entities (e.g. finance-us, chase, bank-hk)..." />
      <select id="category-filter">
        <option value="">All categories</option>
      </select>
      <div class="formats" id="format-tabs">
        <button class="fmt-btn active" data-fmt="plain">Plain</button>
        <button class="fmt-btn" data-fmt="domainset">Domainset</button>
        <button class="fmt-btn" data-fmt="classical">Classical</button>
        <button class="fmt-btn" data-fmt="mihomo">Mihomo</button>
        <button class="fmt-btn" data-fmt="sing_box">sing-box</button>
      </div>
    </div>

    <h2>Bundles (<span id="bundle-count">0</span>)</h2>
    <div class="grid" id="bundle-grid"></div>

    <h2>Entities (<span id="entity-count">0</span>)</h2>
    <div class="grid" id="entity-grid"></div>

    <footer>
      Compiled from publicly available internet records and official documentation. Provided as-is for DNS classification, firewall allowlisting, and research.
    </footer>
  </div>

  <script id="dataset-index" type="application/json">${safeJson}</script>
  <script>
    (function () {
      const data = JSON.parse(document.getElementById('dataset-index').textContent);
      const baseUrl = new URL('./', window.location.href).href;
      let activeFmt = 'plain';

      document.getElementById('stat-bundles').textContent = String(data.bundle_count);
      document.getElementById('stat-entities').textContent = String(data.entity_count);
      document.getElementById('stat-time').textContent = data.generated_at;

      const categories = Array.from(new Set(data.entities.map((e) => e.category))).sort();
      const catSelect = document.getElementById('category-filter');
      for (const cat of categories) {
        const opt = document.createElement('option');
        opt.value = cat;
        opt.textContent = cat;
        catSelect.appendChild(opt);
      }

      function makeCard(title, subtitle, count, relFile) {
        const url = new URL(relFile, baseUrl).href;
        const card = document.createElement('div');
        card.className = 'card';

        const head = document.createElement('div');
        head.className = 'card-head';
        const t = document.createElement('span');
        t.className = 'card-title';
        t.textContent = title;
        const b = document.createElement('span');
        b.className = 'badge';
        b.textContent = count + ' domains';
        head.append(t, b);

        const desc = document.createElement('p');
        desc.className = 'desc';
        desc.textContent = subtitle;

        const actions = document.createElement('div');
        actions.className = 'actions';
        const copyBtn = document.createElement('button');
        copyBtn.className = 'btn';
        copyBtn.textContent = 'Copy URL';
        copyBtn.addEventListener('click', () => {
          navigator.clipboard?.writeText(url).then(() => {
            copyBtn.textContent = 'Copied';
            setTimeout(() => (copyBtn.textContent = 'Copy URL'), 1200);
          });
        });

        const openLink = document.createElement('a');
        openLink.className = 'btn';
        openLink.href = relFile;
        openLink.target = '_blank';
        openLink.rel = 'noopener';
        openLink.textContent = 'Raw';

        actions.append(copyBtn, openLink);
        card.append(head, desc, actions);
        return card;
      }

      function render() {
        const q = document.getElementById('search').value.trim().toLowerCase();
        const cat = catSelect.value;

        const bundles = data.bundles.filter((b) => {
          if (cat && !b.include_categories.includes(cat)) return false;
          if (!q) return true;
          return (
            b.id.toLowerCase().includes(q) ||
            b.description.toLowerCase().includes(q) ||
            b.include_categories.some((c) => c.toLowerCase().includes(q))
          );
        });

        const entities = data.entities.filter((e) => {
          if (cat && e.category !== cat) return false;
          if (!q) return true;
          return (
            e.id.toLowerCase().includes(q) ||
            e.name.toLowerCase().includes(q) ||
            e.category.toLowerCase().includes(q) ||
            (e.region && e.region.toLowerCase().includes(q))
          );
        });

        const bGrid = document.getElementById('bundle-grid');
        bGrid.innerHTML = '';
        for (const b of bundles) {
          bGrid.appendChild(makeCard(b.id, b.description, b.domain_count, b.files[activeFmt]));
        }
        document.getElementById('bundle-count').textContent = String(bundles.length);

        const eGrid = document.getElementById('entity-grid');
        eGrid.innerHTML = '';
        for (const e of entities) {
          eGrid.appendChild(
            makeCard(e.name + ' (' + e.id + ')', e.category + ' · ' + e.region, e.domain_count, e.files[activeFmt])
          );
        }
        document.getElementById('entity-count').textContent = String(entities.length);
      }

      document.getElementById('search').addEventListener('input', render);
      catSelect.addEventListener('change', render);
      document.getElementById('format-tabs').addEventListener('click', (ev) => {
        const btn = ev.target.closest('.fmt-btn');
        if (!btn) return;
        activeFmt = btn.dataset.fmt;
        for (const el of document.querySelectorAll('.fmt-btn')) {
          el.classList.toggle('active', el === btn);
        }
        render();
      });

      render();
    })();
  </script>
</body>
</html>
`;
}
