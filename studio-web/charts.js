/* ============================================================================
   Saffev Studio — charts.js
   A small, dependency-free, theme-aware chart toolkit. Pure SVG + a little
   HTML, no CDN, no build: it ships on-device like the rest of the Studio.

   What makes these read like a Mac app rather than a generated dashboard:
   - Every chart is drawn at the exact pixel size of its box (a ResizeObserver
     redraws on resize), so text is never stretched and lines stay crisp.
   - Counts are columns, not lines: a quiet hour is an empty slot, not a line
     lying on the floor with a spike at the end. Lines are kept for
     continuous measures (latency, scores).
   - Axes use whole numbers for whole things (no "0.3 requests"), at most four
     gridlines, 11px system type in the tertiary label colour.
   - Hover shows a crosshair and a small card with the exact values.
   - Shares are one segmented bar with a legend, like the storage bar in
     System Settings, instead of donuts.
   - Too little data says so plainly instead of drawing a meaningless shape.

   Exposes `window.SaffevCharts`:
     columns, lineArea, bars, hbars, donut (share bar), heatmap, scatter,
     histogram, sparkline, fmtNum
   ============================================================================ */
(function () {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';

  function s(tag, attrs, kids) {
    const n = document.createElementNS(NS, tag);
    if (attrs) for (const k in attrs) { if (attrs[k] != null) n.setAttribute(k, attrs[k]); }
    if (kids != null) (Array.isArray(kids) ? kids : [kids]).forEach((c) => {
      if (c == null) return;
      n.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
    });
    return n;
  }
  function h(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const PALETTE = ['var(--c1)', 'var(--c2)', 'var(--c3)', 'var(--c4)', 'var(--c5)', 'var(--c6)'];

  const fmtNum = (n) => {
    if (n == null || !isFinite(n)) return '';
    const a = Math.abs(n);
    if (a >= 1e9) return (n / 1e9).toFixed(a >= 1e10 ? 0 : 1).replace(/\.0$/, '') + 'B';
    if (a >= 1e6) return (n / 1e6).toFixed(a >= 1e7 ? 0 : 1).replace(/\.0$/, '') + 'M';
    if (a >= 1e3) return (n / 1e3).toFixed(a >= 1e4 ? 0 : 1).replace(/\.0$/, '') + 'k';
    return Number.isInteger(n) ? String(n) : String(Math.round(n * 10) / 10);
  };

  // A tick scale with at most four intervals. Whole-number data never gets a
  // fractional step.
  function ticks(max, integer) {
    if (!(max > 0)) return { top: integer ? 4 : 1, step: integer ? 1 : 0.25 };
    const raw = max / 4;
    const mag = Math.pow(10, Math.floor(Math.log10(raw)));
    let step = mag;
    for (const m of [1, 2, 2.5, 5, 10]) { step = m * mag; if (step * 4 >= max) break; }
    if (integer && step < 1) step = 1;
    if (integer && !Number.isInteger(step)) step = Math.ceil(step);
    const top = Math.max(step, Math.ceil(max / step) * step);
    return { top, step };
  }
  const allInts = (vals) => vals.every((v) => v == null || Number.isInteger(v));

  function empty(msg, height) {
    const d = h('div', 'chart-empty', msg || 'Nothing in this window yet.');
    if (height) d.style.minHeight = Math.min(height, 96) + 'px';
    return d;
  }

  // A box that draws its chart at its real width and redraws when resized.
  function box(height, draw) {
    const wrap = h('div', 'chart-box');
    wrap.style.height = height + 'px';
    let lastW = 0;
    const paint = () => {
      const w = Math.round(wrap.clientWidth);
      if (w < 40 || w === lastW) return;
      lastW = w;
      wrap.innerHTML = '';
      draw(wrap, w, height);
    };
    if (window.ResizeObserver) new ResizeObserver(() => requestAnimationFrame(paint)).observe(wrap);
    else requestAnimationFrame(() => { if (!wrap.clientWidth) wrap.style.width = '640px'; paint(); });
    return wrap;
  }

  // Crosshair + value card shared by the time-series charts.
  function hover(wrap, svg, frame, xs, tipHtml) {
    const tip = h('div', 'chart-tip');
    tip.hidden = true;
    wrap.appendChild(tip);
    const guide = s('line', { class: 'guide', x1: 0, x2: 0, y1: frame.top, y2: frame.bottom, visibility: 'hidden' });
    svg.appendChild(guide);
    const hot = s('rect', { x: frame.left, y: 0, width: Math.max(0, frame.right - frame.left), height: frame.bottom, fill: 'transparent' });
    svg.appendChild(hot);
    const nearest = (px) => {
      let best = 0, bd = Infinity;
      xs.forEach((x, i) => { const d = Math.abs(x - px); if (d < bd) { bd = d; best = i; } });
      return best;
    };
    let cur = -1;
    const show = (ev) => {
      const r = svg.getBoundingClientRect();
      const i = nearest(ev.clientX - r.left);
      if (i !== cur) {
        cur = i;
        const html = tipHtml(i);
        if (!html) { tip.hidden = true; guide.setAttribute('visibility', 'hidden'); return; }
        tip.innerHTML = html;
        guide.setAttribute('x1', xs[i]); guide.setAttribute('x2', xs[i]);
      }
      guide.setAttribute('visibility', 'visible');
      tip.hidden = false;
      const tw = tip.offsetWidth;
      const left = Math.min(Math.max(xs[i] - tw / 2, 0), wrap.clientWidth - tw);
      tip.style.left = left + 'px';
      tip.style.top = Math.max(0, frame.top - 6) + 'px';
    };
    hot.addEventListener('pointermove', show);
    hot.addEventListener('pointerleave', () => { cur = -1; tip.hidden = true; guide.setAttribute('visibility', 'hidden'); });
  }
  const tipRow = (color, name, value) =>
    '<div class="tip-row">' + (color ? '<i style="background:' + color + '"></i>' : '') + '<span class="k">' + esc(name) + '</span><b>' + esc(value) + '</b></div>';

  // Y axis + gridlines; returns the frame and the y scale.
  function frameAndGrid(svg, w, hgt, maxVal, integer, fmt, opts) {
    const t = ticks(maxVal, integer);
    const labels = [];
    for (let v = 0; v <= t.top + 1e-9; v += t.step) labels.push(v);
    const longest = Math.max(...labels.map((v) => fmt(v).length));
    const left = Math.max(22, 10 + longest * 6.6);
    const fr = { left, right: w - 6, top: opts.top || 12, bottom: hgt - (opts.xAxis === false ? 6 : 24) };
    const y = (v) => fr.bottom - (v / t.top) * (fr.bottom - fr.top);
    labels.forEach((v) => {
      const gy = Math.round(y(v)) + 0.5;
      svg.appendChild(s('line', { x1: fr.left, x2: fr.right, y1: gy, y2: gy, class: v === 0 ? 'base' : 'grid' }));
      svg.appendChild(s('text', { x: fr.left - 8, y: gy + 4, class: 'axlabel', 'text-anchor': 'end' }, fmt(v)));
    });
    return { fr, y, top: t.top };
  }

  // Up to ~one label per 76px, never clipped at the edges.
  function xAxis(svg, fr, xs, labels, hgt) {
    const n = xs.length;
    if (!labels || !n) return;
    const room = Math.max(1, Math.floor((fr.right - fr.left) / 76));
    const every = Math.max(1, Math.ceil(n / room));
    for (let i = 0; i < n; i += every) {
      if (!labels[i]) continue;
      const anchor = xs[i] - fr.left < 24 ? 'start' : fr.right - xs[i] < 24 ? 'end' : 'middle';
      svg.appendChild(s('text', { x: xs[i], y: hgt - 6, class: 'axlabel', 'text-anchor': anchor }, labels[i]));
    }
  }

  // A column whose top corners are rounded and whose base sits on the axis.
  function colPath(x, yTop, w, yBase, r) {
    const hgt = yBase - yTop;
    if (hgt <= 0) return '';
    const rr = Math.min(r, w / 2, hgt);
    return `M${x},${yBase} L${x},${yTop + rr} Q${x},${yTop} ${x + rr},${yTop} L${x + w - rr},${yTop} Q${x + w},${yTop} ${x + w},${yTop + rr} L${x + w},${yBase} Z`;
  }

  /* -------- columns: counts over time (one series, or stacked) ------------- */
  function columns(opts) {
    const series = (opts.series || []).filter((x) => x.values && x.values.length);
    const height = opts.height || 220;
    if (!series.length) return empty(opts.empty, height);
    const n = series[0].values.length;
    const totals = Array.from({ length: n }, (_, i) => series.reduce((a, se) => a + (se.values[i] || 0), 0));
    if (!totals.some((v) => v > 0)) return empty(opts.empty, height);
    const fmt = opts.fmt || fmtNum;
    const integer = series.every((se) => allInts(se.values));
    const tipLabels = opts.tipLabels || opts.xLabels || [];
    return box(height, (wrap, w, hgt) => {
      const svg = s('svg', { width: w, height: hgt, viewBox: `0 0 ${w} ${hgt}`, class: 'chart' });
      const g = frameAndGrid(svg, w, hgt, Math.max(...totals), integer, fmt, opts);
      const slot = (g.fr.right - g.fr.left) / n;
      const bw = Math.max(2, Math.min(26, slot * 0.62));
      const xs = Array.from({ length: n }, (_, i) => g.fr.left + slot * i + slot / 2);
      const bars = s('g', { class: 'cols' });
      for (let i = 0; i < n; i++) {
        let base = g.fr.bottom;
        const top = series.length - 1 - [...series].reverse().findIndex((se) => (se.values[i] || 0) > 0);
        series.forEach((se, si) => {
          const v = se.values[i] || 0;
          if (v <= 0) return;
          const hh = (v / g.top) * (g.fr.bottom - g.fr.top);
          const yt = base - Math.max(hh, 1.5);
          const d = si === top ? colPath(xs[i] - bw / 2, yt, bw, base, 3) : `M${xs[i] - bw / 2},${base} L${xs[i] - bw / 2},${yt} L${xs[i] + bw / 2},${yt} L${xs[i] + bw / 2},${base} Z`;
          bars.appendChild(s('path', { d, fill: se.color || PALETTE[si % PALETTE.length], 'data-i': i }));
          base = yt - (si === top ? 0 : 1);
        });
      }
      svg.appendChild(bars);
      xAxis(svg, g.fr, xs, opts.xLabels, hgt);
      wrap.appendChild(svg);
      hover(wrap, svg, g.fr, xs, (i) => {
        let html = '<div class="tip-t">' + esc(tipLabels[i] || '') + '</div>';
        if (series.length === 1) html += tipRow(null, series[0].name || 'Value', fmt(series[0].values[i] || 0) + (opts.unit || ''));
        else series.forEach((se, si) => { html += tipRow(se.color || PALETTE[si % PALETTE.length], se.name, fmt(se.values[i] || 0)); });
        return html;
      });
      // dim the other columns while one is hovered
      svg.addEventListener('pointermove', (ev) => {
        const r = svg.getBoundingClientRect();
        let best = 0, bd = Infinity;
        xs.forEach((x, i) => { const dd = Math.abs(x - (ev.clientX - r.left)); if (dd < bd) { bd = dd; best = i; } });
        bars.querySelectorAll('path').forEach((p) => p.classList.toggle('dim', +p.getAttribute('data-i') !== best));
      });
      svg.addEventListener('pointerleave', () => bars.querySelectorAll('path').forEach((p) => p.classList.remove('dim')));
    });
  }

  /* -------- line: continuous measures over time (latency, scores) --------- */
  function lineArea(opts) {
    const series = (opts.series || []).filter((x) => x.values && x.values.length);
    const height = opts.height || 220;
    const points = series.reduce((a, se) => a + se.values.filter((v) => v != null).length, 0);
    if (!series.length || points === 0) return empty(opts.empty, height);
    if (points < 2) return empty(opts.sparse || 'Only one sample in this window. A trend appears after a few more.', height);
    const fmt = opts.fmt || fmtNum;
    const n = series[0].values.length;
    let max = 0;
    series.forEach((se) => se.values.forEach((v) => { if (v != null && v > max) max = v; }));
    const integer = series.every((se) => allInts(se.values)) && max > 4;
    const tipLabels = opts.tipLabels || opts.xLabels || [];
    return box(height, (wrap, w, hgt) => {
      const svg = s('svg', { width: w, height: hgt, viewBox: `0 0 ${w} ${hgt}`, class: 'chart' });
      const g = frameAndGrid(svg, w, hgt, max, integer, fmt, opts);
      const xs = Array.from({ length: n }, (_, i) => n <= 1 ? (g.fr.left + g.fr.right) / 2 : g.fr.left + 8 + (i / (n - 1)) * (g.fr.right - g.fr.left - 16));
      series.forEach((se, si) => {
        const color = se.color || PALETTE[si % PALETTE.length];
        const segs = []; let cur = [];
        se.values.forEach((v, i) => { if (v == null) { if (cur.length) segs.push(cur); cur = []; } else cur.push([xs[i], g.y(v)]); });
        if (cur.length) segs.push(cur);
        segs.forEach((pts) => {
          if (pts.length > 1 && series.length === 1 && se.area !== false) {
            let d = `M${pts[0][0]},${g.fr.bottom}`;
            pts.forEach((p) => (d += ` L${p[0]},${p[1]}`));
            d += ` L${pts[pts.length - 1][0]},${g.fr.bottom} Z`;
            svg.appendChild(s('path', { d, fill: color, 'fill-opacity': '0.08', stroke: 'none' }));
          }
          if (pts.length > 1) {
            let dl = '';
            pts.forEach((p, i) => (dl += (i ? ' L' : 'M') + p[0] + ',' + p[1]));
            svg.appendChild(s('path', { d: dl, fill: 'none', stroke: color, 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }));
          }
          if (pts.length === 1 || n <= 40) pts.forEach((p) => svg.appendChild(s('circle', { cx: p[0], cy: p[1], r: pts.length === 1 ? 3.5 : 2.5, fill: 'var(--surface)', stroke: color, 'stroke-width': 1.6 })));
        });
      });
      xAxis(svg, g.fr, xs, opts.xLabels, hgt);
      wrap.appendChild(svg);
      hover(wrap, svg, g.fr, xs, (i) => {
        const vals = series.map((se, si) => [se, si, se.values[i]]).filter((x) => x[2] != null);
        if (!vals.length) return '<div class="tip-t">' + esc(tipLabels[i] || '') + '</div><div class="tip-row"><span class="k">No samples</span></div>';
        let html = '<div class="tip-t">' + esc(tipLabels[i] || '') + '</div>';
        vals.forEach(([se, si, v]) => { html += tipRow(series.length > 1 ? se.color || PALETTE[si % PALETTE.length] : null, se.name || 'Value', fmt(v) + (opts.unit || '')); });
        return html;
      });
    });
  }

  /* -------- vertical bars by category (distributions) --------------------- */
  function bars(opts) {
    const items = opts.items || [];
    const height = opts.height || 200;
    if (!items.length || !items.some((i) => i.value > 0)) return empty(opts.empty, height);
    const fmt = opts.fmt || fmtNum;
    return box(height, (wrap, w, hgt) => {
      const svg = s('svg', { width: w, height: hgt, viewBox: `0 0 ${w} ${hgt}`, class: 'chart' });
      const g = frameAndGrid(svg, w, hgt, Math.max(...items.map((i) => i.value)), allInts(items.map((i) => i.value)), fmt, opts);
      const n = items.length;
      const slot = (g.fr.right - g.fr.left) / n;
      const bw = Math.max(3, Math.min(40, slot * 0.66));
      const xs = items.map((_, i) => g.fr.left + slot * i + slot / 2);
      items.forEach((it, i) => {
        if (it.value <= 0) return;
        const yt = g.y(it.value);
        svg.appendChild(s('path', { d: colPath(xs[i] - bw / 2, Math.min(yt, g.fr.bottom - 1.5), bw, g.fr.bottom, 3), fill: it.color || 'var(--c1)' }));
      });
      xAxis(svg, g.fr, xs, items.map((i) => i.label), hgt);
      wrap.appendChild(svg);
      hover(wrap, svg, g.fr, xs, (i) => '<div class="tip-t">' + esc(items[i].label) + '</div>' + tipRow(null, opts.name || 'Count', fmt(items[i].value)));
    });
  }

  /* -------- horizontal bars (rankings: by app/model/endpoint/kind) -------- */
  function hbars(opts) {
    const items = (opts.items || []).slice(0, opts.limit || 10);
    if (!items.length) return empty(opts.empty);
    const max = Math.max(1, ...items.map((i) => i.value));
    const wrap = h('div', 'hbars');
    items.forEach((it) => {
      const row = h('div', 'hbar');
      const nm = h('div', 'hbar-nm', it.label); nm.title = it.label;
      const track = h('div', 'hbar-track');
      const fill = h('div', 'hbar-fill');
      fill.style.width = Math.max(1.5, (it.value / max) * 100) + '%';
      if (it.color) fill.style.background = it.color;
      track.appendChild(fill);
      const val = h('div', 'hbar-val', (opts.fmt ? opts.fmt(it.value) : fmtNum(it.value)) + (it.suffix || ''));
      row.appendChild(nm); row.appendChild(track); row.appendChild(val);
      if (it.note) row.appendChild(h('div', 'hbar-note', it.note));
      wrap.appendChild(row);
    });
    return wrap;
  }

  /* -------- share bar (replaces donuts): one segmented bar + a legend ----- */
  function donut(opts) {
    const items = (opts.items || []).filter((i) => i.value > 0);
    if (!items.length) return empty(opts.empty);
    const total = items.reduce((a, b) => a + b.value, 0);
    const wrap = h('div', 'share');
    const head = h('div', 'share-total');
    const unit = opts.centerLabel || 'total';
    head.innerHTML = '<b>' + esc(fmtNum(total)) + '</b> ' + esc(total === 1 ? unit.replace(/s$/, '') : unit);
    wrap.appendChild(head);
    const bar = h('div', 'share-bar');
    items.forEach((it, i) => {
      const seg = h('span');
      seg.style.flexGrow = String(it.value);
      seg.style.background = it.color || PALETTE[i % PALETTE.length];
      seg.title = it.label + ': ' + fmtNum(it.value);
      bar.appendChild(seg);
    });
    wrap.appendChild(bar);
    const leg = h('div', 'share-legend');
    items.forEach((it, i) => {
      const row = h('div', 'share-row');
      const sw = h('i'); sw.style.background = it.color || PALETTE[i % PALETTE.length];
      row.appendChild(sw);
      row.appendChild(h('span', 'share-l', it.label));
      row.appendChild(h('span', 'share-v', fmtNum(it.value)));
      row.appendChild(h('span', 'share-p', Math.round((it.value / total) * 100) + '%'));
      leg.appendChild(row);
    });
    wrap.appendChild(leg);
    return wrap;
  }

  /* -------- heatmap (weekday × hour) -------------------------------------- */
  function heatmap(opts) {
    const cells = opts.cells || [];
    const grid = {};
    let max = 0;
    cells.forEach((c) => { grid[c.dow + ':' + c.hour] = c.count; if (c.count > max) max = c.count; });
    if (max === 0) return empty(opts.empty, 180);
    const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    const order = [1, 2, 3, 4, 5, 6, 0];
    const hourName = (hr) => hr === 0 ? '12 AM' : hr < 12 ? hr + ' AM' : hr === 12 ? '12 PM' : (hr - 12) + ' PM';
    return box(196, (wrap, w, hgt) => {
      const pl = 38, pt = 4, pb = 22;
      const cw = (w - pl - 2) / 24, ch = (hgt - pt - pb) / 7;
      const svg = s('svg', { width: w, height: hgt, viewBox: `0 0 ${w} ${hgt}`, class: 'chart' });
      const tip = h('div', 'chart-tip'); tip.hidden = true;
      order.forEach((d, row) => {
        svg.appendChild(s('text', { x: pl - 8, y: pt + row * ch + ch / 2 + 4, class: 'axlabel', 'text-anchor': 'end' }, days[d]));
        for (let hr = 0; hr < 24; hr++) {
          const v = grid[d + ':' + hr] || 0;
          const rect = s('rect', {
            x: pl + hr * cw + 1.5, y: pt + row * ch + 1.5, width: Math.max(1, cw - 3), height: Math.max(1, ch - 3), rx: 3,
            fill: v === 0 ? 'var(--surface-3)' : 'var(--c1)', 'fill-opacity': v === 0 ? 0.35 : (0.22 + 0.78 * (v / max)).toFixed(3),
          });
          rect.addEventListener('pointerenter', () => {
            tip.innerHTML = '<div class="tip-t">' + days[d] + ', ' + hourName(hr) + '</div>' + tipRow(null, 'Requests', fmtNum(v));
            tip.hidden = false;
            const left = Math.min(Math.max(pl + hr * cw + cw / 2 - tip.offsetWidth / 2, 0), w - tip.offsetWidth);
            tip.style.left = left + 'px';
            tip.style.top = (pt + row * ch - 6) + 'px';
          });
          rect.addEventListener('pointerleave', () => { tip.hidden = true; });
          svg.appendChild(rect);
        }
      });
      [0, 6, 12, 18].forEach((hr) => svg.appendChild(s('text', { x: pl + hr * cw + 1.5, y: hgt - 6, class: 'axlabel', 'text-anchor': 'start' }, hourName(hr))));
      wrap.appendChild(svg);
      wrap.appendChild(tip);
    });
  }

  /* -------- scatter (output tokens vs latency) ---------------------------- */
  function scatter(opts) {
    const pts = opts.points || [];
    if (pts.length < 3) return empty(opts.empty || 'A few more exchanges are needed to compare length and speed.', 220);
    return box(240, (wrap, w, hgt) => {
      const svg = s('svg', { width: w, height: hgt, viewBox: `0 0 ${w} ${hgt}`, class: 'chart' });
      const ymax = Math.max(...pts.map((p) => p.y), 1);
      const g = frameAndGrid(svg, w, hgt - 14, ymax, allInts(pts.map((p) => p.y)), fmtNum, opts);
      const tx = ticks(Math.max(...pts.map((p) => p.x), 1), allInts(pts.map((p) => p.x)));
      const X = (v) => g.fr.left + 6 + (v / tx.top) * (g.fr.right - g.fr.left - 12);
      for (let v = 0; v <= tx.top + 1e-9; v += tx.step) {
        svg.appendChild(s('text', { x: X(v), y: hgt - 20, class: 'axlabel', 'text-anchor': v === 0 ? 'start' : 'middle' }, fmtNum(v)));
      }
      svg.appendChild(s('text', { x: (g.fr.left + g.fr.right) / 2, y: hgt - 3, class: 'axlabel', 'text-anchor': 'middle' }, opts.xLabel || ''));
      pts.forEach((p) => {
        const c = s('circle', { cx: X(p.x), cy: g.y(p.y), r: 3.5, fill: 'var(--c1)', 'fill-opacity': 0.55, class: 'dot' });
        c.appendChild(s('title', {}, (opts.xLabel || 'x') + ' ' + fmtNum(p.x) + ' · ' + (opts.yLabel || 'y') + ' ' + fmtNum(p.y)));
        svg.appendChild(c);
      });
      wrap.appendChild(svg);
    });
  }

  /* -------- histogram (binned distribution) ------------------------------- */
  function histogram(opts) {
    const items = (opts.bins || []).map((b) => ({
      label: b.hi >= 4294967295 || b.hi == null ? fmtNum(b.lo) + (opts.unit || '') + '+' : fmtNum(b.lo) + '–' + fmtNum(b.hi),
      value: b.count,
      color: opts.color || 'var(--c1)',
    }));
    return bars({ items, name: opts.name || 'Requests', empty: opts.empty });
  }

  /* -------- sparkline: tiny columns, only when there is a trend to show --- */
  function sparkline(values, opts) {
    opts = opts || {};
    const vals = (values || []).map((v) => (v == null ? 0 : v));
    if (vals.filter((v) => v > 0).length < 3) return null;
    const recent = vals.slice(-24);
    const max = Math.max(...recent) || 1;
    const W = 120, H = 24, n = recent.length, slot = W / n, bw = Math.max(1.5, slot * 0.6);
    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', height: H, preserveAspectRatio: 'none', class: 'spark', 'aria-hidden': 'true' });
    recent.forEach((v, i) => {
      const hh = v > 0 ? Math.max(1.5, (v / max) * (H - 2)) : 1;
      svg.appendChild(s('rect', { x: i * slot + (slot - bw) / 2, y: H - hh, width: bw, height: hh, rx: 1, fill: v > 0 ? opts.color || 'var(--c1)' : 'var(--surface-3)' }));
    });
    return svg;
  }

  window.SaffevCharts = { columns, lineArea, bars, hbars, donut, share: donut, heatmap, scatter, histogram, sparkline, fmtNum };
})();
