// Submundo · 1º ano — busca e leitor do material
const V = '202612192324';
const ENC = false;           // conteúdo criptografado com senha?
const $ = (s, el = document) => el.querySelector(s);
const app = $('#app');
const LS = {
  get(k, d) { try { const v = localStorage.getItem('sub_' + k); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('sub_' + k, JSON.stringify(v)); } catch {} },
  del(k) { try { localStorage.removeItem('sub_' + k); } catch {} },
};
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const toast = (msg, ms = 2600) => { const t = document.createElement('div'); t.className = 'toast'; t.textContent = msg; document.body.append(t); setTimeout(() => t.remove(), ms); };

/* ---------------- dados (com ou sem senha) ---------------- */
let KEY = null;
async function unlockWith(pass) {
  const lock = await (await fetch('data/lock.json?v=' + V)).json();
  const salt = Uint8Array.from(atob(lock.salt), c => c.charCodeAt(0));
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: lock.iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, true, ['decrypt']);
  const chk = Uint8Array.from(atob(lock.check), c => c.charCodeAt(0));
  await crypto.subtle.decrypt({ name: 'AES-GCM', iv: chk.slice(0, 12) }, key, chk.slice(12)); // lança se a senha estiver errada
  return key;
}
async function restoreKey() {
  const jwk = LS.get('key', null);
  if (!jwk) return null;
  try { return await crypto.subtle.importKey('jwk', jwk, { name: 'AES-GCM' }, true, ['decrypt']); } catch { return null; }
}
async function fetchBuf(path) {
  const [pp, qs] = path.split('?');
  const r = await fetch(pp + (ENC ? '.bin' : '') + (qs ? '?' + qs : ''));
  if (!r.ok) throw new Error('HTTP ' + r.status + ' em ' + path);
  const buf = new Uint8Array(await r.arrayBuffer());
  if (!ENC) return buf;
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, KEY, buf.slice(12)));
}
const jsonCache = new Map();
function getJSON(path) {
  if (!jsonCache.has(path)) jsonCache.set(path, fetchBuf(path).then(b => JSON.parse(new TextDecoder().decode(b))).catch(e => { jsonCache.delete(path); throw e; }));
  return jsonCache.get(path);
}
const imgCache = new Map();
async function imgURL(path) {
  if (!ENC) return path;
  if (!imgCache.has(path)) imgCache.set(path, fetchBuf(path).then(b => URL.createObjectURL(new Blob([b], { type: 'image/webp' }))));
  return imgCache.get(path);
}

/* ---------------- normalização e índice ---------------- */
const charMap = new Map();
function normChar(ch) {
  let r = charMap.get(ch);
  if (r === undefined) { r = ch.normalize('NFD')[0].toLowerCase(); if (r.length !== 1) r = ch; charMap.set(ch, r); }
  return r;
}
function norm(s) { // mesmo tamanho do original, para os índices baterem
  let o = '';
  for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); o += c < 128 ? (c >= 65 && c <= 90 ? String.fromCharCode(c + 32) : s[i]) : normChar(s[i]); }
  return o;
}
const isWordCh = c => /[a-z0-9\u00c0-\u024f]/.test(c || '');
const STOP = new Set('a o as os de da do das dos e em no na nos nas um uma uns umas para por pra com sem que qual quais quem como onde quando porque pq se ao aos à às é sao são ser foi era ou mais menos muito pouco sobre entre isso isto esse essa este esta me te lhe seu sua seus suas meu minha o que oque explique explica resuma resumo diga fale quero saber the'.split(' '));

let IDX = null; // {pages, blocks, text[], low[], page[], byPage, vocab}
let catalog = null, modById = {};
async function loadCatalog() {
  if (catalog) return catalog;
  catalog = await getJSON('data/catalog.json?v=' + V);
  for (const m of catalog.modules) modById[m.id] = m;
  return catalog;
}
let idxPromise = null;
function loadIndex() {
  if (!idxPromise) idxPromise = (async () => {
    const d = await getJSON('data/search.json?v=' + V);
    const n = d.blocks.length;
    const text = new Array(n), low = new Array(n), page = new Int32Array(n);
    const byPage = new Map();
    for (let i = 0; i < n; i++) {
      const [p, t] = d.blocks[i];
      text[i] = t; low[i] = norm(t); page[i] = p;
      let a = byPage.get(p); if (!a) byPage.set(p, a = []); a.push(i);
    }
    IDX = { pages: d.pages, text, low, page, byPage, vocab: null };
    setTimeout(buildVocab, 50);
    return IDX;
  })();
  return idxPromise;
}
function buildVocab() {
  if (!IDX || IDX.vocab) return;
  const cnt = new Map(), best = new Map();
  const re = /[\p{L}\p{N}][\p{L}\p{N}\-]{2,}/gu;
  for (let i = 0; i < IDX.text.length; i++) {
    for (const m of IDX.text[i].matchAll(re)) {
      const w = m[0].replace(/-+$/, ''); if (w.length < 3) continue;
      const k = norm(w);
      cnt.set(k, (cnt.get(k) || 0) + 1);
      if (!best.has(k) || (w === w.toLowerCase() && best.get(k) !== best.get(k).toLowerCase())) best.set(k, w);
    }
  }
  const keys = [...cnt.keys()].sort();
  IDX.vocab = { keys, cnt, best };
}
function vocabPrefix(pre, lim = 7) {
  const V_ = IDX && IDX.vocab; if (!V_) return [];
  let lo = 0, hi = V_.keys.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (V_.keys[mid] < pre) lo = mid + 1; else hi = mid; }
  const out = [];
  for (let i = lo; i < V_.keys.length && V_.keys[i].startsWith(pre); i++) out.push(V_.keys[i]);
  out.sort((a, b) => V_.cnt.get(b) - V_.cnt.get(a));
  return out.slice(0, lim).map(k => ({ k, w: V_.best.get(k), n: V_.cnt.get(k) }));
}
function lev(a, b, max) {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i]; let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (cur[j] < rowMin) rowMin = cur[j];
    }
    if (rowMin > max) return max + 1;
    prev = cur;
  }
  return prev[b.length];
}
function closestWord(tok) {
  const V_ = IDX && IDX.vocab; if (!V_ || tok.length < 4) return null;
  const max = tok.length > 7 ? 2 : 1;
  let best = null, bd = 9, bc = 0;
  for (const k of V_.keys) {
    if (Math.abs(k.length - tok.length) > max) continue;
    if (k[0] !== tok[0] && k[1] !== tok[1]) continue;
    const d = lev(tok, k, max);
    if (d <= max && (d < bd || (d === bd && V_.cnt.get(k) > bc))) { best = k; bd = d; bc = V_.cnt.get(k); }
  }
  return best ? V_.best.get(best) : null;
}

function parseQuery(q) {
  const toks = [];
  q.replace(/"([^"]+)"|(\S+)/g, (_, ph, w) => { const t = norm((ph || w).trim()).replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, ''); if (t.length >= 2) toks.push({ t, phrase: !!ph }); });
  const content = toks.filter(x => x.phrase || !STOP.has(x.t));
  const question = /\?\s*$/.test(q) || toks.length >= 5;
  return { toks: content.length ? content : toks, question };
}

function search(q, modFilter) {
  const { toks, question } = parseQuery(q);
  if (!toks.length || !IDX) return { hits: [], toks: [], mode: 'none' };
  const N = IDX.low.length;
  const df = toks.map(() => 0);
  const hitsTok = toks.map(() => []);
  for (let i = 0; i < N; i++) {
    const s = IDX.low[i];
    for (let k = 0; k < toks.length; k++) if (s.indexOf(toks[k].t) !== -1) { df[k]++; hitsTok[k].push(i); }
  }
  const idf = df.map(d => Math.log(1 + N / (1 + d)));
  const need = question ? Math.max(1, Math.ceil(toks.length * 0.6)) : toks.length;
  // pontua cada trecho que tem pelo menos uma palavra
  const scoreBlock = new Map();
  const seen = new Set();
  for (let k = 0; k < toks.length; k++) for (const i of hitsTok[k]) {
    if (seen.has(i)) continue; seen.add(i);
    const s = IDX.low[i]; let sc = 0, mask = 0;
    for (let kk = 0; kk < toks.length; kk++) {
      const t = toks[kk].t; let pos = s.indexOf(t); if (pos === -1) continue;
      mask |= 1 << kk;
      let occ = 0, wordStart = false, whole = false;
      while (pos !== -1 && occ < 8) {
        occ++;
        const b = !isWordCh(s[pos - 1]); if (b) { wordStart = true; if (!isWordCh(s[pos + t.length])) whole = true; }
        pos = s.indexOf(t, pos + t.length);
      }
      sc += idf[kk] * (1 + Math.log(occ)) * (whole ? 1.6 : wordStart ? 1.25 : 1);
    }
    if (s.length < 140) sc *= 1.15; // títulos e itens curtos
    scoreBlock.set(i, [sc, mask]);
  }
  const pop = x => { let c = 0; while (x) { c += x & 1; x >>= 1; } return c; };
  // agrega por página; "todas as palavras" vale para a página inteira
  const agg = new Map();
  for (const [i, [sc, mask]] of scoreBlock) {
    const p = IDX.page[i];
    let e = agg.get(p); if (!e) agg.set(p, e = { p, best: 0, sum: 0, mask: 0, blocks: [] });
    e.blocks.push([i, sc]); e.sum += sc; e.mask |= mask; if (sc > e.best) e.best = sc;
    if (pop(mask) > 1) e.sum += sc * 0.5; // palavras juntas no mesmo trecho
  }
  let mode = 'and';
  let pages = [...agg.values()].filter(e => pop(e.mask) >= need);
  if (!pages.length && toks.length > 1) { mode = 'or'; pages = [...agg.values()]; }
  const perMod = {};
  for (const e of pages) { const mid = IDX.pages[e.p][0]; (perMod[mid] = perMod[mid] || new Set()).add(e.p); }
  const hits = pages.filter(e => !modFilter || IDX.pages[e.p][0] === modFilter)
    .map(e => { e.blocks.sort((a, b) => b[1] - a[1]); e.score = (e.best + 0.25 * (e.sum - e.best)) * (1 + 0.6 * (pop(e.mask) - 1)); return e; })
    .sort((a, b) => b.score - a.score);
  const missing = toks.filter((_, k) => df[k] === 0).map(x => x.t);
  return { hits, toks, mode, perMod, missing };
}

const ACC = { a: '[aáàâãä]', e: '[eéèêë]', i: '[iíìîï]', o: '[oóòôõö]', u: '[uúùûü]', c: '[cç]', n: '[nñ]' };
function tokRegex(toks) {
  const parts = toks.map(x => x.t.split('').map(ch => ACC[ch] || ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join(''));
  return parts.length ? new RegExp('(' + parts.sort((a, b) => b.length - a.length).join('|') + ')', 'gi') : null;
}
function snippet(i, toks, R = 110) {
  const t = IDX.text[i], s = IDX.low[i];
  let pos = -1;
  for (const x of toks) { const p = s.indexOf(x.t); if (p !== -1 && (pos === -1 || p < pos)) pos = p; }
  let a = 0, b = t.length;
  if (t.length > R * 2.2) { a = Math.max(0, pos - R); b = Math.min(t.length, a + R * 2.2); if (a > 0) a = t.indexOf(' ', a) + 1 || a; }
  let out = esc(t.slice(a, b));
  const re = tokRegex(toks);
  if (re) out = out.replace(re, '<mark>$1</mark>');
  return (a > 0 ? '… ' : '') + out + (b < t.length ? ' …' : '');
}
function sectionOf(mid, p) {
  const m = modById[mid]; if (!m || !m.toc) return '';
  let l1 = null, l2 = null;
  for (const t of m.toc) { if (t.p > p) break; if (t.l === 1) { l1 = t; l2 = null; } else l2 = t; }
  return [l1 && l1.t, l2 && l2.t].filter(Boolean).join(' › ');
}

/* ---------------- roteamento ---------------- */
function parseHash() {
  const h = location.hash.replace(/^#\/?/, '');
  const [path, qs] = h.split('?');
  const params = new URLSearchParams(qs || '');
  return { parts: path.split('/').filter(Boolean).map(decodeURIComponent), params };
}
function go(hash, replace) { if (replace) history.replaceState(null, '', hash); else location.hash = hash; if (replace) route(); }
let cleanup = null;
async function route() {
  if (cleanup) { cleanup(); cleanup = null; }
  closeSugg();
  const { parts, params } = parseHash();
  try {
    await loadCatalog();
    if (parts[0] === 'busca') { $('#q').value = params.get('q') || ''; syncClear(); await viewSearch(params.get('q') || '', params.get('m') || ''); }
    else if (parts[0] === 'm' && modById[parts[1]]) await viewReader(parts[1], +(parts[2] || 0) || 0, params.get('h') || '');
    else { await viewHome(); }
  } catch (e) {
    console.error(e);
    app.innerHTML = `<div class="wrap"><div class="empty">Não consegui carregar: ${esc(e.message)}</div></div>`;
  }
}
window.addEventListener('hashchange', route);

/* ---------------- início ---------------- */
async function viewHome() {
  document.title = 'Submundo · 1º ano';
  const last = LS.get('last', null);
  const groups = {};
  for (const m of catalog.modules) (groups[m.group] = groups[m.group] || []).push(m);
  const total = catalog.total || catalog.modules.reduce((a, m) => a + m.pages, 0);
  const tips = ['amoxicilina', 'surfactante', 'ciclo de Krebs', 'sífilis congênita', 'genograma', 'XABCDE', 'complemento', 'néfron'];
  let h = `<div class="wrap"><section class="hero"><h2>Todo o 1º ano num lugar só</h2><p>${catalog.modules.filter(m => m.id !== 'sumario').length} módulos e ${total.toLocaleString('pt-BR')} páginas. Digite qualquer coisa lá em cima (um remédio, um conceito, uma doença) e eu mostro onde está.</p>
  <div class="tips">${tips.map(t => `<button data-q="${esc(t)}">${esc(t)}</button>`).join('')}</div></section>`;
  if (last && modById[last.m]) {
    const m = modById[last.m];
    h += `<a class="card resume" href="#/m/${m.id}/${last.p}">${m.kind === 'pdf' ? `<img data-src="p/${m.id}/t${last.p}.webp" alt="">` : ''}<div><div class="small mute">Continuar lendo</div><b>${esc(m.short)}</b> · página ${last.p}<div class="small mute">${esc(sectionOf(m.id, last.p))}</div></div></a>`;
  }
  for (const g of Object.keys(groups)) {
    h += `<div class="grp">${g === 'Início' ? 'Início' : 'Módulos ' + g.toLowerCase()}</div><div class="mods">`;
    for (const m of groups[g]) {
      const tops = m.toc.filter(t => t.l === 1 && !/^(capa|mapa|recorr|sumário)/i.test(t.t)).slice(0, 4);
      h += `<a class="card mod" style="--c:${m.color}" href="#/m/${m.id}"><h3>${esc(m.short)}</h3><div class="full">${esc(m.name)}</div>
        ${tops.length ? `<ul>${tops.map(t => `<li>${esc(t.t)}</li>`).join('')}</ul>` : ''}
        <div class="meta"><span>${m.pages} páginas</span><span>págs. ${m.start}–${m.end}</span>${m.kind === 'text' ? '<span class="badge">só texto por enquanto</span>' : ''}</div></a>`;
    }
    h += `</div>`;
  }
  h += `</div>`;
  app.innerHTML = h;
  app.querySelectorAll('.tips button').forEach(b => b.onclick = () => doSearch(b.dataset.q));
  app.querySelectorAll('img[data-src]').forEach(async im => im.src = await imgURL(im.dataset.src));
  window.scrollTo(0, 0);
  loadIndex();
}

/* ---------------- busca ---------------- */
function doSearch(q, m) {
  q = (q || '').trim(); if (!q) return;
  $('#q').value = q; syncClear(); $('#q').blur();
  go('#/busca?q=' + encodeURIComponent(q) + (m ? '&m=' + m : ''));
}
async function viewSearch(q, mf) {
  document.title = q + ' · Submundo';
  if (!IDX) app.innerHTML = '<div class="wrap"><div class="loading">Carregando o índice de busca…</div></div>';
  await loadIndex();
  if (!IDX.vocab) buildVocab();
  const t0 = performance.now();
  const r = search(q, mf);
  const ms = Math.round(performance.now() - t0);
  const nAll = Object.values(r.perMod || {}).reduce((a, s) => a + s.size, 0);
  let h = `<div class="wrap">`;
  h += aiCard(q, r);
  h += `<div class="res-head"><h2>${r.hits.length ? r.hits.length + (r.hits.length === 1 ? ' página' : ' páginas') : 'Nada encontrado'}</h2><span class="small mute">para “${esc(q)}” · ${ms} ms</span></div>`;
  if (r.mode === 'or' && r.hits.length) h += `<div class="dym mute">Nenhuma página tem todas as palavras juntas; mostrando as que têm parte delas.</div>`;
  if (r.missing && r.missing.length) {
    const fix = r.missing.map(t => [t, closestWord(t)]).filter(x => x[1]);
    if (fix.length) {
      let nq = norm(q); for (const [a, b] of fix) nq = nq.replace(a, b);
      h += `<div class="dym">Você quis dizer <button data-q="${esc(nq)}">${esc(nq)}</button>?</div>`;
    }
  }
  if (nAll) {
    const mods = catalog.modules.filter(m => r.perMod[m.id]);
    h += `<div class="facets"><span class="chip ${mf ? '' : 'on'}" data-m="">Todos <span class="n">${nAll}</span></span>` +
      mods.map(m => `<span class="chip ${mf === m.id ? 'on' : ''}" data-m="${m.id}"><span class="dot" style="background:${m.color}"></span>${esc(m.short)} <span class="n">${r.perMod[m.id].size}</span></span>`).join('') + `</div>`;
  }
  h += `<div id="hits"></div></div>`;
  app.innerHTML = h;
  const box = $('#hits');
  let shown = 0;
  const hq = encodeURIComponent(q);
  const more = () => {
    const slice = r.hits.slice(shown, shown + 40); shown += slice.length;
    const frag = document.createElement('div');
    frag.innerHTML = slice.map(e => {
      const [mid, p] = IDX.pages[e.p]; const m = modById[mid];
      const sn = e.blocks.slice(0, 2).map(([i]) => `<p class="snip">${snippet(i, r.toks)}</p>`).join('');
      const extra = e.blocks.length > 2 ? `<div class="more">+${e.blocks.length - 2} trecho(s) nesta página</div>` : '';
      return `<a class="card hit" href="#/m/${mid}/${p}?h=${hq}">${m.kind === 'pdf' ? `<img loading="lazy" data-src="p/${mid}/t${p}.webp" alt="">` : ''}<div style="min-width:0;flex:1">
        <div class="top"><span class="dot" style="background:${m.color}"></span><b>${esc(m.short)}</b><span>página ${p}</span></div>
        <div class="sec">${esc(sectionOf(mid, p))}</div>${sn}${extra}</div></a>`;
    }).join('');
    frag.querySelectorAll('img[data-src]').forEach(async im => im.src = await imgURL(im.dataset.src));
    box.append(...frag.children);
    $('.morebtn')?.remove();
    if (shown < r.hits.length) { const b = document.createElement('button'); b.className = 'btn ghost morebtn'; b.textContent = `Mostrar mais (${r.hits.length - shown})`; b.onclick = more; box.after(b); }
  };
  more();
  if (!r.hits.length) box.innerHTML = `<div class="empty">Tente outra palavra, só o começo dela (ex.: “amoxi”), ou tire acentos.</div>`;
  app.querySelectorAll('.facets .chip').forEach(c => c.onclick = () => go('#/busca?q=' + hq + (c.dataset.m ? '&m=' + c.dataset.m : ''), true));
  app.querySelectorAll('.dym button').forEach(b => b.onclick = () => doSearch(b.dataset.q, mf));
  bindAI(q, r);
  window.scrollTo(0, 0);
}

/* ---------------- IA ---------------- */
function aiCard(q, r) {
  if (!r.hits.length) return '';
  const key = LS.get('aikey', '');
  return `<section class="card ai" id="ai"><h3><svg class="ic" viewBox="0 0 24 24"><path d="M12 3l1.8 4.7L18.5 9.5l-4.7 1.8L12 16l-1.8-4.7L5.5 9.5l4.7-1.8z"/></svg>Resumo com IA, só do seu material</h3>
  <p>Junta as páginas mais relevantes para “${esc(q)}” e pede um resumo com as páginas citadas.</p>
  <div class="row">${key ? `<button class="btn" id="ai-run">Resumir aqui</button>` : ''}<button class="btn ${key ? 'ghost' : ''}" id="ai-claude">Levar pro Claude</button>${key ? '' : `<button class="btn ghost" id="ai-setup">Resposta aqui dentro…</button>`}</div>
  <div class="ans" id="ai-ans" hidden></div></section>`;
}
function buildContext(q, r, maxChars) {
  const parts = []; let used = 0;
  for (const e of r.hits.slice(0, 14)) {
    const [mid, p] = IDX.pages[e.p]; const m = modById[mid];
    const ids = IDX.byPage.get(e.p) || [];
    let t = ids.map(i => IDX.text[i]).join('\n');
    if (t.length > 3500) t = e.blocks.slice(0, 6).map(([i]) => IDX.text[i]).join('\n');
    if (used + t.length > maxChars) { if (parts.length >= 3) break; t = t.slice(0, Math.max(400, maxChars - used)); }
    used += t.length;
    parts.push(`<trecho fonte="${m.short} p. ${p}" secao="${sectionOf(mid, p).replace(/"/g, "'")}">\n${t}\n</trecho>`);
  }
  return parts.join('\n\n');
}
const AI_RULES = 'Você ajuda um estudante de Medicina a revisar o próprio material do 1º ano (resumos da UEMS). Responda em português do Brasil, de forma direta e organizada (tópicos curtos quando ajudar). Use SOMENTE as informações dos trechos fornecidos; não complete com conhecimento externo. Depois de cada informação, cite a fonte exatamente no formato [Módulo p. N], usando o nome e a página que aparecem no atributo fonte do trecho. Se os trechos não respondem a pergunta, diga isso claramente e aponte quais páginas chegam mais perto.';
function bindAI(q, r) {
  const ans = $('#ai-ans');
  $('#ai-setup')?.addEventListener('click', openAIDialog);
  $('#ai-claude')?.addEventListener('click', async () => {
    const ctx = buildContext(q, r, 14000);
    const prompt = `${AI_RULES}\n\nTrechos do material:\n\n${ctx}\n\nPergunta/busca: ${q}`;
    try { await navigator.clipboard.writeText(prompt); } catch {}
    const url = prompt.length < 7000 ? 'https://claude.ai/new?q=' + encodeURIComponent(prompt) : 'https://claude.ai/new';
    window.open(url, '_blank', 'noopener');
    toast(prompt.length < 7000 ? 'Abri o Claude com a pergunta (também copiei, se precisar colar).' : 'Copiei a pergunta com os trechos. É só colar no Claude.', 4200);
  });
  $('#ai-run')?.addEventListener('click', async () => {
    const btn = $('#ai-run'); btn.disabled = true; btn.textContent = 'Pensando…';
    ans.hidden = false; ans.innerHTML = '<span class="mute">Lendo as páginas encontradas…</span>';
    const model = LS.get('aimodel', 'claude-opus-5-5');
    const ctx = buildContext(q, r, 40000);
    let txt = '';
    try {
      const { default: Anthropic } = await import('https://esm.sh/@anthropic-ai/sdk');
      const client = new Anthropic({ apiKey: LS.get('aikey', ''), dangerouslyAllowBrowser: true });
      const params = {
        model, max_tokens: 4000,
        output_config: { effort: 'low' },
        system: AI_RULES,
        messages: [{ role: 'user', content: `Trechos do material:\n\n${ctx}\n\nPergunta/busca: ${q}` }],
      };
      let stream;
      if (model === 'claude-haiku-5-5') stream = client.messages.stream(params);
      else stream = client.beta.messages.stream({ ...params, betas: ['server-side-fallback-2026-07-01'], fallbacks: 'default' });
      stream.on('text', d => { txt += d; ans.innerHTML = renderAnswer(txt, q); });
      const fin = await stream.finalMessage();
      if (fin.stop_reason === 'refusal') ans.innerHTML += '<p class="err">A IA recusou responder essa pergunta.</p>';
      if (!txt) ans.innerHTML = '<p class="mute">Sem resposta.</p>';
    } catch (e) {
      const msg = e && e.status === 401 ? 'A chave da API não foi aceita. Confira no botão de IA lá em cima.' : (e && e.message) || String(e);
      ans.innerHTML = (txt ? renderAnswer(txt, q) : '') + `<p class="err">${esc(msg)}</p>`;
    }
    btn.disabled = false; btn.textContent = 'Resumir de novo';
  });
}
function renderAnswer(md, q) {
  const byShort = {}; for (const m of catalog.modules) byShort[norm(m.short)] = m.id;
  const hq = encodeURIComponent(q);
  const inline = s => esc(s)
    .replace(/\*\*(.+?)\*\*/g, '<b>$1</b>')
    .replace(/\[([^\[\]]{2,40}?) p\. ?(\d+)(?:[–-]\d+)?\]/g, (all, mod, p) => { const id = byShort[norm(mod.trim())]; return id ? `<a class="cit" href="#/m/${id}/${p}?h=${hq}">[${esc(mod)} p. ${p}]</a>` : all; });
  const out = []; let list = null;
  for (const line of md.split('\n')) {
    const li = line.match(/^\s*(?:[-*•]|\d+[.)])\s+(.*)/);
    if (li) { if (!list) { list = []; } list.push(`<li>${inline(li[1])}</li>`); continue; }
    if (list) { out.push(`<ul>${list.join('')}</ul>`); list = null; }
    const hd = line.match(/^#{1,4}\s+(.*)/);
    if (hd) out.push(`<p><b>${inline(hd[1])}</b></p>`);
    else if (line.trim()) out.push(`<p>${inline(line)}</p>`);
  }
  if (list) out.push(`<ul>${list.join('')}</ul>`);
  return out.join('');
}
function openAIDialog() {
  const d = $('#dlg-ai');
  $('#ai-key').value = LS.get('aikey', '');
  $('#ai-model').value = LS.get('aimodel', 'claude-opus-5-5');
  d.showModal();
  d.onclose = () => {
    if (d.returnValue === 'ok') { const k = $('#ai-key').value.trim(); if (k) LS.set('aikey', k); LS.set('aimodel', $('#ai-model').value); toast('Salvo neste aparelho.'); }
    if (d.returnValue === 'clear') { LS.del('aikey'); toast('Chave apagada deste aparelho.'); }
    if (location.hash.startsWith('#/busca')) route();
  };
}

/* ---------------- leitor ---------------- */
async function viewReader(mid, startPage, hq) {
  const m = modById[mid];
  document.title = m.short + ' · Submundo';
  const pw = LS.get('pw', 900);
  const toks = hq ? parseQuery(hq).toks : [];
  let h = `<div class="reader" id="rd"><div class="scrim" id="scrim"></div><aside class="toc" id="toc">
    <a class="back" href="#/"><svg class="ic" viewBox="0 0 24 24"><path d="m15 18-6-6 6-6"/></svg>Todos os módulos</a>
    <h2>${esc(m.short)}</h2><div class="sub">${esc(m.name)} · págs. ${m.start}–${m.end} do PDF</div>
    <form class="jump" id="jump"><input type="number" min="${m.start}" max="${m.end}" placeholder="Página" inputmode="numeric"><button class="btn ghost" style="padding:4px 10px">Ir</button></form>
    <nav id="tocl">${m.toc.length ? '' : '<div class="small mute" style="margin:0 8px">Este módulo não tem sumário; use as páginas.</div>'}
    ${m.toc.map((t, i) => `<a href="#/m/${mid}/${t.p}" class="l${t.l}" data-i="${i}" data-p="${t.p}"><span>${esc(t.t)}</span><span class="pg">${t.p}</span></a>`).join('')}</nav></aside>
    <section class="pages" id="pages" style="--pw:${pw}px">
    <div class="rbar"><button class="tbtn tocbtn" id="tocbtn" aria-label="Sumário"><svg class="ic" viewBox="0 0 24 24"><path d="M4 6h16M4 12h16M4 18h10"/></svg></button>
      <span class="ttl"><span class="dot" style="background:${m.color}"></span> ${esc(m.short)}</span>
      <span class="pgi" id="pgi"></span>
      ${m.kind === 'pdf' ? `<button class="tbtn" id="zout" title="Diminuir">−</button><button class="tbtn" id="zin" title="Aumentar">+</button>
      <button class="tbtn" id="seltxt" title="Selecionar e copiar texto"><svg class="ic" viewBox="0 0 24 24"><path d="M4 7V5h16v2M9 20h6M12 5v15"/></svg></button>` : ''}</div>`;
  if (toks.length) h += `<div class="hlbar" id="hlbar"><span>Destacando <b>${esc(hq)}</b></span><span class="mute" id="hlcount"></span><span style="margin-left:auto"></span><button id="hlprev" title="Ocorrência anterior">◂</button><button id="hlnext" title="Próxima ocorrência">▸</button><button id="hloff" title="Tirar destaque">✕</button></div>`;
  if (m.kind === 'text') h += `<div class="note" style="max-width:820px">Este módulo entrou só com o texto (o PDF dele passa do limite que consigo baixar do Drive). A busca funciona normal; as páginas com imagens entram quando o arquivo chegar.</div>`;
  h += `<div id="plist"></div></section></div>`;
  app.innerHTML = h;
  const plist = $('#plist'), rd = $('#rd');
  const els = [];
  let textPages = null;
  if (m.kind === 'pdf') {
    const frag = document.createDocumentFragment();
    for (let n = m.start; n <= m.end; n++) {
      const d = document.createElement('div'); d.className = 'page'; d.id = 'pg' + n; d.dataset.n = n;
      d.style.aspectRatio = `1 / ${m.ratio}`;
      d.innerHTML = `<span class="pn">${n}</span>`;
      frag.append(d); els.push(d);
    }
    plist.append(frag);
  } else {
    textPages = await getJSON(`p/${mid}/text.json`);
    const re = tokRegex(toks);
    plist.innerHTML = textPages.map((paras, i) => `<div class="tpage" id="pg${i + 1}" data-n="${i + 1}"><h4>Página ${i + 1}</h4>${paras.map(p => `<p>${re ? esc(p).replace(re, '<mark>$1</mark>') : esc(p)}</p>`).join('')}</div>`).join('');
    els.push(...plist.children);
  }
  // páginas que contêm o termo (para ◂ ▸)
  let hitPages = [];
  if (toks.length) {
    await loadIndex();
    const set = new Set();
    for (let i = 0; i < IDX.low.length; i++) {
      const [pm, pn] = IDX.pages[IDX.page[i]]; if (pm !== mid) continue;
      if (toks.every(x => IDX.low[i].includes(x.t))) set.add(pn);
    }
    if (!set.size) for (let i = 0; i < IDX.low.length; i++) { const [pm, pn] = IDX.pages[IDX.page[i]]; if (pm === mid && toks.some(x => IDX.low[i].includes(x.t))) set.add(pn); }
    hitPages = [...set].sort((a, b) => a - b);
    $('#hlcount').textContent = hitPages.length ? `· ${hitPages.length} página(s) neste módulo` : '';
  }
  let selMode = false;
  const loaded = new Set();
  async function fill(d) {
    const n = +d.dataset.n; if (loaded.has(n)) return; loaded.add(n);
    const img = new Image(); img.alt = 'Página ' + n; img.decoding = 'async';
    img.src = await imgURL(`p/${mid}/${n}.webp`);
    d.prepend(img);
    if (toks.length || selMode) decorate(d);
  }
  async function decorate(d) {
    const n = +d.dataset.n;
    let data; try { data = await getJSON(`p/${mid}/${n}.json`); } catch { return; }
    d.querySelectorAll('.hl,.tl').forEach(x => x.remove());
    if (toks.length) {
      const frag = document.createDocumentFragment();
      for (const w of data.w) {
        const lw = norm(w[4]);
        if (toks.some(x => lw.includes(x.t.split(' ')[0]) && (x.t.indexOf(' ') === -1 ? true : true))) {
          const b = document.createElement('div'); b.className = 'hl';
          b.style.cssText = `left:${w[0] * 100}%;top:${w[1] * 100}%;width:${(w[2] - w[0]) * 100}%;height:${(w[3] - w[1]) * 100}%`;
          frag.append(b);
        }
      }
      d.append(frag);
    }
    if (selMode) {
      const W = d.clientWidth, H = d.clientHeight;
      const tl = document.createElement('div'); tl.className = 'tl';
      const spans = [];
      for (const w of data.w) {
        const s = document.createElement('span');
        const hh = (w[3] - w[1]) * H;
        s.textContent = w[4] + ' ';
        s.style.cssText = `left:${w[0] * W}px;top:${w[1] * H}px;font-size:${hh * 0.92}px`;
        tl.append(s); spans.push([s, (w[2] - w[0]) * W]);
      }
      d.append(tl);
      requestAnimationFrame(() => { for (const [s, tw] of spans) { const mw = s.getBoundingClientRect().width; if (mw > 0) s.style.transform = `scaleX(${(tw / mw) * 1.04})`; } });
    }
  }
  let io = null;
  if (m.kind === 'pdf') {
    io = new IntersectionObserver(ents => { for (const e of ents) if (e.isIntersecting) fill(e.target); }, { rootMargin: '1400px 0px' });
    els.forEach(d => io.observe(d));
  }
  // página atual
  const pgi = $('#pgi');
  let cur = 0, saveT = null;
  const tocLinks = [...rd.querySelectorAll('#tocl a')];
  function onScroll() {
    const y = $('.nav').offsetHeight + 70;
    let lo = 0, hi = els.length - 1, ans = 0;
    while (lo <= hi) { const mi = (lo + hi) >> 1; if (els[mi].getBoundingClientRect().top <= y) { ans = mi; lo = mi + 1; } else hi = mi - 1; }
    const n = +els[ans].dataset.n;
    if (n !== cur) {
      cur = n; pgi.textContent = `p. ${n} · ${n - m.start + 1}/${m.pages}`;
      let act = null; for (const a of tocLinks) { if (+a.dataset.p <= n) act = a; else break; }
      tocLinks.forEach(a => a.classList.toggle('on', a === act));
      if (act && !rd.classList.contains('open')) { const tc = $('#toc'); const r = act.getBoundingClientRect(), rc = tc.getBoundingClientRect(); if (r.top < rc.top + 60 || r.bottom > rc.bottom - 20) tc.scrollTop += r.top - rc.top - rc.height / 3; }
      clearTimeout(saveT); saveT = setTimeout(() => { LS.set('last', { m: mid, p: n }); history.replaceState(null, '', `#/m/${mid}/${n}${hq ? '?h=' + encodeURIComponent(hq) : ''}`); }, 400);
    }
  }
  let raf = 0;
  const sc = () => { if (!raf) raf = requestAnimationFrame(() => { raf = 0; onScroll(); }); };
  window.addEventListener('scroll', sc, { passive: true });
  const goPage = (n, smooth) => { const el = $('#pg' + Math.min(Math.max(m.start, n), m.end)); if (el) el.scrollIntoView({ behavior: smooth ? 'smooth' : 'auto', block: 'start' }); };
  // sumário
  rd.querySelectorAll('#tocl a').forEach(a => a.onclick = e => { e.preventDefault(); rd.classList.remove('open'); goPage(+a.dataset.p, true); });
  $('#tocbtn').onclick = () => rd.classList.toggle('open');
  $('#scrim').onclick = () => rd.classList.remove('open');
  $('#jump').onsubmit = e => { e.preventDefault(); const v = +e.target.querySelector('input').value; if (v) { rd.classList.remove('open'); goPage(v, true); } };
  // zoom e texto
  const setPW = v => { v = Math.max(480, Math.min(1800, v)); LS.set('pw', v); $('#pages').style.setProperty('--pw', v + 'px'); if (selMode) redecorate(); };
  const redecorate = () => els.forEach(d => { if (loaded.has(+d.dataset.n)) decorate(d); });
  if (m.kind === 'pdf') {
    $('#zin').onclick = () => { const n = cur; setPW(LS.get('pw', 900) + 150); goPage(n); };
    $('#zout').onclick = () => { const n = cur; setPW(LS.get('pw', 900) - 150); goPage(n); };
    $('#seltxt').onclick = () => { selMode = !selMode; $('#seltxt').classList.toggle('on', selMode); redecorate(); toast(selMode ? 'Agora dá para selecionar e copiar o texto das páginas.' : 'Seleção de texto desligada.'); };
  }
  let rT = null; const onResize = () => { clearTimeout(rT); rT = setTimeout(() => { if (selMode) redecorate(); }, 250); };
  window.addEventListener('resize', onResize);
  if (toks.length) {
    $('#hloff').onclick = () => go(`#/m/${mid}/${cur}`);
    $('#hlnext').onclick = () => { const n = hitPages.find(p => p > cur); if (n) goPage(n, true); else toast('Não tem mais ocorrências depois desta página.'); };
    $('#hlprev').onclick = () => { const n = [...hitPages].reverse().find(p => p < cur); if (n) goPage(n, true); else toast('Não tem ocorrências antes desta página.'); };
  }
  // posição inicial
  const first = startPage || (LS.get('last', {}).m === mid ? LS.get('last', {}).p : m.start) || m.start;
  requestAnimationFrame(() => { goPage(first); onScroll(); });
  cleanup = () => { window.removeEventListener('scroll', sc); window.removeEventListener('resize', onResize); io && io.disconnect(); };
}

/* ---------------- caixa de busca e sugestões ---------------- */
const qi = $('#q'), sugg = $('#sugg');
let sIdx = -1, sItems = [];
function syncClear() { $('#qclear').hidden = !qi.value; }
function closeSugg() { sugg.hidden = true; sIdx = -1; }
function renderSugg() {
  const v = qi.value; syncClear();
  if (!v.trim() || !IDX || !IDX.vocab) { closeSugg(); return; }
  const words = v.split(/\s+/); const last = norm(words[words.length - 1]);
  sItems = [];
  if (last.length >= 2) for (const s of vocabPrefix(last, 7)) { if (s.k === last && words.length === 1) continue; sItems.push({ q: [...words.slice(0, -1), s.w].join(' '), label: s.w, n: s.n }); }
  if (!sItems.length) { closeSugg(); return; }
  sugg.innerHTML = sItems.map((s, i) => `<button type="button" data-i="${i}" class="${i === sIdx ? 'on' : ''}"><svg class="ic" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>${esc(s.q)}<span class="n">${s.n}×</span></button>`).join('');
  sugg.hidden = false;
  sugg.querySelectorAll('button').forEach(b => b.onmousedown = e => { e.preventDefault(); doSearch(sItems[+b.dataset.i].q); closeSugg(); });
}
qi.addEventListener('focus', () => loadIndex().then(() => { if (!IDX.vocab) buildVocab(); }));
qi.addEventListener('input', () => { sIdx = -1; renderSugg(); });
qi.addEventListener('keydown', e => {
  if (sugg.hidden) return;
  if (e.key === 'ArrowDown') { sIdx = Math.min(sItems.length - 1, sIdx + 1); renderSugg(); e.preventDefault(); }
  else if (e.key === 'ArrowUp') { sIdx = Math.max(-1, sIdx - 1); renderSugg(); e.preventDefault(); }
  else if (e.key === 'Escape') closeSugg();
});
qi.addEventListener('blur', () => setTimeout(closeSugg, 150));
$('#sform').addEventListener('submit', e => { e.preventDefault(); const v = sIdx >= 0 ? sItems[sIdx].q : qi.value; closeSugg(); doSearch(v); });
$('#qclear').onclick = () => { qi.value = ''; syncClear(); qi.focus(); };
document.addEventListener('keydown', e => { if (e.key === '/' && document.activeElement !== qi && !/input|textarea|select/i.test(document.activeElement.tagName)) { e.preventDefault(); qi.focus(); qi.select(); } });
$('#btn-theme').onclick = () => { const d = document.documentElement; const t = d.dataset.theme === 'dark' ? 'light' : 'dark'; d.dataset.theme = t; LS.set('theme', t); try { localStorage.setItem('sub_theme', t); } catch {} };
$('#btn-ai').onclick = openAIDialog;

/* ---------------- service worker próprio ---------------- */
// O app TRINCADA tem um service worker na raiz do domínio. Registrando um aqui, com escopo
// só desta pasta, o navegador passa a usar o nosso para este site e deixa o do TRINCADA em paz.
if ('serviceWorker' in navigator) {
  const mine = new URL('sw.js', location.href).href;
  navigator.serviceWorker.register('sw.js', { scope: './' }).then(reg => {
    const ctl = navigator.serviceWorker.controller;
    if (ctl && ctl.scriptURL !== mine && !sessionStorage.getItem('sub_swr')) {
      navigator.serviceWorker.addEventListener('controllerchange', () => { sessionStorage.setItem('sub_swr', '1'); location.reload(); }, { once: true });
    }
  }).catch(() => {});
}

/* altura real da barra do topo (no celular ela tem duas linhas) */
const setNavH = () => document.documentElement.style.setProperty('--navh', $('.nav').offsetHeight + 'px');
setNavH(); window.addEventListener('resize', setNavH);
if ('ResizeObserver' in window) new ResizeObserver(setNavH).observe($('.nav'));

/* ---------------- início ---------------- */
async function start() {
  if (ENC) {
    KEY = await restoreKey();
    if (!KEY) {
      app.innerHTML = `<div class="card lock"><h2>Material do Submundo</h2><p class="mute">Digite a senha. Ela fica salva neste aparelho.</p><form id="lockf"><input id="lockp" type="password" autocomplete="current-password" placeholder="Senha"><button class="btn">Entrar</button></form><p class="small err" id="lockerr"></p></div>`;
      await new Promise(res => {
        $('#lockf').onsubmit = async e => {
          e.preventDefault();
          try { KEY = await unlockWith($('#lockp').value); LS.set('key', await crypto.subtle.exportKey('jwk', KEY)); res(); }
          catch { $('#lockerr').textContent = 'Senha errada.'; }
        };
      });
    }
  }
  route();
}
start();
