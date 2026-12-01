// Shubham Exam Quiz Pro — Complete Owner Shared Access Server (Cloudflare Worker)
// Owner: Shubham Patel | Full Proxy for Text AI, Vision OCR, Gov Search, Official/Store Photos & Fast AI Visuals
// Zero API keys inside this file — all keys stay encrypted in Cloudflare "Variables and Secrets"!

const OWNER_NAME = 'Shubham Patel';

const GOV_DOMAINS = [
  'ncert.nic.in', 'epathshala.nic.in', 'diksha.gov.in', 'egyankosh.ac.in', 'nios.ac.in',
  'pib.gov.in', 'india.gov.in', 'indianculture.gov.in', 'asi.nic.in',
  'legislative.gov.in', 'indiacode.nic.in', 'sci.gov.in', 'eci.gov.in',
  'rbi.org.in', 'isro.gov.in', 'drdo.gov.in', 'up.gov.in'
];

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Sync-Token, X-Access-Code, X-Owner-Key, X-Pass-Pin',
  'Access-Control-Max-Age': '86400'
};

function jsonRes(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json', ...CORS_HEADERS }
  });
}

function splitList(val) {
  return String(val || '')
    .split(/[\n,;\s]+/)
    .map(s => s.trim())
    .filter(Boolean);
}

async function getKvAccessCodes(env) {
  if (!env.QUIZ_SYNC_KV) return [];
  try {
    const raw = await env.QUIZ_SYNC_KV.get('owner:access_codes');
    const arr = raw ? JSON.parse(raw) : [];
    return Array.isArray(arr) ? arr : [];
  } catch { return []; }
}

async function isCodeAuthorizedAsync(code, env) {
  const clean = String(code || '').trim().toLowerCase();
  if (!clean) return { ok: false, reason: 'EMPTY' };

  // 1) Check dynamic KV access codes first (supports ON/OFF toggle & expiry!)
  const kvCodes = await getKvAccessCodes(env);
  const kvMatch = kvCodes.find(c => String(c.code || '').trim().toLowerCase() === clean);
  if (kvMatch) {
    if (kvMatch.active === false) return { ok: false, reason: 'DISABLED' };
    if (kvMatch.expiresAt && Date.now() > Number(kvMatch.expiresAt)) return { ok: false, reason: 'EXPIRED' };
    return { ok: true, source: 'kv', entry: kvMatch };
  }

  // 2) Fallback to static Cloudflare env.ACCESS_CODES
  const envAllowed = splitList(env.ACCESS_CODES).map(c => c.toLowerCase());
  if (envAllowed.includes(clean)) return { ok: true, source: 'env' };
  return { ok: false, reason: 'INVALID', hasAny: kvCodes.length > 0 || envAllowed.length > 0 };
}

async function handleOwnerCodesApi(url, request, env) {
  if (!env.QUIZ_SYNC_KV) {
    return jsonRes({ ok: false, error: 'QUIZ_SYNC_KV not bound in Worker.' }, 503);
  }
  const configuredPin = String(env.OWNER_PIN || '').trim();
  const suppliedPin = String(request.headers.get('X-Owner-Key') || '').trim();
  if (!configuredPin) {
    return jsonRes({
      ok: false,
      code: 'OWNER_PIN_NOT_SET',
      error: 'Cloudflare Worker Settings → Variables & Secrets mein OWNER_PIN (apna secret password) add karein, tabhi 1-Click Code Manager unlock hoga.'
    }, 503);
  }
  if (!suppliedPin || !timingSafeEqualStr(suppliedPin, configuredPin)) {
    return jsonRes({ ok: false, code: 'BAD_OWNER_PIN', error: 'Owner PIN galat hai!' }, 401);
  }

  const envCodes = splitList(env.ACCESS_CODES);
  let kvCodes = await getKvAccessCodes(env);

  if (request.method === 'GET') {
    return jsonRes({ ok: true, kvCodes, envCodes });
  }

  if (request.method === 'POST') {
    const body = await request.json().catch(() => ({}));
    const action = String(body.action || 'upsert');
    const code = String(body.code || '').trim().replace(/\s+/g, '');
    if (!code || code.length < 2 || code.length > 32) {
      return jsonRes({ ok: false, error: 'Code 2–32 characters ka hona chahiye (bina space).' }, 400);
    }
    const low = code.toLowerCase();

    if (action === 'delete') {
      kvCodes = kvCodes.filter(c => String(c.code || '').toLowerCase() !== low);
    } else if (action === 'toggle') {
      const target = kvCodes.find(c => String(c.code || '').toLowerCase() === low);
      if (!target) return jsonRes({ ok: false, error: 'Code not found in KV list.' }, 404);
      target.active = target.active === false ? true : false;
    } else {
      const label = String(body.label || '').trim().slice(0, 40);
      const validDays = Number(body.validDays) || 0;
      const expiresAt = validDays > 0 ? (Date.now() + validDays * 86400000) : null;
      const idx = kvCodes.findIndex(c => String(c.code || '').toLowerCase() === low);
      const rec = {
        code,
        label,
        active: body.active !== false,
        expiresAt,
        createdAt: idx >= 0 ? (kvCodes[idx].createdAt || Date.now()) : Date.now(),
        updatedAt: Date.now()
      };
      if (idx >= 0) kvCodes[idx] = rec;
      else kvCodes.unshift(rec);
    }

    await env.QUIZ_SYNC_KV.put('owner:access_codes', JSON.stringify(kvCodes));
    return jsonRes({ ok: true, kvCodes, envCodes });
  }

  return jsonRes({ ok: false, error: 'Method not allowed' }, 405);
}

function getActiveProviderLabels(env) {
  const list = [];
  if (splitList(env.GROQ_KEYS).length) list.push('Groq');
  if (splitList(env.GEMINI_KEYS).length) list.push('Gemini');
  if (env.GITHUB_TOKEN) list.push('GitHub GPT-4o/Grok');
  if (env.CEREBRAS_KEY) list.push('Cerebras');
  if (env.OPENROUTER_KEY) list.push('OpenRouter');
  if (env.OPENAI_KEY) list.push('ChatGPT');
  if (env.XAI_KEY) list.push('Grok xAI');
  if (env.PERPLEXITY_KEY) list.push('Perplexity');
  if (env.CLAUDE_KEY) list.push('Claude');
  if (env.TAVILY_KEY || env.SERPER_KEY) list.push('Gov Search');
  if (env.POLLINATIONS_KEY || env.TOGETHER_KEY || env.SEEDREAM_KEY || env.FAL_KEY) list.push('AI Images');
  if (env.UNSPLASH_KEY || env.PEXELS_KEY) list.push('Photo Stores');
  return list;
}

function arrayBufferToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

async function callOpenAICompat(endpoint, apiKey, model, systemPrompt, userPrompt, jsonMode = false, extraHeaders = {}) {
  for (const useFmt of (jsonMode ? [true, false] : [false])) {
    const body = {
      model,
      temperature: 0.25,
      messages: [
        { role: 'system', content: String(systemPrompt || '') },
        { role: 'user', content: String(userPrompt || '') }
      ]
    };
    if (useFmt) body.response_format = { type: 'json_object' };
    const r = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + apiKey,
        ...extraHeaders
      },
      body: JSON.stringify(body)
    });
    if (!r.ok) {
      if (r.status === 400 && useFmt) continue;
      throw new Error(`HTTP ${r.status}`);
    }
    const d = await r.json();
    const text = d.choices?.[0]?.message?.content || '';
    if (text) return { ok: true, text, sources: [], modelUsed: model };
  }
  throw new Error('Empty AI response');
}

async function callClaude(apiKey, systemPrompt, userPrompt) {
  for (const model of ['claude-3-5-haiku-latest', 'claude-3-5-sonnet-latest']) {
    const r = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01'
      },
      body: JSON.stringify({
        model,
        max_tokens: 4096,
        system: String(systemPrompt || ''),
        messages: [{ role: 'user', content: String(userPrompt || '') }]
      })
    });
    if (!r.ok) continue;
    const d = await r.json();
    const text = (d.content || []).map(c => c.text || '').join('\n').trim();
    if (text) return { ok: true, text, sources: [], modelUsed: 'Claude/' + model };
  }
  throw new Error('Claude unavailable');
}

// Dynamic Live Gemini Model Discovery (auto-adapts to latest Flash models, NEVER crashes on deprecated 2.0-flash!)
let cachedLiveGemModels = null;
let cachedLiveGemAt = 0;

function scoreFlashModel(id) {
  const low = String(id || '').toLowerCase();
  let score = 0;
  if (low.includes('flash')) score += 1200;
  if (low.includes('lite')) score += 60;
  if (low.includes('thinking')) score -= 600;
  if (low.includes('preview') || low.includes('exp')) score -= 25;
  if (low.includes('pro')) score += 50;
  const vm = low.match(/gemini-(\d+)(?:\.(\d+))?/);
  if (vm) score += Number(vm[1]) * 100 + (vm[2] ? Number(vm[2]) * 10 : 0);
  if (low.includes('latest')) score += 15;
  return score;
}

async function getLiveGeminiModels(apiKey) {
  const now = Date.now();
  if (cachedLiveGemModels && cachedLiveGemModels.length && (now - cachedLiveGemAt) < 600000) {
    return [...cachedLiveGemModels];
  }
  const blocked = /(embedding|imagen|veo|aqa|tts|audio|robotics|computer-use|deep-research|gemma|image|live|learnlm|vision|transcribe|translate|customtools|nano|banana|video|music|lyria|chirp|bisect|1\.0|1\.5|2\.0)/i;
  try {
    const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}`);
    if (r.ok) {
      const d = await r.json();
      const usable = (d.models || [])
        .filter(m => Array.isArray(m.supportedGenerationMethods) && m.supportedGenerationMethods.includes('generateContent'))
        .map(m => String(m.name || '').replace(/^models\//, ''))
        .filter(id => id.toLowerCase().startsWith('gemini-') && !blocked.test(id))
        .sort((a, b) => scoreFlashModel(b) - scoreFlashModel(a));
      if (usable.length) {
        cachedLiveGemModels = usable.slice(0, 6);
        cachedLiveGemAt = now;
        return [...cachedLiveGemModels];
      }
    }
  } catch {}
  return ['gemini-2.5-flash', 'gemini-2.5-flash-lite', 'gemini-3.0-flash', 'gemini-3.8-flash'];
}

async function callGeminiPool(parts, opts, env) {
  const keys = splitList(env.GEMINI_KEYS);
  if (!keys.length) throw new Error('Owner server par GEMINI_KEYS configured nahi hai.');
  const startK = (Number(opts?.workerIdx) || 0) % keys.length;
  const models = await getLiveGeminiModels(keys[startK]);
  const triedModels = new Set();
  let lastErr = 'Gemini busy';

  for (let mIdx = 0; mIdx < models.length && triedModels.size < 8; mIdx++) {
    const model = models[mIdx];
    if (triedModels.has(model)) continue;
    triedModels.add(model);

    for (let i = 0; i < keys.length; i++) {
      const apiKey = keys[(startK + i) % keys.length];
      let modelDead = false;
      for (const minimal of [false, true]) {
        const body = { contents: [{ parts }] };
        if (!minimal) {
          const genCfg = { temperature: opts?.useSearch ? 0.2 : 0.25 };
          if (opts?.jsonMode && !opts?.useSearch) genCfg.responseMimeType = 'application/json';
          body.generationConfig = genCfg;
          if (opts?.useSearch) body.tools = [{ google_search: {} }];
        }
        const r = await fetch(
          `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`,
          { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
        );
        if (!r.ok) {
          const errD = await r.json().catch(() => ({}));
          const errMsg = errD.error?.message || `Gemini ${r.status}`;
          lastErr = errMsg;
          // Auto-heal: if Google suggests a newer model (e.g. "use models/gemini-3.8-flash"), queue it immediately!
          const sug = errMsg.match(/use\s+models\/([a-zA-Z0-9._-]+)/i);
          if (sug && sug[1] && !models.includes(sug[1])) {
            models.splice(mIdx + 1, 0, sug[1]);
          }
          if (r.status === 404 || /no longer available|not found|deprecated/i.test(errMsg)) {
            modelDead = true;
            break;
          }
          if (r.status === 400 && !minimal) continue;
          break;
        }
        const d = await r.json();
        const cand = d.candidates?.[0];
        const text = (cand?.content?.parts || []).map(p => p.text || '').join('\n').trim();
        const chunks = cand?.groundingMetadata?.groundingChunks || [];
        const sources = chunks.filter(c => c.web?.uri).map(c => ({ title: c.web.title || 'Web Source', uri: c.web.uri }));
        if (text) return { ok: true, text, sources, modelUsed: model };
      }
      if (modelDead) break;
    }
  }
  throw new Error(lastErr);
}

async function handleAiText(payload, env) {
  const { systemPrompt = '', userPrompt = '', jsonMode = false, providerChoice = 'auto', preferGovSearch = false, workerIdx = 0 } = payload || {};
  const groqKeys = splitList(env.GROQ_KEYS);
  const slots = [];

  if (env.CEREBRAS_KEY) {
    slots.push({ tag: 'cerebras', fn: () => callOpenAICompat('https://api.cerebras.ai/v1/chat/completions', env.CEREBRAS_KEY, 'llama-3.3-70b', systemPrompt, userPrompt, jsonMode) });
  }
  if (groqKeys.length) {
    const gk = groqKeys[(Number(workerIdx) || 0) % groqKeys.length];
    slots.push({ tag: 'groq', fn: () => callOpenAICompat('https://api.groq.com/openai/v1/chat/completions', gk, 'llama-3.3-70b-versatile', systemPrompt, userPrompt, jsonMode) });
    slots.push({ tag: 'groq', fn: () => callOpenAICompat('https://api.groq.com/openai/v1/chat/completions', gk, 'llama-3.1-8b-instant', systemPrompt, userPrompt, jsonMode) });
  }
  if (env.GITHUB_TOKEN) {
    slots.push({ tag: 'github_gpt4o', fn: () => callOpenAICompat('https://models.github.ai/inference/chat/completions', env.GITHUB_TOKEN, 'openai/gpt-4o-mini', systemPrompt, userPrompt, jsonMode) });
    slots.push({ tag: 'github_grok', fn: () => callOpenAICompat('https://models.github.ai/inference/chat/completions', env.GITHUB_TOKEN, 'xai/grok-3-mini', systemPrompt, userPrompt, jsonMode) });
  }
  if (env.OPENROUTER_KEY) {
    slots.push({ tag: 'openrouter', fn: () => callOpenAICompat('https://openrouter.ai/api/v1/chat/completions', env.OPENROUTER_KEY, 'openrouter/free', systemPrompt, userPrompt, jsonMode, { 'X-Title': 'Shubham Exam Quiz Pro' }) });
  }
  if (env.OPENAI_KEY) {
    slots.push({ tag: 'openai', fn: () => callOpenAICompat('https://api.openai.com/v1/chat/completions', env.OPENAI_KEY, 'gpt-4o-mini', systemPrompt, userPrompt, jsonMode) });
  }
  if (env.XAI_KEY) {
    slots.push({ tag: 'xai', fn: () => callOpenAICompat('https://api.x.ai/v1/chat/completions', env.XAI_KEY, 'grok-3-mini', systemPrompt, userPrompt, jsonMode) });
  }
  if (env.PERPLEXITY_KEY) {
    slots.push({ tag: 'perplexity', fn: () => callOpenAICompat('https://api.perplexity.ai/chat/completions', env.PERPLEXITY_KEY, 'sonar', systemPrompt, userPrompt, false) });
  }
  if (env.CLAUDE_KEY) {
    slots.push({ tag: 'claude', fn: () => callClaude(env.CLAUDE_KEY, systemPrompt, userPrompt) });
  }
  if (splitList(env.GEMINI_KEYS).length) {
    slots.push({ tag: 'gemini_live', fn: () => callGeminiPool([{ text: systemPrompt + '\n\n' + userPrompt }], { jsonMode, useSearch: preferGovSearch || providerChoice === 'gemini_live', workerIdx }, env) });
  }

  if (!slots.length) throw new Error('Owner server par koi AI key add nahi hai.');

  const ordered = [
    ...slots.filter(s => s.tag === providerChoice),
    ...slots.filter(s => s.tag !== providerChoice)
  ];

  let lastErr = 'All owner AI slots busy';
  for (const s of ordered) {
    try {
      return await s.fn();
    } catch (e) {
      lastErr = e.message;
    }
  }
  throw new Error(lastErr);
}

async function handleGovSearch(payload, env) {
  const query = String(payload?.query || '').trim().slice(0, 140);
  if (!query) return { ok: true, results: [] };
  const results = [];

  if (env.TAVILY_KEY) {
    try {
      const r = await fetch('https://api.tavily.com/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: env.TAVILY_KEY, query, search_depth: 'basic', max_results: 3, include_domains: GOV_DOMAINS })
      });
      if (r.ok) {
        const d = await r.json();
        (d.results || []).forEach(x => {
          if (x.url && x.content) results.push({ title: '🏛️ ' + (x.title || 'Gov Source'), uri: x.url, snippet: String(x.content).slice(0, 420) });
        });
      }
    } catch {}
  }

  if (!results.length && env.SERPER_KEY) {
    try {
      const r = await fetch('https://google.serper.dev/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-KEY': env.SERPER_KEY },
        body: JSON.stringify({ q: `(site:gov.in OR site:nic.in OR site:rbi.org.in) ${query}`, gl: 'in', num: 3 })
      });
      if (r.ok) {
        const d = await r.json();
        (d.organic || []).slice(0, 3).forEach(x => {
          results.push({ title: '🏛️ ' + (x.title || 'Gov.in Source'), uri: x.link, snippet: String(x.snippet || '') });
        });
      }
    } catch {}
  }
  return { ok: true, results };
}

// SERVER-SIDE OFFICIAL SITES + UNSPLASH / PEXELS / GETTY PHOTOS (ZERO KEY LEAK!)
async function handleWebImages(payload, env) {
  const query = String(payload?.query || '').trim().slice(0, 120);
  const domain = String(payload?.domain || 'general');
  if (!query) return { ok: true, hit: null };

  // 1) Serper Google Images (prioritizes Official Gov Sites, Getty, Unsplash, skips Wikipedia)
  if (env.SERPER_KEY) {
    try {
      const r = await fetch('https://google.serper.dev/images', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-KEY': env.SERPER_KEY },
        body: JSON.stringify({ q: `${query} ${domain === 'general' ? '' : domain} India`, gl: 'in', num: 8 })
      });
      if (r.ok) {
        const d = await r.json();
        const raw = (d.images || []).filter(x => x.imageUrl && !/wikipedia\.org|wikimedia\.org/i.test(`${x.link || ''} ${x.imageUrl}`));
        if (raw.length) {
          const top = raw.slice(0, 4);
          return {
            ok: true,
            hit: {
              imgUrl: top[0].imageUrl,
              photos: top.map(x => ({ imgUrl: x.imageUrl, caption: x.title || query, pageUrl: x.link || x.imageUrl })),
              title: top[0].title || query,
              pageUrl: top[0].link || top[0].imageUrl,
              sourceName: '🏛️ Official / Web (Owner)'
            }
          };
        }
      }
    } catch {}
  }

  // 2) Tavily Official Images
  if (env.TAVILY_KEY) {
    try {
      const r = await fetch('https://api.tavily.com/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          api_key: env.TAVILY_KEY,
          query: `${query} official photograph`,
          search_depth: 'basic',
          max_results: 3,
          include_images: true,
          include_domains: [...GOV_DOMAINS, 'unsplash.com', 'gettyimages.in', 'britannica.com']
        })
      });
      if (r.ok) {
        const d = await r.json();
        const imgs = (d.images || [])
          .map(x => (typeof x === 'string' ? { url: x, desc: query } : { url: x.url, desc: x.description || query }))
          .filter(x => x.url && !/wikipedia\.org|wikimedia\.org/i.test(x.url));
        if (imgs.length) {
          const pageUrl = d.results?.[0]?.url || imgs[0].url;
          return {
            ok: true,
            hit: {
              imgUrl: imgs[0].url,
              photos: imgs.slice(0, 4).map(x => ({ imgUrl: x.url, caption: x.desc || query, pageUrl })),
              title: imgs[0].desc || query,
              pageUrl,
              sourceName: '🏛️ Official Gov (Owner)'
            }
          };
        }
      }
    } catch {}
  }

  // 3) Unsplash Store
  if (env.UNSPLASH_KEY) {
    try {
      const r = await fetch(`https://api.unsplash.com/search/photos?query=${encodeURIComponent(query)}&per_page=4&content_filter=high`, {
        headers: { 'Authorization': 'Client-ID ' + env.UNSPLASH_KEY }
      });
      if (r.ok) {
        const d = await r.json();
        const photos = (d.results || []).map(x => ({
          imgUrl: x.urls?.regular || x.urls?.small,
          caption: x.alt_description || x.description || query,
          pageUrl: x.links?.html || 'https://unsplash.com'
        })).filter(x => x.imgUrl);
        if (photos.length) {
          return { ok: true, hit: { imgUrl: photos[0].imgUrl, photos, title: photos[0].caption, pageUrl: photos[0].pageUrl, sourceName: '📷 Unsplash (Owner)' } };
        }
      }
    } catch {}
  }

  // 4) Pexels Store
  if (env.PEXELS_KEY) {
    try {
      const r = await fetch(`https://api.pexels.com/v1/search?query=${encodeURIComponent(query)}&per_page=4`, {
        headers: { 'Authorization': env.PEXELS_KEY }
      });
      if (r.ok) {
        const d = await r.json();
        const photos = (d.photos || []).map(x => ({
          imgUrl: x.src?.large || x.src?.medium,
          caption: x.alt || query,
          pageUrl: x.url || 'https://www.pexels.com'
        })).filter(x => x.imgUrl);
        if (photos.length) {
          return { ok: true, hit: { imgUrl: photos[0].imgUrl, photos, title: photos[0].caption, pageUrl: photos[0].pageUrl, sourceName: '📸 Pexels (Owner)' } };
        }
      }
    } catch {}
  }

  return { ok: true, hit: null };
}

// SERVER-SIDE FAST AI IMAGE GENERATION (POLLINATIONS / TOGETHER / FAL / SEEDREAM / OPENAI / GEMINI — ZERO KEY LEAK!)
async function handleAiImage(payload, env) {
  const prompt = String(payload?.prompt || '').trim().slice(0, 600);
  const subject = String(payload?.subject || 'Topic').slice(0, 80);
  const want = String(payload?.engine || 'auto').toLowerCase();
  if (!prompt) return { ok: false, error: 'Prompt missing' };
  const diagErrors = [];

  const done = (imgUrl, tag, src) => ({
    ok: true,
    hit: {
      imgUrl,
      photos: [{ imgUrl, caption: `${subject} (${tag})` }],
      title: subject,
      sourceName: src,
      isAiGenerated: true
    }
  });

  async function tryPollinations(forceM = null) {
    if (!env.POLLINATIONS_KEY) return null;
    const models = forceM ? [forceM, 'flux'] : ['flux', 'zimage', 'seedream', 'gptimage'];
    for (const m of Array.from(new Set(models))) {
      try {
        const u = `https://gen.pollinations.ai/image/${encodeURIComponent(prompt.slice(0, 320))}?model=${encodeURIComponent(m)}&width=768&height=512&nologo=true`;
        const r = await fetch(u, { headers: { 'Authorization': 'Bearer ' + env.POLLINATIONS_KEY } });
        if (r.ok && (r.headers.get('content-type') || '').startsWith('image/')) {
          const mime = r.headers.get('content-type').split(';')[0];
          const b64 = arrayBufferToBase64(await r.arrayBuffer());
          return done(`data:${mime};base64,${b64}`, `Pollinations ${m}`, `🌸 AI (${m})`);
        }
        diagErrors.push(`Pol(${m}):${r.status}`);
      } catch (e) { diagErrors.push(`Pol(${m}):err`); }
    }
    return null;
  }

  async function tryTogether() {
    if (!env.TOGETHER_KEY) return null;
    for (const m of ['black-forest-labs/FLUX.1-schnell-Free', 'black-forest-labs/FLUX.1-schnell']) {
      try {
        const r = await fetch('https://api.together.xyz/v1/images/generations', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + env.TOGETHER_KEY },
          body: JSON.stringify({ model: m, prompt, width: 1024, height: 768, steps: 4, response_format: 'b64_json' })
        });
        if (!r.ok) { diagErrors.push(`Together:${r.status}`); continue; }
        const d = await r.json();
        const url = d.data?.[0]?.url || (d.data?.[0]?.b64_json ? 'data:image/png;base64,' + d.data[0].b64_json : '');
        if (url) return done(url, 'Together FLUX', '⚡ FLUX (Owner)');
      } catch {}
    }
    return null;
  }

  async function tryFal(preferSeedream = false) {
    if (!env.FAL_KEY) return null;
    const models = preferSeedream
      ? ['fal-ai/bytedance/seedream/v3/text-to-image', 'fal-ai/flux/schnell']
      : ['fal-ai/flux/schnell', 'fal-ai/bytedance/seedream/v3/text-to-image'];
    for (const m of models) {
      try {
        const r = await fetch(`https://fal.run/${m}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Authorization': 'Key ' + env.FAL_KEY },
          body: JSON.stringify({ prompt, image_size: 'landscape_4_3', num_images: 1 })
        });
        if (!r.ok) { diagErrors.push(`Fal:${r.status}`); continue; }
        const d = await r.json();
        if (d.images?.[0]?.url) return done(d.images[0].url, m.split('/').pop(), '🚀 Fal AI (Owner)');
      } catch {}
    }
    return null;
  }

  async function tryOpenAI() {
    if (!env.OPENAI_KEY) return null;
    for (const model of ['gpt-image-1-mini', 'gpt-image-1', 'dall-e-3']) {
      try {
        const body = model.startsWith('gpt-image')
          ? { model, prompt, size: '1024x1024', quality: 'medium' }
          : { model, prompt, size: '1024x1024', response_format: 'url' };
        const r = await fetch('https://api.openai.com/v1/images/generations', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + env.OPENAI_KEY },
          body: JSON.stringify(body)
        });
        if (!r.ok) { diagErrors.push(`OpenAI:${r.status}`); continue; }
        const d = await r.json();
        const url = d.data?.[0]?.url || (d.data?.[0]?.b64_json ? 'data:image/png;base64,' + d.data[0].b64_json : '');
        if (url) return done(url, model, `🤖 ${model} (Owner)`);
      } catch {}
    }
    return null;
  }

  async function tryGeminiImg() {
    const keys = splitList(env.GEMINI_KEYS);
    if (!keys.length) return null;
    for (const key of keys.slice(0, 2)) {
      for (const im of ['gemini-2.5-flash-image', 'gemini-2.5-flash-image-preview']) {
        try {
          const r = await fetch(
            `https://generativelanguage.googleapis.com/v1beta/models/${im}:generateContent?key=${encodeURIComponent(key)}`,
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }], generationConfig: { responseModalities: ['IMAGE', 'TEXT'] } })
            }
          );
          if (!r.ok) continue;
          const d = await r.json();
          const imgPart = (d.candidates?.[0]?.content?.parts || []).find(p => p.inlineData?.data || p.inline_data?.data);
          if (imgPart) {
            const idata = imgPart.inlineData || imgPart.inline_data;
            const mime = idata.mimeType || idata.mime_type || 'image/png';
            return done(`data:${mime};base64,${idata.data}`, 'Gemini Image', '🔵 Gemini AI (Owner)');
          }
        } catch {}
      }
    }
    return null;
  }

  let pipe = [];
  if (want === 'gptimage') pipe = [() => tryPollinations('gptimage'), tryOpenAI, tryGeminiImg];
  else if (want === 'seedream') pipe = [() => tryPollinations('seedream'), () => tryFal(true), tryTogether, tryGeminiImg];
  else if (want === 'flux') pipe = [tryTogether, () => tryPollinations('flux'), () => tryFal(false)];
  else if (want === 'gemini') pipe = [tryGeminiImg, () => tryPollinations('flux'), tryTogether];
  else pipe = [() => tryPollinations(null), tryTogether, () => tryFal(false), tryOpenAI, tryGeminiImg];

  for (const fn of pipe) {
    const res = await fn();
    if (res) return res;
  }
  return { ok: true, hit: null, diagErrors };
}


// ==================== CLOUD ACCOUNT AUTH (GMAIL OR MOBILE NUMBER • NO OTP • PBKDF2-SHA256) & KV MULTI-DEVICE SYNC ====================
const SESSION_TTL_SEC = 60 * 60 * 24 * 180; // 180 days persistent login

function normalizeIdentifier(raw) {
  const s = String(raw || '').trim();
  if (!s || s.length > 120) return null;
  if (s.includes('@')) {
    const email = s.toLowerCase();
    if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
      return { key: email, display: email, type: 'email' };
    }
    return null;
  }
  // Mobile number normalization (supports 9876543210, +91 98765-43210, 09876543210, international 10-15 digits)
  let digits = s.replace(/[\s\-().+]/g, '');
  if (!/^\d+$/.test(digits)) return null;
  if (digits.length === 11 && digits.startsWith('0')) digits = digits.slice(1);
  else if (digits.length === 12 && digits.startsWith('91')) digits = digits.slice(2);
  if (digits.length < 10 || digits.length > 15) return null;
  return { key: `phone:${digits}`, display: digits, type: 'phone' };
}

function bytesToHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const clean = String(hex || '').trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function randomHex(byteLen = 24) {
  const arr = new Uint8Array(byteLen);
  crypto.getRandomValues(arr);
  return bytesToHex(arr);
}

async function hashPasswordPBKDF2(password, saltHex) {
  const enc = new TextEncoder();
  const keyMat = await crypto.subtle.importKey('raw', enc.encode(String(password)), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: 100000, hash: 'SHA-256' },
    keyMat,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

function timingSafeEqualStr(a, b) {
  const sa = String(a || '');
  const sb = String(b || '');
  if (sa.length !== sb.length) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i++) diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  return diff === 0;
}

function getBearerToken(request) {
  const auth = request.headers.get('Authorization') || '';
  if (auth.toLowerCase().startsWith('bearer ')) return auth.slice(7).trim();
  return (request.headers.get('X-Sync-Token') || '').trim();
}

async function createUserSession(env, userKey, displayId) {
  const token = randomHex(32);
  await env.QUIZ_SYNC_KV.put(`sess:${token}`, JSON.stringify({ key: userKey, email: userKey, display: displayId, createdAt: Date.now() }), {
    expirationTtl: SESSION_TTL_SEC
  });
  return token;
}

async function resolveAuthSession(request, env) {
  if (!env.QUIZ_SYNC_KV) return { error: 'KV_NOT_BOUND' };
  const token = getBearerToken(request);
  if (!token || token.length < 20) return null;
  const raw = await env.QUIZ_SYNC_KV.get(`sess:${token}`);
  if (!raw) return null;
  try {
    const sess = JSON.parse(raw);
    const key = sess?.key || sess?.email;
    if (!key) return null;
    return { token, key, display: sess.display || key.replace(/^phone:/, '') };
  } catch {
    return null;
  }
}

async function handleCloudAuthAndSync(url, request, env) {
  if (!env.QUIZ_SYNC_KV) {
    return jsonRes({
      ok: false,
      code: 'KV_NOT_BOUND',
      error: 'KV_NOT_BOUND',
      message: 'Cloudflare Worker mein QUIZ_SYNC_KV storage bind nahi hai!'
    }, 503);
  }

  // 1) REGISTER (Direct Gmail OR Mobile Number + Password — No OTP)
  if (url.pathname === '/auth/register' && request.method === 'POST') {
    const body = await request.json().catch(() => ({}));
    const ident = normalizeIdentifier(body.identifier || body.email);
    const password = String(body.password || '');

    if (!ident) return jsonRes({ ok: false, code: 'INVALID_ID', error: 'Enter a valid Gmail or 10-digit Mobile Number.' }, 400);
    if (password.length < 4) return jsonRes({ ok: false, code: 'SHORT_PASS', error: 'Password must be at least 4 characters.' }, 400);

    const defaultName = ident.type === 'email' ? ident.display.split('@')[0] : ('User ' + ident.display.slice(-4));
    const name = String(body.name || '').trim().slice(0, 40) || defaultName;

    const existing = await env.QUIZ_SYNC_KV.get(`user:${ident.key}`);
    if (existing) {
      return jsonRes({ ok: false, code: 'ALREADY_EXISTS', error: 'Account already exists. Please Login.' }, 409);
    }

    const salt = randomHex(16);
    const hash = await hashPasswordPBKDF2(password, salt);
    const userRec = { key: ident.key, email: ident.display, identifier: ident.display, type: ident.type, name, salt, hash, createdAt: Date.now() };
    await env.QUIZ_SYNC_KV.put(`user:${ident.key}`, JSON.stringify(userRec));

    const token = await createUserSession(env, ident.key, ident.display);
    return jsonRes({ ok: true, token, user: { email: ident.display, identifier: ident.display, type: ident.type, name }, data: null });
  }

  // 2) LOGIN (Direct Gmail OR Mobile Number + Password — Returns Token + Cloud Data in 1 Fast Call)
  if (url.pathname === '/auth/login' && request.method === 'POST') {
    const body = await request.json().catch(() => ({}));
    const ident = normalizeIdentifier(body.identifier || body.email);
    const password = String(body.password || '');

    if (!ident) return jsonRes({ ok: false, code: 'INVALID_ID', error: 'Enter a valid Gmail or 10-digit Mobile Number.' }, 400);
    if (!password) return jsonRes({ ok: false, code: 'SHORT_PASS', error: 'Enter your password.' }, 400);

    // Brute-force Rate-Limit Check (5 failed tries -> 10 min lock)
    const rlKey = `rl:${ident.key}`;
    const rawRl = await env.QUIZ_SYNC_KV.get(rlKey);
    let rl = { count: 0, lockedUntil: 0 };
    if (rawRl) { try { rl = JSON.parse(rawRl); } catch {} }
    if (rl.lockedUntil && Date.now() < rl.lockedUntil) {
      const waitMin = Math.max(1, Math.ceil((rl.lockedUntil - Date.now()) / 60000));
      return jsonRes({ ok: false, code: 'RATE_LIMITED', waitMin, error: `Too many wrong attempts. Try again in ${waitMin} min.` }, 429);
    }

    const rawUser = await env.QUIZ_SYNC_KV.get(`user:${ident.key}`);
    if (!rawUser) {
      return jsonRes({ ok: false, code: 'NOT_FOUND', error: 'No account found. Please Create Account first.' }, 401);
    }

    let userRec;
    try { userRec = JSON.parse(rawUser); } catch { return jsonRes({ ok: false, code: 'SERVER_ERR', error: 'Account data corrupt.' }, 500); }

    const checkHash = await hashPasswordPBKDF2(password, userRec.salt);
    if (!timingSafeEqualStr(checkHash, userRec.hash)) {
      const nextCount = (rl.count || 0) + 1;
      const lockedUntil = nextCount >= 5 ? (Date.now() + 10 * 60 * 1000) : 0;
      await env.QUIZ_SYNC_KV.put(rlKey, JSON.stringify({ count: nextCount >= 5 ? 0 : nextCount, lockedUntil }), { expirationTtl: 660 });
      if (lockedUntil) {
        return jsonRes({ ok: false, code: 'RATE_LIMITED', waitMin: 10, error: '5 wrong attempts. Account login locked for 10 minutes.' }, 429);
      }
      return jsonRes({ ok: false, code: 'WRONG_PASS', attemptsLeft: Math.max(1, 5 - nextCount), error: 'Incorrect password.' }, 401);
    }
    if (rawRl) await env.QUIZ_SYNC_KV.delete(rlKey);

    const disp = userRec.identifier || userRec.email || ident.display;
    const token = await createUserSession(env, ident.key, disp);
    const rawData = await env.QUIZ_SYNC_KV.get(`data:${ident.key}`);
    let data = null;
    if (rawData) { try { data = JSON.parse(rawData); } catch {} }

    return jsonRes({
      ok: true,
      token,
      user: { email: disp, identifier: disp, type: userRec.type || ident.type, name: userRec.name || disp.split('@')[0] },
      data
    });
  }

  // 3) LOGOUT
  if (url.pathname === '/auth/logout' && request.method === 'POST') {
    const token = getBearerToken(request);
    if (token) await env.QUIZ_SYNC_KV.delete(`sess:${token}`);
    return jsonRes({ ok: true });
  }

  // 3B) CHANGE PASSWORD (Requires active session + old password)
  if (url.pathname === '/auth/change-password' && request.method === 'POST') {
    const sess = await resolveAuthSession(request, env);
    if (!sess || sess.error) return jsonRes({ ok: false, code: 'SESSION_EXPIRED', error: 'Session expired.' }, 401);
    const body = await request.json().catch(() => ({}));
    const oldPassword = String(body.oldPassword || '');
    const newPassword = String(body.newPassword || '');
    if (newPassword.length < 4) return jsonRes({ ok: false, code: 'SHORT_PASS', error: 'New password must be at least 4 characters.' }, 400);

    const rawUser = await env.QUIZ_SYNC_KV.get(`user:${sess.key}`);
    if (!rawUser) return jsonRes({ ok: false, code: 'NOT_FOUND', error: 'User not found.' }, 404);
    const userRec = JSON.parse(rawUser);
    const oldHash = await hashPasswordPBKDF2(oldPassword, userRec.salt);
    if (!timingSafeEqualStr(oldHash, userRec.hash)) {
      return jsonRes({ ok: false, code: 'WRONG_PASS', error: 'Current password is incorrect.' }, 401);
    }
    const newSalt = randomHex(16);
    userRec.salt = newSalt;
    userRec.hash = await hashPasswordPBKDF2(newPassword, newSalt);
    userRec.pwChangedAt = Date.now();
    await env.QUIZ_SYNC_KV.put(`user:${sess.key}`, JSON.stringify(userRec));
    return jsonRes({ ok: true });
  }

  // 4) SYNC PULL (Download latest cloud snapshot)
  if (url.pathname === '/sync/pull' && request.method === 'GET') {
    const sess = await resolveAuthSession(request, env);
    if (!sess || sess.error) return jsonRes({ ok: false, code: 'SESSION_EXPIRED', error: 'SESSION_EXPIRED', message: 'Session expired. Please login again.' }, 401);

    const [rawUser, rawData] = await Promise.all([
      env.QUIZ_SYNC_KV.get(`user:${sess.key}`),
      env.QUIZ_SYNC_KV.get(`data:${sess.key}`)
    ]);
    let user = { email: sess.display, identifier: sess.display, name: sess.display.includes('@') ? sess.display.split('@')[0] : ('User ' + sess.display.slice(-4)) };
    if (rawUser) {
      try {
        const u = JSON.parse(rawUser);
        const disp = u.identifier || u.email || sess.display;
        user = { email: disp, identifier: disp, type: u.type || 'email', name: u.name || user.name };
      } catch {}
    }
    let data = null;
    if (rawData) { try { data = JSON.parse(rawData); } catch {} }
    return jsonRes({ ok: true, user, data, bytes: rawData ? rawData.length : 0, limitBytes: 20 * 1024 * 1024 });
  }

  // 5) SYNC PUSH (Save latest local snapshot to Cloudflare KV)
  if (url.pathname === '/sync/push' && request.method === 'POST') {
    const sess = await resolveAuthSession(request, env);
    if (!sess || sess.error) return jsonRes({ ok: false, code: 'SESSION_EXPIRED', error: 'SESSION_EXPIRED', message: 'Session expired. Please login again.' }, 401);

    const body = await request.json().catch(() => null);
    if (!body || typeof body.data !== 'object' || !body.data) {
      return jsonRes({ ok: false, code: 'INVALID_PAYLOAD', error: 'Invalid sync payload.' }, 400);
    }

    const updatedAt = Date.now();
    const payloadToStore = {
      history: Array.isArray(body.data.history) ? body.data.history : [],
      tests: Array.isArray(body.data.tests) ? body.data.tests : [],
      mistakes: Array.isArray(body.data.mistakes) ? body.data.mistakes : [],
      bookmarks: Array.isArray(body.data.bookmarks) ? body.data.bookmarks : [],
      results: Array.isArray(body.data.results) ? body.data.results : [],
      deletedIds: (body.data.deletedIds && typeof body.data.deletedIds === 'object') ? body.data.deletedIds : {},
      progressMap: (body.data.progressMap && typeof body.data.progressMap === 'object') ? body.data.progressMap : {},
      dailyLog: (body.data.dailyLog && typeof body.data.dailyLog === 'object') ? body.data.dailyLog : null,
      streak: body.data.streak || null,
      prefs: body.data.prefs || null,
      updatedAt
    };

    const serialized = JSON.stringify(payloadToStore);
    if (serialized.length > 20 * 1024 * 1024) {
      return jsonRes({ ok: false, code: 'LIMIT_EXCEEDED', error: 'Sync data limit (20MB) exceeded.' }, 413);
    }

    await env.QUIZ_SYNC_KV.put(`data:${sess.key}`, serialized);
    return jsonRes({ ok: true, updatedAt, bytes: serialized.length, limitBytes: 20 * 1024 * 1024 });
  }

  return null;
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);

    // Public health ping so owner.html & app can verify server + KV status
    if (url.pathname === '/ping' && request.method === 'GET') {
      const kvCodes = await getKvAccessCodes(env);
      return jsonRes({
        ok: true,
        service: 'Shubham Exam Quiz Pro Server v20',
        owner: OWNER_NAME,
        codesConfigured: splitList(env.ACCESS_CODES).length > 0 || kvCodes.length > 0,
        cloudSyncReady: !!env.QUIZ_SYNC_KV,
        ownerManagerReady: !!(env.QUIZ_SYNC_KV && env.OWNER_PIN)
      });
    }

    // Owner 1-Click Dynamic Access Code Manager (Protected by OWNER_PIN)
    if (url.pathname === '/owner/codes') {
      try {
        return await handleOwnerCodesApi(url, request, env);
      } catch (err) {
        return jsonRes({ ok: false, error: err.message || 'Owner API error' }, 500);
      }
    }

    // Cloud Account Auth & Multi-Device Sync Routes (Independent of Shared AI ACCESS_CODES)
    if (url.pathname.startsWith('/auth/') || url.pathname.startsWith('/sync/')) {
      try {
        const res = await handleCloudAuthAndSync(url, request, env);
        if (res) return res;
      } catch (err) {
        return jsonRes({ ok: false, error: err.message || 'Cloud sync error' }, 500);
      }
    }

    const code = request.headers.get('X-Access-Code') || url.searchParams.get('code') || '';
    const authRes = await isCodeAuthorizedAsync(code, env);

    if (!authRes.ok) {
      const msg = authRes.reason === 'EXPIRED'
        ? `Aapka shared access pass expire ho chuka hai. Owner (${OWNER_NAME}) se naya pass lein ya apni free API keys dalein.`
        : (authRes.hasAny !== false
          ? `Owner (${OWNER_NAME}) ne aapka shared access code band kar diya hai ya code galat hai. Ab Settings mein apni khud ki free API keys dalein.`
          : `Cloudflare Worker mein koi access code configured nahi hai.`);
      return jsonRes({ ok: false, error: 'ACCESS_REVOKED', reason: authRes.reason, message: msg }, 403);
    }

    if (url.pathname === '/status' && request.method === 'GET') {
      return jsonRes({
        ok: true,
        owner: OWNER_NAME,
        providers: getActiveProviderLabels(env)
      });
    }

    if (url.pathname === '/proxy' && request.method === 'POST') {
      try {
        const { action, payload } = await request.json();
        if (action === 'ai_text') return jsonRes(await handleAiText(payload, env));
        if (action === 'gemini_vision') return jsonRes(await callGeminiPool(payload?.parts || [], payload?.opts || {}, env));
        if (action === 'gov_search') return jsonRes(await handleGovSearch(payload, env));
        if (action === 'web_images') return jsonRes(await handleWebImages(payload, env));
        if (action === 'ai_image') return jsonRes(await handleAiImage(payload, env));
        return jsonRes({ ok: false, error: 'Unknown action: ' + action }, 400);
      } catch (err) {
        return jsonRes({ ok: false, error: err.message || 'Server error' }, 500);
      }
    }

    return jsonRes({ ok: true, service: 'Shubham Exam Quiz Pro Shared Access & Sync Server', owner: OWNER_NAME });
  }
};
