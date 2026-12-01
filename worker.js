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
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Sync-Token, X-Access-Code, X-Owner-Key, X-Owner-Id, X-Pass-Pin',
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

// ==================== OWNER STEALTH SECURITY GATE: 3 WRONG TRIES = 60 MIN HARD BLOCK ====================
const OWNER_MAX_TRIES = 3;
const OWNER_BLOCK_MS = 60 * 60 * 1000; // 60 minutes

async function verifyOwnerAccess(request, env) {
  if (!env.QUIZ_SYNC_KV) {
    return { ok: false, res: jsonRes({ ok: false, error: 'QUIZ_SYNC_KV not bound in Worker.' }, 503) };
  }
  const configuredPin = String(env.OWNER_PIN || '').trim();
  const configuredId = String(env.OWNER_ID || '').trim().toLowerCase();
  if (!configuredPin) {
    return {
      ok: false,
      res: jsonRes({
        ok: false,
        code: 'OWNER_PIN_NOT_SET',
        error: 'Cloudflare Worker Settings → Variables & Secrets mein OWNER_PIN (Secret) add karein.'
      }, 503)
    };
  }

  const clientIp = (request.headers.get('CF-Connecting-IP') || 'unknown').replace(/[^a-zA-Z0-9.:_-]/g, '').slice(0, 64);
  const ipKey = `rl:owner_ip:${clientIp}`;
  const globKey = 'rl:owner_global';

  const [rawIp, rawGlob] = await Promise.all([
    env.QUIZ_SYNC_KV.get(ipKey),
    env.QUIZ_SYNC_KV.get(globKey)
  ]);

  let ipRec = { count: 0, lockedUntil: 0 };
  let glRec = { count: 0, lockedUntil: 0 };
  if (rawIp) { try { ipRec = JSON.parse(rawIp); } catch {} }
  if (rawGlob) { try { glRec = JSON.parse(rawGlob); } catch {} }

  const activeLockUntil = Math.max(Number(ipRec.lockedUntil) || 0, Number(glRec.lockedUntil) || 0);
  if (activeLockUntil > Date.now()) {
    const waitMin = Math.max(1, Math.ceil((activeLockUntil - Date.now()) / 60000));
    return {
      ok: false,
      res: jsonRes({
        ok: false,
        code: 'OWNER_LOCKED',
        lockedUntil: activeLockUntil,
        waitMin,
        error: `🔒 3 baar galat credentials! Security ke liye ${waitMin} minute ke liye BLOCK kar diya gaya hai.`
      }, 429)
    };
  }

  const suppliedPin = String(request.headers.get('X-Owner-Key') || '').trim();
  const suppliedId = String(request.headers.get('X-Owner-Id') || '').trim().toLowerCase();

  const pinMatch = !!(suppliedPin && timingSafeEqualStr(suppliedPin, configuredPin));
  const idMatch = configuredId ? !!(suppliedId && timingSafeEqualStr(suppliedId, configuredId)) : true;

  if (!pinMatch || !idMatch) {
    const nextIp = (Number(ipRec.count) || 0) + 1;
    const nextGl = (Number(glRec.count) || 0) + 1;
    const hitLimit = nextIp >= OWNER_MAX_TRIES || nextGl >= OWNER_MAX_TRIES;
    const lockedUntil = hitLimit ? (Date.now() + OWNER_BLOCK_MS) : 0;
    const ttl = 3660;

    await Promise.all([
      env.QUIZ_SYNC_KV.put(ipKey, JSON.stringify({ count: hitLimit ? 0 : nextIp, lockedUntil }), { expirationTtl: ttl }),
      env.QUIZ_SYNC_KV.put(globKey, JSON.stringify({ count: hitLimit ? 0 : nextGl, lockedUntil }), { expirationTtl: ttl })
    ]);

    if (hitLimit) {
      return {
        ok: false,
        res: jsonRes({
          ok: false,
          code: 'OWNER_LOCKED',
          lockedUntil,
          waitMin: 60,
          error: '🔒 3 baar lagatar galat ID/PIN! Panel 60 minute ke liye BLOCK ho gaya hai.'
        }, 429)
      };
    }

    const left = Math.max(1, OWNER_MAX_TRIES - Math.max(nextIp, nextGl));
    return {
      ok: false,
      res: jsonRes({
        ok: false,
        code: 'BAD_OWNER_AUTH',
        attemptsLeft: left,
        error: `❌ Galat Owner ID ya PIN! Sirf ${left} try bacha hai (3 galat par 60 min block).`
      }, 401)
    };
  }

  // Valid login -> reset any prior strikes immediately!
  if (rawIp || rawGlob) {
    await Promise.all([
      rawIp ? env.QUIZ_SYNC_KV.delete(ipKey) : Promise.resolve(),
      rawGlob ? env.QUIZ_SYNC_KV.delete(globKey) : Promise.resolve()
    ]);
  }
  return { ok: true, ownerIdConfigured: !!configuredId };
}

async function handleOwnerCodesApi(url, request, env) {
  const guard = await verifyOwnerAccess(request, env);
  if (!guard.ok) return guard.res;

  const envCodes = splitList(env.ACCESS_CODES);
  let kvCodes = await getKvAccessCodes(env);

  if (request.method === 'GET') {
    return jsonRes({ ok: true, kvCodes, envCodes, ownerIdConfigured: guard.ownerIdConfigured });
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

// ==================== CENTRAL OWNER API KEY VAULT v21.1 (LIVE DEEP AUTO-DETECT + MULTI-KEY POOL) ====================
const SUPPORTED_KV_PROVIDERS = new Set([
  'groq', 'gemini', 'github', 'cerebras', 'openrouter', 'mistral', 'sambanova',
  'nvidia', 'cohere', 'huggingface', 'deepseek', 'openai', 'xai', 'perplexity',
  'claude', 'tavily', 'serper', 'unsplash', 'pexels', 'pollinations', 'together',
  'fal', 'seedream', 'custom'
]);

async function getKvApiKeys(env) {
  if (!env.QUIZ_SYNC_KV) return [];
  try {
    const raw = await env.QUIZ_SYNC_KV.get('owner:api_keys');
    const arr = raw ? JSON.parse(raw) : [];
    return Array.isArray(arr) ? arr : [];
  } catch { return []; }
}

function maskApiKeySafe(k) {
  const s = String(k || '').trim();
  if (s.length <= 10) return '••••••••';
  return s.slice(0, 6) + '••••••' + s.slice(-4);
}

function listStaticEnvProviders(env) {
  const out = [];
  if (splitList(env.GROQ_KEYS).length) out.push(`Groq (${splitList(env.GROQ_KEYS).length})`);
  if (splitList(env.GEMINI_KEYS).length) out.push(`Gemini (${splitList(env.GEMINI_KEYS).length})`);
  if (env.GITHUB_TOKEN) out.push('GitHub');
  if (env.CEREBRAS_KEY) out.push('Cerebras');
  if (env.OPENROUTER_KEY) out.push('OpenRouter');
  if (env.MISTRAL_KEY) out.push('Mistral');
  if (env.SAMBANOVA_KEY) out.push('SambaNova');
  if (env.NVIDIA_KEY) out.push('Nvidia NIM');
  if (env.COHERE_KEY) out.push('Cohere');
  if (env.HUGGINGFACE_KEY) out.push('HuggingFace');
  if (env.DEEPSEEK_KEY) out.push('DeepSeek');
  if (env.OPENAI_KEY) out.push('OpenAI');
  if (env.XAI_KEY) out.push('Grok xAI');
  if (env.PERPLEXITY_KEY) out.push('Perplexity');
  if (env.CLAUDE_KEY) out.push('Claude');
  if (env.TAVILY_KEY) out.push('Tavily');
  if (env.SERPER_KEY) out.push('Serper');
  if (env.UNSPLASH_KEY) out.push('Unsplash');
  if (env.PEXELS_KEY) out.push('Pexels');
  if (env.POLLINATIONS_KEY) out.push('Pollinations');
  if (env.TOGETHER_KEY) out.push('Together');
  if (env.FAL_KEY) out.push('Fal.ai');
  if (env.SEEDREAM_KEY) out.push('Seedream');
  return out;
}

// Merges static Cloudflare Secrets + ALL active owner.html KV keys (supports multiple keys for EVERY provider!)
async function buildEffectiveEnv(env) {
  const kvAll = await getKvApiKeys(env);
  const activeKv = kvAll.filter(x => x && x.active !== false && x.apiKey);
  const eff = { ...env, _kvEntries: activeKv, _pools: {} };

  const mergeArr = (baseVal, prov) => {
    const base = splitList(baseVal);
    const extra = activeKv.filter(x => x.provider === prov).map(x => String(x.apiKey).trim());
    return Array.from(new Set([...extra, ...base]));
  };

  const provToEnv = {
    groq: 'GROQ_KEYS', gemini: 'GEMINI_KEYS', github: 'GITHUB_TOKEN', cerebras: 'CEREBRAS_KEY',
    openrouter: 'OPENROUTER_KEY', mistral: 'MISTRAL_KEY', sambanova: 'SAMBANOVA_KEY',
    nvidia: 'NVIDIA_KEY', cohere: 'COHERE_KEY', huggingface: 'HUGGINGFACE_KEY',
    deepseek: 'DEEPSEEK_KEY', openai: 'OPENAI_KEY', xai: 'XAI_KEY', perplexity: 'PERPLEXITY_KEY',
    claude: 'CLAUDE_KEY', tavily: 'TAVILY_KEY', serper: 'SERPER_KEY',
    unsplash: 'UNSPLASH_KEY', pexels: 'PEXELS_KEY', pollinations: 'POLLINATIONS_KEY',
    together: 'TOGETHER_KEY', fal: 'FAL_KEY', seedream: 'SEEDREAM_KEY'
  };

  for (const [prov, envKey] of Object.entries(provToEnv)) {
    const arr = mergeArr(env[envKey], prov);
    eff._pools[prov] = arr;
    if (prov === 'groq' || prov === 'gemini') eff[envKey] = arr.join(',');
    else eff[envKey] = arr[0] || '';
  }
  return eff;
}

async function fetchTimed(url, init = {}, ms = 5500) {
  const ctrl = new AbortController();
  const tid = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { ...init, signal: ctrl.signal });
  } finally {
    clearTimeout(tid);
  }
}

function detectProviderByPrefixFast(rawKey) {
  const k = String(rawKey || '').trim();
  if (k.length < 8) return null;
  if (/^(github_pat_|ghp_|gho_|ghu_)/i.test(k)) return 'github';
  if (/^gsk_/i.test(k)) return 'groq';
  if (/^(AIza|AQ\.)/.test(k)) return 'gemini';
  if (/^tvly-/i.test(k)) return 'tavily';
  if (/^csk-/i.test(k)) return 'cerebras';
  if (/^sk-or-/i.test(k)) return 'openrouter';
  if (/^xai-/i.test(k)) return 'xai';
  if (/^pplx-/i.test(k)) return 'perplexity';
  if (/^sk-ant-/i.test(k)) return 'claude';
  if (/^nvapi-/i.test(k)) return 'nvidia';
  if (/^hf_/i.test(k)) return 'huggingface';
  if (/^sk-proj-/i.test(k)) return 'openai';
  if (/^tgp_v1_/i.test(k)) return 'together';
  if (/^fal_/i.test(k) || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9a-f]{16,}$/i.test(k)) return 'fal';
  if (/^pk_[A-Za-z0-9_-]{8,}$/.test(k)) return 'pollinations';
  return null;
}

// LIVE DEEP SERVER AUTO-DETECTOR: Identifies ANY API key even WITHOUT popular/known prefixes (Mistral, Cohere, SambaNova, DeepSeek, Unsplash, Pexels, Serper, Together, Pollinations, Seedream, etc.)!
async function detectProviderDeepOnServer(rawKey) {
  const k = String(rawKey || '').trim();
  if (!k || k.length < 8) return { ok: false, error: 'Key bahut chhoti hai.' };

  // Phase 1: Instant unmistakable prefix + live verify
  const fastP = detectProviderByPrefixFast(k);
  if (fastP) {
    const v = await testSingleKeyOnServer({ provider: fastP, apiKey: k });
    return { ok: true, provider: fastP, verified: v.ok, info: v.info, method: 'prefix' };
  }

  // Phase 2: Parallel Live Probing across ALL non-prefixed / ambiguous providers!
  const probes = [];
  const addGetProbe = (provider, url, headers) => {
    probes.push((async () => {
      try {
        const r = await fetchTimed(url, { headers }, 5500);
        if (r.ok) return { provider, info: `${provider.toUpperCase()} Verified Live` };
      } catch {}
      return null;
    })());
  };

  if (/^sk-[A-Za-z0-9_-]{16,}$/.test(k)) {
    // Ambiguous sk-... could be OpenAI, DeepSeek, or OpenRouter
    addGetProbe('openai', 'https://api.openai.com/v1/models', { 'Authorization': 'Bearer ' + k });
    addGetProbe('deepseek', 'https://api.deepseek.com/models', { 'Authorization': 'Bearer ' + k });
    addGetProbe('openrouter', 'https://openrouter.ai/api/v1/auth/key', { 'Authorization': 'Bearer ' + k });
    addGetProbe('mistral', 'https://api.mistral.ai/v1/models', { 'Authorization': 'Bearer ' + k });
  } else if (/^sk_[A-Za-z0-9_-]{8,}$/.test(k)) {
    // Pollinations secret key (sk_...)
    probes.push((async () => {
      try {
        const r = await fetchTimed('https://gen.pollinations.ai/v1/models', { headers: { 'Authorization': 'Bearer ' + k } }, 5000);
        if (r.ok || r.status === 404) return { provider: 'pollinations', info: 'Pollinations AI Image Key' };
      } catch {}
      return { provider: 'pollinations', info: 'Pollinations Key (sk_)' };
    })());
  } else {
    // Unknown / prefix-less keys (Mistral, SambaNova, Cohere, Together, Unsplash, Pexels, Nvidia, Serper, Seedream, etc.)
    addGetProbe('mistral', 'https://api.mistral.ai/v1/models', { 'Authorization': 'Bearer ' + k });
    addGetProbe('sambanova', 'https://api.sambanova.ai/v1/models', { 'Authorization': 'Bearer ' + k });
    addGetProbe('cohere', 'https://api.cohere.ai/v1/models', { 'Authorization': 'Bearer ' + k });
    addGetProbe('together', 'https://api.together.xyz/v1/models', { 'Authorization': 'Bearer ' + k });
    addGetProbe('unsplash', 'https://api.unsplash.com/search/photos?query=india&per_page=1', { 'Authorization': 'Client-ID ' + k });
    addGetProbe('pexels', 'https://api.pexels.com/v1/search?query=india&per_page=1', { 'Authorization': k });
    addGetProbe('groq', 'https://api.groq.com/openai/v1/models', { 'Authorization': 'Bearer ' + k });
    addGetProbe('cerebras', 'https://api.cerebras.ai/v1/models', { 'Authorization': 'Bearer ' + k });
    addGetProbe('nvidia', 'https://integrate.api.nvidia.com/v1/models', { 'Authorization': 'Bearer ' + k });
    addGetProbe('huggingface', 'https://huggingface.co/api/whoami-v2', { 'Authorization': 'Bearer ' + k });

    // Cohere v2 / compatibility check fallback
    probes.push((async () => {
      try {
        const r = await fetchTimed('https://api.cohere.com/v2/models', { headers: { 'Authorization': 'Bearer ' + k } }, 5000);
        if (r.ok) return { provider: 'cohere', info: 'Cohere Verified Live' };
      } catch {}
      return null;
    })());

    // Serper check (40-char hex)
    if (/^[0-9a-f]{40}$/i.test(k)) {
      probes.push((async () => {
        try {
          const r = await fetchTimed('https://google.serper.dev/search', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-API-KEY': k },
            body: JSON.stringify({ q: 'NCERT', num: 1 })
          }, 5500);
          if (r.ok) return { provider: 'serper', info: 'Serper Google Search Verified' };
        } catch {}
        return null;
      })());
    }
  }

  const results = (await Promise.all(probes)).filter(Boolean);
  if (results.length) {
    return { ok: true, provider: results[0].provider, verified: true, info: results[0].info, method: 'live_probe' };
  }

  // Smart fallback for UUID keys that don't expose GET /models (BytePlus Seedream)
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(k)) {
    return { ok: true, provider: 'seedream', verified: false, info: 'UUID Format (Seedream / Check Provider)', method: 'format_guess' };
  }
  return { ok: false, error: 'Live probe mein koi matching provider nahi mila (key galat/expired ho sakti hai ya Custom provider chunein).' };
}

async function testSingleKeyOnServer(entry) {
  const p = entry.provider;
  const k = entry.apiKey;
  try {
    if (p === 'gemini') {
      const r = await fetchTimed(`https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(k)}`);
      return { ok: r.ok, info: r.ok ? 'Gemini Live Active' : `HTTP ${r.status}` };
    }
    if (p === 'github') {
      const r = await fetchTimed('https://models.github.ai/inference/chat/completions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + k },
        body: JSON.stringify({ model: entry.model || 'openai/gpt-4o-mini', messages: [{ role: 'user', content: 'OK' }], max_tokens: 4 })
      });
      return { ok: r.ok, info: r.ok ? 'GitHub GPT-4o/Grok Active' : `HTTP ${r.status}` };
    }
    if (p === 'tavily') {
      const r = await fetchTimed('https://api.tavily.com/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: k, query: 'NCERT India', max_results: 1 })
      });
      return { ok: r.ok, info: r.ok ? 'Tavily Gov Active' : `HTTP ${r.status}` };
    }
    if (p === 'serper') {
      const r = await fetchTimed('https://google.serper.dev/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-KEY': k },
        body: JSON.stringify({ q: 'NCERT', num: 1 })
      });
      return { ok: r.ok, info: r.ok ? 'Serper Google Active' : `HTTP ${r.status}` };
    }
    if (p === 'unsplash') {
      const r = await fetchTimed('https://api.unsplash.com/search/photos?query=india&per_page=1', { headers: { 'Authorization': 'Client-ID ' + k } });
      return { ok: r.ok, info: r.ok ? 'Unsplash Active' : `HTTP ${r.status}` };
    }
    if (p === 'pexels') {
      const r = await fetchTimed('https://api.pexels.com/v1/search?query=india&per_page=1', { headers: { 'Authorization': k } });
      return { ok: r.ok, info: r.ok ? 'Pexels Active' : `HTTP ${r.status}` };
    }
    if (p === 'huggingface') {
      const r = await fetchTimed('https://huggingface.co/api/whoami-v2', { headers: { 'Authorization': 'Bearer ' + k } });
      return { ok: r.ok, info: r.ok ? 'HuggingFace Active' : `HTTP ${r.status}` };
    }
    if (p === 'cohere') {
      const r = await fetchTimed('https://api.cohere.ai/v1/models', { headers: { 'Authorization': 'Bearer ' + k } });
      return { ok: r.ok, info: r.ok ? 'Cohere Active' : `HTTP ${r.status}` };
    }
    if (p === 'nvidia') {
      const r = await fetchTimed('https://integrate.api.nvidia.com/v1/models', { headers: { 'Authorization': 'Bearer ' + k } });
      return { ok: r.ok, info: r.ok ? 'Nvidia NIM Active' : `HTTP ${r.status}` };
    }
    const modelUrls = {
      groq: 'https://api.groq.com/openai/v1/models',
      cerebras: 'https://api.cerebras.ai/v1/models',
      openrouter: 'https://openrouter.ai/api/v1/auth/key',
      mistral: 'https://api.mistral.ai/v1/models',
      sambanova: 'https://api.sambanova.ai/v1/models',
      deepseek: 'https://api.deepseek.com/models',
      openai: 'https://api.openai.com/v1/models',
      xai: 'https://api.x.ai/v1/models',
      together: 'https://api.together.xyz/v1/models'
    };
    if (modelUrls[p]) {
      const r = await fetchTimed(modelUrls[p], { headers: { 'Authorization': 'Bearer ' + k } });
      return { ok: r.ok, info: r.ok ? 'Active & Verified' : `Invalid (${r.status})` };
    }
    return { ok: k.length >= 10, info: k.length >= 10 ? 'Saved & Ready' : 'Key too short' };
  } catch (e) {
    return { ok: false, info: e.message || 'Network error' };
  }
}

async function handleOwnerKeysApi(url, request, env) {
  const guard = await verifyOwnerAccess(request, env);
  if (!guard.ok) return guard.res;

  let kvKeys = await getKvApiKeys(env);
  const envProviders = listStaticEnvProviders(env);
  const sanitizeList = arr => arr.map(x => ({
    id: x.id,
    provider: x.provider,
    label: x.label || x.provider,
    model: x.model || '',
    baseUrl: x.baseUrl || '',
    maskedKey: maskApiKeySafe(x.apiKey),
    active: x.active !== false,
    createdAt: x.createdAt || Date.now()
  }));

  if (request.method === 'GET') {
    const eff = await buildEffectiveEnv(env);
    return jsonRes({ ok: true, kvKeys: sanitizeList(kvKeys), envProviders, activeProviders: getActiveProviderLabels(eff) });
  }

  if (request.method === 'POST') {
    const body = await request.json().catch(() => ({}));
    const action = String(body.action || 'add');

    // 1) LIVE DEEP DETECT SINGLE KEY (NO PREFIX NEEDED!)
    if (action === 'detect') {
      const apiKey = String(body.apiKey || '').trim();
      const det = await detectProviderDeepOnServer(apiKey);
      return jsonRes(det, det.ok ? 200 : 400);
    }

    // 2) SMART BULK IMPORT (SYNC PHONE KEYS OR PASTE 7+ UNKNOWN KEYS AT ONCE!)
    if (action === 'smart_bulk_add') {
      const items = Array.isArray(body.items) ? body.items.slice(0, 35) : [];
      if (!items.length) return jsonRes({ ok: false, error: 'Koi key nahi mili.' }, 400);

      const report = [];
      let addedCount = 0;

      // Detect unknown providers in parallel!
      const resolved = await Promise.all(items.map(async it => {
        const apiKey = String(it?.apiKey || it || '').trim();
        let provider = String(it?.provider || '').trim().toLowerCase();
        const label = String(it?.label || '').trim().slice(0, 50);
        const model = String(it?.model || '').trim().slice(0, 120);
        const baseUrl = String(it?.baseUrl || '').trim().slice(0, 260);
        if (!apiKey || apiKey.length < 8) return { status: 'invalid', apiKey, msg: 'Key too short' };

        if (!provider || provider === 'auto' || !SUPPORTED_KV_PROVIDERS.has(provider)) {
          const det = await detectProviderDeepOnServer(apiKey);
          if (!det.ok) return { status: 'unknown', apiKey, msg: det.error || 'Provider detect nahi hua' };
          provider = det.provider;
        }
        return { status: 'ready', apiKey, provider, label, model, baseUrl };
      }));

      for (const r of resolved) {
        if (r.status !== 'ready') {
          report.push({ maskedKey: maskApiKeySafe(r.apiKey), ok: false, status: r.status, message: r.msg });
          continue;
        }
        const dup = kvKeys.find(x => x.apiKey === r.apiKey && x.provider === r.provider);
        if (dup) {
          report.push({ maskedKey: maskApiKeySafe(r.apiKey), ok: true, status: 'duplicate', provider: r.provider, message: `Already saved (${dup.label})` });
          continue;
        }
        const sameCnt = kvKeys.filter(x => x.provider === r.provider).length;
        const finalLabel = r.label || `${r.provider.toUpperCase()} ${sameCnt + 1}`;
        kvKeys.unshift({
          id: 'kvk_' + Date.now() + '_' + randomHex(3),
          provider: r.provider,
          apiKey: r.apiKey,
          model: r.model,
          baseUrl: r.baseUrl,
          label: finalLabel,
          active: true,
          createdAt: Date.now()
        });
        addedCount++;
        report.push({ maskedKey: maskApiKeySafe(r.apiKey), ok: true, status: 'added', provider: r.provider, message: `Detected & Added (${r.provider.toUpperCase()})` });
      }

      if (addedCount > 0) {
        await env.QUIZ_SYNC_KV.put('owner:api_keys', JSON.stringify(kvKeys));
      await invalidateHealthCache(env);
      }
      const eff = await buildEffectiveEnv(env);
      return jsonRes({ ok: true, addedCount, report, kvKeys: sanitizeList(kvKeys), envProviders, activeProviders: getActiveProviderLabels(eff) });
    }

    // 3) SINGLE ADD (WITH AUTO DEEP DETECT IF provider === 'auto')
    if (action === 'add') {
      let provider = String(body.provider || 'auto').trim().toLowerCase();
      const apiKey = String(body.apiKey || '').trim();
      const model = String(body.model || '').trim().slice(0, 120);
      const baseUrl = String(body.baseUrl || '').trim().slice(0, 260);
      const label = String(body.label || '').trim().slice(0, 50);

      if (!apiKey || apiKey.length < 8) {
        return jsonRes({ ok: false, error: 'Valid API key paste karein (min 8 chars).' }, 400);
      }
      if (!provider || provider === 'auto') {
        const det = await detectProviderDeepOnServer(apiKey);
        if (!det.ok) return jsonRes({ ok: false, error: det.error }, 400);
        provider = det.provider;
      }
      if (!SUPPORTED_KV_PROVIDERS.has(provider)) {
        return jsonRes({ ok: false, error: 'Unsupported provider: ' + provider }, 400);
      }
      if (provider === 'custom' && (!baseUrl.startsWith('http') || !model)) {
        return jsonRes({ ok: false, error: 'Custom AI ke liye Endpoint URL aur Model Name dono zaroori hain.' }, 400);
      }
      const dup = kvKeys.find(x => x.provider === provider && x.apiKey === apiKey);
      if (dup) {
        return jsonRes({ ok: false, error: `Ye key pehle se "${dup.label}" naam se server par active hai!` }, 409);
      }
      const sameCnt = kvKeys.filter(x => x.provider === provider).length;
      kvKeys.unshift({
        id: 'kvk_' + Date.now() + '_' + randomHex(3),
        provider,
        apiKey,
        model,
        baseUrl,
        label: label || `${provider.toUpperCase()} ${sameCnt + 1}`,
        active: true,
        createdAt: Date.now()
      });
      await env.QUIZ_SYNC_KV.put('owner:api_keys', JSON.stringify(kvKeys));
      await invalidateHealthCache(env);
      const eff = await buildEffectiveEnv(env);
      return jsonRes({ ok: true, detectedProvider: provider, kvKeys: sanitizeList(kvKeys), envProviders, activeProviders: getActiveProviderLabels(eff) });
    }

    if (action === 'toggle') {
      const id = String(body.id || '');
      const target = kvKeys.find(x => x.id === id);
      if (!target) return jsonRes({ ok: false, error: 'Key not found.' }, 404);
      target.active = target.active === false ? true : false;
      await env.QUIZ_SYNC_KV.put('owner:api_keys', JSON.stringify(kvKeys));
      await invalidateHealthCache(env);
    } else if (action === 'delete') {
      const id = String(body.id || '');
      kvKeys = kvKeys.filter(x => x.id !== id);
      await env.QUIZ_SYNC_KV.put('owner:api_keys', JSON.stringify(kvKeys));
      await invalidateHealthCache(env);
    } else if (action === 'test') {
      const id = String(body.id || '');
      const target = kvKeys.find(x => x.id === id);
      if (!target) return jsonRes({ ok: false, error: 'Key not found.' }, 404);
      const testRes = await testSingleKeyOnServer(target);
      return jsonRes({ ok: true, testRes });
    } else {
      return jsonRes({ ok: false, error: 'Unknown action' }, 400);
    }

    const eff = await buildEffectiveEnv(env);
    return jsonRes({ ok: true, kvKeys: sanitizeList(kvKeys), envProviders, activeProviders: getActiveProviderLabels(eff) });
  }

  return jsonRes({ ok: false, error: 'Method not allowed' }, 405);
}

// ==================== REAL-TIME WORKING AI HEALTH COUNTER (5-MIN CACHE) ====================
const TEXT_AI_PROVS = new Set([
  'groq', 'gemini', 'github', 'cerebras', 'openrouter', 'mistral', 'sambanova',
  'nvidia', 'cohere', 'huggingface', 'deepseek', 'openai', 'xai', 'perplexity', 'claude', 'custom'
]);
const IMG_AI_PROVS = new Set(['pollinations', 'together', 'fal', 'seedream']);
const SEARCH_PROVS = new Set(['tavily', 'serper', 'unsplash', 'pexels']);

async function invalidateHealthCache(env) {
  if (env.QUIZ_SYNC_KV) {
    await env.QUIZ_SYNC_KV.delete('owner:live_health_v22').catch(() => {});
  }
}

async function computeLiveWorkingHealth(effEnv, rawEnv, forceRefresh = false) {
  const CACHE_KEY = 'owner:live_health_v22';
  const CACHE_MS = 5 * 60 * 1000;

  if (!forceRefresh && rawEnv.QUIZ_SYNC_KV) {
    try {
      const raw = await rawEnv.QUIZ_SYNC_KV.get(CACHE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && (Date.now() - (parsed.checkedAt || 0)) < CACHE_MS) {
          return parsed;
        }
      }
    } catch {}
  }

  const pools = effEnv._pools || {};
  const tasks = [];

  for (const [prov, keys] of Object.entries(pools)) {
    for (const k of (keys || [])) {
      if (!k) continue;
      tasks.push({ prov, apiKey: k });
    }
  }
  for (const ce of (effEnv._kvEntries || []).filter(x => x.provider === 'custom' && x.apiKey)) {
    tasks.push({ prov: 'custom', apiKey: ce.apiKey, model: ce.model });
  }

  const results = await Promise.all(tasks.map(async tItem => {
    const res = await testSingleKeyOnServer({ provider: tItem.prov, apiKey: tItem.apiKey, model: tItem.model || '' });
    return { prov: tItem.prov, ok: !!res.ok };
  }));

  let workingAiCount = 0, totalAiCount = 0;
  let workingImgCount = 0, workingGovCount = 0;
  const workingByProv = {};

  for (const r of results) {
    if (TEXT_AI_PROVS.has(r.prov)) {
      totalAiCount++;
      if (r.ok) {
        workingAiCount++;
        workingByProv[r.prov] = (workingByProv[r.prov] || 0) + 1;
      }
    } else if (IMG_AI_PROVS.has(r.prov)) {
      if (r.ok) workingImgCount++;
    } else if (SEARCH_PROVS.has(r.prov)) {
      if (r.ok) workingGovCount++;
    }
  }

  const friendlyName = {
    groq: 'Groq', gemini: 'Gemini', github: 'GitHub GPT-4o/Grok', cerebras: 'Cerebras',
    openrouter: 'OpenRouter', mistral: 'Mistral', sambanova: 'SambaNova', nvidia: 'Nvidia NIM',
    cohere: 'Cohere', huggingface: 'HuggingFace', deepseek: 'DeepSeek', openai: 'ChatGPT',
    xai: 'Grok xAI', perplexity: 'Perplexity', claude: 'Claude', custom: 'Custom AI'
  };
  const workingProviders = Object.entries(workingByProv).map(([p, c]) => {
    const nm = friendlyName[p] || p;
    return c > 1 ? `${nm} x${c}` : nm;
  });
  if (workingGovCount > 0) workingProviders.push('Gov Search');
  if (workingImgCount > 0) workingProviders.push(`AI Images (${workingImgCount})`);

  const report = {
    workingAiCount,
    totalAiCount,
    workingImgCount,
    workingGovCount,
    providers: workingProviders,
    checkedAt: Date.now()
  };

  if (rawEnv.QUIZ_SYNC_KV) {
    await rawEnv.QUIZ_SYNC_KV.put(CACHE_KEY, JSON.stringify(report), { expirationTtl: 360 }).catch(() => {});
  }
  return report;
}

function getActiveProviderLabels(env) {
  const list = [];
  const pools = env._pools || {};
  const cnt = (p, fallbackVal) => (pools[p]?.length) || splitList(fallbackVal).length;
  const addTag = (name, n) => { if (n > 0) list.push(n > 1 ? `${name} x${n}` : name); };

  addTag('Groq', cnt('groq', env.GROQ_KEYS));
  addTag('Gemini', cnt('gemini', env.GEMINI_KEYS));
  addTag('GitHub GPT-4o/Grok', cnt('github', env.GITHUB_TOKEN));
  addTag('Cerebras', cnt('cerebras', env.CEREBRAS_KEY));
  addTag('OpenRouter', cnt('openrouter', env.OPENROUTER_KEY));
  addTag('Mistral', cnt('mistral', env.MISTRAL_KEY));
  addTag('SambaNova', cnt('sambanova', env.SAMBANOVA_KEY));
  addTag('Nvidia NIM', cnt('nvidia', env.NVIDIA_KEY));
  addTag('Cohere', cnt('cohere', env.COHERE_KEY));
  addTag('HuggingFace', cnt('huggingface', env.HUGGINGFACE_KEY));
  addTag('DeepSeek', cnt('deepseek', env.DEEPSEEK_KEY));
  addTag('ChatGPT', cnt('openai', env.OPENAI_KEY));
  addTag('Grok xAI', cnt('xai', env.XAI_KEY));
  addTag('Perplexity', cnt('perplexity', env.PERPLEXITY_KEY));
  addTag('Claude', cnt('claude', env.CLAUDE_KEY));
  if ((env._kvEntries || []).some(x => x.provider === 'custom')) list.push('Custom AI');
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

async function callOpenAIVisionCompat(endpoint, apiKey, model, parts, jsonMode = false, extraHeaders = {}) {
  const content = [];
  for (const p of (parts || [])) {
    if (p.text) content.push({ type: 'text', text: String(p.text) });
    else if (p.inline_data?.data || p.inlineData?.data) {
      const idata = p.inline_data || p.inlineData;
      const mime = idata.mime_type || idata.mimeType || 'image/jpeg';
      content.push({ type: 'image_url', image_url: { url: `data:${mime};base64,${idata.data}` } });
    }
  }
  const body = { model, temperature: 0.2, messages: [{ role: 'user', content }] };
  if (jsonMode) body.response_format = { type: 'json_object' };
  const r = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + apiKey, ...extraHeaders },
    body: JSON.stringify(body)
  });
  if (!r.ok) throw new Error(`Vision HTTP ${r.status}`);
  const d = await r.json();
  const text = d.choices?.[0]?.message?.content || '';
  if (!text) throw new Error('Empty Vision response');
  return { ok: true, text, sources: [], modelUsed: 'Vision/' + model };
}

// Upgraded Vision OCR: Gemini Pool FIRST -> automatic fallback to GitHub GPT-4o Vision -> Mistral Pixtral -> Groq Llama-4 Vision -> OpenAI Vision!
async function handleVisionOcr(parts, opts, env) {
  let lastErr = 'No Vision AI key configured';
  if (splitList(env.GEMINI_KEYS).length) {
    try {
      return await callGeminiPool(parts, opts, env);
    } catch (e) {
      lastErr = e.message;
    }
  }
  const fallbacks = [];
  if (env.GITHUB_TOKEN) {
    fallbacks.push(() => callOpenAIVisionCompat('https://models.github.ai/inference/chat/completions', env.GITHUB_TOKEN, 'openai/gpt-4o-mini', parts, opts?.jsonMode));
    fallbacks.push(() => callOpenAIVisionCompat('https://models.github.ai/inference/chat/completions', env.GITHUB_TOKEN, 'openai/gpt-4o', parts, opts?.jsonMode));
  }
  if (env.MISTRAL_KEY) {
    fallbacks.push(() => callOpenAIVisionCompat('https://api.mistral.ai/v1/chat/completions', env.MISTRAL_KEY, 'pixtral-12b-2409', parts, opts?.jsonMode));
  }
  const gqKeys = splitList(env.GROQ_KEYS);
  if (gqKeys.length) {
    const gk = gqKeys[(Number(opts?.workerIdx) || 0) % gqKeys.length];
    fallbacks.push(() => callOpenAIVisionCompat('https://api.groq.com/openai/v1/chat/completions', gk, 'meta-llama/llama-4-scout-17b-16e-instruct', parts, opts?.jsonMode));
  }
  if (env.OPENAI_KEY) {
    fallbacks.push(() => callOpenAIVisionCompat('https://api.openai.com/v1/chat/completions', env.OPENAI_KEY, 'gpt-4o-mini', parts, opts?.jsonMode));
  }
  for (const fn of fallbacks) {
    try { return await fn(); } catch (e) { lastErr = e.message; }
  }
  throw new Error(lastErr);
}

async function handleAiText(payload, env) {
  const { systemPrompt = '', userPrompt = '', jsonMode = false, providerChoice = 'auto', preferGovSearch = false, workerIdx = 0 } = payload || {};
  const pools = env._pools || {};
  const wNum = Number(workerIdx) || 0;
  const pickKey = (prov, fallback) => {
    const arr = pools[prov] && pools[prov].length ? pools[prov] : splitList(fallback);
    return arr.length ? arr[wNum % arr.length] : '';
  };
  const kvEntries = env._kvEntries || [];
  const slots = [];
  const pickModel = (prov, def) => {
    const hit = kvEntries.find(x => x.provider === prov && x.model);
    return hit ? hit.model : def;
  };

  const kCer = pickKey('cerebras', env.CEREBRAS_KEY);
  if (kCer) slots.push({ tag: 'cerebras', fn: () => callOpenAICompat('https://api.cerebras.ai/v1/chat/completions', kCer, pickModel('cerebras', 'llama-3.3-70b'), systemPrompt, userPrompt, jsonMode) });
  const kGrq = pickKey('groq', env.GROQ_KEYS);
  if (kGrq) {
    slots.push({ tag: 'groq', fn: () => callOpenAICompat('https://api.groq.com/openai/v1/chat/completions', kGrq, pickModel('groq', 'llama-3.3-70b-versatile'), systemPrompt, userPrompt, jsonMode) });
    slots.push({ tag: 'groq', fn: () => callOpenAICompat('https://api.groq.com/openai/v1/chat/completions', kGrq, 'llama-3.1-8b-instant', systemPrompt, userPrompt, jsonMode) });
  }
  const kGh = pickKey('github', env.GITHUB_TOKEN);
  if (kGh) {
    slots.push({ tag: 'github_gpt4o', fn: () => callOpenAICompat('https://models.github.ai/inference/chat/completions', kGh, pickModel('github', 'openai/gpt-4o-mini'), systemPrompt, userPrompt, jsonMode) });
    slots.push({ tag: 'github_grok', fn: () => callOpenAICompat('https://models.github.ai/inference/chat/completions', kGh, 'xai/grok-3-mini', systemPrompt, userPrompt, jsonMode) });
  }
  const kSmb = pickKey('sambanova', env.SAMBANOVA_KEY);
  if (kSmb) slots.push({ tag: 'sambanova', fn: () => callOpenAICompat('https://api.sambanova.ai/v1/chat/completions', kSmb, pickModel('sambanova', 'Meta-Llama-3.3-70B-Instruct'), systemPrompt, userPrompt, jsonMode) });
  const kMis = pickKey('mistral', env.MISTRAL_KEY);
  if (kMis) slots.push({ tag: 'mistral', fn: () => callOpenAICompat('https://api.mistral.ai/v1/chat/completions', kMis, pickModel('mistral', 'mistral-small-latest'), systemPrompt, userPrompt, jsonMode) });
  const kNv = pickKey('nvidia', env.NVIDIA_KEY);
  if (kNv) slots.push({ tag: 'nvidia', fn: () => callOpenAICompat('https://integrate.api.nvidia.com/v1/chat/completions', kNv, pickModel('nvidia', 'meta/llama-3.3-70b-instruct'), systemPrompt, userPrompt, jsonMode) });
  const kCoh = pickKey('cohere', env.COHERE_KEY);
  if (kCoh) slots.push({ tag: 'cohere', fn: () => callOpenAICompat('https://api.cohere.ai/compatibility/v1/chat/completions', kCoh, pickModel('cohere', 'command-a-03-2025'), systemPrompt, userPrompt, jsonMode) });
  const kOr = pickKey('openrouter', env.OPENROUTER_KEY);
  if (kOr) slots.push({ tag: 'openrouter', fn: () => callOpenAICompat('https://openrouter.ai/api/v1/chat/completions', kOr, pickModel('openrouter', 'openrouter/free'), systemPrompt, userPrompt, jsonMode, { 'X-Title': 'Shubham Exam Quiz Pro' }) });
  const kHf = pickKey('huggingface', env.HUGGINGFACE_KEY);
  if (kHf) slots.push({ tag: 'huggingface', fn: () => callOpenAICompat('https://router.huggingface.co/v1/chat/completions', kHf, pickModel('huggingface', 'meta-llama/Llama-3.3-70B-Instruct'), systemPrompt, userPrompt, jsonMode) });
  const kDs = pickKey('deepseek', env.DEEPSEEK_KEY);
  if (kDs) slots.push({ tag: 'deepseek', fn: () => callOpenAICompat('https://api.deepseek.com/chat/completions', kDs, pickModel('deepseek', 'deepseek-chat'), systemPrompt, userPrompt, jsonMode) });
  const kOai = pickKey('openai', env.OPENAI_KEY);
  if (kOai) slots.push({ tag: 'openai', fn: () => callOpenAICompat('https://api.openai.com/v1/chat/completions', kOai, pickModel('openai', 'gpt-4o-mini'), systemPrompt, userPrompt, jsonMode) });
  const kXai = pickKey('xai', env.XAI_KEY);
  if (kXai) slots.push({ tag: 'xai', fn: () => callOpenAICompat('https://api.x.ai/v1/chat/completions', kXai, pickModel('xai', 'grok-3-mini'), systemPrompt, userPrompt, jsonMode) });
  const kPplx = pickKey('perplexity', env.PERPLEXITY_KEY);
  if (kPplx) slots.push({ tag: 'perplexity', fn: () => callOpenAICompat('https://api.perplexity.ai/chat/completions', kPplx, pickModel('perplexity', 'sonar'), systemPrompt, userPrompt, false) });
  const kCl = pickKey('claude', env.CLAUDE_KEY);
  if (kCl) slots.push({ tag: 'claude', fn: () => callClaude(kCl, systemPrompt, userPrompt) });
  for (const ce of kvEntries.filter(x => x.provider === 'custom' && x.baseUrl && x.model)) {
    slots.push({ tag: 'custom', fn: () => callOpenAICompat(ce.baseUrl, ce.apiKey, ce.model, systemPrompt, userPrompt, jsonMode) });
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

  async function trySeedream() {
    if (!env.SEEDREAM_KEY) return null;
    try {
      const r = await fetch('https://ark.ap-southeast.bytepluses.com/api/v3/images/generations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + env.SEEDREAM_KEY },
        body: JSON.stringify({ model: 'seedream-3-0-t2i-250415', prompt, size: '1024x768', response_format: 'url', watermark: false })
      });
      if (!r.ok) { diagErrors.push(`Seedream:${r.status}`); return null; }
      const d = await r.json();
      const url = d.data?.[0]?.url || (d.data?.[0]?.b64_json ? 'data:image/jpeg;base64,' + d.data[0].b64_json : '');
      if (url) return done(url, 'Seedream AI', '🎨 Seedream (Owner)');
    } catch {}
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
  else if (want === 'seedream') pipe = [trySeedream, () => tryPollinations('seedream'), () => tryFal(true), tryTogether, tryGeminiImg];
  else if (want === 'flux') pipe = [tryTogether, () => tryPollinations('flux'), () => tryFal(false)];
  else if (want === 'gemini') pipe = [tryGeminiImg, () => tryPollinations('flux'), tryTogether];
  else pipe = [() => tryPollinations(null), tryTogether, trySeedream, () => tryFal(false), tryOpenAI, tryGeminiImg];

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
      const [kvCodes, effEnv] = await Promise.all([getKvAccessCodes(env), buildEffectiveEnv(env)]);
      const health = await computeLiveWorkingHealth(effEnv, env, false);
      return jsonRes({
        ok: true,
        service: 'Shubham Exam Quiz Pro Server v22.0',
        owner: OWNER_NAME,
        codesConfigured: splitList(env.ACCESS_CODES).length > 0 || kvCodes.length > 0,
        cloudSyncReady: !!env.QUIZ_SYNC_KV,
        ownerManagerReady: !!(env.QUIZ_SYNC_KV && env.OWNER_PIN),
        ownerIdConfigured: !!env.OWNER_ID,
        kvKeyCount: (effEnv._kvEntries || []).length,
        workingAiCount: health.workingAiCount,
        totalAiCount: health.totalAiCount,
        providers: health.providers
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

    // Owner Central API Key Manager (Protected by OWNER_PIN — Powers Friends + Owner's Own Devices Instantly!)
    if (url.pathname === '/owner/keys') {
      try {
        return await handleOwnerKeysApi(url, request, env);
      } catch (err) {
        return jsonRes({ ok: false, error: err.message || 'Owner Keys API error' }, 500);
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

    // Merge Cloudflare Secrets + Owner Panel Central KV API Keys ONCE per request!
    const effEnv = await buildEffectiveEnv(env);

    if (url.pathname === '/status' && request.method === 'GET') {
      const force = url.searchParams.get('fresh') === '1';
      const health = await computeLiveWorkingHealth(effEnv, env, force);
      return jsonRes({
        ok: true,
        owner: OWNER_NAME,
        providers: health.providers.length ? health.providers : getActiveProviderLabels(effEnv),
        workingAiCount: health.workingAiCount,
        totalAiCount: health.totalAiCount,
        workingImgCount: health.workingImgCount,
        workingGovCount: health.workingGovCount,
        checkedAt: health.checkedAt
      });
    }

    if (url.pathname === '/proxy' && request.method === 'POST') {
      try {
        const { action, payload } = await request.json();
        if (action === 'ai_text') return jsonRes(await handleAiText(payload, effEnv));
        if (action === 'gemini_vision') return jsonRes(await handleVisionOcr(payload?.parts || [], payload?.opts || {}, effEnv));
        if (action === 'gov_search') return jsonRes(await handleGovSearch(payload, effEnv));
        if (action === 'web_images') return jsonRes(await handleWebImages(payload, effEnv));
        if (action === 'ai_image') return jsonRes(await handleAiImage(payload, effEnv));
        return jsonRes({ ok: false, error: 'Unknown action: ' + action }, 400);
      } catch (err) {
        return jsonRes({ ok: false, error: err.message || 'Server error' }, 500);
      }
    }

    return jsonRes({ ok: true, service: 'Shubham Exam Quiz Pro Shared Access & Sync Server v22.0', owner: OWNER_NAME });
  }
};
