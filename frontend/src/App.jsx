import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  Shield, ShieldAlert, ShieldCheck, Activity, RefreshCw, Send, CheckCircle2, AlertTriangle,
  XCircle, CreditCard, ArrowUpRight, User, Key, LogOut, Plus, Building2, Clock, Wifi, WifiOff,
  Lock, X, Sparkles,
} from 'lucide-react';


const API = 'http://127.0.0.1:8000';
const K_LOGS = 'bankguard_audit_v3';
const K_USERS = 'bankguard_profiles_v3';
const K_KEY = 'bankguard_api_key_v3'; 

const display = { fontFamily: "'Fraunces', Georgia, serif" };
const DECISIONS = {
  APPROVE: { label: 'Approved', cls: 'bg-emerald-100 text-emerald-800', bar: 'bg-emerald-400', Icon: CheckCircle2 },
  REVIEW: { label: 'In review', cls: 'bg-amber-100 text-amber-800', bar: 'bg-amber-400', Icon: AlertTriangle },
  BLOCK: { label: 'Blocked', cls: 'bg-rose-100 text-rose-800', bar: 'bg-rose-500', Icon: XCircle },
};
const CARD_STYLES = {
  VISA: 'from-rose-300 via-pink-200 to-orange-200',
  MASTERCARD: 'from-violet-300 via-indigo-200 to-sky-200',
  AMEX: 'from-emerald-300 via-teal-200 to-cyan-200',
};
const PRESETS = [
  { label: 'Everyday transfer', tone: 'bg-emerald-100 text-emerald-800', v: { account_id: 'ACC-DEMO', step: 1, type: 'TRANSFER', amount: 2500, oldbalanceOrg: 15000, newbalanceOrig: 12500, oldbalanceDest: 1000, newbalanceDest: 3500 } },
  { label: 'Account drain', tone: 'bg-rose-100 text-rose-800', v: { account_id: 'ACC-DRAIN', step: 12, type: 'CASH_OUT', amount: 350000, oldbalanceOrg: 350000, newbalanceOrig: 0, oldbalanceDest: 0, newbalanceDest: 0 } },
  { label: 'Books do not add up', tone: 'bg-amber-100 text-amber-800', v: { account_id: 'ACC-LEDGER', step: 3, type: 'TRANSFER', amount: 15000, oldbalanceOrg: 60000, newbalanceOrig: 60000, oldbalanceDest: 5000, newbalanceDest: 20000 } },
  { label: 'Very large transfer', tone: 'bg-violet-100 text-violet-800', v: { account_id: 'ACC-LARGE', step: 5, type: 'TRANSFER', amount: 250000, oldbalanceOrg: 1000000, newbalanceOrig: 750000, oldbalanceDest: 0, newbalanceDest: 250000 } },
];

/* ------------------------------- helpers -------------------------------- */
const sha256Hash = async (text) => {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text.trim().toUpperCase()));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
};
const round2 = (n) => Math.round(Number(n) * 100) / 100;
const money = (n) => `$${Number(n).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const dash = (v) => (v === null || v === undefined || v === '' ? '—' : v);
const accountId = (raw) => {
  const c = (raw || 'DEFAULT').trim().replace(/[^A-Za-z0-9_-]/g, '_').toUpperCase();
  const id = c.startsWith('ACC-') ? c : `ACC-${c}`;
  return id.slice(0, 40);
};
const readJson = (store, key, fallback) => {
  try { return JSON.parse(store.getItem(key)) ?? fallback; } catch { return fallback; }
};

// Every audit row gets the same shape, whether it came from this UI or from the backend.
const normalizeLog = (r) => ({
  audit_id: r.audit_id ?? null,
  request_id: r.request_id ?? null,
  account_hash: r.account_hash ?? null,
  decision: r.decision ?? null,
  fraud_probability: typeof r.fraud_probability === 'number' ? r.fraud_probability : null,
  reason: r.reason ?? r.security_threat ?? null,
  source: r.decision_source ?? null,
  amount: r.amount !== undefined && r.amount !== null ? Number(r.amount) : null,
  channel: r.card_network ?? r.origin ?? r.type ?? 'Gateway',
  timestamp: r.timestamp ?? null,
});

const describeError = (status, data) => {
  if (status === 401) return 'The gateway rejected your API key. Check it and try again.';
  if (status === 403) return 'This key is not allowed to use this action.';
  if (status === 413) return 'The request was too large.';
  if (status === 422) {
    const d = Array.isArray(data?.detail)
      ? data.detail.map((x) => `${(x.loc || []).slice(1).join('.')}: ${x.msg}`).join('; ')
      : 'some fields are invalid';
    return `Please check the form (${d}).`;
  }
  if (status === 429) return 'Too many requests. Wait a minute, then try again.';
  if (status === 503) return 'The gateway is unavailable. Treat this transaction as not approved.';
  return `Unexpected response (${status}).`;
};

async function callPredict(payload, key) {
  let res;
  try {
    res = await fetch(`${API}/predict`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` },
      body: JSON.stringify(payload),
    });
  } catch {
    throw Object.assign(new Error('Cannot reach the gateway. Check that it is running and that CORS allows this page.'), { status: 0 });
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(describeError(res.status, data)), { status: res.status });
  return data;
}

/* ------------------------------ small pieces ----------------------------- */
const Tile = ({ tone = 'bg-white', className = '', children }) => (
  <section className={`break-inside-avoid mb-5 rounded-[28px] p-6 ${tone} shadow-[0_8px_30px_-12px_rgba(74,40,80,0.18)] ${className}`}>
    {children}
  </section>
);
const Heading = ({ children, hint }) => (
  <div className="mb-4">
    <h2 style={display} className="text-lg font-semibold text-[#2B2430]">{children}</h2>
    {hint && <p className="text-xs text-stone-500 mt-0.5">{hint}</p>}
  </div>
);
const fieldCls = 'w-full rounded-2xl bg-[#F6F1F8] border border-transparent px-4 py-2.5 text-sm text-[#2B2430] placeholder-stone-400 focus:outline-none focus:border-[#D6335B] focus:bg-white transition';
const Field = ({ label, icon: Icon, children }) => (
  <label className="block">
    <span className="block text-xs font-medium text-stone-600 mb-1.5">{label}</span>
    <span className="relative block">
      {Icon && <Icon className="w-4 h-4 text-stone-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />}
      {children}
    </span>
  </label>
);
const Pill = ({ decision }) => {
  const d = DECISIONS[decision];
  if (!d) return <span className="text-stone-400">—</span>;
  return <span className={`inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold ${d.cls}`}><d.Icon className="w-3.5 h-3.5" />{d.label}</span>;
};
const Banner = ({ tone = 'bad', children, onClose }) => {
  const tones = { bad: 'bg-rose-50 text-rose-800 ring-rose-200', ok: 'bg-emerald-50 text-emerald-800 ring-emerald-200', warn: 'bg-amber-50 text-amber-800 ring-amber-200' };
  return (
    <div role="alert" className={`flex items-start gap-2 rounded-2xl px-4 py-3 text-sm ring-1 ${tones[tone]}`}>
      <span className="flex-1">{children}</span>
      {onClose && <button type="button" aria-label="Dismiss" onClick={onClose}><X className="w-4 h-4" /></button>}
    </div>
  );
};
const PrimaryButton = ({ children, className = '', ...p }) => (
  <button {...p} className={`rounded-2xl bg-[#D6335B] hover:bg-[#bd2a4f] disabled:opacity-60 text-white font-semibold text-sm py-3 px-5 transition flex items-center justify-center gap-2 focus:outline-none focus-visible:ring-4 ring-rose-200 ${className}`}>{children}</button>
);

/* ---------------------------------- app ---------------------------------- */
export default function App() {
  const [role, setRole] = useState(null);
  const [loggedIn, setLoggedIn] = useState(false);
  const [apiKey, setApiKey] = useState(() => sessionStorage.getItem(K_KEY) || '');
  const [keyState, setKeyState] = useState('unknown'); // unknown | accepted | rejected
  const [loginError, setLoginError] = useState('');
  const [login, setLogin] = useState({ name: '', bank: 'Equity Bank', card: 'VISA', number: '', deposit: '15000' });
  const [returning, setReturning] = useState(null);
  const [profile, setProfile] = useState(null);
  const [tab, setTab] = useState('simulator');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('ALL');
  const [logs, setLogs] = useState(() => readJson(localStorage, K_LOGS, []).map(normalizeLog));
  const [health, setHealth] = useState({ status: 'checking', latency: null, at: null });
  const [form, setForm] = useState({ ...PRESETS[0].v });
  const [transfer, setTransfer] = useState({ to: '', amount: '', override: '' });
  const [topUp, setTopUp] = useState('');
  const [feedback, setFeedback] = useState(null);

  // fonts
  useEffect(() => {
    const link = document.createElement('link');
    link.rel = 'stylesheet';
    link.href = 'https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,500;9..144,600&family=Figtree:wght@400;500;600;700&display=swap';
    document.head.appendChild(link);
    return () => link.remove();
  }, []);

  // live gateway health
  const checkHealth = useCallback(async () => {
    const t0 = performance.now();
    try {
      const r = await fetch(`${API}/health`);
      const j = await r.json();
      setHealth({ status: r.ok && j.status === 'ok' ? 'online' : 'degraded', latency: Math.round(performance.now() - t0), at: new Date() });
    } catch {
      setHealth({ status: 'offline', latency: null, at: new Date() });
    }
  }, []);
  useEffect(() => {
    checkHealth();
    const id = setInterval(checkHealth, 10000);
    return () => clearInterval(id);
  }, [checkHealth]);

  // audit log persistence (+ sync between tabs)
  const record = useCallback((entry) => {
    setLogs((prev) => {
      if (prev.some((p) => p.audit_id !== null && p.audit_id === entry.audit_id)) return prev;
      const next = [entry, ...prev].slice(0, 200);
      localStorage.setItem(K_LOGS, JSON.stringify(next));
      return next;
    });
  }, []);
  useEffect(() => {
    const onStorage = (e) => { if (e.key === K_LOGS && e.newValue) setLogs(readJson(localStorage, K_LOGS, []).map(normalizeLog)); };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);

  // optional: merge rows from the backend if it exposes GET /audit-logs
  const syncLogs = useCallback(async () => {
    try {
      const r = await fetch(`${API}/audit-logs`, { headers: { Authorization: `Bearer ${apiKey.trim()}` } });
      if (!r.ok) return;
      const rows = await r.json();
      if (!Array.isArray(rows)) return;
      setLogs((prev) => {
        const byId = new Map(prev.map((p) => [p.audit_id, p]));
        rows.map(normalizeLog).forEach((row) => byId.set(row.audit_id, { ...row, ...Object.fromEntries(Object.entries(byId.get(row.audit_id) || {}).filter(([, v]) => v !== null)) }));
        const merged = [...byId.values()].sort((a, b) => (b.audit_id || 0) - (a.audit_id || 0)).slice(0, 200);
        localStorage.setItem(K_LOGS, JSON.stringify(merged));
        return merged;
      });
    } catch { /* backend has no such endpoint: local log is used */ }
  }, [apiKey]);
  useEffect(() => { if (loggedIn && role === 'bank' && tab === 'audit') syncLogs(); }, [loggedIn, role, tab, syncLogs]);

  /* profiles (demo storage in this browser only; not encryption) */
  const saveProfile = (p) => {
    const all = readJson(localStorage, K_USERS, {});
    all[p.accountHash] = p;
    localStorage.setItem(K_USERS, JSON.stringify(all));
    setProfile(p);
  };
  const onName = async (name) => {
    setLogin((l) => ({ ...l, name }));
    if (!name.trim()) return setReturning(null);
    const hash = await sha256Hash(accountId(name));
    setReturning(readJson(localStorage, K_USERS, {})[hash] || null);
  };

  const handleLogin = async (e) => {
    e.preventDefault();
    setLoginError('');
    if (!role) return setLoginError('Choose how you want to sign in.');
    if (!apiKey.trim().startsWith('fgk_')) return setLoginError('Enter your gateway API key. It starts with fgk_.');
    if (role === 'client' && !login.name.trim()) return setLoginError('Enter your account name.');
    sessionStorage.setItem(K_KEY, apiKey.trim());
    if (role === 'client') {
      const id = accountId(login.name);
      const hash = await sha256Hash(id);
      if (returning) {
        saveProfile(returning); // returning customers keep their saved balance
      } else {
        const deposit = round2(login.deposit);
        if (!(deposit >= 0)) return setLoginError('Starting balance must be zero or more.');
        saveProfile({
          accountId: id, accountHash: hash, displayName: login.name.trim(), bankName: login.bank, cardType: login.card,
          cardLast4: login.number.replace(/\D/g, '').slice(-4) || String(Math.floor(1000 + Math.random() * 9000)),
          balance: deposit, cardLimit: 50000, activity: [], createdAt: new Date().toISOString(),
        });
      }
    }
    setLoggedIn(true);
  };

  const logout = () => {
    sessionStorage.removeItem(K_KEY);
    setLoggedIn(false); setRole(null); setProfile(null); setResult(null); setFeedback(null);
    setError(''); setApiKey(''); setKeyState('unknown'); setReturning(null);
    setLogin({ name: '', bank: 'Equity Bank', card: 'VISA', number: '', deposit: '15000' });
  };

  /* bank console */
  const submitBank = async (e) => {
    e.preventDefault();
    setLoading(true); setError(''); setResult(null);
    const id = accountId(form.account_id);
    try {
      const payload = {
        account_id: id, step: Number(form.step), type: form.type, amount: round2(form.amount),
        oldbalanceOrg: round2(form.oldbalanceOrg), newbalanceOrig: round2(form.newbalanceOrig),
        oldbalanceDest: round2(form.oldbalanceDest), newbalanceDest: round2(form.newbalanceDest),
      };
      const data = await callPredict(payload, apiKey.trim());
      setKeyState('accepted');
      const entry = normalizeLog({ ...data, account_hash: await sha256Hash(id), origin: 'Fraud ops console', amount: payload.amount });
      setResult(entry);
      record(entry);
    } catch (err) {
      if (err.status === 401) setKeyState('rejected');
      setError(err.message);
    } finally { setLoading(false); }
  };
  const usePreset = (v) => setForm({ ...v, account_id: `${v.account_id}-${Math.floor(1000 + Math.random() * 9000)}` });

  /* client portal */
  const submitTransfer = async (e) => {
    e.preventDefault();
    setFeedback(null);
    const amount = round2(transfer.amount);
    if (!transfer.to.trim()) return setFeedback({ tone: 'bad', msg: 'Enter who you are sending money to.' });
    if (!(amount > 0)) return setFeedback({ tone: 'bad', msg: 'Enter an amount greater than zero.' });
    if (amount > profile.balance) return setFeedback({ tone: 'bad', msg: `You only have ${money(profile.balance)} available.` });
    setLoading(true);
    const expectedNew = round2(profile.balance - amount);
    const sentNew = transfer.override !== '' ? Math.max(0, round2(transfer.override)) : expectedNew;
    try {
      const data = await callPredict({
        account_id: profile.accountId, step: 10, type: 'TRANSFER', amount,
        oldbalanceOrg: profile.balance, newbalanceOrig: sentNew,
        oldbalanceDest: 5000, newbalanceDest: round2(5000 + amount),
      }, apiKey.trim());
      setKeyState('accepted');
      const entry = normalizeLog({ ...data, account_hash: profile.accountHash, card_network: `${profile.bankName} ${profile.cardType}`, amount });
      record(entry);
      const activity = [{ audit_id: data.audit_id, amount, to: transfer.to.trim(), decision: data.decision, at: new Date().toISOString() }, ...profile.activity].slice(0, 8);
      const next = { ...profile, activity, balance: data.decision === 'APPROVE' ? expectedNew : profile.balance };
      saveProfile(next);
      // Customers get a generic message only: reasons and scores are for the bank's fraud team.
      setFeedback(data.decision === 'APPROVE'
        ? { tone: 'ok', msg: `Sent ${money(amount)} to ${transfer.to.trim()}. Reference #${data.audit_id}.` }
        : data.decision === 'REVIEW'
          ? { tone: 'warn', msg: `Your transfer is on hold while we verify it. Reference #${data.audit_id}.` }
          : { tone: 'bad', msg: `We could not complete this transfer. Contact your bank if you need help. Reference #${data.audit_id}.` });
      setTransfer({ to: '', amount: '', override: '' });
    } catch (err) {
      if (err.status === 401) setKeyState('rejected');
      setFeedback({ tone: 'bad', msg: err.message });
    } finally { setLoading(false); }
  };
  const addFunds = (e) => {
    e.preventDefault();
    const v = round2(topUp);
    if (!(v > 0)) return;
    saveProfile({ ...profile, balance: round2(profile.balance + v) });
    setTopUp('');
  };

  const stats = useMemo(() => ({
    total: logs.length,
    APPROVE: logs.filter((l) => l.decision === 'APPROVE').length,
    REVIEW: logs.filter((l) => l.decision === 'REVIEW').length,
    BLOCK: logs.filter((l) => l.decision === 'BLOCK').length,
  }), [logs]);
  const shownLogs = filter === 'ALL' ? logs : logs.filter((l) => l.decision === filter);
  const healthUi = {
    online: { text: 'Gateway online', dot: 'bg-emerald-400', Icon: Wifi },
    degraded: { text: 'Gateway degraded', dot: 'bg-amber-400', Icon: Wifi },
    offline: { text: 'Gateway offline', dot: 'bg-rose-500', Icon: WifiOff },
    checking: { text: 'Checking gateway', dot: 'bg-stone-300', Icon: Wifi },
  }[health.status];
  const num = (k, props = {}) => (
    <input type="number" step="0.01" className={fieldCls} value={form[k]} onChange={(e) => setForm({ ...form, [k]: e.target.value })} required {...props} />
  );

  /* -------------------------------- login ---------------------------------- */
  if (!loggedIn) {
    return (
      <div style={{ fontFamily: "'Figtree', system-ui, sans-serif" }} className="min-h-screen bg-[#FBF8FC] text-[#2B2430] relative overflow-hidden flex items-center justify-center p-6">
        <div aria-hidden className="absolute -top-24 -left-20 w-80 h-80 rounded-full bg-[#FFE4EA] blur-3xl opacity-80" />
        <div aria-hidden className="absolute -bottom-24 -right-10 w-96 h-96 rounded-full bg-[#E9E1FA] blur-3xl opacity-80" />
        <div aria-hidden className="absolute top-1/3 right-1/4 w-56 h-56 rounded-full bg-[#DDF3E8] blur-3xl opacity-70" />
        <div className="relative w-full max-w-md">
          <div className="flex flex-col items-center text-center mb-6">
            <div className="w-14 h-14 rounded-[20px] bg-[#D6335B] text-white grid place-items-center shadow-lg shadow-rose-200"><Shield className="w-7 h-7" /></div>
            <h1 style={display} className="text-3xl font-semibold mt-4">BankGuard</h1>
            <p className="text-sm text-stone-500 mt-1">Every transfer is checked for fraud before it leaves.</p>
            <span className="mt-3 inline-flex items-center gap-2 rounded-full bg-white px-3 py-1 text-xs text-stone-600 shadow-sm">
              <span className={`w-2 h-2 rounded-full ${healthUi.dot}`} />{healthUi.text}
            </span>
          </div>
          <form onSubmit={handleLogin} className="bg-white rounded-[32px] p-6 space-y-4 shadow-[0_20px_60px_-20px_rgba(74,40,80,0.3)]">
            <div className="grid grid-cols-2 gap-3">
              {[['client', 'My account', 'Send money and see your card', CreditCard, 'bg-[#FFE4EA]'], ['bank', 'Fraud team', 'Test payments and read the audit trail', ShieldAlert, 'bg-[#E9E1FA]']].map(([id, title, sub, Icon, bg]) => (
                <button type="button" key={id} onClick={() => setRole(id)} aria-pressed={role === id}
                  className={`text-left rounded-2xl p-4 transition focus:outline-none focus-visible:ring-4 ring-rose-200 ${bg} ${role === id ? 'ring-2 ring-[#D6335B]' : 'opacity-80 hover:opacity-100'}`}>
                  <Icon className="w-5 h-5 text-[#D6335B]" />
                  <span className="block font-semibold text-sm mt-2">{title}</span>
                  <span className="block text-xs text-stone-600 mt-0.5">{sub}</span>
                </button>
              ))}
            </div>

            {role === 'client' && (
              <div className="space-y-3">
                <Field label="Account name" icon={User}>
                  <input className={`${fieldCls} pl-10`} placeholder="Glory Nkatha" value={login.name} onChange={(e) => onName(e.target.value)} required />
                </Field>
                {returning ? (
                  <Banner tone="ok">Welcome back, {returning.displayName}. Your saved balance of {money(returning.balance)} is kept. You can add funds after signing in.</Banner>
                ) : (
                  <>
                    <Field label="Starting balance ($)">
                      <input type="number" step="0.01" min="0" className={fieldCls} value={login.deposit} onChange={(e) => setLogin({ ...login, deposit: e.target.value })} required />
                    </Field>
                    <div className="grid grid-cols-2 gap-3">
                      <Field label="Bank" icon={Building2}>
                        <select className={`${fieldCls} pl-10`} value={login.bank} onChange={(e) => setLogin({ ...login, bank: e.target.value })}>
                          {['Equity Bank', 'KCB Bank', 'Stanbic Bank', 'Standard Chartered', 'JP Morgan Chase'].map((b) => <option key={b}>{b}</option>)}
                        </select>
                      </Field>
                      <Field label="Card" icon={CreditCard}>
                        <select className={`${fieldCls} pl-10`} value={login.card} onChange={(e) => setLogin({ ...login, card: e.target.value })}>
                          <option value="VISA">Visa</option><option value="MASTERCARD">Mastercard</option><option value="AMEX">Amex</option>
                        </select>
                      </Field>
                    </div>
                    <Field label="Card number" icon={Lock}>
                      <input className={`${fieldCls} pl-10 font-mono`} placeholder="4532 0000 0000 8891" value={login.number} onChange={(e) => setLogin({ ...login, number: e.target.value })} />
                    </Field>
                  </>
                )}
              </div>
            )}

            <Field label="Gateway API key" icon={Key}>
              <input type="password" autoComplete="off" className={`${fieldCls} pl-10 font-mono`} placeholder="fgk_..." value={apiKey} onChange={(e) => setApiKey(e.target.value)} />
            </Field>
            {loginError && <Banner onClose={() => setLoginError('')}>{loginError}</Banner>}
            <PrimaryButton type="submit" className="w-full">Sign in</PrimaryButton>
            <p className="text-[11px] text-stone-400 text-center">Demo console: use your sandbox key only. Production keys belong on a server, never in a browser.</p>
          </form>
        </div>
      </div>
    );
  }

  /* ------------------------------- signed in -------------------------------- */
  const tabs = [['simulator', 'Check a payment'], ['audit', `Audit trail (${logs.length})`], ['health', 'System status']];
  return (
    <div style={{ fontFamily: "'Figtree', system-ui, sans-serif" }} className="min-h-screen bg-[#FBF8FC] text-[#2B2430]">
      <header className="sticky top-0 z-10 bg-white/80 backdrop-blur border-b border-stone-100">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-2xl bg-[#D6335B] text-white grid place-items-center"><Shield className="w-4 h-4" /></div>
            <div>
              <p style={display} className="font-semibold leading-tight">{role === 'bank' ? 'Fraud operations' : `${profile?.bankName} personal`}</p>
              <p className="text-xs text-stone-500">{role === 'bank' ? `${logs.length} decisions recorded` : `Signed in as ${profile?.displayName}`}</p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <span className="hidden sm:inline-flex items-center gap-2 rounded-full bg-[#F6F1F8] px-3 py-1.5 text-xs text-stone-600"><span className={`w-2 h-2 rounded-full ${healthUi.dot}`} />{healthUi.text}</span>
            <button onClick={logout} className="inline-flex items-center gap-1.5 rounded-full bg-[#F6F1F8] hover:bg-[#FFE4EA] px-4 py-2 text-sm font-medium transition focus:outline-none focus-visible:ring-4 ring-rose-200"><LogOut className="w-4 h-4" />Sign out</button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-6 py-8">
        {keyState === 'rejected' && <div className="mb-5"><Banner>Your API key was rejected by the gateway. Sign out and enter a valid key.</Banner></div>}

        {role === 'bank' && (
          <>
            <div role="tablist" className="inline-flex gap-1 rounded-full bg-white p-1 shadow-sm mb-6">
              {tabs.map(([id, label]) => (
                <button key={id} role="tab" aria-selected={tab === id} onClick={() => setTab(id)}
                  className={`rounded-full px-4 py-2 text-sm font-medium transition focus:outline-none focus-visible:ring-4 ring-rose-200 ${tab === id ? 'bg-[#2B2430] text-white' : 'text-stone-600 hover:bg-[#F6F1F8]'}`}>{label}</button>
              ))}
            </div>

            {tab === 'simulator' && (
              <div className="columns-1 md:columns-2 xl:columns-3 gap-5">
                <Tile tone="bg-[#FFE4EA]">
                  <Heading hint="Fresh accounts each time, so earlier tests do not affect the result.">Try a scenario</Heading>
                  <div className="flex flex-wrap gap-2">
                    {PRESETS.map((p) => (
                      <button key={p.label} type="button" onClick={() => usePreset(p.v)} className={`rounded-full px-3.5 py-2 text-sm font-medium bg-white/80 hover:bg-white transition focus:outline-none focus-visible:ring-4 ring-rose-200`}>
                        <span className={`inline-block w-2 h-2 rounded-full mr-2 ${p.tone.split(' ')[0]} ring-1 ring-black/10`} />{p.label}
                      </button>
                    ))}
                  </div>
                </Tile>

                <Tile>
                  <Heading hint="The gateway pseudonymises the account before it is stored.">Payment details</Heading>
                  <form onSubmit={submitBank} className="space-y-3">
                    <Field label="Account"><input className={fieldCls} value={form.account_id} onChange={(e) => setForm({ ...form, account_id: e.target.value })} required /></Field>
                    <div className="grid grid-cols-2 gap-3">
                      <Field label="Type">
                        <select className={fieldCls} value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}>
                          {['TRANSFER', 'CASH_OUT', 'CASH_IN', 'PAYMENT', 'DEBIT'].map((t) => <option key={t}>{t}</option>)}
                        </select>
                      </Field>
                      <Field label="Time step"><input type="number" min="1" className={fieldCls} value={form.step} onChange={(e) => setForm({ ...form, step: e.target.value })} required /></Field>
                    </div>
                    <Field label="Amount ($)">{num('amount', { min: '0.01' })}</Field>
                    <div className="grid grid-cols-2 gap-3">
                      <Field label="Sender before">{num('oldbalanceOrg', { min: '0' })}</Field>
                      <Field label="Sender after">{num('newbalanceOrig', { min: '0' })}</Field>
                      <Field label="Recipient before">{num('oldbalanceDest', { min: '0' })}</Field>
                      <Field label="Recipient after">{num('newbalanceDest', { min: '0' })}</Field>
                    </div>
                    <PrimaryButton type="submit" disabled={loading} className="w-full">
                      {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Send className="w-4 h-4" />}Check this payment
                    </PrimaryButton>
                  </form>
                </Tile>

                <Tile tone="bg-[#E9E1FA]">
                  <Heading>Decision</Heading>
                  {error && <Banner onClose={() => setError('')}>{error}</Banner>}
                  {!result && !error && (
                    <div className="text-center py-10 text-sm text-stone-600">
                      <Activity className="w-8 h-8 mx-auto mb-2 text-[#D6335B]" />Pick a scenario and check a payment to see the decision here.
                    </div>
                  )}
                  {result && (
                    <div className="space-y-3 text-sm">
                      <div className="flex items-center justify-between bg-white/70 rounded-2xl p-4">
                        <Pill decision={result.decision} />
                        <span className="text-xs text-stone-500">Reference #{dash(result.audit_id)}</span>
                      </div>
                      {result.fraud_probability !== null ? (
                        <div className="bg-white/70 rounded-2xl p-4">
                          <div className="flex justify-between mb-2"><span className="text-stone-600">Fraud likelihood</span><span style={display} className="text-lg font-semibold">{(result.fraud_probability * 100).toFixed(1)}%</span></div>
                          <div className="h-2.5 rounded-full bg-stone-200 overflow-hidden"><div className={`h-full rounded-full ${DECISIONS[result.decision]?.bar || 'bg-stone-400'}`} style={{ width: `${Math.max(2, result.fraud_probability * 100)}%` }} /></div>
                          <p className="mt-3 text-stone-600">Decided by {dash(result.source)}</p>
                          <p className="mt-1">{dash(result.reason)}</p>
                        </div>
                      ) : <Banner tone="warn">This key returns the decision only. Use a sandbox key to see the score and reason.</Banner>}
                    </div>
                  )}
                </Tile>

                <Tile tone="bg-[#DDF3E8]">
                  <Heading>Today at a glance</Heading>
                  <div className="grid grid-cols-3 gap-2 text-center">
                    {[['Approved', stats.APPROVE], ['In review', stats.REVIEW], ['Blocked', stats.BLOCK]].map(([l, n]) => (
                      <div key={l} className="bg-white/70 rounded-2xl py-3"><p style={display} className="text-2xl font-semibold">{n}</p><p className="text-xs text-stone-600">{l}</p></div>
                    ))}
                  </div>
                </Tile>
              </div>
            )}

            {tab === 'audit' && (
              <Tile className="!mb-0">
                <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
                  <Heading hint="Account identifiers are pseudonymised. The gateway signs each row with its own key.">Audit trail</Heading>
                  <div className="flex flex-wrap items-center gap-2">
                    {[['ALL', 'All'], ['APPROVE', 'Approved'], ['REVIEW', 'In review'], ['BLOCK', 'Blocked']].map(([id, l]) => (
                      <button key={id} onClick={() => setFilter(id)} aria-pressed={filter === id} className={`rounded-full px-3.5 py-1.5 text-sm transition ${filter === id ? 'bg-[#2B2430] text-white' : 'bg-[#F6F1F8] text-stone-600 hover:bg-[#FFE4EA]'}`}>{l}</button>
                    ))}
                    <button onClick={syncLogs} className="inline-flex items-center gap-1.5 rounded-full bg-[#E9E1FA] px-3.5 py-1.5 text-sm"><RefreshCw className="w-3.5 h-3.5" />Refresh</button>
                    {logs.length > 0 && <button onClick={() => { localStorage.removeItem(K_LOGS); setLogs([]); }} className="rounded-full bg-rose-50 text-rose-700 px-3.5 py-1.5 text-sm">Clear local copy</button>}
                  </div>
                </div>
                {shownLogs.length === 0 ? (
                  <p className="text-center text-sm text-stone-500 py-12">Nothing here yet. Check a payment or send a transfer from the customer view to create the first entry.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm text-left">
                      <thead><tr className="text-stone-500 text-xs border-b border-stone-100">{['Ref', 'Account', 'Channel', 'Amount', 'Decision', 'Source', 'Score', 'Reason', 'Time'].map((h) => <th key={h} className="pb-3 pr-4 font-medium">{h}</th>)}</tr></thead>
                      <tbody className="divide-y divide-stone-50">
                        {shownLogs.map((l, i) => (
                          <tr key={l.audit_id ?? i} className="hover:bg-[#FBF8FC]">
                            <td className="py-3 pr-4 font-medium">#{dash(l.audit_id)}</td>
                            <td className="py-3 pr-4 font-mono text-xs text-stone-500" title={l.account_hash || ''}>{l.account_hash ? `${l.account_hash.slice(0, 12)}…` : '—'}</td>
                            <td className="py-3 pr-4">{dash(l.channel)}</td>
                            <td className="py-3 pr-4 font-medium">{l.amount !== null ? money(l.amount) : '—'}</td>
                            <td className="py-3 pr-4"><Pill decision={l.decision} /></td>
                            <td className="py-3 pr-4">{dash(l.source)}</td>
                            <td className="py-3 pr-4">{l.fraud_probability !== null ? `${(l.fraud_probability * 100).toFixed(1)}%` : '—'}</td>
                            <td className="py-3 pr-4 max-w-[16rem] truncate" title={l.reason || ''}>{dash(l.reason)}</td>
                            <td className="py-3 text-stone-500 whitespace-nowrap">{l.timestamp ? new Date(l.timestamp).toLocaleTimeString() : '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Tile>
            )}

            {tab === 'health' && (
              <div className="columns-1 md:columns-3 gap-5">
                <Tile tone="bg-[#DDF3E8]">
                  <healthUi.Icon className="w-6 h-6 text-[#D6335B]" />
                  <h3 style={display} className="text-lg font-semibold mt-3">Gateway</h3>
                  <p className="text-sm mt-1">{healthUi.text}</p>
                  <p className="text-xs text-stone-600 mt-1">{health.latency !== null ? `${health.latency} ms response` : 'No response'}</p>
                  <p className="text-xs text-stone-500 mt-1">Checked {health.at ? health.at.toLocaleTimeString() : '—'}, every 10 seconds</p>
                  <button onClick={checkHealth} className="mt-3 rounded-full bg-white/80 px-3.5 py-1.5 text-sm inline-flex items-center gap-1.5"><RefreshCw className="w-3.5 h-3.5" />Check now</button>
                </Tile>
                <Tile tone="bg-[#E9E1FA]">
                  <Key className="w-6 h-6 text-[#D6335B]" />
                  <h3 style={display} className="text-lg font-semibold mt-3">API key</h3>
                  <p className="text-sm mt-1">{{ unknown: 'Not used yet', accepted: 'Accepted by the gateway', rejected: 'Rejected by the gateway' }[keyState]}</p>
                  <p className="text-xs text-stone-500 mt-1">Updated by your latest request.</p>
                </Tile>
                <Tile tone="bg-[#FFF1C9]">
                  <Clock className="w-6 h-6 text-[#D6335B]" />
                  <h3 style={display} className="text-lg font-semibold mt-3">Latest decision</h3>
                  {logs[0] ? (<><div className="mt-2"><Pill decision={logs[0].decision} /></div><p className="text-xs text-stone-600 mt-2">Reference #{dash(logs[0].audit_id)} at {logs[0].timestamp ? new Date(logs[0].timestamp).toLocaleTimeString() : '—'}</p></>) : <p className="text-sm mt-1">No decisions yet.</p>}
                </Tile>
                <p className="text-xs text-stone-500 col-span-full">Database, model and audit-chain health need a status endpoint on the gateway. Until then, this page shows only what the browser can observe.</p>
              </div>
            )}
          </>
        )}

        {role === 'client' && profile && (
          <div className="columns-1 md:columns-2 xl:columns-3 gap-5">
            <Tile tone="bg-[#FFE4EA]">
              <p className="text-sm text-stone-600">Checking account</p>
              <p style={display} className="text-4xl font-semibold mt-1">{money(profile.balance)}</p>
              <p className="text-xs text-stone-600 mt-1 flex items-center gap-1.5"><ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />Every transfer is checked for fraud</p>
              <form onSubmit={addFunds} className="mt-4 flex gap-2">
                <input type="number" step="0.01" min="0.01" aria-label="Amount to add" className={`${fieldCls} !bg-white/80`} placeholder="Add funds" value={topUp} onChange={(e) => setTopUp(e.target.value)} />
                <button className="rounded-2xl bg-white px-4 text-sm font-semibold inline-flex items-center gap-1.5 hover:bg-[#F6F1F8]"><Plus className="w-4 h-4" />Add</button>
              </form>
            </Tile>

            <Tile tone="bg-transparent !p-0 !shadow-none">
              <div className={`rounded-[28px] p-6 bg-gradient-to-br ${CARD_STYLES[profile.cardType] || CARD_STYLES.VISA} shadow-[0_8px_30px_-12px_rgba(74,40,80,0.3)]`}>
                <div className="flex justify-between items-start">
                  <div><p className="text-xs text-stone-700">{profile.bankName}</p><p style={display} className="text-lg font-semibold">{profile.cardType === 'AMEX' ? 'Amex' : profile.cardType === 'MASTERCARD' ? 'Mastercard' : 'Visa'}</p></div>
                  <Sparkles className="w-5 h-5 text-white/90" />
                </div>
                <p className="font-mono text-lg tracking-widest mt-8">•••• •••• •••• {profile.cardLast4}</p>
                <div className="flex justify-between items-end mt-5 text-sm">
                  <div><p className="text-xs text-stone-700">Cardholder</p><p className="font-semibold">{profile.displayName}</p></div>
                  <div className="text-right"><p className="text-xs text-stone-700">Credit limit</p><p style={display} className="font-semibold">{money(profile.cardLimit)}</p></div>
                </div>
              </div>
            </Tile>

            <Tile>
              <Heading hint="Protected by BankGuard.">Send money</Heading>
              <form onSubmit={submitTransfer} className="space-y-3">
                <Field label="Send to"><input className={fieldCls} placeholder="Tamira Atieno" value={transfer.to} onChange={(e) => setTransfer({ ...transfer, to: e.target.value })} /></Field>
                <Field label="Amount ($)"><input type="number" step="0.01" min="0.01" className={fieldCls} placeholder="0.00" value={transfer.amount} onChange={(e) => setTransfer({ ...transfer, amount: e.target.value })} /></Field>
                <details className="rounded-2xl bg-[#FFF1C9] px-4 py-3 text-sm">
                  <summary className="cursor-pointer font-medium">Demo: simulate a tampered balance</summary>
                  <p className="text-xs text-stone-600 my-2">Enter a balance that does not match this transfer. The gateway should block it.</p>
                  <input type="number" step="0.01" min="0" className={`${fieldCls} !bg-white`} placeholder={`For example ${profile.balance}`} value={transfer.override} onChange={(e) => setTransfer({ ...transfer, override: e.target.value })} />
                </details>
                <PrimaryButton type="submit" disabled={loading} className="w-full">
                  {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <ArrowUpRight className="w-4 h-4" />}Send securely
                </PrimaryButton>
              </form>
              {feedback && <div className="mt-4"><Banner tone={feedback.tone} onClose={() => setFeedback(null)}>{feedback.msg}</Banner></div>}
            </Tile>

            <Tile tone="bg-[#E9E1FA]">
              <Heading>Recent transfers</Heading>
              {profile.activity.length === 0 ? (
                <p className="text-sm text-stone-600">No transfers yet. Your first one will appear here.</p>
              ) : (
                <ul className="space-y-2">
                  {profile.activity.map((a, i) => (
                    <li key={`${a.audit_id}-${i}`} className="flex items-center justify-between gap-3 bg-white/70 rounded-2xl px-4 py-3">
                      <div className="min-w-0"><p className="text-sm font-semibold truncate">{a.to}</p><p className="text-xs text-stone-500">{new Date(a.at).toLocaleString()}</p></div>
                      <div className="text-right shrink-0"><p className="text-sm font-semibold">{money(a.amount)}</p><Pill decision={a.decision} /></div>
                    </li>
                  ))}
                </ul>
              )}
            </Tile>
          </div>
        )}
      </main>
    </div>
  );
}
