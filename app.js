"use strict";

const api = () => (CFG && CFG.api) || "https://api.github.com";
const MARKER = "finance-system-web-entry";
const P = "finance-system.";
const STALE_HOURS = 2;
const ITERATIONS = 600000;
const PIN_LEN = 6;
const SECRET = new Set(["token", "snap", "outbox", "sent", "waiting", "expiry", "schema", "drafts"]);
const OLD = { token: "token", snap: "snapshot", outbox: "outbox", sent: "sent", waiting: "waiting", expiry: "expiry", schema: "schema" };

let CFG = null, SNAP = null, SCHEMA = null;
let NET = "unknown";          // "ok" | "offline" | "key" | "error"
let NET_MSG = "", NET_DETAIL = "";
let TAB = "today";
let VIEW = null;               // null, or { type: "form" | "settings" | "questions", ... }
let MEM = null, VKEY = null, VMETA = null;   // the unlocked vault: its contents, its key, its salt
let GEN = 0;                   // bumped by every lock, passcode change and erase: a fetch begun before is dropped
let VGEN = 0;                  // bumped by a passcode change and an erase only: a save begun before is dropped


function rawGet(k) { try { return localStorage.getItem(P + k); } catch (e) { return null; } }
function rawSet(k, v) { try { localStorage.setItem(P + k, v); } catch (e) { /* storage blocked */ } }
function rawDrop(k) { try { localStorage.removeItem(P + k); } catch (e) { /* ignore */ } }
function load(k, d) {
  if (ASIDE && Object.prototype.hasOwnProperty.call(ASIDE.store, k)) return ASIDE.store[k];
  if (SECRET.has(k)) return MEM && MEM[k] !== undefined ? MEM[k] : d;
  const v = rawGet(k);
  try { return v === null ? d : JSON.parse(v); } catch (e) { return d; }
}
function save(k, v) {
  if (ASIDE) { ASIDE.store[k] = v; return; }        // a neighbour drawn aside changes nothing (the swipe)
  if (SECRET.has(k)) { if (MEM) { MEM[k] = v; persist(); } return; }
  rawSet(k, JSON.stringify(v));
}
function token() { return load("token", ""); }


const enc = new TextEncoder(), dec = new TextDecoder();
function b64(u8) { let s = ""; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); }
function unb64(s) { const b = atob(s), u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
function rand(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return a; }

async function deriveKey(pin, salt, iterations) {
  const base = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, base,
                                 { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function seal(key, meta, text) {
  const iv = rand(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(text)));
  return JSON.stringify({ v: 1, salt: meta.salt, iter: meta.iter, iv: b64(iv), ct: b64(ct) });
}
let persisting = Promise.resolve(), SEAL_NEXT = null;
function persist() {
  if (!MEM || !VKEY) return persisting;
  const queued = !!SEAL_NEXT;
  SEAL_NEXT = { key: VKEY, meta: VMETA, text: JSON.stringify(MEM), vgen: VGEN };
  if (queued) return persisting;
  persisting = persisting.then(() => {
    const job = SEAL_NEXT; SEAL_NEXT = null;
    return seal(job.key, job.meta, job.text).then(v => {
      if (job.vgen !== VGEN) return;                // a passcode change or an erase came after
      try { localStorage.setItem(P + "vault", v); }
      catch (e) { toast("This device would not save. Keep the page open until what you typed has sent."); }
    });
  }).catch(() => { /* kept in memory */ });
  return persisting;
}
async function unlockWith(pin) {
  if (!hasVault()) return false;
  const gen = VGEN;
  const v = JSON.parse(rawGet("vault"));
  const salt = unb64(v.salt);
  const key = await deriveKey(pin, salt, v.iter);
  if (gen !== VGEN) return false;      // erased, or the passcode changed, while the key was being made
  let text;
  try { text = dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(v.iv) }, key, unb64(v.ct))); }
  catch (e) { return false; }
  MEM = JSON.parse(text); VKEY = key; VMETA = { salt: v.salt, iter: v.iter };
  return true;
}
async function setPasscode(pin) {
  GEN++; VGEN++; SEAL_NEXT = null; await persisting;   // nothing saved under the old passcode may land after
  const gen = VGEN;
  const salt = rand(16);
  const key = await deriveKey(pin, salt, ITERATIONS);
  if (gen !== VGEN || !MEM) return false;              // the page locked or was erased while the key was being made
  const meta = { salt: b64(salt), iter: ITERATIONS };
  const sealed = await seal(key, meta, JSON.stringify(MEM));
  try { localStorage.setItem(P + "vault", sealed); } catch (e) {
    toast("This device would not let the page save anything, so your passcode has not changed. Private browsing, or no room left?");
    return false;
  }
  VKEY = key; VMETA = meta;                            // only once it is written down
  for (const k of Object.values(OLD)) rawDrop(k);   // nothing private left in the clear
  return true;
}
function hasVault() { return !!rawGet("vault"); }
function eraseDevice() {
  GEN++; VGEN++; SEAL_NEXT = null;
  if (typeof dropNeighbours === "function") dropNeighbours();
  MEM = null; VKEY = null; VMETA = null; SNAP = null; MY_SNAP = null; SCHEMA = null;
  persisting.then(() => dropAll());
  dropAll();
}
function dropAll() {
  try {
    for (const k of Object.keys(localStorage)) if (k.startsWith(P) || k.startsWith("desk.") || k.startsWith("finance-desk.")) localStorage.removeItem(k);
  } catch (e) { /* ignore */ }
}
function sweepOld() {
  let found = false;
  try {
    const oldOut = JSON.parse(rawGet(OLD.outbox) || "null");
    if (MEM && Array.isArray(oldOut) && oldOut.length) {
      const have = new Set((MEM.outbox || []).map(e => e.id));
      MEM.outbox = (MEM.outbox || []).concat(oldOut.filter(e => e && e.id && !have.has(e.id)));
      persist();
    }
    for (const k of Object.values(OLD)) if (rawGet(k) !== null) { rawDrop(k); found = true; }
    for (const k of Object.keys(localStorage)) if (k.startsWith("desk.") || k.startsWith("finance-desk.")) { localStorage.removeItem(k); found = true; }
  } catch (e) { /* ignore */ }
  return found;
}

function lockout() { return load("lockout", { fails: 0, until: 0 }); }
function failWait(fails) { return fails < 5 ? 0 : Math.min(15 * 60, 30 * Math.pow(2, fails - 5)) * 1000; }


function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [a, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (a === "class") e.className = v;
    else if (a === "text") e.textContent = tilde(v);
    else if (a === "style") for (const d of String(v).split(";")) { const i = d.indexOf(":"); if (i > 0) e.style.setProperty(d.slice(0, i).trim(), d.slice(i + 1).trim()); }
    else if (a.startsWith("on")) e.addEventListener(a.slice(2), v);
    else if (v === true) e.setAttribute(a, "");
    else e.setAttribute(a, String(v));
  }
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    e.append(k instanceof Node ? k : document.createTextNode(tilde(String(k))));
  }
  return e;
}
function tilde(v) { return typeof v === "string" ? v.replace(/\b[Aa]bout (?=[−-]?\$?\d|\$)/g, "~") : v; }
function clear(e) { while (e.firstChild) e.removeChild(e.firstChild); return e; }

const ICONS = {
  today: [["rect", { x: 3.5, y: 5, width: 17, height: 15.5, rx: 3.5 }], ["path", { d: "M3.5 10h17M8 3v4M16 3v4" }], ["circle", { cx: 12, cy: 15, r: 1.4, fill: "currentColor", stroke: "none" }]],
  plus: [["path", { d: "M12 5v14M5 12h14", "stroke-width": 2.4 }]],
  plusc: [["circle", { cx: 12, cy: 12, r: 10, fill: "currentColor", stroke: "none" }], ["path", { d: "M12 7.5v9M7.5 12h9", stroke: "#fff", "stroke-width": 2.2 }]],
  numbers: [["path", { d: "M5 20V13M10 20V8M15 20v-9M20 20V4" , "stroke-width": 2.2 }]],
  gear: [["path", { d: "M18.96 10.15 L21.46 10.38 L21.46 13.62 L18.96 13.85 L18.23 15.61 L19.84 17.54 L17.54 19.84 L15.61 18.23 L13.85 18.96 L13.62 21.46 L10.38 21.46 L10.15 18.96 L8.39 18.23 L6.46 19.84 L4.16 17.54 L5.77 15.61 L5.04 13.85 L2.54 13.62 L2.54 10.38 L5.04 10.15 L5.77 8.39 L4.16 6.46 L6.46 4.16 L8.39 5.77 L10.15 5.04 L10.38 2.54 L13.62 2.54 L13.85 5.04 L15.61 5.77 L17.54 4.16 L19.84 6.46 L18.23 8.39Z" }], ["circle", { cx: 12, cy: 12, r: 3 }]],
  chevR: [["path", { d: "M9 5l7 7-7 7", "stroke-width": 2.2 }]],
  chevL: [["path", { d: "M15 5l-7 7 7 7", "stroke-width": 2.4 }]],
  chevD: [["path", { d: "M7 10l5 5 5-5", "stroke-width": 2.4 }]],
  check: [["path", { d: "M5 12.5l4.5 4.5L19 7.5", "stroke-width": 2.8 }]],
  lock: [["rect", { x: 5, y: 10.5, width: 14, height: 10, rx: 2.5 }], ["path", { d: "M8 10.5V8a4 4 0 0 1 8 0v2.5" }]],
  work: [["rect", { x: 3.5, y: 7.5, width: 17, height: 12, rx: 3 }], ["path", { d: "M9 7.5V6a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2v1.5M3.5 13h17" }]],
  card: [["rect", { x: 3, y: 5.5, width: 18, height: 13, rx: 3 }], ["path", { d: "M3 10h18M7 15h4" }]],
  bank: [["path", { d: "M3.5 9.5L12 4.5l8.5 5M5 20h14M6.5 11v6.5M10.2 11v6.5M13.8 11v6.5M17.5 11v6.5" }]],
  bubble: [["path", { d: "M4.5 6.5a2.5 2.5 0 0 1 2.5-2.5h10a2.5 2.5 0 0 1 2.5 2.5v7a2.5 2.5 0 0 1-2.5 2.5H11l-4.5 3.5V16H7a2.5 2.5 0 0 1-2.5-2.5z" }]],
  pencil: [["path", { d: "M5 19l1-4.2L15.8 5a1.8 1.8 0 0 1 2.6 0l.6.6a1.8 1.8 0 0 1 0 2.6L9.2 18l-4.2 1zM13.5 7.3l3.2 3.2" }]],
  warn: [["path", { d: "M12 4.5l8.5 15h-17z" }], ["path", { d: "M12 10v4.2", "stroke-width": 2.2 }], ["circle", { cx: 12, cy: 17, r: 1.1, fill: "currentColor", stroke: "none" }]],
  tray: [["path", { d: "M4 13.5l2.2-7.2A2 2 0 0 1 8.1 5h7.8a2 2 0 0 1 1.9 1.3L20 13.5V18a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2zM4 13.5h4.5l1 2h5l1-2H20" }]],
  moon: [["path", { d: "M19.5 14.5A7.5 7.5 0 0 1 9.5 4.5a7.5 7.5 0 1 0 10 10z" }]],
  del: [["path", { d: "M9 6h10a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H9l-6-6z" }], ["path", { d: "M12 9.5l5 5M17 9.5l-5 5" }]],
  receipt: [["path", { d: "M6 3.5h12v17l-2.2-1.4-2 1.4-1.8-1.4-1.8 1.4-2-1.4L6 20.5z" }], ["path", { d: "M9 8h6M9 11.5h6M9 15h3.5" }]],
  income: [["path", { d: "M12 4v10M7.5 9.5L12 14l4.5-4.5" , "stroke-width": 2 }], ["path", { d: "M4.5 15v2.5a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V15" }]],
  vault: [["rect", { x: 3.5, y: 5, width: 17, height: 14, rx: 3 }], ["circle", { cx: 12, cy: 12, r: 3.2 }], ["path", { d: "M12 8.8v1M12 14.2v1M8.8 12h1M14.2 12h1" }]],
  gauge: [["path", { d: "M4.5 16a7.5 7.5 0 1 1 15 0" }], ["path", { d: "M12 16l3.5-4.5", "stroke-width": 2.2 }], ["circle", { cx: 12, cy: 16, r: 1.2, fill: "currentColor", stroke: "none" }]],
  heart: [["path", { d: "M12 19.5s-7-4.3-7-9.6A3.9 3.9 0 0 1 12 7.6a3.9 3.9 0 0 1 7 2.3c0 5.3-7 9.6-7 9.6z" }]],
  search: [["circle", { cx: 10.5, cy: 10.5, r: 6 }], ["path", { d: "M15 15l4.5 4.5", "stroke-width": 2.2 }]],
  trend: [["path", { d: "M4 17l5-5 3.5 3.5L20 8" , "stroke-width": 2.2 }], ["path", { d: "M15 8h5v5" , "stroke-width": 2.2 }]],
  filter: [["path", { d: "M4.5 7h15M7.5 12h9M10.5 17h3", "stroke-width": 2 }]],
  listv: [["path", { d: "M9 7h11M9 12h11M9 17h11" }], ["circle", { cx: 4.8, cy: 7, r: 1.1, fill: "currentColor", stroke: "none" }],
          ["circle", { cx: 4.8, cy: 12, r: 1.1, fill: "currentColor", stroke: "none" }], ["circle", { cx: 4.8, cy: 17, r: 1.1, fill: "currentColor", stroke: "none" }]],
  updown: [["path", { d: "M8.5 9.5L12 6l3.5 3.5M8.5 14.5L12 18l3.5-3.5", "stroke-width": 2 }]],
  refresh: [["path", { d: "M19 12a7 7 0 1 1-2.05-4.95", "stroke-width": 2.2 }], ["path", { d: "M19.5 4.5v4h-4", "stroke-width": 2.2 }]],
  eye: [["path", { d: "M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12s-3.5 6.5-9.5 6.5S2.5 12 2.5 12z" }], ["circle", { cx: 12, cy: 12, r: 3 }]],
  eyeOff: [["path", { d: "M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12s-3.5 6.5-9.5 6.5S2.5 12 2.5 12z" }], ["circle", { cx: 12, cy: 12, r: 3 }], ["path", { d: "M4 4l16 16", "stroke-width": 2.2 }]],
  mask: [["path", { d: "M3 9.2C3 8 4 7 5.2 7h13.6C20 7 21 8 21 9.2v1.3c0 3.3-2.5 5.8-5.6 5.8-1.8 0-2.7-1.2-3.4-2.4-.7 1.2-1.6 2.4-3.4 2.4C5.5 16.3 3 13.8 3 10.5z" }],
         ["ellipse", { cx: 8.2, cy: 10.8, rx: 1.9, ry: 1.3 }], ["ellipse", { cx: 15.8, cy: 10.8, rx: 1.9, ry: 1.3 }]],
};
function icon(name) {
  const NS = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("fill", "none"); s.setAttribute("stroke", "currentColor");
  s.setAttribute("stroke-width", "1.8"); s.setAttribute("stroke-linecap", "round"); s.setAttribute("stroke-linejoin", "round");
  s.setAttribute("aria-hidden", "true");
  for (const [tag, attrs] of ICONS[name] || []) {
    const e = document.createElementNS(NS, tag);
    for (const [a, v] of Object.entries(attrs)) e.setAttribute(a, String(v));
    s.append(e);
  }
  return s;
}

function roundWords() {
  const m = SNAP && SNAP.payday && SNAP.payday.round_minutes;
  return m ? `within ${m} minutes of being open` : "at its next round while it is open";
}
function money(v) {
  const t = String(v).replace(/[$,\s]/g, "");
  if (t === "") return 0;
  return /^[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)$/.test(t) ? Number(t) : null;
}
function fmt$(v) {
  const n = money(v);
  return n === null ? "" : (n < 0 ? "−$" : "$") + Math.abs(n).toLocaleString("en-CA", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}
function fmtWhole$(v) { const f = fmt$(v); return f.replace(/\.00$/, ""); }
function pad(n) { return String(n).padStart(2, "0"); }
function isoOf(d) { return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; }
function todayISO() { return isoOf(new Date()); }
function typedAt() {
  const d = new Date(), off = -d.getTimezoneOffset(), s = off >= 0 ? "+" : "-", a = Math.abs(off);
  return `${todayISO()}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}${s}${pad(Math.floor(a / 60))}:${pad(a % 60)}`;
}
function dateOf(iso) {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(iso || "");
  return m ? new Date(+m[1], +m[2] - 1, +m[3]) : null;
}
function dayName(iso, opts) { const d = dateOf(iso); return d ? d.toLocaleDateString("en-CA", opts) : (iso || ""); }
function shortDate(iso) {
  const d = dateOf(iso);
  const opts = { weekday: "short", day: "numeric", month: "short" };
  if (d && d.getFullYear() !== new Date().getFullYear()) { delete opts.weekday; opts.year = "numeric"; }
  return dayName(iso, opts).replace(/^(\w+),/, "$1");
}
function prettyDates(text) { return String(text || "").split(/("[^"]*"|“[^”]*”)/).map((seg, i) => i % 2 ? seg : seg.replace(/(?<![QDA]-|\d-)\b(\d{4}-\d{2}-\d{2})\b(?!-\d)/g, (m, iso) => dayName(iso, { day: "numeric", month: "short", year: "numeric" }))).join(""); }
function daysFrom(iso) {
  const d = dateOf(iso); if (!d) return null;
  const t = new Date(); t.setHours(0, 0, 0, 0);
  return Math.round((d - t) / 864e5);
}
function monthDay(iso) {
  const d = dateOf(iso);
  if (!d) return iso || "";
  const opts = { month: "short", day: "numeric" };
  if (d.getFullYear() !== new Date().getFullYear()) opts.year = "numeric";
  return d.toLocaleDateString("en-CA", opts).replace(/ (\d)/g, "\u00a0$1");    // never "Sep" on one line and "5" on the next
}
function rel(iso) {
  const n = daysFrom(iso);
  if (n === null) return "";
  if (n === 0) return "today";
  if (n === 1) return "tomorrow";
  if (n === -1) return "yesterday";
  return n > 0 ? `in ${n} days` : `${-n} days ago`;
}
function ago(iso, short) {
  if (!iso) return "never";
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return iso;
  const m = Math.round((Date.now() - t) / 60000);
  if (m < 1) return "just now";
  if (m < 60) return short ? `${m} min ago` : `${m} minute${m === 1 ? "" : "s"} ago`;
  const hrs = Math.round(m / 60);
  if (hrs < 36) return short ? `${hrs} h ago` : `${hrs} hour${hrs === 1 ? "" : "s"} ago`;
  const d = Math.round(hrs / 24);
  return short ? `${d} d ago` : `${d} day${d === 1 ? "" : "s"} ago`;
}
function when(iso) {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return iso || "";
  return new Date(t).toLocaleString("en-CA", { weekday: "short", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }).replace(/,/g, "");
}
function newId() {
  const abc = "abcdefghjkmnpqrstuvwxyz", a = rand(14);
  return Array.from(a, x => abc[x % abc.length]).join("");
}
function device() { return /iPhone|iPad|iPod/.test(navigator.userAgent) ? "iPhone" : "MacBook"; }
function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg; t.hidden = false;
  t.classList.remove("show"); void t.offsetWidth; t.classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, 3200);
}
function hoursSince(iso) { const t = Date.parse(iso || ""); return Number.isFinite(t) ? (Date.now() - t) / 3.6e6 : 999; }
function plural(n, one, many) { return `${n} ${n === 1 ? one : (many || one + "s")}`; }

function sheet(title, msg, actions, closeLabel) {
  const scrim = h("div", { class: "scrim", role: "dialog", "aria-modal": "true", "aria-label": title });
  const opener = document.activeElement;
  let done = false;
  const close = () => {
    if (done) return; done = true;
    document.removeEventListener("keydown", onKey);
    if (opener && opener.isConnected && opener.focus) opener.focus({ preventScroll: true });
    if (!motionOK()) { scrim.remove(); return; }
    scrim.classList.add("leaving"); setTimeout(() => scrim.remove(), 200);
  };
  const onKey = ev => {
    if (!scrim.isConnected) { document.removeEventListener("keydown", onKey); return; }   // taken away by the lock
    if (ev.key === "Escape") close();
    else if (ev.key === "Tab") {
      const bs = Array.from(box.querySelectorAll("button")); if (!bs.length) return;
      const i = bs.indexOf(document.activeElement), n = ev.shiftKey ? (i <= 0 ? bs.length - 1 : i - 1) : (i + 1) % bs.length;
      ev.preventDefault(); bs[n].focus();
    }
  };
  const box = h("div", { class: "sheet" }, h("div", { class: "grab" }), h("h3", { text: title }), msg ? h("p", { class: "msg", text: msg }) : null);
  const acts = h("div", { class: "acts" });
  for (const a of actions) acts.append(h("button", { class: "btn wide " + (a.kind || "gray"), type: "button", onclick: () => { if (done) return; close(); if (a.run) a.run(); } }, a.label));
  const cancel = h("button", { class: "btn wide gray", type: "button", onclick: close }, closeLabel || "Cancel");
  acts.append(cancel);
  box.append(acts);
  scrim.append(box);
  scrim.addEventListener("click", ev => { if (ev.target === scrim) close(); });
  document.addEventListener("keydown", onKey);
  document.body.append(scrim);
  const first = (actions[0] && actions[0].kind === "danger") ? cancel : acts.querySelector("button"); if (first) first.focus();
  box.close = close;
  return box;
}


class PageError extends Error { constructor(kind, msg, detail) { super(msg); this.kind = kind; this.detail = detail || ""; } }

async function gh(path, opts = {}) {
  if (!token()) throw new PageError("key", "No key on this device yet. Add it in Settings.");
  if (!CFG || !CFG.github_owner || !CFG.mailbox_repository) throw new PageError("error", "The page does not know which mailbox to use.");
  let r;
  try {
    r = await fetch(api() + path, {
      method: opts.method || "GET", cache: "no-store", body: opts.body,
      headers: Object.assign({ "Authorization": "Bearer " + token(), "X-GitHub-Api-Version": "2022-11-28",
                               "Accept": opts.accept || "application/vnd.github+json" },
                             opts.body ? { "Content-Type": "application/json" } : {})
    });
  } catch (e) {
    throw new PageError("offline", "No connection. Your entries are saved on this device and will send later.");
  }
  const exp = r.headers.get("github-authentication-token-expiration");
  if (exp) save("expiry", exp);
  if (r.status === 429 || (r.status === 403 && r.headers.get("x-ratelimit-remaining") === "0"))
    throw new PageError("error", "GitHub asked the page to wait a little. Your entries are saved; it tries again by itself.");
  if (r.status === 401) throw new PageError("key", "GitHub did not accept this device's key. It may have been deleted or pasted wrongly: make a new one and paste it in Settings.");
  if (r.status === 403 || r.status === 404) throw new PageError("key", "This device's key cannot open your mailbox. It may be missing a permission.",
    "When the key was made, it needed two permissions on your mailbox: to read its files, and to read and write its entries. The web page's instructions on your MacBook show where.");
  if (!r.ok) throw new PageError("error", "GitHub is not answering just now. Try again in a few minutes.");
  return r;
}
const repo = () => `/repos/${encodeURIComponent(CFG.github_owner)}/${encodeURIComponent(CFG.mailbox_repository)}`;

function quietRender() {
  if (SIDE_ANIM || (GS && GS.side)) { setTimeout(quietRender, 400); return; }   // never under a finger mid-swipe
  if (VIEW && ["form", "settings", "questions"].includes(VIEW.type)) {
    renderChrome();
    const open = document.querySelector("#main form");
    if (open && open.querySelector("#sweep")) updateSweep(open);
  } else render();
}

async function refresh() {
  const gen = GEN;
  try {
    const raw = "application/vnd.github.raw+json";
    const [s, f] = await Promise.all([
      gh(repo() + "/contents/webpage-summary.json", { accept: raw }).then(r => r.json()),
      gh(repo() + "/contents/webpage-forms.json", { accept: raw }).then(r => r.json()).catch(() => SCHEMA)
    ]);
    const issues = await gh(repo() + "/issues?state=open&per_page=100").then(r => r.json()).catch(e => e);
    if (gen !== GEN || !MEM) return;                // locked while the answer was on its way
    const was = { snap: MY_SNAP, schema: SCHEMA, waiting: load("waiting", 0), net: NET };
    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    const bare = x => x ? Object.assign({}, x, { checked_at: "" }) : x;
    let redraw = false;
    const staleOf = x => !!(x && hoursSince(x.checked_at) > STALE_HOURS);
    if (s && s.format === "finance-system-webpage-summary" && !same(s, MY_SNAP)) {
      redraw = !demoShown() && (!same(bare(s), bare(MY_SNAP)) || staleOf(s) !== staleOf(MY_SNAP));
      MY_SNAP = s; save("snap", s); SNAP = shownSnap();
    }
    if (f && f.forms && !same(f, SCHEMA)) { SCHEMA = f; save("schema", f); redraw = true; }
    if (issues instanceof Error || !Array.isArray(issues)) {
      const e = issues instanceof Error ? issues : new PageError("error", "GitHub is not answering just now. Try again in a few minutes.");
      NET = e.kind || "error"; NET_MSG = e.message; NET_DETAIL = e.detail || "";
      if (MEM) quietRender();
      return;
    }
    const waiting = issues.filter(i => !i.pull_request && typeof i.body === "string" && i.body.indexOf(MARKER) >= 0).length;
    if (waiting !== was.waiting) { save("waiting", waiting); redraw = true; }
    NET = "ok"; NET_MSG = "";
    if (was.net !== "ok" && was.net !== "unknown") redraw = true;   // a warning about the connection goes
    if (MEM) { if (redraw) quietRender(); else renderChrome(); }
    return;
  } catch (e) {
    if (gen !== GEN) return;
    NET = e.kind || "error"; NET_MSG = e.message; NET_DETAIL = e.detail || "";
  }
  if (MEM) quietRender();
}

let flushing = false;
async function flush() {
  if (flushing || !MEM) return;
  flushing = true;
  let box = load("outbox", []);
  const had = box.length;
  try {
    while (box.length && MEM) {
      const entry = box[0];
      try {
        const r = await gh(repo() + "/issues", { method: "POST", body: JSON.stringify({ title: "Finance System web entry, waiting for the MacBook to collect it", body: JSON.stringify(entry) }) });
        const j = await r.json();
        const sent = load("sent", []);
        sent.unshift({ entry, number: j.number, sent_at: new Date().toISOString() });
        save("sent", sent.slice(0, 60));
        box = load("outbox", []).filter(x => x.id !== entry.id);
        save("outbox", box);
        save("waiting", load("waiting", 0) + 1);
      } catch (e) {
        NET = e.kind || "error"; NET_MSG = e.message; NET_DETAIL = e.detail || "";
        break;
      }
    }
  } finally {
    flushing = false;
    if (MEM && had) quietRender();                  // an empty outbox changes nothing on the page
  }
}

const LOOKS_PRIVATE = [/\b\d{3}[ -]?\d{3}[ -]?\d{3}\b/, /\b(?:\d[ -]?){12,18}\d\b/, /\d{7,}/, /\(?\b\d{3}\)?[ .-]\d{3}[ .-]\d{4}\b/];
function privateIn(fields, formFields) {
  const numeric = new Set((formFields || []).filter(f => ["money", "number", "date", "month", "time"].includes(f.type)).map(f => f.key));
  for (const [k, v] of Object.entries(fields || {})) {
    if (numeric.has(k) || typeof v !== "string") continue;
    if (LOOKS_PRIVATE.some(re => re.test(v))) return k;
  }
  return "";
}
const PRIVATE_MSG = "Something typed looks like a SIN, a card, an account or a phone number. Take it out before sending: the last four digits are enough to name an account";
function demoBlocks() {
  if (!demoShown()) return false;
  toast("This is the example household, so nothing is sent. Set the eye to Real to send it.");
  return true;
}
function submit(kind, fields, corrects, said) {
  if (demoBlocks()) return null;
  const entry = { format: MARKER, id: newId(), kind, typed_at: typedAt(), device: device(), fields };
  if (corrects) entry.corrects = corrects;
  const box = load("outbox", []);
  box.push(entry);
  save("outbox", box);
  toast(navigator.onLine ? (said || "Saved. Sending…") : "Saved on this device. It sends when you are back online.");
  flush();
  return entry;
}


const KINDS = {
  shift: { name: "Shift", desc: "Or lead, plan or grant hours", icon: "work", color: "blue", group: "often",
           help: "Where and which shift is all it needs. Add the rest later, from Your shifts." },
  expense: { name: "Paid it myself", desc: "Cash or your own card", icon: "receipt", color: "green", group: "often",
             help: "Keep photographing the receipt as usual." },
  income: { name: "Income", desc: "Pay, OHIP, a refund", icon: "income", color: "purple", group: "often",
            help: "Money that reached the corporation." },
  bankvisit: { name: "Monthly banking", desc: "The day's sweep", icon: "bank", color: "orange", group: "often",
               help: "Step 4 of the day; steps 1 to 3 are on Today. Once step 3 is sent, type the cards and the chequing balance." },
  registered: { name: "TFSA, RRSP or FHSA", desc: "Money in or out", icon: "vault", color: "blue", group: "sometimes",
                help: "Contribution room is counted from these." },
  reading: { name: "Reading", desc: "Odometer, an account's value", icon: "gauge", color: "gray", group: "sometimes", help: "" },
  card: { name: "Credit card", desc: "Points, bonus spend, a fee, closed", icon: "card", color: "gray", group: "sometimes", help: "" },
  life: { name: "Life change", desc: "A move, the wedding, salary", icon: "heart", color: "red", group: "sometimes",
          help: "Anything that changes the plan." },
  answer: { name: "Answer a question", desc: "", icon: "bubble", color: "purple", group: "any", help: "" },
  note: { name: "Note", desc: "Anything else for the record", icon: "pencil", color: "gray", group: "any", help: "" },
  invested: { name: "Bought VEQT", desc: "", icon: "vault", color: "blue", group: "button", help: "" },
};
function kindOf(k) {
  const o = KINDS[k] || { name: k, desc: "", icon: "pencil", color: "gray" };
  return o;
}
function ordinal(n) { const v = n % 100; return n + (v >= 11 && v <= 13 ? "th" : ({ 1: "st", 2: "nd", 3: "rd" })[n % 10] || "th"); }
function sittingDay() { const n = SNAP && SNAP.payday && Number(SNAP.payday.sitting_day); return n >= 1 && n <= 31 ? n : null; }
function sittingName() { const n = sittingDay(); return n ? `The ${ordinal(n)}` : "The banking day"; }
function formsList() { return (SCHEMA && SCHEMA.forms) || []; }
const RECEIPT = /^(\d{4}-\d{2}-\d{2}) - (.+) - (-?\$[\d,]+(?:\.\d\d)?)(:| has no receipt)/;
function receiptOf(q) {
  const meal = /^meal-/.test(String(q.id || ""));
  const m = RECEIPT.exec(q.text || "");
  if (!m) return null;
  return { date: m[1], what: merchantWords(m[2], meal), amount: m[3].replace(/^-/, ""),
           problem: meal ? "Who was there, and why was it work?" : m[4] === ":" ? "No card or bank charge found for it" : "No receipt filed" };
}
function merchantWords(desc, meal) {
  const left = String(desc || "").replace(/\[[A-Z][A-Z ]*\]/g, "").replace(/\s{2,}/g, " ").replace(/^[\s,-]+|[\s,-]+$/g, "");
  if (left && !/^[A-Z]{2}$/.test(left)) return left;
  return (meal ? "A meal" : "A charge") + (left ? ` in ${left}` : "");
}
function openQuestions() {
  const mine = answeredHere();
  return ((SNAP && SNAP.questions) || []).filter(q => !q.answered && !mine.has(q.id))
    .sort((a, b) => (a.due || "9999").localeCompare(b.due || "9999"));
}
function heldOpen() {
  const local = load("outbox", []).concat(load("sent", []).map(x => x.entry)).filter(Boolean);
  const done = new Set(local.map(e => e.corrects).filter(Boolean));
  return ((SNAP && SNAP.held) || []).filter(e => !done.has(e.id));
}
function answeredHere() {
  const local = load("outbox", []).concat(load("sent", []).map(x => x.entry)).filter(Boolean);
  const gone = new Set(local.filter(e => e.kind === "withdraw").map(e => e.corrects));
  for (const r of (SNAP && SNAP.recent) || []) if (r.status === "held") gone.add(r.id);
  const out = new Map();
  for (const e of local) if (e.kind === "answer" && e.fields && e.fields.question && !gone.has(e.id)) out.set(e.fields.question, e);
  return out;
}

const NO_RECEIPT = "no-receipt";
function canKeepWithout(q) {
  const f = formsList().find(x => x.kind === "answer");
  return !!(q && /^receipt-/.test(q.id) && f && f.fields.some(x => x.key === "resolution"));
}
function keepWithout(q) {
  return submit("answer", { question: q.id, answer: "There is no receipt. Keep the expense on the statement alone.", resolution: NO_RECEIPT }, "",
                "Kept without a receipt.");
}


function renderChrome() {
  const app = document.getElementById("app");
  document.body.classList.toggle("in-form", !!(VIEW && VIEW.type === "form"));
  document.body.classList.toggle("in-settings", !!(VIEW && VIEW.type === "settings"));
  const here = VIEW && VIEW.type === "settings" ? "" : VIEW && VIEW.type === "form" && VIEW.from === "today" && !STACK.length ? "today" : TAB;
  const needs = heldOpen().length + (NET === "key" ? 1 : 0), unsent = load("outbox", []).length;
  for (const b of document.querySelectorAll("#seg button, #tabbar button")) {
    const old = b.querySelector(".tab-badge"); if (old) old.remove();
    const wp = (SNAP && SNAP.work_pay) || {};
    const n = b.dataset.tab === "today" ? needs : b.dataset.tab === "add" ? unsent : b.dataset.tab === "work" ? ((wp.chase || 0) + (wp.ask || 0)) : 0;
    if (n) b.append(h("span", { class: "tab-badge", "aria-label": `${n} waiting`, text: String(n) }));
  }
  for (const b of document.querySelectorAll("#seg button, #tabbar button")) {
    if (b.dataset.tab === here) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  }
  const left = document.getElementById("bar-left");
  const title = document.getElementById("bar-title");
  const oldBack = left.querySelector(".back"); if (oldBack) oldBack.remove();
  if (VIEW && VIEW.type !== "settings") {
    left.prepend(h("button", { class: "back", type: "button", onclick: () => closeView() }, icon("chevL"), parentName()));
    title.textContent = "";
  } else {
    title.textContent = VIEW && VIEW.type === "settings" ? "Settings" : TAB_NAME[TAB];
  }
  document.body.classList.toggle("toplevel", !VIEW);
  const s = document.getElementById("sync"), st = document.getElementById("sync-text");
  s.className = "sync";
  const outbox = load("outbox", []).length;
  let text, short;
  if (NET === "key" || NET === "error") { s.classList.add("bad"); text = short = "Needs attention"; }
  else if (SNAP && SNAP.machine && SNAP.machine.state === "stuck") { s.classList.add("bad"); text = "Books not updating"; short = "Not updating"; }
  else if (NET === "offline") { s.classList.add("stale"); text = outbox ? `Offline · ${outbox} to send` : "Offline"; short = "Offline"; }
  else if (!SNAP) { s.classList.add("stale"); text = short = "No summary yet"; }
  else if (hoursSince(SNAP.checked_at) > STALE_HOURS) { s.classList.add("stale"); text = `MacBook asleep · ${ago(SNAP.checked_at, true)}`; short = `Asleep · ${ago(SNAP.checked_at, true)}`; }
  else if (outbox) { s.classList.add("stale"); text = short = `${outbox} to send`; }
  else if (SNAP.machine && SNAP.machine.state === "busy") text = short = "Catching up";
  else { text = `Updated ${ago(SNAP.checked_at, true)}`; short = ago(SNAP.checked_at, true).replace(/^just now$/, "Just now"); }
  st.textContent = text;
  SYNC_SHORT = short;
  s.setAttribute("aria-label", "Sync: " + text + ". Open settings.");
  for (const p of document.querySelectorAll(".head-sync")) {
    p.className = s.className + " head-sync";
    p.setAttribute("aria-label", s.getAttribute("aria-label"));
    const t = p.querySelector(".sync-t"); if (t) t.textContent = short;
  }
  app.hidden = false;
}
let SYNC_SHORT = "";

function head(title, sub, withStatus) {
  const hd = h("div", { class: "head" + (withStatus ? " with-status" : "") }, h("h1", { text: title }));
  if (withStatus) {
    const src = document.getElementById("sync");
    const pill = h("button", { class: src.className + " head-sync", type: "button", "aria-label": src.getAttribute("aria-label"), onclick: () => openView({ type: "settings" }) },
      h("span", { class: "dot" }), h("span", { class: "sync-t", text: SYNC_SHORT || document.getElementById("sync-text").textContent }));
    const gear = h("button", { class: "icon-btn head-gear", type: "button", "aria-label": "Settings", onclick: () => openView({ type: "settings" }) }, icon("gear"));
    hd.append(h("div", { class: "head-right" }, pill, hideButton("head-hide"), gear));
  }
  if (sub) hd.append(h("div", { class: "sub", text: sub }));
  return hd;
}

function render(animate) {
  if (ASIDE) { SWIPE = null; const pg = pageFor(); ASIDE.out = { page: pg, swipe: SWIPE }; return; }
  closePop(); closePullDown();
  if (!MEM || (!document.getElementById("lock").hidden && !OPENING && !LOCK.mode.startsWith("change"))) return;
  renderChrome();
  const main = clear(document.getElementById("main"));
  SWIPE = null;                 // each page says what a sideways swipe does on it, as it is drawn
  const page = pageFor();
  const cls = ENTER === "none" ? "" : ENTER ? "enter-" + ENTER : "enter";
  ENTER = "";
  if (animate && cls && motionOK()) { page.classList.add(cls); page.addEventListener("animationend", () => page.classList.remove(cls), { once: true }); }
  main.append(page);
  onScroll();
  neighboursStale();
}
const FOLD_SEL = ".foot, .asof, .small, .gf, .salnote, .head .sub, .hb-s, .fold-me, .alert > .d";
function foldProse(root) {
  for (const el of root.querySelectorAll(FOLD_SEL)) {
    if (el.dataset.fold || el.closest(".sheet, .unfolded, button, a") || el.querySelector("button, a, input, select, textarea, svg")) continue;
    const cs = getComputedStyle(el);
    if (cs.display === "none" || cs.display === "flex" || cs.display === "grid" || cs.display === "inline") continue;
    const lh = parseFloat(cs.lineHeight) || parseFloat(cs.fontSize) * 1.35;
    if (!lh || el.getBoundingClientRect().height < lh * 2.6) continue;
    el.dataset.fold = "1";
    const text = h("span", { class: "foldtext" });
    text.append(...el.childNodes);
    const more = h("button", { class: "foldmore", type: "button", text: "more", "aria-label": "Show all of this note" });
    more.addEventListener("click", e => { e.stopPropagation(); el.classList.remove("folded"); el.classList.add("unfolded"); more.remove(); });
    el.classList.add("folded");
    el.append(text, more);
  }
  const NOTE = el => el.matches && (el.matches(".foot:not(.warnline), .worknotes") && !el.hidden);
  const weight = el => el.classList.contains("worknotes") ? el.children.length : 1;
  for (const first of root.querySelectorAll(".foot:not(.warnline), .worknotes")) {
    if (first.dataset.grouped || !first.parentElement || (first.previousElementSibling && NOTE(first.previousElementSibling))) continue;
    const run = [];
    for (let el = first; el && NOTE(el); el = el.nextElementSibling) run.push(el);
    run.forEach(el => { el.dataset.grouped = "1"; });
    const n = run.reduce((a, el) => a + weight(el), 0);
    if (n < 3 || first.closest(".sheet, form")) continue;
    const show = h("button", { class: "foot notesbtn", type: "button", "aria-expanded": "false" },
      h("span", { text: "How this is counted" }), h("span", { class: "faint", text: `· ${n} notes` }), icon("chevR"));
    show.addEventListener("click", () => { run.forEach(el => { el.hidden = false; }); show.remove(); });
    run.forEach(el => { el.hidden = true; });
    first.before(show);
  }
  const FM = el => el && el.matches(".fmeta") && !el.hidden && !el.querySelector("button:not(.foldmore), a");
  for (const first of root.querySelectorAll(".fmeta")) {
    if (first.dataset.grouped || FM(first.previousElementSibling) || !FM(first) || first.closest(".worknotes")) continue;
    const run = [];
    for (let el = first; FM(el); el = el.nextElementSibling) { el.dataset.grouped = "1"; run.push(el); }
    const rest = run.slice(1);
    if (rest.length < 3) continue;
    const show = h("button", { class: "fmeta notesbtn", type: "button" },
      h("span", { text: "How this is counted" }), h("span", { class: "faint", text: `· ${rest.length} notes` }), icon("chevR"));
    show.addEventListener("click", () => { rest.forEach(el => { el.hidden = false; }); show.remove(); });
    rest.forEach(el => { el.hidden = true; });
    run[0].after(show);
  }
}
const AMOUNT_MODES = ["real", "fake", "hidden"];
const AMOUNT_WORDS = { real: "Real", fake: "Made up", hidden: "Hidden" };
let AMOUNTS = (() => {
  try {
    const m = JSON.parse(rawGet("amounts"));
    if (AMOUNT_MODES.includes(m)) return m;
    return JSON.parse(rawGet("hideamounts")) === true ? "hidden" : "real";
  } catch (e) { return "real"; }
})();
let MONEY_RE_ = null;
function moneyRe() {
  if (MONEY_RE_) return MONEY_RE_;
  const codes = Object.keys(CURRENCY_SHORT).join("|"), n = "\\d{1,3}(?:,\\d{3})*(?:\\.\\d+)?|\\d+(?:\\.\\d+)?";
  MONEY_RE_ = new RegExp(`\\$\\s?[+−-]?\\d[\\d,]*(?:\\.\\d+)?(?:[KkMB](?![A-Za-z]))?|\\b(?:${n})\\s?(?:${codes})\\b|\\b(?:${codes})\\s?\\d[\\d,]*(?:\\.\\d+)?`, "g");
  return MONEY_RE_;
}
const UNITS_RE = /[~]?\d[\d,]*(?:\.\d+)?(?=\s+units?\b)/g;
const VALUE_RE = /(\bvalue:\s*)[−-]?\d[\d,]*(?:\.\d+)?/g;
const BARE_RE = /(?<![\d.,§])[−+-]?(?:\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+\.\d{2,}|\d{3,}\.\d+|\d{5,})(?![\d%])(?!\s?percent\b)/g;
const BARE_MASK = "•••••";
const MASK = "$•••••";
const MASK_ATTRS = ["title", "aria-label"];
const UNMASKED = new WeakMap();
const masked = v => {
  const out = v.replace(moneyRe(), MASK).replace(UNITS_RE, BARE_MASK).replace(VALUE_RE, "$1" + MASK).replace(BARE_RE, BARE_MASK);
  return out === v ? null : out;
};
const maskOn = () => AMOUNTS === "hidden" || (AMOUNTS === "fake" && !DEMO);
const outside = el => !el || (el.closest && el.closest("script, style, #lock, [contenteditable]"));
function maskText(node) {
  const v = node.nodeValue, kept = UNMASKED.get(node);
  if (kept !== undefined && v === masked(kept)) return;
  const m = v && /\d/.test(v) && !outside(node.parentNode) ? masked(v) : null;
  if (m !== null) { UNMASKED.set(node, v); node.nodeValue = m; }
  else UNMASKED.delete(node);
}
function maskAttrs(el) {
  if (outside(el)) return;
  for (const a of MASK_ATTRS) {
    const v = el.getAttribute(a), o = UNMASKED.get(el) || {};
    if (o[a] !== undefined && v === masked(o[a])) continue;
    const m = v && masked(v);
    if (m) { o[a] = v; UNMASKED.set(el, o); el.setAttribute(a, m); }
    else if (o[a] !== undefined) delete o[a];
  }
  if (el.dataset && el.dataset.hide !== undefined) {
    const o = UNMASKED.get(el) || {}, t = el.textContent;
    if (o.__text !== undefined && t === el.dataset.hide) return;
    if (el.dataset.hide !== t) { o.__text = t; UNMASKED.set(el, o); el.textContent = el.dataset.hide; }
    else if (o.__text !== undefined) delete o.__text;    // the page's own new words, with nothing to hide
  }
}
function maskMoney(root) {
  if (!root) return;
  if (root.nodeType === 3) { maskText(root); return; }
  if (root.nodeType !== 1) return;
  maskAttrs(root);
  for (const el of root.querySelectorAll("[title], [aria-label], [data-hide]")) maskAttrs(el);
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let n = w.nextNode(); n; n = w.nextNode()) maskText(n);
}
function unmaskMoney(root) {
  for (const el of [root, ...root.querySelectorAll("[title], [aria-label], [data-hide]")]) {
    const o = UNMASKED.get(el);
    if (!o) continue;
    for (const a of MASK_ATTRS) if (o[a] !== undefined) el.setAttribute(a, o[a]);
    if (o.__text !== undefined) el.textContent = o.__text;
    UNMASKED.delete(el);
  }
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let n = w.nextNode(); n; n = w.nextNode()) if (UNMASKED.has(n)) { n.nodeValue = UNMASKED.get(n); UNMASKED.delete(n); }
}
new MutationObserver(recs => {
  if (!maskOn()) return;
  for (const r of recs) {
    if (r.type === "characterData") {
      maskText(r.target);
      const pe = r.target.parentNode;
      if (pe && pe.dataset && pe.dataset.hide !== undefined) maskAttrs(pe);
    }
    else if (r.type === "attributes") maskAttrs(r.target);
    else {
      for (const n of r.addedNodes) maskMoney(n);
      if (r.target.dataset && r.target.dataset.hide !== undefined) maskAttrs(r.target);
    }
  }
}).observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: MASK_ATTRS });
const AMOUNT_ICONS = { real: "eye", fake: "mask", hidden: "eyeOff" };
function hideButton(cls, worded) {
  const b = h("button", { class: "icon-btn hide-btn" + (cls ? " " + cls : "") + (worded ? " worded" : ""), type: "button" });
  paintHideButton(b);
  b.addEventListener("click", () => {
    setAmounts(AMOUNT_MODES[(AMOUNT_MODES.indexOf(AMOUNTS) + 1) % AMOUNT_MODES.length]);
    if (worded) b.blur();
  });
  return b;
}
function paintHideButton(b) {
  const word = AMOUNT_WORDS[AMOUNTS];
  clear(b).append(icon(AMOUNT_ICONS[AMOUNTS]));
  if (b.classList.contains("worded")) b.append(h("span", { text: word }));
  b.dataset.mode = AMOUNTS;
  b.setAttribute("aria-label", "Amounts: " + word);
  b.title = "Amounts: " + word;
}
function setAmounts(mode) {
  if (!AMOUNT_MODES.includes(mode)) mode = "real";
  const wasDemo = demoShown();
  if (maskOn()) unmaskMoney(document.body);
  AMOUNTS = mode;
  save("amounts", AMOUNTS);
  rawDrop("hideamounts");
  for (const b of document.querySelectorAll(".hide-btn")) paintHideButton(b);
  closePop();
  if (mode === "fake" && !DEMO) loadDemo();
  if (demoShown() !== wasDemo) swapSnap();
  if (maskOn()) maskMoney(document.body);
}


let MY_SNAP = null, DEMO = null, DEMO_FOR = { day: "", snap: null };
function demoShown() { return AMOUNTS === "fake" && !!DEMO; }
function shownSnap() { return MEM && demoShown() ? demoSnap() : MY_SNAP; }
function swapSnap() {
  SNAP = shownSnap();
  if (!MEM || lockShowing()) return;
  dropNeighbours();
  historyBack(STACK.length + (VIEW ? 1 : 0));
  VIEW = null; STACK = [];
  render();
}
function loadDemo() {
  if (DEMO || loadDemo.p) return loadDemo.p;
  loadDemo.p = fetch("demo-summary.json", { cache: "no-cache" }).then(r => r.ok ? r.json() : null).then(j => {
    if (!j || j.format !== "finance-system-webpage-summary" || !/^\d{4}-\d{2}-\d{2}$/.test(j.anchor || "")) return;
    if (AMOUNTS === "fake") unmaskMoney(document.body);
    DEMO = j;
    if (AMOUNTS === "fake") swapSnap();
  }).catch(() => { /* Made up stays masked: maskOn */ }).finally(() => { loadDemo.p = null; });
  return loadDemo.p;
}
function demoSnap() {
  const day = todayISO();
  if (DEMO_FOR.day !== day) {
    const snap = movedTo(DEMO, DEMO.anchor, day);
    delete snap.anchor;
    for (const k of ["checked_at", "written_at"]) Object.defineProperty(snap, k, { enumerable: true, get: () => new Date(Date.now() - 60000).toISOString() });
    DEMO_FOR = { day, snap };
  }
  return DEMO_FOR.snap;
}
function movedTo(x, anchor, day) {
  const days = Math.round((Date.parse(day + "T12:00:00") - Date.parse(anchor + "T12:00:00")) / 864e5);
  const to = plusDays(anchor, days), mIdx = d => Number(d.slice(0, 4)) * 12 + Number(d.slice(5, 7)) - 1;
  const months = mIdx(to) - mIdx(anchor), years = Number(to.slice(0, 4)) - Number(anchor.slice(0, 4));
  const lastOf = (y, m) => new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
  const moveDay = (y, m, d) => {
    const out = plusDays(`${y}-${m}-${d}`, days);
    if (Number(d) !== lastOf(Number(y), Number(m) - 1)) return out;
    return out.slice(0, 8) + String(lastOf(Number(out.slice(0, 4)), Number(out.slice(5, 7)) - 1)).padStart(2, "0");
  };
  const moveMonth = (y, m) => { const i = Number(y) * 12 + Number(m) - 1 + months; return `${Math.floor(i / 12)}-${String(i % 12 + 1).padStart(2, "0")}`; };
  const move = s => /^20\d\d$/.test(s) ? String(Number(s) + years)
    : s.replace(/\b(20\d\d)-(\d\d)(?:-(\d\d))?(?!\d)/g, (m, y, mo, d) => d ? moveDay(y, mo, d) : moveMonth(y, mo));
  const walk = v => Array.isArray(v) ? v.map(walk)
    : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, w]) => [move(k), walk(w)]))
    : typeof v === "string" ? move(v) : v;
  return walk(x);
}

let FOLD_RAF = 0;
new MutationObserver(() => {
  if (FOLD_RAF) return;
  FOLD_RAF = requestAnimationFrame(() => { FOLD_RAF = 0; foldProse(document.body); });
}).observe(document.body, { childList: true, subtree: true });

function pageFor() {
  let page;
  if (VIEW && VIEW.type === "form") page = renderForm();
  else if (VIEW && VIEW.type === "settings") page = renderSettings();
  else if (VIEW && VIEW.type === "questions") page = renderQuestions();
  else if (VIEW && VIEW.type === "trend") page = renderTrend();
  else if (VIEW && VIEW.type === "cra") page = renderCra();
  else if (VIEW && VIEW.type === "shifts") page = renderShifts();
  else if (VIEW && VIEW.type === "income") page = renderIncome();
  else if (VIEW && VIEW.type === "work") page = renderWork();
  else if (VIEW && VIEW.type === "account") page = renderAccount();
  else if (VIEW && VIEW.type === "sitting") page = renderSitting();
  else if (VIEW && VIEW.type === "saving") page = renderSaving();
  else if (VIEW && VIEW.type === "ytd") page = renderYtd();
  else if (VIEW && VIEW.type === "returns") page = renderReturns();
  else if (VIEW && VIEW.type === "spending") page = renderSpending();
  else if (VIEW && VIEW.type === "spending-month") page = renderSpendingMonth();
  else if (VIEW && VIEW.type === "category") page = renderCategory();
  else if (VIEW && VIEW.type === "networth") page = renderNetWorth();
  else if (VIEW && VIEW.type === "vehicle") page = renderVehicle();
  else if (VIEW && VIEW.type === "insurance") page = renderInsurance();     // from Summary › Personal, since 2026-10-24
  else if (VIEW && VIEW.type === "card") page = renderCard();
  else if (VIEW && VIEW.type === "workunit") page = renderWorkUnit();
  else if (TAB === "add") page = renderAdd();
  else if (TAB === "work") page = renderWorkTab();
  else if (TAB === "numbers") page = renderSummary();
  else page = renderToday();
  if (VIEW && VIEW.type !== "settings") {
    page.prepend(h("button", { class: "back pageback", type: "button", onclick: () => closeView() }, icon("chevL"), parentName()));
  }
  if (!SWIPE) SWIPE = VIEW ? (["form", "settings"].includes(VIEW.type) ? null : { el: page, prev: () => BACK(), next: null })
                           : { el: page, prev: () => tabStep(-1), next: () => tabStep(1) };
  return page;
}

let STACK = [], OWN_BACKS = 0;
let ROOT_SCROLL = 0;
function historyBack(n) {
  if (!n || ASIDE) return;
  OWN_BACKS += 1;
  try { history.go(-n); } catch (e) { OWN_BACKS -= 1; }
}
const TABS = ["numbers", "work", "today", "add"];
const TAB_NAME = { today: "Today", add: "Add", work: "Work", numbers: "Summary" };  // what each tab is called, in one place
let ENTER = "";                // "l" or "r": the side the next page drawn slides in from; "push" or "pop" a page opened or closed
function go(tab) {
  saveDraftNow();                               // a tab tapped while a form is open keeps what was typed (r5-page-01)
  const depth = STACK.length + (VIEW ? 1 : 0);
  if (!depth && tab !== TAB && !ENTER) ENTER = TABS.indexOf(tab) > TABS.indexOf(TAB) ? "r" : "l";
  STACK = []; VIEW = null; ROOT_SCROLL = 0;
  historyBack(depth);
  if (tab !== TAB) payListReset();
  TAB = tab; save("tab", tab);
  render(true); window.scrollTo(0, 0);
}
function openView(v) {
  if (v.type === "form" && v.corrects && !v.original && !v.restored) v.original = v.prefill;
  if (VIEW) { VIEW.scroll = window.scrollY; STACK.push(VIEW); } else ROOT_SCROLL = window.scrollY;
  VIEW = v;
  if (!ASIDE) try { history.pushState({ view: v.type, depth: STACK.length + 1 }, ""); } catch (e) { /* ignore */ }
  ENTER = ENTER || "push";                      // in from the right, as an iPhone's pages are (2026-10-01)
  render(true); window.scrollTo(0, 0); focusTitle();
}
function closeView(fromPop) {
  if (!VIEW) return;
  saveDraftNow();                               // before render detaches the form (since 2026-09-16, r5-page-01)
  const back = VIEW.type === "form" && VIEW.from === "today" && !STACK.length ? "today" : null;
  VIEW = STACK.pop() || null;
  if (back) TAB = back;
  if (!fromPop) historyBack(1);
  ENTER = ENTER || "pop";
  render(true); restoreScroll(VIEW ? (VIEW.scroll || 0) : ROOT_SCROLL); focusTitle();
}
function restoreScroll(y) {
  if (ASIDE) return;                            // a neighbour drawn for the swipe scrolls nothing on the screen
  const m = document.getElementById("main"), root = document.documentElement;
  if (y > 0 && m) {
    m.style.minHeight = (y + window.innerHeight) + "px";
    root.style.overflowAnchor = "none";
  }
  window.scrollTo(0, y);
  if (y > 0 && m) requestAnimationFrame(() => requestAnimationFrame(() => { m.style.minHeight = ""; root.style.overflowAnchor = ""; }));
}
function focusTitle() {
  if (ASIDE) return;
  const t = document.querySelector("#main .page .head h1");
  if (t) { t.tabIndex = -1; t.focus({ preventScroll: true }); }
}
function parentName() {
  const under = STACK[STACK.length - 1];
  if (under) return viewTitle(under);
  if (VIEW && VIEW.type === "form" && VIEW.from === "today") return "Today";
  return TAB_NAME[TAB];
}
function viewTitle(v) {
  if (!v) return TAB_NAME[TAB];
  return ({ form: kindOf(v.kind).name, settings: "Settings", questions: "Questions", shifts: "Your shifts", income: "Income",
            work: "Hours", workunit: v.title || "A shift", account: ({ "qt-tfsa": "TFSA", "qt-rrsp": "RRSP", "qt-fhsa": "FHSA" })[v.account] || "Account",
            card: v.title || "Card", trend: v.title || "History", sitting: "Monthly banking",
            saving: "What you invest", ytd: ytdTitle(v.measure), returns: "What it is worth", spending: "What you spend",
            "spending-month": v.month ? keyLabel(v.month, true) : "A month", category: v.key || "A category", networth: "Net worth", vehicle: (SNAP && SNAP.vehicle && SNAP.vehicle.name) || "Your car", insurance: "Insurance" })[v.type] || "Back";
}
function onScroll() {
  document.getElementById("bar").classList.toggle("scrolled", window.scrollY > (document.body.classList.contains("toplevel") ? 48 : 28));
  let held = false;
  for (const hd of document.querySelectorAll("#main .shmonth-h")) {
    const top = parseFloat(getComputedStyle(hd).top) || 0;
    const on = window.scrollY > 0 && hd.getBoundingClientRect().top <= top + 0.5;
    hd.classList.toggle("stuck", on); held = held || on;
  }
  document.body.classList.toggle("month-held", held);
}
function measureBar() {
  const b = document.getElementById("bar");
  if (b && b.offsetHeight) document.documentElement.style.setProperty("--bar-h", b.offsetHeight + "px");
}

const PULL_AT = 64, PULL_MAX = 110, PULL_HOLD = 54;
let SWIPE = null;              // { el, prev, next }: prev and next give { run, whole } or null
let GS = null;                 // the touch being followed
let PULLING = false;           // a refresh begun by a pull, still running
let NO_CLICK_UNTIL = 0;        // a swipe that lands on a button must not also press it
const BACK = () => VIEW ? { whole: true, back: true, run: () => { ENTER = ENTER || "l"; closeView(); } } : null;
function tabStep(d) {
  const i = TABS.indexOf(TAB) + d;
  if (i < 0 || i >= TABS.length) return null;
  return { whole: true, run: () => { ENTER = ENTER || (d > 0 ? "r" : "l"); if (TABS[i] === "numbers") save("sumpart", "total"); go(TABS[i]); } };
}
function swipeAlong(group, el, before, after) {
  const step = d => {
    const o = Array.from(group.querySelectorAll('[role="radio"]')), i = o.findIndex(b => b.getAttribute("aria-checked") === "true");
    return o[i + d] || null;
  };
  const move = (d, beyond) => () => { const b = step(d); return b ? { run: () => { NO_CLICK_UNTIL = 0; b.click(); } } : beyond ? beyond() : null; };
  SWIPE = { el, prev: move(-1, before), next: move(1, after) };
}
function ptrEls() { return { main: document.getElementById("main"), ptr: document.getElementById("ptr") }; }

function gStart(ev) {
  if (GS && GS.mode) gEnd({ type: "touchcancel" });     // a second finger: put back what the first had moved
  if (SIDE_ANIM) SIDE_ANIM.end();                        // a swipe still settling finishes at once
  GS = null;
  if (ev.touches.length !== 1 || !MEM || lockShowing() || document.querySelector(".scrim, .pullscrim")) return;
  const t = ev.touches[0], tg = ev.target, a = document.activeElement;
  if (tg.closest && tg.closest("input, textarea, select, .tabbar, .formbar")) return;
  if (VIEW && VIEW.type === "form") return;
  if (a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) return;          // the keyboard is up
  const edge = t.clientX < 22 ? "l" : t.clientX > window.innerWidth - 22 ? "r" : "";
  GS = { x: t.clientX, y: t.clientY, t: Date.now(), mode: null, dx: 0, dy: 0, side: null, trail: [[ev.timeStamp || performance.now(), t.clientX]], top: window.scrollY <= 0, edge,
         noSide: !!(tg.closest && tg.closest(".chips, .chart.scrub, .bar, .pad")) || !!edge };
}
function sideTarget(dx) {
  if (!SWIPE) return null;
  return dx > 0 ? (SWIPE.prev && SWIPE.prev()) : (SWIPE.next && SWIPE.next());
}
function gMove(ev) {
  if (!GS || ev.touches.length !== 1) return;
  const t = ev.touches[0], dx = t.clientX - GS.x, dy = t.clientY - GS.y;
  GS.dx = dx; GS.dy = dy;
  GS.trail.push([ev.timeStamp || performance.now(), t.clientX]);
  if (GS.trail.length > 12) GS.trail.shift();
  if (!GS.mode) {
    if (Math.abs(dx) < 6 && Math.abs(dy) < 6) return;
    if (!ev.cancelable) GS.mode = "none";
    else if (GS.top && !PULLING && dy > 0 && dy > Math.abs(dx) && window.scrollY <= 0) GS.mode = "pull";
    else if (!GS.noSide && Math.abs(dx) > Math.abs(dy) * 1.3 && (SWIPE || sideTarget(dx))) { GS.mode = "side"; closePop(); }
    else GS.mode = "none";
  }
  if (GS.mode === "pull") { ev.preventDefault(); pullTo(dy); }
  else if (GS.mode === "side") { ev.preventDefault(); sideTo(dx); }
}
function gEnd(ev) {
  if (!GS) return;
  const g = GS, cancel = ev && ev.type === "touchcancel";
  GS = null;
  if (g.mode === "pull") pullRelease(cancel ? 0 : g.dy);
  else if (g.mode === "side") sideRelease(g, cancel);
}

function pullOffset(dy) { return Math.max(0, Math.min(PULL_MAX, dy * 0.5)); }
let PULL_Y = 0;
let PULL_SETTLE = 0;
function pullSet(off, settle) {
  const { main, ptr } = ptrEls(), i = ptr.firstChild;
  main.classList.toggle("settle", !!settle); ptr.classList.toggle("settle", !!settle);
  clearTimeout(PULL_SETTLE);
  if (settle && !off) PULL_SETTLE = setTimeout(() => { main.classList.remove("settle"); ptr.classList.remove("settle"); }, 340);
  PULL_Y = off;
  main.style.transform = off ? `translate3d(0,${off}px,0)` : "";
  const k = Math.min(1, off / PULL_AT), y = `translate3d(0,${(off / 2 - 16).toFixed(1)}px,0)`;
  i.style.opacity = String(k);
  i.style.transform = ptr.classList.contains("busy") ? y : `${y} scale(${(.6 + .4 * k).toFixed(3)}) rotate(${Math.round(k * 300)}deg)`;
  ptr.classList.toggle("armed", off >= PULL_AT);
}
function pullTo(dy) {
  const { ptr } = ptrEls();
  if (!ptr.firstChild.firstChild) ptr.firstChild.append(icon("refresh"));
  pullSet(pullOffset(dy), false);
}
async function pullRelease(dy) {
  const { ptr } = ptrEls();
  if (pullOffset(dy) >= PULL_AT && !PULLING && pullRevealsFilters()) { pullSet(0, true); return; }
  if (pullOffset(dy) < PULL_AT || PULLING) { pullSet(0, true); return; }
  PULLING = true;
  pullSet(PULL_HOLD, true);
  ptr.classList.add("busy"); ptr.firstChild.style.transform = `translate3d(0,${PULL_HOLD / 2 - 16}px,0)`;
  const t0 = Date.now();
  try { await flush(); await refresh(); } finally {
    await new Promise(r => setTimeout(r, Math.max(0, 650 - (Date.now() - t0))));   // long enough to be seen
    ptr.classList.remove("busy");
    PULLING = false;
    pullSet(0, true);
    toast(NET === "ok" ? `Up to date. The MacBook last checked in ${ago(SNAP && SNAP.checked_at)}.` : NET_MSG);
  }
}

let ASIDE = null;              // while drawing aside: { store, out }: save() writes to store, render() draws into out
let NB = { ver: -1 };          // the neighbours drawn ahead: { ver, prev, next }
let NB_VER = 0;                // bumped by every drawing and every tap: a neighbour drawn before is stale
let NB_TIMER = 0;
let SIDE_ANIM = null;          // a finish or spring-back still running: { end() } completes it at once

function drawAside(fn) {
  const keep = { TAB, VIEW, STACK, SWIPE, ENTER, NO_CLICK_UNTIL, OWN_BACKS }, scrollTo = window.scrollTo;
  const copy = v => (v === null || v === undefined) ? v : JSON.parse(JSON.stringify(v));
  ASIDE = { store: {}, out: null };
  VIEW = copy(VIEW); STACK = copy(STACK);
  window.scrollTo = () => {};
  try { return fn(); } catch (e) { return null; }
  finally {
    window.scrollTo = scrollTo;
    ({ TAB, VIEW, STACK, SWIPE, ENTER, NO_CLICK_UNTIL, OWN_BACKS } = keep);
    ASIDE = null;
  }
}
function stillen(root) {
  const cls = ["fadein", "enter", "enter-l", "enter-r", "draw", "grow", "fade"];
  for (const el of [root, ...root.querySelectorAll(".fadein, .enter, .enter-l, .enter-r, .draw, .grow, .fade")]) el.classList.remove(...cls);
  return root;
}
function neighbour(dir) {
  if (!MEM || (VIEW && VIEW.type === "form") || (VIEW && VIEW.type === "settings")) return null;
  return drawAside(() => {
    let tg = SWIPE && SWIPE[dir] && SWIPE[dir]();
    if (!tg) return null;
    if (!tg.whole) {
      render();
      const now = ASIDE.out;
      tg = now && now.swipe && now.swipe[dir] && now.swipe[dir]();
      if (!tg) return null;
      ASIDE.out = null;
      tg.run();
      const got = ASIDE.out || now;       // the choice redrew the whole page, or changed the copy in place
      const part = got.swipe && got.swipe.el;
      return part ? { whole: false, page: stillen(part) } : null;
    }
    tg.run();
    const got = ASIDE.out;
    return got ? { whole: true, page: stillen(got.page), scroll: VIEW ? (VIEW.scroll || 0) : (tg.back ? ROOT_SCROLL : 0), top: !VIEW } : null;
  });
}
function neighboursStale() {
  NB_VER += 1;
  clearTimeout(NB_TIMER);
  NB_TIMER = setTimeout(prepNeighbours, 450);
}
function prepNeighbours() {
  if (!MEM || document.hidden || lockShowing()) return;
  if (GS) { NB_TIMER = setTimeout(prepNeighbours, 300); return; }
  if (NB.ver !== NB_VER) NB = { ver: NB_VER };
  const dir = !("prev" in NB) ? "prev" : !("next" in NB) ? "next" : null;
  if (!dir) return;
  NB[dir] = neighbour(dir);
  NB_TIMER = setTimeout(prepNeighbours, 60);
}
function neighbourFor(dir) {
  if (NB.ver === NB_VER && dir in NB) return NB[dir];
  if (NB.ver !== NB_VER) NB = { ver: NB_VER };
  return (NB[dir] = neighbour(dir));
}

function sideLayer(nb, el) {
  const W = window.innerWidth;
  let layer;
  if (nb.whole) {
    layer = document.createElement("main");
    layer.className = "peek" + (nb.top ? " peek-top" : " peek-sub");
    layer.style.top = -nb.scroll + "px";
    layer.append(nb.page);
  } else {
    const r = el.getBoundingClientRect();
    layer = h("div", { class: "peek-part " + ((el.parentNode && el.parentNode.className) || "") });
    layer.style.top = r.top + "px"; layer.style.left = r.left + "px"; layer.style.width = r.width + "px";
    layer.append(nb.page);
  }
  layer.setAttribute("aria-hidden", "true");
  layer.style.transform = `translate3d(${W}px,0,0)`;
  document.body.append(layer);
  for (const row of layer.querySelectorAll(".chips")) { const on = row.querySelector('[aria-checked="true"]'); if (on && on.offsetLeft + on.offsetWidth > row.clientWidth) row.scrollLeft = on.offsetLeft - 16; }
  return layer;
}
const rubber = (dx, W) => Math.sign(dx) * (1 - 1 / (Math.abs(dx) * 0.55 / W + 1)) * W;
function sideEl(whole) { return whole ? document.getElementById("main") : (SWIPE && SWIPE.el) || document.getElementById("main"); }
function place(el, x) {
  const y = el.id === "main" ? PULL_Y : 0;
  el.style.transform = x || y ? `translate3d(${x}px,${y}px,0)` : "";
}

function sideTo(dx) {
  const S = GS.side || (GS.side = { dir: null });
  const dir = dx > 0 ? "prev" : "next";
  if (dir !== S.dir) {
    if (S.layer) S.layer.remove();
    if (S.el) place(S.el, 0);
    const nb = neighbourFor(dir);
    S.dir = dir; S.nb = nb;
    S.el = sideEl(!nb || nb.whole);
    S.el.classList.remove("settle");
    S.el.style.transition = "none";
    S.el.style.willChange = "transform";
    S.layer = nb ? sideLayer(nb, S.el) : null;
    S.W = window.innerWidth;
    document.body.classList.add("swiping");
    document.documentElement.classList.add("sliding");
  }
  const x = S.nb ? dx : rubber(dx, S.W);
  S.x = x;
  place(S.el, x);
  if (S.layer) S.layer.style.transform = `translate3d(${x - Math.sign(dx) * S.W}px,0,0)`;
}
function speedOf(g) {
  const s = g.trail, n = s.length;
  if (n < 2) return 0;
  let i = n - 1;
  while (i > 0 && s[n - 1][0] - s[i - 1][0] < 100) i -= 1;
  const dt = s[n - 1][0] - s[i][0];
  return dt > 0 ? (s[n - 1][1] - s[i][1]) / dt : 0;
}
function sideRelease(g, cancel) {
  const S = g.side;
  document.body.classList.remove("swiping");
  NO_CLICK_UNTIL = Date.now() + 400;
  if (!S || !S.el) { document.documentElement.classList.remove("sliding"); return; }
  const W = S.W, x = S.x || 0, sign = x > 0 ? 1 : -1, v = speedOf(g);
  const going = !cancel && S.nb && x !== 0 && (Math.abs(x) > W * 0.5 ? v * sign > -0.2 : v * sign > 0.3 && Math.abs(x) > 16);
  const to = going ? sign * W : 0;
  const finish = () => {
    SIDE_ANIM = null;
    S.el.style.transition = "none"; S.el.style.willChange = ""; place(S.el, 0);
    requestAnimationFrame(() => { S.el.style.transition = ""; });
    if (going) {
      const tg = sideTargetOf(S.dir);
      if (tg) {
        if (tg.whole) { ENTER = "none"; tg.run(); stillen(document.getElementById("main")); }
        else { tg.run(); if (SWIPE && SWIPE.el) stillen(SWIPE.el); }
        NO_CLICK_UNTIL = Date.now() + 400;
      }
    }
    if (S.layer) S.layer.remove();
    document.documentElement.classList.remove("sliding");
  };
  if (!motionOK() || Math.abs(to - x) < 1) { finish(); return; }
  const rest = Math.abs(to - x), speed = Math.abs(v);
  const ms = Math.round(Math.max(160, Math.min(360, speed > 0.05 ? rest / speed : 360)));
  const slope = speed * ms / rest, x1 = 0.2, y1 = Math.max(0.05, Math.min(1, x1 * slope));
  const ease = `transform ${ms}ms cubic-bezier(${x1}, ${y1.toFixed(3)}, 0.25, 1)`;
  S.el.style.transition = ease; place(S.el, to);
  if (S.layer) { S.layer.style.transition = ease; S.layer.style.transform = `translate3d(${to - sign * W}px,0,0)`; }
  const t = setTimeout(finish, ms + 30);
  SIDE_ANIM = { end: () => { clearTimeout(t); finish(); } };
}
function sideTargetOf(dir) { return SWIPE && SWIPE[dir] ? SWIPE[dir]() : null; }


function renderToday() {
  const p = h("div", { class: "page" });
  p.append(head("Today", dayName(todayISO(), { weekday: "long", day: "numeric", month: "long" }), true));
  const alerts = attention();
  if (alerts.length) p.append(h("div", { class: "section" }, alerts));
  if (!SNAP) {
    p.append(h("div", { class: "card glass" }, h("h3", { text: "Waiting for the first summary" }),
      h("p", { class: "muted", text: "The MacBook sends one soon after it is opened. If it never has, its bookkeeper may be switched off: the web page's instructions on the MacBook say how to switch it on." })));
    return p;
  }
  const colA = h("div", {}), colB = h("div", {});
  colA.append(h("section", { class: "section" }, h("h2", { text: "Monthly banking" }), visitCard()));
  const buy = toBuyList();
  if (buy) colA.append(h("section", { class: "section" }, h("h2", { text: "To invest" }), buy));
  colA.append(questionsSection());
  colB.append(upcoming());
  p.append(h("div", { class: "cols" }, colA, colB));
  return p;
}

function attention() {
  const out = [];
  const alert = (color, ic, t, d, ...acts) => h("div", { class: "alert " + color }, h("span", { class: "ico " + color }, icon(ic)),
    h("div", { class: "t", text: t }), d ? (d instanceof Node ? d : h("div", { class: "d", text: d })) : null, acts.filter(Boolean).length ? h("div", { class: "acts" }, acts) : null);
  if (NET === "key" || NET === "error") out.push(alert("red", "warn", NET === "key" ? "The key needs you" : "GitHub did not answer",
    h("div", { class: "d" }, NET_MSG + " ", NET_DETAIL ? h("details", {}, h("summary", { text: "Details" }), h("div", { text: NET_DETAIL })) : null),
    NET === "key" ? h("button", { class: "btn small tinted", type: "button", onclick: () => openView({ type: "settings" }) }, "Open Settings") : null));
  if (heldOpen().length) {
    for (const e of heldOpen()) {
      out.push(alert("orange", "warn", "Held back: " + prettyDates(e.summary), "It was not added to your books because " + e.reason + ".",
        e.fields ? h("button", { class: "btn small tinted", type: "button", onclick: () => startCorrect(e, "today") }, "Correct it") : null,
        h("button", { class: "btn small gray", type: "button", onclick: () => withdraw(e) }, "Delete it")));
    }
  }
  const outbox = load("outbox", []);
  if (outbox.length) out.push(alert("orange", "tray", `${plural(outbox.length, "entry", "entries")} not sent yet`, "Saved on this device. They send by themselves when there is a connection.",
    h("button", { class: "btn small tinted", type: "button", onclick: () => flush() }, "Send now")));
  const m = (SNAP && SNAP.machine) || {};
  const asleep = SNAP && hoursSince(SNAP.checked_at) > STALE_HOURS;
  if (m.state === "stuck" || asleep) {
    const t = m.state === "stuck" ? "Your books are not updating" : "The MacBook is asleep";
    const d = (asleep ? `These figures are from ${ago(SNAP.checked_at)}. ` : "") + "Keep sending: nothing is lost, and it is added when the MacBook catches up.";
    out.push(alert(m.state === "stuck" ? "red" : "orange", m.state === "stuck" ? "warn" : "moon", t, d,
      h("button", { class: "btn small gray", type: "button", onclick: () => openView({ type: "settings" }) }, "Details")));
  }
  if (m.collect_failed_since && !asleep) out.push(alert("orange", "warn", "The MacBook cannot collect your entries",
    `Since ${ago(m.collect_failed_since)}${m.collect_failed_reason ? ` (${m.collect_failed_reason})` : ""}. They wait in your mailbox, safe, until it can.`, null));
  for (const d of (toBuy().warn || [])) {
    out.push(alert("orange", "warn", `${fmt$(money(d.amount))} sent ${dayName(d.sent, { day: "numeric", month: "long" })} has not reached ${d.name || "Questrade"}`,
      `It was due by ${dayName(d.lands_by, { weekday: "short", day: "numeric", month: "long" })}, and Questrade's own record does not show it. Look in the bank (did it leave?) and in Questrade (did it arrive?), then tell a session what you see.`));
  }
  for (const c of ((SNAP && SNAP.cards && SNAP.cards.cards) || [])) {
    for (const it of (c.items || [])) {
      if (it.status !== "ACT" && it.status !== "MISSED") continue;
      out.push(alert("orange", "warn", `${c.name}: ${cardItemName(it.item).toLowerCase()}`, plainWords(it.note),
        h("button", { class: "btn small tinted", type: "button", onclick: () => { save("sumpart", "cards"); go("numbers"); } }, "Open the card")));
    }
  }
  const wp = (SNAP && SNAP.work_pay) || {};
  const nWp = (wp.chase || 0) + (wp.ask || 0);
  if (nWp) out.push(alert("orange", "warn", `${plural(nWp, "payment for work needs", "payments for work need")} you`,
    [wp.chase ? plural(wp.chase, "is overdue", "are overdue") : "", wp.ask ? `${wp.ask} to explain or place` : ""].filter(Boolean).join("; ") + ".",
    h("button", { class: "btn small tinted", type: "button", onclick: () => { save("workpart", "shifts"); go("work"); SHIFTS_FILTER = "needs"; render(true); } }, "Open Work")));
  return out;   // the key, then what only he can put right, then what is unsent, then the MacBook, then a card, then work pay
}

function visitDate(pd) {
  return pd && /^\d{4}-\d{2}-\d{2}$/.test(pd.visit || "") ? pd.visit : null;
}

function visitName(what) {
  let m = /^Pay yourself: (?:the )?(.+?)(?: for \w+)?$/i.exec(what);
  if (m) return "Your " + m[1];
  m = /^Pay ([^:]+): (?:the )?(.+?)(?: for \w+)?$/i.exec(what);
  if (m) return `${m[1]} ${m[2]}`;
  m = /^Pay (?:the )?(.+?) balance$/i.exec(what);
  if (m) return m[1].replace(/^./, c => c.toUpperCase());
  return what;
}
function stepState(pd, n) {
  if (!pd) return "later";
  if (n === 1) return (pd.documents || []).some(d => d.state === "todo") ? "now" : "done";
  if (n === 2) return pd.ready ? "done" : "now";
  if (pd.logged) return "done";
  return pd.ready ? "now" : "later";
}
function sittingStep(pd) {
  if (!pd) return 1;
  for (const n of [1, 2, 3]) if (stepState(pd, n) === "now") return n;
  return 5;
}
function bankWords(pd) { return (pd && pd.words) || {}; }
const STEP_WORDS = {
  1: "Next: step 1, download the month's documents",
  2: "Next: step 2, run CRA's calculator on the MacBook",
  3: "Next: step 3, the payments, then step 4, send the rest",
  5: "Done for this month",
};
function visitCard() {
  const pd = SNAP.payday;
  const c = h("section", { class: "visit glass", "aria-label": "Monthly banking" });
  const iso = visitDate(pd);
  if (!pd || !iso) { c.append(h("p", { class: "muted", text: "Nothing planned yet." })); return c; }
  const passed = iso < todayISO();
  const known = pd.items.filter(i => money(i.amount));
  const est = i => (i.basis || "").startsWith("estimate");
  const ring = () => h("span", { class: "bd estimate", "aria-hidden": "true" });
  const anyEst = known.some(est);
  const total = known.reduce((a, i) => a + money(i.amount), 0);
  const months = visitMonths(pd);
  const step = sittingStep(pd);
  c.append(h("div", { class: "when-line" },
    h("span", { class: "when", text: dayName(iso, { weekday: "short", day: "numeric", month: "long" }) }),
    pd.late && !pd.logged ? h("span", { class: "in late", text: rel(iso) }) : null,
    h("span", { class: "chev-go", "aria-hidden": "true" }, icon("chevR"))));
  if (!pd.late && passed) c.append(h("p", { class: "foot warnline", text: "This visit's date has passed and the MacBook has not updated since: the next one is worked out when it does." }));
  if (pd.warning) c.append(h("p", { class: "foot warnline", text: pd.warning }));
  for (const m of (pd.missed || [])) c.append(h("p", { class: "foot warnline", text: `${m}'s banking day has no payroll calculation on record: was it done? If the PDF exists, put it in the Inbox.` }));
  for (const cd of (pd.cards || [])) {
    const st = cd.statement;
    if (cd.pays_itself || !st || !st.due || st.due > plusDays(iso, 2) || st.due < todayISO()) continue;
    const when = st.due < iso ? "before the banking day" : st.due === iso ? "the banking day itself" : "just after the banking day";
    c.append(h("p", { class: "foot warnline", text: `${cd.name}: ${fmt$(st.balance)} due ${dayName(st.due, { weekday: "short", day: "numeric", month: "long" })}, ${when}. ` + (st.due > iso
      ? "Pay it first thing on the banking day, in step 3, or set it to pay itself."
      : "Pay it a day or two before, unless you already have, or set it to pay itself.") }));
  }
  if (known.length) {
    const what = months.length === 1 ? `to pay for ${months[0]}` : "to pay";
    c.append(h("div", { class: "total" },
      h("span", { class: "v num" }, (anyEst ? "~" : "") + (anyEst ? fmtWhole$(Math.round(total)) : fmt$(total)), anyEst ? ring() : null),
      h("span", { class: "l", text: (pd.logged ? what.replace(/^to pay/, "paid") : what) + (pd.ready ? "" : ", from last month's figures") })));
  }
  c.append(visitItemsEl(pd));
  const nextWords = pd.logged ? `Logged ${dayName(pd.logged.date, { day: "numeric", month: "long" })}` + (money(pd.logged.sweep) ? `: ${fmt$(pd.logged.sweep)} sent to ${pd.logged.sent_to || bankWords(pd).sweep_dealer || "the corporation's cash account"}.` : ".")
    + (!pd.ready ? ` ${STEP_WORDS[2]}.`
       : money(pd.logged.sweep) && pd.logged.lands_by && todayISO() <= plusDays(pd.logged.lands_by, 2) ? ` Next: buy VEQT once it lands, by ${dayName(pd.logged.lands_by, { weekday: "short", day: "numeric", month: "long" })}.`
       : pd.next_visit ? ` Next: ${dayName(pd.next_visit, { weekday: "short", day: "numeric", month: "long" })}.` : "") : STEP_WORDS[step] + ".";
  const ll = !pd.logged && !pd.late && pd.last_logged && money(pd.last_logged.sweep) ? pd.last_logged : null;
  const veqt = ll && ll.lands_by && todayISO() <= plusDays(ll.lands_by, 2) ? `Next: buy VEQT once the ${fmt$(ll.sweep)} sent ${dayName(ll.date, { day: "numeric", month: "long" })} lands, by ${dayName(ll.lands_by, { weekday: "short", day: "numeric", month: "long" })}.` : "";
  c.append(h("p", { class: "visit-foot" + (pd.late && !pd.logged ? " late" : "") }, h("span", { text: veqt || nextWords })));
  const svT = pd.invest && pd.invest.savings;
  if (svT && svT.balance < svT.low_below) c.append(h("p", { class: "foot", text: `Savings is at ${fmt$(svT.balance)}, under a month's ${fmtWhole$(svT.low_below)}.` }));
  if ((pd.year_end || []).length) c.append(h("p", { class: "foot", text: `December: look once more before the 31st (${pd.year_end.length} thing${pd.year_end.length === 1 ? "" : "s"}, on the steps page).` }));
  return tapArea(c, `Monthly banking, ${sittingName().toLowerCase()}: every step of the day`, () => openView({ type: "sitting" }));
}
function toBuy() { return (SNAP && SNAP.payday && SNAP.payday.to_buy) || {}; }
function boughtSent(acct) {
  return load("outbox", []).concat(load("sent", []).map(x => x.entry)).some(e => e && e.kind === "invested" && e.fields
    && e.fields.account === acct && e.fields.date === todayISO());
}
function toBuyList() {
  const tb = toBuy(), rows = (tb.buy || []).filter(b => !boughtSent(b.account));
  const said = tb.said || [];
  if (!rows.length && !said.length) return null;
  const list = h("div", { class: "list glass" });
  for (const b of rows) {
    const btn = h("button", { class: "btn small tinted", type: "button", text: "Bought" });
    btn.addEventListener("click", () => { submit("invested", { date: todayISO(), account: b.account }, null, "Saved. The reminder goes; the next statement checks it."); render(); });
    const amt = money(b.to_invest), units = Number(b.units);
    const est = b.label === "estimate";
    const since = b.since ? `waiting since ${dayName(b.since, { day: "numeric", month: "short" }).replace(" ", "\u00a0")}` : "";
    const what = units > 0 ? h("span", { "data-hide": "VEQT", text: `${est ? "~" : ""}${units.toLocaleString("en-CA")} VEQT` }) : null;
    const named = amt !== null && amt > 0 && b.name && units > 0;
    list.append(h("div", { class: "row veqt buyrow" },
      h("span", { class: "main" },
        h("span", { class: "title", text: named ? capFirst(b.name) : prettyDates(b.words) }),
        named ? h("span", { class: "meta" }, what, since ? " · " + since : "") : null,
        b.said ? h("span", { class: "meta", text: prettyDates(b.said) }) : null,
        h("span", { class: "buyact" }, btn)),
      h("span", { class: "trail" }, named ? h("span", { class: "amt num", text: (est ? "~" : "") + fmtWhole$(Math.round(amt)) }) : null,
        basisDot(b.label, [named ? prettyDates(b.words) + "." : "", "Buy it there, then tap Bought.", tb.source ? plainSource(tb.source) + "." : ""].filter(Boolean)))));
  }
  for (const x of said) list.append(h("div", { class: "row veqt" },
    h("span", { class: "main" }, h("span", { class: "title", text: `About ${x.name}` }), h("span", { class: "meta", text: prettyDates(x.said) }))));
  return list;
}
function landingList() {
  const deps = toBuy().deposits || [];
  if (!deps.length) return null;
  const word = { landed: "landed", due: "should have landed", "on-its-way": "lands by", "not-seen": "not seen there", late: "not on the statement" };
  const list = h("div", { class: "list glass" });
  for (const d of deps) {
    const when = d.status === "landed" ? d.landed_on : d.lands_by;
    const day = x => dayName(x, { day: "numeric", month: "short" });
    const what = d.kind === "distribution" ? "VEQT's distribution" : d.kind === "withdrawal" ? "Taken out" : `Sent ${day(d.sent)}`;
    const state = d.status === "reversed" ? "taken back by Questrade"
      : d.kind === "withdrawal" ? (d.status === "landed" ? `taken out ${day(d.landed_on)}` : `asked for ${day(d.sent)}, not yet seen gone`)
      : d.status === "due" ? `due ${day(when)}, not yet confirmed` : `${word[d.status] || d.status} ${day(when)}`;
    const warn = d.status === "not-seen" || d.status === "late" || d.status === "reversed";
    list.append(h("div", { class: "row veqt" },
      h("span", { class: "main" }, h("span", { class: "title", text: capFirst(d.name) }),
        h("span", { class: "meta" }, `${what} · `, h("span", { class: warn ? "warnline" : "", text: state }))),
      h("span", { class: "trail" }, basisDot(d.label, [prettyDates(plainWords(d.how))]), h("span", { class: "amt num", text: fmt$(Math.abs(money(d.amount))) }))));
  }
  return list;
}
function billsFrom(today) {
  const off = new Set((SNAP && SNAP.payday && SNAP.payday.holidays) || []);
  const x = new Date((today || todayISO()) + "T12:00:00");
  for (;;) { const y = new Date(x); y.setDate(y.getDate() - 1); if (y.getDay() % 6 && !off.has(y.toLocaleDateString("en-CA"))) break; x.setDate(x.getDate() - 1); }
  return x.toLocaleDateString("en-CA");
}
function plusDays(d, n) { const x = new Date(d + "T12:00:00"); x.setDate(x.getDate() + n); return x.toLocaleDateString("en-CA"); }
function visitMonths(pd) {
  return [...new Set(pd.items.map(i => (/ for (January|February|March|April|May|June|July|August|September|October|November|December)$/.exec(i.what) || [])[1]).filter(Boolean))];
}
function visitItemsEl(pd, how) {
  const est = i => (i.basis || "").startsWith("estimate");
  const ring = () => h("span", { class: "bd estimate", "aria-hidden": "true" });
  const months = visitMonths(pd);
  const items = h("div", { class: "items" });
  for (const it of pd.items) {
    const name = months.length === 1 ? visitName(it.what) : it.what.replace(/^Pay yourself: /, "Pay yourself ");
    const sub = how && how(it);
    items.append(h("div", { class: "item", title: it.what + (it.basis ? " · " + it.basis : "") },
      sub ? h("span", { class: "what" }, h("span", { text: name }), h("span", { class: "how", text: sub })) : h("span", { class: "what", text: name }),
      it.amount ? h("span", { class: "amt num" }, est(it) ? ring() : null, h("span", { text: est(it) ? fmtWhole$(Math.round(money(it.amount))) : fmt$(it.amount) }),
                    est(it) ? h("span", { class: "sr", text: " (an estimate)" }) : null)
                : h("span", { class: "onscreen", text: "full balance" })));
  }
  return items;
}
function renderSitting() {
  const pd = SNAP && SNAP.payday;
  const p = h("div", { class: "page narrow sitting" });
  if (!pd || !visitDate(pd)) { p.append(head("Monthly banking", "Your one day a month.")); p.append(h("p", { class: "muted", text: "Nothing planned yet." })); return p; }
  const iso = visitDate(pd), mon = pd.month || dayName(iso, { month: "long" });
  p.append(head("Monthly banking", dayName(iso, { weekday: "long", day: "numeric", month: "long" })));
  p.append(h("p", { class: "foot", text: "Start steps 1 and 2 together. The one wait is step 2's, about a minute; then steps 3 and 4 straight through." }));
  const asleep = SNAP && hoursSince(SNAP.checked_at) > STALE_HOURS;
  if (asleep) p.append(h("div", { class: "alert orange" }, h("span", { class: "ico orange" }, icon("moon")),
    h("div", { class: "t", text: "Open the MacBook first" }), h("div", { class: "d", text: "Steps 1 to 3 need it awake: it files what you download, runs CRA's calculator, and sends this page the amounts." })));
  const steps = [];
  const step = (n, title, state, note, body) => {
    const word = state === "done" ? "done" : state === "now" ? "next" : state === "later" ? "later" : "";
    const chip = word ? h("span", { class: "chip " + (state === "done" ? "green sr" : state === "now" ? "orange" : "sr"), text: word }) : null;
    const num = h("span", { class: "stepnum" + (state === "done" ? " done" : state === "now" ? " now" : ""), "aria-hidden": "true", "data-n": state === "done" ? "" : String(n) },
      state === "done" ? icon("check") : null);
    const steph = h("span", { class: "steph" }, h("span", { class: "sr", text: `${n}.` }), ` ${title}`);
    const s = h("section", { class: "section step" + (state === "done" ? " stepdone" : "") });
    if (state) steps.push(state);
    const inner = h("div", { class: "stepbody" });
    if (note) inner.append(h("p", { class: "foot", text: note }));
    if (body) inner.append(body);
    if (state === "done") {
      inner.hidden = true;
      const btn = h("button", { class: "steptoggle", type: "button", "aria-expanded": "false", "aria-label": `Show step ${n}` }, icon("chevD"));
      const flip = () => { const open = inner.hidden; inner.hidden = !open; btn.setAttribute("aria-expanded", String(open)); btn.setAttribute("aria-label", `${open ? "Hide" : "Show"} step ${n}`); };
      btn.addEventListener("click", ev => { ev.stopPropagation(); flip(); });
      const h2 = h("h2", { class: "steprow" }, num, steph, h("span", { class: "steptrail" }, chip, btn));
      h2.addEventListener("click", flip);
      s.append(h2, inner);
    } else s.append(h("h2", { class: "steprow" }, num, steph, chip ? h("span", { class: "steptrail" }, chip) : null), inner);
    return s;
  };
  const stateOf = n => stepState(pd, n);
  const docs = h("div", { class: "docsites" });
  const sites = [...new Set((pd.documents || []).map(d => d.site))];
  const mark = d => d.state === "filed" ? h("span", { class: "ico green" }, icon("check")) : d.state === "inbox" ? h("span", { class: "ico orange" }, icon("tray")) : d.state === "none" ? h("span", { class: "ico gray" }, icon("moon")) : h("span", { class: "ico gray" }, icon("receipt"));
  const monthOf = d => /^\d{4}-\d\d$/.test(d.period || "") ? dayName(d.period + "-01", { month: "long" }) + "'s" : "";
  const sitDay = Number(iso.slice(8, 10));
  for (const site of sites) {
    const ul = h("div", { class: "list glass" });
    for (const d of (pd.documents || []).filter(x => x.site === site)) {
      const words = d.get || d.what, cut = words.indexOf(": ");
      const name = cut > 0 ? words.slice(0, cut) : words, kind = cut > 0 ? words.slice(cut + 2) : "";
      const also = /^still to download, and (.+) too$/.exec(d.detail || "");
      const behind = /^(.+?) is in; (.+?) (?:is|are) still to download$/.exec(d.detail || "");
      const said = d.state === "filed" ? "" : d.state === "none" ? (d.detail || "").replace(/^none yet: /, "")
        : d.state !== "todo" ? (d.detail || "")
        : also ? `${also[1]} also to get` : behind ? `${behind[2]} to get (${behind[1]} is in)` : /^still to download$/.test(d.detail || "") ? "" : (d.detail || "");
      const notYet = d.state !== "todo" ? "" : d.out_on ? (d.out_on > iso ? `on the website from the ${ordinal(Number(d.out_on.slice(8, 10)))}` : "")
        : d.by_day && d.by_day > sitDay ? `on the website from the ${ordinal(d.by_day)}` : "";
      const meta = (behind ? [said, kind] : [d.state === "none" ? "" : monthOf(d), kind, said]).concat(notYet).filter(Boolean).join(" · ");
      ul.append(h("div", { class: "row", title: d.what }, mark(d), h("span", { class: "main" }, h("span", { class: "title", text: name }),
        meta ? h("span", { class: "meta", text: meta.replace(/^./, c => c.toUpperCase()) }) : null),
        h("span", { class: "chip " + (d.state === "filed" ? "green" : d.state === "inbox" ? "orange" : ""), text: d.state === "filed" ? "in" : d.state === "inbox" ? "arrived" : d.state === "none" ? "none yet" : "to get" })));
    }
    docs.append(h("div", { class: "section-h sitehead" }, h("span", { text: site })), ul);
  }
  const inboxWhat = t => prettyDates(String(t || "").replace(/^Screenshot (\d{4}-\d{2}-\d{2}) at [\d.]+\s*[AP]M\b/i, "a screenshot taken $1"));
  const inboxWhy = t => prettyDates(String(t || "").replace(/the scan \(or its OCR pass\) makes one first/, "the MacBook reads it first"));
  for (const w of (pd.inbox || [])) docs.append(h("p", { class: "foot warnline", text: `In the Inbox, waiting for a session: ${inboxWhat(w.what || w.name)} (${inboxWhy(w.why)}).` }));
  docs.append(h("p", { class: "foot", text: `The Inbox: Files › iCloud Drive on the phone; Finance System › Documents › Inbox on the MacBook. A tick means the MacBook has filed it, ${roundWords()}. If a tick has not come, the reason shows under the list.` }));
  const todo = (pd.documents || []).filter(d => d.state === "todo").length;
  p.append(step(1, "Download the documents", stateOf(1),
    `${todo ? `${todo} to get` : "All in"}. Save each to the Finance System Inbox.`, docs));
  const calc = pd.calculation || {};
  const how2 = (ic, t) => h("div", { class: "howrow" }, h("span", { class: "ico gray" }, icon(ic)), h("span", { text: t }));
  const s2 = h("div", { class: "card glass howto" },
    how2("gauge", "On the MacBook: Finance System › tools › double-click Monthly Banking. It fills in CRA's calculator (~1 minute)."),
    how2("check", `Done when it says "Done: the PDF is in the Inbox". ${mon}'s amounts then show in step 3 (pull down to refresh).`),
    how2("warn", `If it says "Stopped" or "did not finish", do what it says. The amounts it printed are right either way.`));
  p.append(step(2, "CRA's payroll calculator", stateOf(2), pd.ready ? `${mon}'s calculation has been read: step 3's amounts are its own.`
    : calc.state === "inbox" ? `Not read yet: ${calc.detail}. Step 3's amounts are last month's until it is read.`
    : `Not done yet: step 3's amounts are last month's until it runs.`, s2));
  const own = `your personal chequing account${pd.net_pay_to ? ` (ending ${pd.net_pay_to})` : ""}`;
  const how = { netpay: () => `Transfer to ${own}`,
                cra: it => "Government Tax Payment: Federal payroll deductions" + (money(it.gross) && !(it.basis || "").startsWith("estimate") ? `; gross payroll ${fmt$(it.gross)}` : "") };
  const corp = h("div", { class: "visit glass" }, visitItemsEl(pd, it => { const f = how[(it.id || "").split("-")[0]]; return f ? f(it) : ""; }));
  for (const c of (pd.cards || []).filter(c => !c.pays_itself)) {
    const st = c.statement && c.statement.balance ? c.statement : null;
    corp.querySelector(".items").append(h("div", { class: "item", title: c.note || "" },
      h("span", { class: "what" }, h("span", { text: c.name }),
        h("span", { class: "how" + (st && st.due && st.due <= iso ? " late" : ""), text: st ? `Pay the statement of ${dayName(st.date, { day: "numeric", month: "long" })} in full, unless you already have` + dueWords(st.due) : "Pay its latest statement in full (not read yet: download it in step 1)" })),
      st ? h("span", { class: "amt num" }, h("span", { text: fmt$(st.balance) })) : h("span", { class: "onscreen", text: "statement" })));
  }
  const mine = h("div", { class: "visit glass" }, h("div", { class: "items" }));
  if (pd.savings_plan && pd.savings_plan.amount) mine.querySelector(".items").append((h("div", { class: "item" },
    h("span", { class: "what" }, h("span", { text: demoShown() ? "To joint savings" : "To savings with Gloria" }),
      h("span", { class: "how", text: pd.savings_plan.skip ? `Not this month: ${pd.savings_plan.skip.replace(/^./, c => c.toLowerCase())} (your calendar); the form starts it at nothing` : "A transfer; clear it on the form if not sent" })),
    pd.savings_plan.skip ? h("span", { class: "onscreen", text: "skip" }) : h("span", { class: "amt num" }, h("span", { text: fmt$(pd.savings_plan.amount) })))));
  investRows(pd, mine.querySelector(".items"), mine);
  const s3 = h("div", { class: "paygroups" }, h("div", { class: "gh", text: "From corporate chequing, in this order" }), corp);
  if (mine.querySelector(".item") || mine.querySelector("p")) s3.append(h("div", { class: "gh", text: "From your own chequing" }), mine);
  function dueWords(due) {
    if (!due) return "";
    const d = dayName(due, { weekday: "short", day: "numeric", month: "long" }), now = todayISO();
    if (due < now) return `. It was due ${d}: if you have not paid it yet, pay it now, as it is late. Setting it to pay itself ends this`;
    if (due === now) return `. Due today: pay it first thing, as a bill payment can take a day to arrive; setting it to pay itself ends this`;
    if (due < iso) return `. Due ${d}, before the banking day: pay it by then, a day or two early, or set it to pay itself`;
    if (due === iso) return `. Due ${d}, the banking day itself: pay it first thing that day, as a bill payment can take a day to arrive, or set it to pay itself`;
    return `. Due ${d}`;
  }
  const cardWord = c => c.short || c.name;   // the form register's short name (since 2026-10-11; typed here before)
  const toPay = (pd.cards || []).filter(c => !c.pays_itself).map(cardWord);
  p.append(step(3, toPay.length ? "Pay yourself, CRA and " + toPay.join(" and ") : "Pay yourself and CRA", stateOf(3), pd.ready
    ? ""
    : `Not yet: do step 2 first. Until then these are last month's figures.`, s3));
  const kept = ["CRA's remittance"].concat((pd.cards || []).map(c => c.pays_itself ? c.name : `what the ${cardWord(c).replace(/^the /, "")} owes now`),
    [pd.next_visit ? `bills to ${dayName(pd.next_visit, { day: "numeric", month: "short" })}` : "bills to the next banking day", "a cushion"]);
  const s4 = h("div", { class: "sendbox" },
    h("div", { class: "keeps" }, h("span", { class: "kl", text: "Keeps back" }), ...kept.map(k => h("span", { class: "tag", text: k }))),
    pd.logged ? h("p", { class: "foot", text: `Logged ${dayName(pd.logged.date, { day: "numeric", month: "long" })}` + (money(pd.logged.sweep) ? `: ${fmt$(pd.logged.sweep)} sent to ${pd.logged.sent_to || bankWords(pd).sweep_dealer || "the corporation's cash account"}.` : ".") })
              : h("button", { class: "btn primary wide", type: "button", onclick: () => startForm("bankvisit", null, "today") }, "Work out the amount"),
    bankWords(pd).hold ? h("p", { class: "foot", text: bankWords(pd).hold }) : null);
  p.append(step(4, bankWords(pd).send_title || "Send the rest", stateOf(4), bankWords(pd).send_how || "", s4));
  const lastSent = pd.logged && money(pd.logged.sweep) ? pd.logged
    : pd.last_logged && money(pd.last_logged.sweep) && pd.last_logged.lands_by && todayISO() <= plusDays(pd.last_logged.lands_by, 2) ? pd.last_logged : null;
  const sentOn = lastSent ? lastSent.date : null;
  const ownToo = (pd.invest && (pd.invest.sent || []).length) && bankWords(pd).own_too ? " " + bankWords(pd).own_too : "";
  const land = landingList(), buy = toBuyList();
  const s5 = h("div", {}, land ? h("div", { class: "gh", text: "On the way" }) : null, land, buy ? h("div", { class: "gh", text: "To buy" }) : null, buy);
  const tb = toBuy(), buying = (tb.buy || []).some(b => !boughtSent(b.account));
  const onWay = (tb.deposits || []).some(d => d.status !== "landed");
  const amiss = (tb.deposits || []).some(d => ["late", "not-seen", "reversed"].includes(d.status));
  const st5 = buying || amiss ? "now" : pd.logged && !onWay ? "done" : "later";
  p.append(step(5, "Buy VEQT when it lands", st5, (sentOn && lastSent.lands_by
    ? `The ${fmt$(lastSent.sweep)} sent ${dayName(sentOn, { day: "numeric", month: "long" })} lands by ${dayName(lastSent.lands_by, { weekday: "short", day: "numeric", month: "long" })}. ${bankWords(pd).then_buy || ""}`
    : bankWords(pd).landing || "")
    + ownToo, land || buy ? s5 : null));
  const qn = openQuestions().length;
  p.append(step(6, "Answer the questions", qn ? "now" : "done", qn
    ? `${qn} open. New ones come a few hours after step 1.`
    : "Nothing to answer. New ones come a few hours after step 1.",
    qn ? h("button", { class: "btn tinted wide", type: "button", onclick: () => openView({ type: "questions" }) }, qn === 1 ? "Open the question" : "Open the questions") : null));
  p.append(step(7, "Check transfer bonus promos", null,
    "Claude does it as you close the session. Any time: type /transfer-promos in Claude in VS Code."));
  if ((pd.year_end || []).length) {
    const ye = h("div", { class: "list glass" });
    for (const r of pd.year_end) ye.append(h("div", { class: "row yearend" },
      h("span", { class: "main" }, h("span", { class: "title", text: plainWords(r.what).split(/[:;]\s|\.\s/)[0] }), h("span", { class: "meta", text: dayName(r.date, { weekday: "short", day: "numeric", month: "long" }) })),
      money(r.amount) ? h("span", { class: "amt", text: "$" + Math.round(money(r.amount)).toLocaleString("en-CA") }) : h("span", {})));
    p.append(step(8, "Before the 31st, look once more", null, "December only: what falls between this day and the year end, so that it and both pay legs clear inside the year.", ye));
  }
  const doneN = steps.filter(s => s === "done").length;
  const bar = h("div", { class: "stepbar", role: "img", "aria-label": `${doneN} of ${steps.length} steps done` },
    h("div", { class: "stepbar-segs" }, ...steps.map(s => h("span", { class: "stepbar-seg " + s }))), h("span", { class: "small muted", text: `Steps 1 to ${steps.length}: ${doneN} done` }));
  (p.querySelector(".head + .foot") || p.querySelector(".head")).after(bar);
  return p;
}

function orderWords(order) {
  const names = (order || []).map(o => Array.isArray(o) ? o[1] : o).filter(Boolean);
  if (!names.length) return "";
  return "; into the " + names[0] + (names.length > 1 ? " first" : "") + names.slice(1).map(n => ", then the " + n).join("");
}
function investRows(pd, items, box) {
  const inv = pd.invest;
  if (!inv) return;
  const ring = () => h("span", { class: "bd estimate", "aria-hidden": "true" });
  const note = (t, warn) => box.append(h("p", { class: "small " + (warn ? "warnline" : "muted"), text: t }));
  if (inv.error) { note(`What to invest from your own pay could not be worked out: ${inv.error}. A session can look.`, true); return; }
  const sortFirst = inv.to_sort && inv.to_sort.words;
  if (sortFirst) items.before(h("p", { class: "small warnline tosort", text: sortFirst + "." }));
  const sv = inv.savings;
  if (sv && sv.owed > 0) {
    const when = (sv.owed_items || []).map(o => dayName(o.date, { day: "numeric", month: "long" })).join(" and ");
    note(`Savings owes ${fmt$(sv.owed)} for what was filed in savings but paid from chequing (${when}): move it from savings to chequing.`
      + (sv.short > 0 ? ` Savings holds ${fmt$(sv.balance)}, so move what it holds; the other ${fmt$(sv.short)} comes out of a later month's ${inv.savings_target ? fmtWhole$(inv.savings_target) + " to savings" : "transfer to savings"}.` : ""), true);
  }
  if (sv && sv.asked) note(`To match your savings envelope in YNAB to the savings account, the MacBook would move ${fmt$(Math.abs(sv.asked))} between the envelope and the rest of your budget, more than ${inv.envelope_cap != null ? `the ${fmtWhole$(inv.envelope_cap)}` : "what"} it moves by itself: tell a session "match my savings envelope" to make it.`, true);
  if (sv && sv.stopped) note(`The savings envelope is not being matched: ${sv.stopped}. A session can look.`, true);
  const sent = inv.sent || [];
  for (const s of sent) items.append(h("div", { class: "item" },
    h("span", { class: "what" }, h("span", { text: `Into your ${s.name}` }), h("span", { class: "how", text: `Logged ${dayName(s.date, { day: "numeric", month: "long" })}: buy VEQT with it once it lands, with the corporation's` })),
    h("span", { class: "amt num" }, h("span", { text: fmt$(s.amount) }))));
  for (const s of (inv.split || [])) {
    const log = h("button", { class: "btn small tinted", type: "button", text: "Log it" });
    log.addEventListener("click", () => startForm("registered", { account: s.account, direction: "contribution", amount: Number(s.amount).toFixed(2), date: todayISO() }, "sitting"));
    items.append(h("div", { class: "item", title: `Room left this year: ${fmt$(s.room_left)} (${s.basis})` },
      h("span", { class: "what" }, h("span", { text: `${sent.length ? "Also into" : "Into"} your ${s.name}` }),
        h("span", { class: "how", text: (bankWords(pd).own_how || {})[s.account] || "As a bill payment; then tap Log it" }), log),
      h("span", { class: "amt num" }, inv.pay_estimate || s.basis === "estimate" ? ring() : null, h("span", { text: fmt$(s.amount) }))));
  }
  if (inv.left_over > 0) note(`Every account's room for the year is full, and ${fmt$(inv.left_over)} is left over after the ${inv.savings_target ? fmtWhole$(inv.savings_target) + " " : ""}transfer to savings. What should happen to it? Tell a session; nothing is sent anywhere by itself.`, true);
  if (!(inv.split || []).length && !(inv.left_over > 0) && !sent.length) note(`Nothing to invest from your own pay this month. ${inv.why_none || ""}`.trim() + (inv.why_none ? "." : ""));
  else if (inv.room_unknown && inv.why_none) note(inv.why_none + ".", true);
  if (inv.pay_note) note(inv.pay_note + ".");
  const lineOf = re => (inv.lines || []).find(l => re.test(l[0]));
  const nextLine = lineOf(/'s budget, every target in full$/), keep = lineOf(/^Kept back for costs/);
  const kept = [`${nextLine ? nextLine[0].split("'s ")[0] : "next month"}'s budget`].concat(keep ? [`${fmtWhole$(-keep[1])} for costs you do not budget`] : []);
  if ((inv.split || []).length) note(`Worked out from your budget in YNAB: what is left once ${kept.join(" and ")} ${kept.length > 1 ? "are" : "is"} kept back${orderWords(inv.order)}. Not sending it is fine: it stays in your budget and is counted next month.` + (inv.pay_estimate ? " Approximate until this month's calculation is read (step 2)." : "")
    + (inv.room_estimate ? " The RRSP's room this year is worked out by CRA's rule until your notice of assessment says it." : ""));
  if (inv.year_note) note(inv.year_note + ".", true);
  if (inv.accounts_note) note(inv.accounts_note + ".", true);
  if ((inv.missing_cards || []).length) note(`Not in YNAB, so what ${inv.missing_cards.length > 1 ? "they owe is" : "it owes is"} not counted: ${inv.missing_cards.join(" and ")}. Keep that much back, or add ${inv.missing_cards.length > 1 ? "them" : "it"} to YNAB.`, true);
  if (inv.stale && inv.read_at) note(`YNAB was last read ${dayName(inv.read_at.slice(0, 10), { day: "numeric", month: "long" })} at ${inv.read_at.slice(11, 16)}: open the MacBook so it reads it again before you send.`, true);
}

function titleCut(title) {
  if (title.length <= 28) return [title, ""];
  let depth = 0;
  for (let i = 0; i < title.length - 1; i++) {
    const c = title[i];
    if (c === "(") depth++;
    else if (c === ")") depth = Math.max(0, depth - 1);
    else if (c === "," && title[i + 1] === " " && depth === 0 && i >= 10 && !/^ \d{4}\b/.test(title.slice(i + 1))) return [title.slice(0, i), title.slice(i + 2)];
  }
  return [title, ""];
}

function upcoming() {
  const s = h("section", { class: "section" }, h("h2", { text: "Coming up" }));
  const visitItems = ((SNAP.payday && SNAP.payday.items) || []).filter(i => i.due && money(i.amount) !== null);
  const paidAtVisit = d => visitItems.some(i => i.due === d.date && money(d.amount) !== null && Math.abs(money(i.amount) - money(d.amount)) < 1);
  const due = (SNAP.due || []).filter(d => !paidAtVisit(d)).sort((a, b) => String(a.date).localeCompare(String(b.date)));
  const span = Number(SNAP.due_window_days) > 0 ? `the next ${SNAP.due_window_days} days` : "the weeks ahead";
  if (!due.length) { s.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: `Nothing in ${span}.` }))); return s; }
  const ul = h("div", { class: "list glass" });
  for (const d of due) {
    const dt = dateOf(d.date);
    const leaf = h("span", { class: "day", "aria-hidden": "true" },
      h("span", { class: "wd", text: dt ? dt.toLocaleDateString("en-CA", { weekday: "short" }) : "" }),
      h("span", { class: "dn", text: dt ? String(dt.getDate()) : "" }),
      h("span", { class: "mo", text: dt ? dt.toLocaleDateString("en-CA", { month: "short" }) : "" }));
    const what = plainWords(d.what);
    const cut = what.search(/[:;]|\.\s/);
    let title = cut > 0 ? what.slice(0, cut) : what;
    let rest = cut > 0 ? capFirst(what.slice(cut + 1).trim()) : "";
    const via = !!d.paid_via;
    let paid = false, viaNote = "";
    if (via) {
      const t = new Date(); t.setHours(0, 0, 0, 0);
      const chargeDay = dateOf(d.paid_via);
      paid = !!d.paid_already;
      viaNote = paid ? "paid via Chexy" : chargeDay && chargeDay <= t ? "via Chexy, not yet confirmed" :
        (chargeDay ? `via Chexy, ${monthDay(isoOf(chargeDay))}` : "via Chexy");
      rest = "";
    }
    const est = (d.basis || "").startsWith("estimate") && !via;
    const [t1, t2] = titleCut(title);
    if (t2) { rest = (t2 + (rest ? ". " + rest : "")).trim(); title = t1; }
    const detail = rest ? rest.replace(/^./, c => c.toUpperCase()).replace(/(^|[^$\d.,])(\d{1,3}(?:,\d{3})*\.\d{2})\b/g, "$1$$$2") : "";
    const more = !!detail || title.length > 30;
    const main = h("span", { class: "main" }, h("span", { class: "title one", text: title }),
      h("span", { class: "meta" }, h("span", { text: rel(d.date).replace(/^./, c => c.toUpperCase()) + (viaNote ? " · " + viaNote : "") }),
        more ? h("span", { class: "chev-d", "aria-hidden": "true" }, icon("chevR")) : null),
      detail ? h("span", { class: "detail", text: detail }) : null);
    const incoming = d.direction === "in";
    const amount = d.amount && Number(d.amount) ? h("span", { class: "amt" + (paid ? " paid" : via ? " covered" : "") + (incoming ? " in" : "") },
      est ? h("span", { class: "about", text: "about" }) : null, h("span", { text: (incoming ? "+" : "") + "$" + Math.round(money(d.amount)).toLocaleString("en-CA") })) : h("span", {});
    const row = more ? h("button", { class: "row due", type: "button", "aria-expanded": "false" }, leaf, main, amount) : h("div", { class: "row due" }, leaf, main, amount);
    if (more) row.addEventListener("click", () => { const o = row.classList.toggle("open"); row.setAttribute("aria-expanded", String(o)); });
    ul.append(row);
  }
  const soon = isoOf(new Date(Date.now() + 14 * 864e5));
  const shown = Math.max(5, due.filter(d => String(d.date) <= soon).length);
  if (due.length - shown >= 3) {
    const later = [...ul.children].slice(shown);
    later.forEach(r => { r.hidden = true; });
    const last = due[due.length - 1];
    const more = h("button", { class: "row rowmore", type: "button" },
      h("span", { class: "main" }, h("span", { class: "title link", text: `Show ${later.length} more, to ${monthDay(last.date)}` })));
    more.addEventListener("click", () => { later.forEach(r => { r.hidden = false; }); more.remove(); });
    ul.append(more);
  }
  s.append(ul);
  if (due.some(d => (d.basis || "").startsWith("estimate"))) s.append(h("p", { class: "foot", text: "Amounts as planned: estimates until paid." }));
  return s;
}

function receiptRow(q, from, redraw) {
  const r = receiptOf(q), dt = dateOf(r.date);
  const leaf = () => h("span", { class: "day", "aria-hidden": "true" }, h("span", { class: "wd", text: dt.toLocaleDateString("en-CA", { weekday: "short" }) }),
    h("span", { class: "dn", text: String(dt.getDate()) }), h("span", { class: "mo", text: dt.toLocaleDateString("en-CA", { month: "short" }) }));
  const keep = canKeepWithout(q) && redraw;
  const row = h("div", { class: "row" }, leaf(),
    h("span", { class: "main" }, h("span", { class: "title", text: r.what }), h("span", { class: "meta", text: r.problem }),
      keep ? h("button", { class: "btn small gray keep", type: "button", onclick: () => {
        const entry = keepWithout(q);
        if (!entry) return;
        row.replaceWith(h("div", { class: "row kept" }, leaf(),
          h("span", { class: "main" }, h("span", { class: "title", text: "Kept without a receipt" }), h("span", { class: "meta", text: `${r.what}, ${r.amount}` })),
          h("button", { class: "link", type: "button", onclick: () => { submit("withdraw", {}, entry.id, "Back on your list. Sending…"); redraw(); } }, "Undo")));
      } }, "Keep without a receipt") : null),
    h("span", { class: "amt", text: r.amount }));
  return tapArea(row, `${r.what}, ${r.amount}, ${shortDate(r.date)}. ${r.problem}. Answer`, () => startForm("answer", { question: q.id }, from));
}
function headAndWhy(text) {
  const i = text.indexOf(": "), hd = i > 0 ? text.slice(0, i) : "";
  if (!hd || hd.length > 70 || hd.includes("?")) return [h("span", { class: "title clamp", text })];
  return [h("span", { class: "title", text: hd }), h("span", { class: "meta clamp", text: text.slice(i + 2).replace(/^./, c => c.toUpperCase()) })];
}
function questionRow(q, from) {
  if (receiptOf(q)) return receiptRow(q, from);
  const n = daysFrom(q.due);
  const wp = q.workpay ? Object.assign({ id: q.id, text: q.text }, q.workpay) : null;
  return h("button", { class: "row plain", type: "button", onclick: () => q.chq ? chqAnswer(q, from) : wp ? workpayAnswer(wp) : startForm("answer", { question: q.id }, from) },
    h("span", { class: "main" }, ...(wp ? (([hd, why]) => [h("span", { class: "title", text: hd }), why ? h("span", { class: "meta clamp", text: why }) : null])(issueWords(wp, workPay()))
                                        : headAndWhy(prettyDates(q.text))),
      q.due ? h("span", { class: "meta" + (n !== null && n < 0 ? " overdue" : ""), text: (n !== null && n < 0 ? "Overdue · " : "Due ") + shortDate(q.due) }) : null),
    icon("chevR"));
}

function questionsSection() {
  const all = openQuestions(), qs = all.filter(q => !receiptOf(q)), receipts = all.length - qs.length;
  const s = h("section", { class: "section" });
  s.append(h("div", { class: "section-h" }, h("span", { text: "Questions for you" }),
    qs.length > 3 ? h("button", { class: "link", type: "button", onclick: () => openView({ type: "questions" }) }, `See all ${qs.length}`) : null));
  if (!all.length) { s.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "None waiting." }))); return s; }
  const ul = h("div", { class: "list glass" });
  for (const q of qs.slice(0, 3)) ul.append(questionRow(q, "today"));
  if (receipts) ul.append(h("button", { class: "row", type: "button", onclick: () => openView({ type: "questions", receipts: true }) },
    h("span", { class: "ico gray" }, icon("card")), h("span", { class: "main" }, h("span", { class: "title", text: `${plural(receipts, "receipt")} to explain` }),
      h("span", { class: "meta", text: "Expenses with no receipt, or a receipt with no charge" })), icon("chevR")));
  s.append(ul);
  return s;
}

function renderQuestions() {
  let qs = [], rs = [];
  const p = h("div", { class: "page narrow" });
  p.append(head("Questions"));
  const box = h("div", { class: "searchbox glass" }, icon("search"));
  const inp = h("input", { type: "search", placeholder: "Search questions and receipts", "aria-label": "Search questions and receipts", autocomplete: "off" });
  box.append(inp);
  p.append(box);
  const holder = h("div", { class: "page" });
  p.append(holder);
  const draw = () => {
    clear(holder);
    const all = openQuestions();          // again each time: one kept without a receipt, or put back, has moved
    qs = all.filter(q => !receiptOf(q)); rs = all.filter(q => receiptOf(q));
    const t = inp.value.trim().toLowerCase();
    const match = q => !t || prettyDates(q.text).toLowerCase().includes(t);
    const q1 = qs.filter(match), r1 = rs.filter(match).sort((a, b) => receiptOf(a).date.localeCompare(receiptOf(b).date));
    if (q1.length) { const ul = h("div", { class: "list glass" }); for (const q of q1) ul.append(questionRow(q, "today")); holder.append(ul); }
    else if (t && r1.length) holder.append(h("p", { class: "foot", text: "No questions match; these receipts do." }));
    if (r1.length) {
      const ul = h("div", { class: "list glass" });
      for (const q of r1) ul.append(receiptRow(q, "today", draw));
      holder.append(h("details", { class: "fold", open: !!VIEW.receipts || !!t || !q1.length },
        h("summary", {}, h("span", { text: `Receipts to explain · ${r1.length}` }), h("span", { class: "link" }, h("span", { class: "when-closed", text: "Show" }), h("span", { class: "when-open", text: "Hide" }))),
        ul));
    }
    if (!q1.length && !r1.length) holder.append(h("p", { class: "foot", text: "Nothing matches." }));
  };
  inp.addEventListener("input", draw);
  draw();
  return p;
}


function startForm(kind, prefill, from) {
  const all = load("drafts", {});
  const onlyQuestion = kind === "answer" && prefill && prefill.question && Object.keys(prefill).every(k => k === "question");
  let d = !prefill ? all[kind] : onlyQuestion ? all["answer:" + prefill.question] : null;
  if (!prefill && kind === "answer" && !d) { const k = Object.keys(all).filter(x => x.startsWith("answer:")).pop(); if (k) d = all[k]; }
  const visit = SNAP && SNAP.payday && SNAP.payday.visit;
  const lastSitting = visit && dateOf(visit) ? (todayISO() >= visit ? dateOf(visit) : new Date(dateOf(visit).getFullYear(), dateOf(visit).getMonth() - 1, dateOf(visit).getDate())) : null;
  if (d && kind === "bankvisit" && lastSitting && d.date && dateOf(d.date) && d.date < isoOf(new Date(lastSitting.getTime() - 3 * 864e5))) {
    delete all[kind]; save("drafts", all); d = null;
  }
  openView({ type: "form", kind, corrects: "", prefill: d || prefill || null, restored: !!d, from: from || "add" });
}

const draftKeyOf = (kind, corrects, question) => corrects ? "fix:" + corrects : kind === "answer" && question ? "answer:" + question : kind;
function startCorrect(e, from) {
  const d = load("drafts", {})[draftKeyOf(e.kind, e.id)];
  openView({ type: "form", kind: e.kind, corrects: e.id, prefill: d || e.fields || {}, original: e.fields || {}, restored: !!d, label: entryTitle(e), from: from || "add" });
}
let DRAFT_NOW = null;
function saveDraftNow() { if (DRAFT_NOW) { const f = DRAFT_NOW; DRAFT_NOW = null; f(); } }
function withdraw(e) {
  sheet("Delete this entry?", entryTitle(e) + ". It comes out of your books; the record keeps a copy, marked as deleted.",
    [{ label: "Delete it", kind: "danger", run: () => { submit("withdraw", {}, e.id); render(); } }]);
}

function renderAdd() {
  const p = h("div", { class: "page" });
  p.append(head("Add", "", true));
  const forms = formsList();
  if (!forms.length) { p.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "The forms have not arrived yet. They come with the first summary." }))); return p; }
  const all = openQuestions(), rc = all.filter(q => receiptOf(q)).length, qc = all.length - rc;
  const descOf = f => f.kind === "answer" ? (all.length ? [qc ? plural(qc, "question") : "", rc ? plural(rc, "receipt") + " to explain" : ""].filter(Boolean).join(", ") : "None waiting") : (kindOf(f.kind).desc || f.title);
  const drafts = load("drafts", {});
  const draftTag = f => drafts[f.kind] || (f.kind === "answer" && Object.keys(drafts).some(x => x.startsWith("answer:"))) ? h("span", { class: "chip blue", text: "draft" }) : null;
  const group = g => forms.filter(f => (kindOf(f.kind).group || "sometimes") === g);
  const tiles = h("div", { class: "tiles" });
  for (const f of group("often")) {
    const k = kindOf(f.kind);
    tiles.append(h("button", { class: "tile glass", type: "button", onclick: () => startForm(f.kind) },
      h("span", { class: "tile-top" }, h("span", { class: "ico " + k.color }, icon(k.icon)), draftTag(f)),
      h("div", { class: "t", text: k.name }), h("div", { class: "d", text: descOf(f) })));
  }
  p.append(tiles);
  const rowOf = f => {
    const k = kindOf(f.kind);
    return h("button", { class: "row", type: "button", onclick: () => startForm(f.kind) }, h("span", { class: "ico " + k.color }, icon(k.icon)),
      h("span", { class: "main" }, h("span", { class: "title", text: k.name }), descOf(f) ? h("span", { class: "meta", text: descOf(f) }) : null),
      h("span", { class: "trail" }, draftTag(f), icon("chevR")));
  };
  const some = group("sometimes");
  if (some.length) p.append(h("div", { class: "list glass" }, some.map(rowOf)));
  const any = h("div", { class: "list glass" }, group("any").map(rowOf));
  if (forms.some(f => f.kind === "shift")) {
    const needs = unitsWithoutPatients(workPay().units).length;
    any.append(h("button", { class: "row", type: "button", onclick: () => { save("workpart", "shifts"); go("work"); if (needs) { SHIFTS_FILTER = "nopatients"; render(true); } } },
      h("span", { class: "ico blue" }, icon("work")),
      h("span", { class: "main" }, h("span", { class: "title", text: "Your shifts" }),
        h("span", { class: "meta", text: needs ? `${needs} with no patients yet · in Work › Shifts` : "Add hours, patients or pay · in Work › Shifts" })),
      h("span", { class: "trail" }, needs ? h("span", { class: "chip orange", text: String(needs) }) : null, icon("chevR"))));
  }
  if (any.firstChild) p.append(any);
  p.append(recentSection());
  return p;
}

const RECENT_FILED = 3;
let RECENT_ALL = false;
function recentWords(r) {
  const f = r.fields || {}, t = r.kind === "shift" && !/kept on the Mac/.test(r.summary || "") ? entryShiftTitle(f) : "";
  if (t && f.date && /^\d{4}-\d\d-\d\d$/.test(f.date)) return [t, dayName(f.date, { weekday: "short", month: "short", day: "numeric" })];
  return [prettyDates(r.summary), ""];
}
function entryShiftTitle(f) {
  const payer = placeOfShift(f);
  if (!payer || !placeInfo(payer)) return "";
  const u = { payer, site: f.site || "", type: f.type || "", description: f.description || "", done: { shift_start: f.shift_start || "" } };
  const ap = apartOfFields(f);
  if (ap && !isSession(Object.assign({}, u, { type: u.type || ap.type || "" }))) return shiftTitle(f);
  if (payer === "mgh" && !isSession(u)) {
    const t = (f.shift_start || "").replace(/^(\d\d):?(\d\d)$/, (_, hh, mm) => `${hh}:${mm}`) || ((String(f.description || "").match(/^(\d\d)(\d\d)\b/) || []).slice(1).join(":"));
    return t ? `MGH · ${t}` : "MGH";
  }
  return payTitle(u);
}
function entryTitle(e) {
  const f = (e && e.fields) || {}, t = e && e.kind === "shift" && !/kept on the Mac/.test(e.summary || "") ? entryShiftTitle(f) : "";
  return t && f.date ? `${t}, ${shortDate(f.date)}` : prettyDates((e && e.summary) || summaryOf(e));
}
function recentSection() {
  const s = h("section", { class: "section" }, h("h2", { text: "Recent" }));
  const ul = h("div", { class: "list glass" });
  const seen = new Set();
  const row = (title, meta, chip, chipColor, onTap) => {
    const kids = [h("span", { class: "main" }, h("span", { class: "title", text: title }), meta ? h("span", { class: "meta", text: meta }) : null),
                  h("span", { class: "chip " + (chipColor || ""), text: chip })];
    return onTap ? h("button", { class: "row recent", type: "button", onclick: onTap }, kids[0], kids[1], icon("chevR")) : h("div", { class: "row plain" }, ...kids);
  };
  const mine = demoShown() ? [] : null;
  for (const e of mine || load("outbox", [])) { seen.add(e.id); ul.append(row(summaryOf(e), "On this device", "Not sent", "orange")); }
  const collected = (SNAP && SNAP.recent) || [];
  const collectedIds = new Set(collected.map(r => r.id));
  for (const x of (mine || load("sent", [])).slice(0, 10)) {
    if (seen.has(x.entry.id) || collectedIds.has(x.entry.id)) continue;
    seen.add(x.entry.id);
    ul.append(row(summaryOf(x.entry), "Sent " + ago(x.sent_at), "Waiting for MacBook", "blue"));
  }
  const LABEL = { current: ["Filed", "green"], held: ["Held", "red"], superseded: ["Corrected", ""], withdrawn: ["Deleted", ""], duplicate: ["Duplicate", ""] };
  const shown = collected.slice(0, 15).filter(r => !seen.has(r.id) && r.status !== "superseded");
  let filed = 0, hidden = 0;
  for (const r of shown) {
    const lead = r.status === "held" || (r.status === "current" && r.kind !== "withdraw" && filed++ < RECENT_FILED);
    if (!lead && !RECENT_ALL) { hidden++; continue; }
    const [lab, col] = LABEL[r.status] || [r.status, ""];
    const canAct = (r.status === "current" || r.status === "held") && r.kind !== "withdraw";
    const [title, when] = recentWords(r);
    ul.append(row(title, [when, r.received_at ? (when ? "received " : "Received ") + ago(r.received_at) : ""].filter(Boolean).join(" · "),
                  lab, col, canAct ? () => entryActions(r) : null));
  }
  if (hidden) ul.append(h("button", { class: "row recent more", type: "button", "aria-expanded": "false", onclick: () => { RECENT_ALL = true; const n = recentSection(); s.replaceWith(n); } },
    h("span", { class: "main" }, h("span", { class: "title link", text: `Show ${hidden} more` })), icon("chevD")));
  if (ul.firstChild) s.append(ul);
  s.append(h("p", { class: "foot", text: (ul.firstChild ? "" : "Nothing sent yet. ") + `The MacBook files what you send ${roundWords()}.` }));
  return s;
}

function entryActions(r) {
  const acts = [];
  if (r.fields) acts.push({ label: "Correct it", kind: "tinted", run: () => startCorrect(r) });
  acts.push({ label: "Delete it", kind: "danger", run: () => withdraw(r) });
  sheet(entryTitle(r), "A correction replaces it. Deleting takes it out of your books. The record keeps a copy of both, marked.", acts);
}

function summaryOf(e) {
  const f = e.fields || {};
  switch (e.kind) {
    case "shift": return `${entryShiftTitle(f) || shiftTitle(f)}, ${shortDate(f.date)}`;
    case "expense": return `${f.what || "Paid it myself"} · ${fmt$(f.amount)}`;
    case "bankvisit": return `Monthly banking ${shortDate(f.date)}`;
    case "income": return `Income ${fmt$(f.amount)}`;
    case "registered": return `${fmt$(f.amount)} ${f.direction === "withdrawal" ? "out of" : "into"} ${(f.account || "").replace(/^qt-/, "").toUpperCase()}`;
    case "reading": return f.what === "odometer" ? `Odometer: ${f.value || ""} km` : /-value$/.test(f.what || "") && money(f.value) !== null ? `Reading: ${fmt$(f.value)}` : `Reading: ${f.value || ""}`;
    case "invested": return `Bought VEQT, ${(((toBuy().buy || []).find(b => b.account === f.account) || {}).name || (f.account || "").replace(/^qt-/, "").toUpperCase())}, ${shortDate(f.date)}`;
    case "card": return "Card change";
    case "life": return "Change: " + (f.text || "").slice(0, 60);
    case "answer": {
      const q = ((SNAP && SNAP.questions) || []).find(x => x.id === f.question), r = q && receiptOf(q);
      if (f.resolution === NO_RECEIPT) return "Kept without a receipt: " + (r ? `${r.what}, ${r.amount}` : "an expense");
      return "Answer: " + (q ? q.text : "a question");
    }
    case "note": return "Note: " + (f.text || "").slice(0, 80);
    case "withdraw": return "Deleting an entry";
    default: return e.kind;
  }
}


function cardsFoot() {
  const cards = (SNAP && SNAP.payday && SNAP.payday.cards) || [];
  const paid = cards.filter(c => !c.pays_itself);
  const filled = cards.filter(c => c.pays_itself && c.fill !== "owing-now" && c.statement && c.statement.balance);
  const now = cards.filter(c => c.pays_itself && c.fill === "owing-now");
  const rest = cards.length - filled.length - paid.length - now.length;
  if (!cards.length) return "The summary lists no corporate card, so no card's balance is kept back.";
  return [paid.map(c => `${c.name}: ${c.note}.`).join(" "), rest ? "Type what each other card's screen says it still owes; that is kept back in chequing." : "",
  ].filter(Boolean).join(" ");
}
const LAYOUT = {
  shift: [
    { h: "When", keys: [["date"], ["shift_start", "shift_end"]] },
    { h: "What", keys: [["type"], ["description"]] },
    { more: "Hours and patients", hint: "All optional", keys: [["hours", "travel_hours"], ["patients", "patients_private"], ["period"], ["site"]] },
    { more: "Pay", hint: "All optional", keys: [["amount"], ["pay_base", "pay_shadow"], ["ffs_billed", "shadow_pct"], ["billed_total", "pay_ffs"], ["pay_travel", "pay_stipend"], ["pay_other", "expense_reimbursed"]] },
    { keys: [["note"]] },
  ],
  expense: [
    { keys: [["what"], ["amount"], ["date"]], foot: "The amount includes tip and tax." },
    { keys: [["paid"]] },
    { keys: [["meal"], ["who_why"]] },
    { keys: [["receipt"]] },
  ],
  bankvisit: [
    { keys: [["date"]] },
    { h: "Paid in step 3", foot: "Taken as paid once sent. CRA's leaves chequing a business day later, so it is kept back below.", keys: [["paid"]] },
    { h: "The cards, kept back", foot: cardsFoot, cardBoxes: true },
    { h: "Then", keys: [["balance"]] },
    { sweep: true },
    { keys: [["sweep"]] },
    { h: "From your own chequing", foot: demoShown() ? "The month's transfer to the joint savings account." : "The month's transfer to the savings account you share with Gloria.", keys: [["savings"]] },
    { keys: [["note"]] },
  ],
  answer: [{ keys: [["question"]] }, { keys: [["answer"]] }],
  income: [{ keys: [["payer"]] }, { keys: [["amount"], ["date"], ["month"]] }, { keys: [["what"], ["note"]] }],
  registered: [{ keys: [["account"]] }, { keys: [["direction"]] }, { keys: [["amount"], ["date"], ["tax_year"]] }, { keys: [["note"]] }],
  reading: [{ keys: [["what"]] }, { keys: [["value"], ["date"]] }, { keys: [["note"]] }],
  card: [{ keys: [["card"]] }, { keys: [["event"]] }, { keys: [["points"], ["amount"], ["date"]] }, { keys: [["note"]] }],
  life: [{ keys: [["what"]] }, { keys: [["text"]] }, { keys: [["date"], ["amount"]] }],
  note: [{ keys: [["text"]] }, { keys: [["date"]] }],
};
const LONG_TEXT = new Set(["text", "answer", "note", "who_why"]);
const LONG_PLACEHOLDER = { note: "Note", answer: "What you know, or where to find it", who_why: "Who was there, and why it was work",
                           "life.text": "Tell it in your words", "note.text": "Your note" };
const SHORT = {
  "expense.paid": { cash: "Cash", "personal-card": "My own card", "split-etransfer": "Split bill", "corporate-card": "Corporate card" },
  "income.payer": { mgh: "MGH", ohip: "OHIP", edlp: "EDLP", bochner: "Bochner", endoscopy: "Endoscopy", abp: "ABP", wsib: "WSIB", refund: "Refund", interest: "Interest", other: "Someone else" },
  "registered.account": { "qt-tfsa": "TFSA", "qt-rrsp": "RRSP", "qt-fhsa": "FHSA", other: "Other" },
  "registered.direction": { contribution: "Money in", withdrawal: "Money out", "transfer-in": "Moved in", "transfer-out": "Moved out", between: "Between" },
  "reading.what": { odometer: "Odometer", "tfsa-value": "TFSA", "rrsp-value": "RRSP", "fhsa-value": "FHSA", "car-value": "Car's value", other: "Other" },
  "card.event": { points: "Points", spend: "Bonus spend", bonus: "Bonus earned", fee: "Annual fee", limit: "Limit", applied: "Applied", opened: "Opened", closed: "Closed" },
  "life.what": { moved: "Moved", together: "Together", wedding: "Wedding", insurance: "Insurance", pay: "Salary", car: "The car", other: "Other" },
};
const CURRENCY_SHORT = { CAD: "CAD", USD: "USD", EUR: "EUR", GBP: "GBP" };
function pickColumns(labels) {
  const n = labels.length;
  if (n <= 3) return n;
  if (n === 4) return labels.every(l => l.length <= 6) ? 4 : 2;
  return 3;
}
function dateField(id, name, value, label, onChange) {
  const inp = h("input", { id, name, type: "date", class: "date-native" });
  inp.value = value || "";
  const shown = h("span", { class: "date-shown", "aria-hidden": "true" });
  const alt = h("button", { class: "datealt", type: "button" });
  const yday = () => { const d = new Date(); d.setDate(d.getDate() - 1); return isoOf(d); };
  const sync = () => {
    const v = inp.value;
    shown.textContent = !v ? "Choose" : v === todayISO() ? "Today" : v === yday() ? "Yesterday" : shortDate(v);
    alt.textContent = v === todayISO() ? "Yesterday" : "Today";
  };
  const changed = () => { sync(); if (onChange) onChange(inp.value); };
  alt.addEventListener("click", () => {
    inp.value = inp.value === todayISO() ? yday() : todayISO();
    changed(); inp.dispatchEvent(new Event("input", { bubbles: true })); inp.dispatchEvent(new Event("change", { bubbles: true }));
  });
  inp.addEventListener("input", changed); inp.addEventListener("change", changed);
  inp.addEventListener("click", () => { try { if (inp.showPicker) inp.showPicker(); } catch (e) { /* not allowed here; typing still works */ } });
  sync();
  const el = h("div", { class: "field inline datefield" }, h("label", { for: id, text: label }),
    h("span", { class: "daterow" }, alt, h("span", { class: "datepill" }, shown, inp)));
  return { el, input: inp, sync };
}
function fitWidth(inp) {
  const fit = () => { inp.size = Math.max(4, String(inp.value || inp.placeholder || "").length); };
  inp.addEventListener("input", fit); fit();
  return fit;
}
function monthsAround() {
  const out = [], d = new Date(); d.setDate(1); d.setMonth(d.getMonth() + 1);
  for (let i = 0; i < 15; i++) { out.push({ value: `${d.getFullYear()}-${pad(d.getMonth() + 1)}`, label: d.toLocaleDateString("en-CA", { month: "long", year: "numeric" }) }); d.setMonth(d.getMonth() - 1); }
  return out;
}
const LABELS = { description: "Which shift", pay_ffs: "Paid, all payers", billed_total: "Submitted, all payers", ffs_billed: "Fees MGH billed", shadow_pct: "Shadow billing %", pay_shadow: "Shadow billing pay", pay_travel: "Travel time paid", patients_private: "Private patients",
                 who_why: "Who was there, and why it was work", receipt: "Where the receipt photo is", balance: "Chequing balance you see now", sweep: "Sent to the corporation's investments (its cash account)" };
const KIND_LABELS = { "expense.amount": "Amount", "expense.meal": "A meal or entertainment?", "income.month": "For the month", "income.what": "What it was for",
                      "registered.tax_year": "Tax year", "reading.value": "Reading", "card.points": "Points", "life.amount": "Amount, if any",
                      "expense.receipt": "Receipt file name, if you have it" };
function labelOf(fld, kind) { return (kind && KIND_LABELS[kind + "." + fld.key]) || LABELS[fld.key] || fld.label.replace(/\s*\(.*?\)\s*$/, ""); }
function hintOf(fld) { const m = /\((.*)\)\s*$/.exec(fld.label); return m ? m[1] : ""; }

function renderForm() {
  const f = formsList().find(x => x.kind === VIEW.kind);
  const p = h("div", { class: "page narrow" });
  if (!f) { p.append(head("Not available", "This form has not arrived yet.")); return p; }
  const k = kindOf(f.kind);
  const byPlace = f.kind === "shift" && f.fields.some(x => x.key === "place");   // forms of version 3 or later
  if (byPlace && VIEW.corrects) {
    const pre = VIEW.prefill || {};
    if (!pre.date && !pre.place && !pre.description) {
      p.append(head("Not available here yet", "This shift is not in this device's copy of your entries. Pull down to refresh, or try again after the MacBook's next round."));
      return p;
    }
    p.append(head(shiftTitle(pre), `${dayName(pre.date, { weekday: "long", day: "numeric", month: "long", year: "numeric" })}. Add or change anything; this version replaces the one you sent, and the record keeps both.`));
    p.append(buildShiftForm(f));
    return p;
  }
  p.append(head(VIEW.corrects ? "Correct: " + k.name : k.name, k.help !== undefined ? k.help : f.help));
  if (VIEW.corrects) p.append(h("div", { class: "alert orange" }, h("span", { class: "ico orange" }, icon("pencil")),
    h("div", { class: "t", text: "Correcting " + (VIEW.label || "an entry") }), h("div", { class: "d", text: "The new version replaces it. The old one is kept, marked as corrected." })));
  p.append(byPlace ? buildShiftForm(f) : buildForm(f));
  return p;
}

function buildForm(f) {
  const form = h("form", { novalidate: true });
  const pre = VIEW.prefill || {};
  const byKey = Object.fromEntries(f.fields.map(x => [x.key, x]));
  const inputs = {}, wraps = {};
  const errors = h("div", { class: "errors", role: "alert", hidden: true });
  form.append(errors);

  const cardOf = key => ((SNAP && SNAP.payday && SNAP.payday.cards) || []).find(c => c.field === key);
  const fromStatement = key => { const c = cardOf(key); return c && c.pays_itself && c.fill !== "owing-now" && c.statement && c.statement.balance ? c.statement : null; };
  const paidInStep3 = key => { const c = cardOf(key); return !!(c && !c.pays_itself); };
  const owingNow = key => { const c = cardOf(key); return !!(c && c.pays_itself && c.fill === "owing-now"); };
  const plan = (SNAP && SNAP.payday && SNAP.payday.savings_plan) || {};
  const pdS = (SNAP && SNAP.payday) || {};
  const sittingDay = !pdS.logged && (!pdS.visit || todayISO() >= pdS.visit);
  const autoOf = fld => !fld ? ""
    : f.kind === "bankvisit" && fld.key === "savings" && !VIEW.corrects && plan.amount && sittingDay ? Number(plan.amount).toLocaleString("en-CA", { minimumFractionDigits: 2, maximumFractionDigits: 2 })
    : fld.type === "date" ? todayISO() : (f.kind === "bankvisit" && fromStatement(fld.key)
        ? Number(fromStatement(fld.key).balance).toLocaleString("en-CA", { minimumFractionDigits: 2, maximumFractionDigits: 2 }) : "");
  const initial = fld => (pre._cleared || []).includes(fld.key) ? "" : pre[fld.key] !== undefined ? pre[fld.key] : autoOf(fld);
  let inMore = false;
  const fieldEl = fld => {
    const id = `f-${f.kind}-${fld.key}`;
    const v = initial(fld);
    const name = labelOf(fld, f.kind);
    const label = h("label", { for: id }, name);
    const wrap = h("div", { class: "field" }, label);
    let inp;
    if (fld.type === "checklist") {
      inp = h("div", { id, class: "ticks" });
      const items = (SNAP && SNAP.payday && SNAP.payday.items) || [];
      for (const it of items) {
        const isEst = (it.basis || "").startsWith("estimate");
        const b = h("button", { class: "tick", type: "button", role: "checkbox", "aria-checked": "true", "aria-disabled": "true", disabled: true, "data-id": it.id,
                                title: it.leaves && it.leaves.at_once ? "Taken as paid: it leaves chequing at once" : "Taken as paid: it leaves chequing later, so it is kept back from the sweep" },
          h("span", { class: "title" }, visitName(it.what) + ((/ for (\w+)$/.exec(it.what) || [])[1] ? ", " + / for (\w+)$/.exec(it.what)[1] : "")), h("span", { class: "amt num muted" }, isEst ? h("span", { class: "bd estimate", "aria-hidden": "true" }) : null, h("span", { text: it.amount ? (isEst ? "~" + fmtWhole$(Math.round(money(it.amount))) : fmt$(it.amount)) : "full balance" }), isEst ? h("span", { class: "sr", text: " (an estimate)" }) : null), h("span", { class: "box" }, icon("check")));
        inp.append(b);
      }
      inputs[fld.key] = inp; wraps[fld.key] = inp;
      return inp;
    }
    if (fld.type === "choice" && fld.source === "questions") {
      const hidden = h("input", { type: "hidden", id, name: fld.key });
      hidden.value = v || "";
      const box = h("div", { class: "question-card glass" });
      const draw = () => {
        clear(box);
        const cur = ((SNAP && SNAP.questions) || []).find(x => x.id === hidden.value);
        const r = cur && receiptOf(cur);
        if (r) {
          box.append(h("span", { class: "small muted", text: r.problem }), h("span", { class: "q", text: `${r.what}, ${r.amount}, on ${shortDate(r.date)}` }),
            h("span", { class: "small muted", text: "What was it, and how was it paid? If there is a receipt, say where it is." }));
          if (canKeepWithout(cur) && !VIEW.corrects) box.append(h("button", { class: "btn tinted wide", type: "button", onclick: () => {
            const d = load("drafts", {}); delete d.answer; delete d["answer:" + cur.id]; save("drafts", d);
            keepWithout(cur); closeView();
          } }, "Keep it without a receipt"));
        } else if (cur) box.append(h("span", { class: "small muted", text: cur.due ? "Due " + shortDate(cur.due) : "Question" }), h("span", { class: "q", text: prettyDates(cur.text) }));
        else {
          if (!VIEW.corrects) hidden.value = "";
          box.append(h("span", { class: "q muted", text: "Which question are you answering?" }));
        }
        box.append(h("button", { class: "btn small tinted", type: "button", onclick: () => pickQuestion(hidden, draw) }, cur ? "Choose another" : "Choose a question"));
      };
      draw();
      inputs[fld.key] = hidden; wraps[fld.key] = box;
      const holder = h("div", {}, hidden, box);
      return holder;
    }
    let opts = fld.type === "choice" ? (fld.options || []) : fld.type === "month" ? monthsAround() : null;
    const inline = name.length <= 26 && !(f.kind === "bankvisit" && fld.type === "money");
    const short = SHORT[f.kind + "." + fld.key] || {};
    const shortOf = o => short[o.value] || o.label;
    const changed = () => form.dispatchEvent(new Event("change"));
    if (opts && opts.length <= 2 && opts.every(o => o.label.length <= 16)) {
      const hidden = h("input", { type: "hidden", id, name: fld.key });
      hidden.value = v || "";
      const segs = h("div", { class: "segs", role: "radiogroup", "aria-label": fld.label });
      for (const o of opts) {
        const b = h("button", { type: "button", role: "radio", "aria-checked": String(o.value === hidden.value) }, o.label);
        b.addEventListener("click", () => {
          hidden.value = o.value;
          for (const x of segs.children) x.setAttribute("aria-checked", String(x === b));
          changed();
        });
        segs.append(b);
      }
      if (inline) wrap.classList.add("inline", "segrow");
      wrap.append(hidden, segs);
      inp = hidden;
    } else if (opts && fld.type === "choice" && opts.length <= 10 && opts.every(o => shortOf(o).length <= 18)) {
      const hidden = h("input", { type: "hidden", id, name: fld.key });
      hidden.value = v || "";
      const order = Object.keys(short);
      opts = opts.slice().sort((a, b) => (order.includes(a.value) ? order.indexOf(a.value) : 99) - (order.includes(b.value) ? order.indexOf(b.value) : 99));
      const labels = opts.map(shortOf);
      const pills = h("div", { class: "pills pick", role: "radiogroup", "aria-label": name, style: `grid-template-columns: repeat(${pickColumns(labels)}, minmax(0, 1fr))` });
      const said = h("div", { class: "gf picksaid" });
      const syncSaid = () => {
        const o = opts.find(x => x.value === hidden.value), full = o ? o.label.replace(/^[a-z0-9-]+:\s*/, "") : "";
        said.textContent = o && full.toLowerCase() !== shortOf(o).toLowerCase() ? full.replace(/\s*\((.{1,4})\)$/, "").replace(/\s*\((.*)\)$/, ": $1") : "";
        said.hidden = !said.textContent;
      };
      opts.forEach((o, i) => {
        const b = h("button", { type: "button", role: "radio", "aria-checked": String(o.value === hidden.value), "data-value": o.value }, labels[i]);
        b.addEventListener("click", () => {
          hidden.value = o.value;
          for (const x of pills.children) x.setAttribute("aria-checked", String(x === b));
          wrap.classList.remove("bad"); syncSaid(); changed();
        });
        pills.append(b);
      });
      syncSaid();
      const pick = h("div", { class: "pickgroup" }, h("div", { class: "gh", text: name }), hidden, pills, said);
      inputs[fld.key] = hidden; wraps[fld.key] = pick;
      return pick;
    } else if (opts) {
      inp = h("select", { id, name: fld.key });
      inp.append(h("option", { value: "" }, inline ? "Choose" : fld.type === "month" ? "Choose the month…" : "Choose…"));
      for (const o of opts) inp.append(h("option", { value: o.value, selected: o.value === v }, o.label.replace(/^[a-z0-9-]+:\s*/, "")));
      inp.addEventListener("change", changed);
      wrap.classList.add("menu");
      if (inline && opts.every(o => o.label.length <= 20)) wrap.classList.add("inline");
      wrap.append(h("span", { class: "menu-arrows", "aria-hidden": "true" }, icon("updown")), inp);
    } else if (LONG_TEXT.has(fld.key)) {
      const ph = LONG_PLACEHOLDER[f.kind + "." + fld.key] || LONG_PLACEHOLDER[fld.key] || name;
      const rows = fld.key === "note" ? 1 : 3;
      inp = h("textarea", { id, name: fld.key, maxlength: 500, rows, placeholder: ph, "aria-label": name });
      inp.value = v; wrap.append(inp);
      wrap.classList.add("bare", fld.key === "note" ? "noteline" : "longtext");
      const grow = () => { inp.rows = rows; while (inp.scrollHeight > inp.clientHeight + 2 && inp.rows < 14) inp.rows += 1; };
      inp.addEventListener("input", grow); setTimeout(grow, 0);
    } else if (fld.type === "date") {
      const d = dateField(id, fld.key, v, name);
      inputs[fld.key] = d.input; wraps[fld.key] = d.el;
      return d.el;
    } else {
      const type = { time: "time" }[fld.type] || "text";
      const isNum = fld.type === "money" || fld.type === "number";
      const listId = fld.suggest && fld.suggest.length ? id + "-list" : null;
      inp = h("input", { id, name: fld.key, type, maxlength: 500, inputmode: isNum ? "decimal" : null, autocomplete: "off",
                         list: listId, placeholder: type === "text" && !isNum ? hintOf(fld) : null });
      if (listId) wrap.append(h("datalist", { id: listId }, fld.suggest.map(x => h("option", { value: x }))));
      inp.value = v;
      if (isNum && inline) {
        wrap.classList.add("inline");
        inp.placeholder = fld.type === "money" ? "0.00" : "0";
        const fit = fitWidth(inp);
        const cur = fld.key === "amount" && byKey.currency ? byKey.currency : null;
        let curSel = null;
        if (cur) {
          curSel = h("select", { id: `f-${f.kind}-currency`, name: "currency", class: "cur", "aria-label": "Currency" });
          const cv = pre.currency && pre.currency !== "CAD" ? pre.currency : "";
          curSel.append(h("option", { value: "" }, "CAD"));
          for (const o of cur.options || []) if (o.value !== "CAD") curSel.append(h("option", { value: o.value, selected: o.value === cv }, CURRENCY_SHORT[o.value] || o.value));
          curSel.addEventListener("change", changed);
          inputs.currency = curSel; wraps.currency = wrap;
        }
        wrap.append(h("div", { class: "money" }, fld.type === "money" ? h("span", { text: "$", "aria-hidden": "true" }) : null, inp, curSel));
        if (fld.type === "money") inp.addEventListener("blur", () => { const n = money(inp.value); if (inp.value.trim() && n !== null) { inp.value = n.toLocaleString("en-CA", { minimumFractionDigits: 2, maximumFractionDigits: 2 }); fit(); } });
      } else if (fld.type === "money") {
        wrap.append(h("div", { class: "money" }, h("span", { text: "$", "aria-hidden": "true" }), inp));
        inp.addEventListener("blur", () => { const n = money(inp.value); if (inp.value.trim() && n !== null) inp.value = n.toLocaleString("en-CA", { minimumFractionDigits: 2, maximumFractionDigits: 2 }); });
      } else if (fld.key === "shadow_pct") wrap.append(h("div", { class: "money" }, inp, h("span", { text: "%", "aria-hidden": "true" })));
      else {
        wrap.classList.add("bare");
        inp.placeholder = name; inp.setAttribute("aria-label", name);
        wrap.append(inp);
      }
      if (f.kind === "bankvisit" && (fld.key === "balance" || cardOf(fld.key)))
        inp.addEventListener("input", () => { updateSweep(form); });
    }
    const st = f.kind === "bankvisit" ? fromStatement(fld.key) : null;
    if (st) wrap.append(h("span", { class: "small muted", text: `From the statement of ${dayName(st.date, { day: "numeric", month: "long" })}; change it if the card differs.` }));
    else if (f.kind === "bankvisit" && paidInStep3(fld.key)) wrap.append(h("span", { class: "small muted", text: "What the card's app shows owing now, after you paid its statement in step 3: its charges since, which fall due before or at the next banking day." }));
    else if (f.kind === "bankvisit" && owingNow(fld.key)) {
      wrap.append(h("span", { class: "small muted", text: "It pays itself on its due day, about the banking day, so all of it is kept back." }));
      const c = cardOf(fld.key), st = c && c.statement;
      if (st && st.due && st.due >= plusDays(todayISO(), -1) && st.due <= plusDays(todayISO(), 1))
        wrap.append(h("span", { class: "small warnline", text: `Its ${fmt$(st.balance)} statement is due ${dayName(st.due, { weekday: "short", day: "numeric", month: "long" })}: if the app already shows it paid but your chequing balance still holds it, add ${fmt$(st.balance)} to this box.` }));
    }
    else if (fld.type === "money" && hintOf(fld) && !wrap.classList.contains("inline")) wrap.append(h("span", { class: "small muted", text: hintOf(fld).replace(/^./, c => c.toUpperCase()) }));
    inputs[fld.key] = inp; wraps[fld.key] = wrap;
    return wrap;
  };
  const rowEls = keys => {
    const present = keys.filter(k => byKey[k]);
    if (!present.length) return null;
    if (present.length === 1) return fieldEl(byKey[present[0]]);
    return h("div", { class: "pair" }, present.map(k => fieldEl(byKey[k])));
  };

  const used = new Set(byKey.amount && byKey.currency ? ["currency"] : []);
  const cards = rows => {
    const out = [];
    let card = null;
    for (const r of rows) {
      if (r.classList && r.classList.contains("pickgroup")) { card = null; out.push(r); continue; }
      if (!card) { card = h("div", { class: "fields glass" }); out.push(card); }
      card.append(r);
    }
    return out;
  };
  const layout = LAYOUT[f.kind] || [{ keys: f.fields.map(x => [x.key]) }];
  for (const g of layout) {
    if (g.sweep) { form.append(h("div", { class: "sweep glass", id: "sweep" })); continue; }
    let keys = g.keys || [];
    if (g.cardBoxes) {
      const listed = new Set(((SNAP && SNAP.payday && SNAP.payday.cards) || []).map(c => c.field).filter(Boolean));
      const boxes = f.fields.filter(x => x.card);
      boxes.forEach(x => used.add(x.key));
      keys = boxes.filter(x => listed.has(x.key)).map(x => [x.key]);
    }
    keys.flat().forEach(k => used.add(k));
    inMore = !!g.more;
    const rows = keys.map(rowEls).filter(Boolean);
    if (!rows.length) continue;
    const isQuestion = keys.flat().some(k => byKey[k] && byKey[k].source === "questions");
    if (g.more) {
      const hasValue = keys.flat().some(k => pre[k] !== undefined && pre[k] !== "");
      form.append(h("details", { class: "more glass", open: hasValue },
        h("summary", {}, h("span", {}, g.more, " ", h("span", { class: "hint", text: g.hint || "" })), icon("chevR")),
        h("div", { class: "fields" }, rows)));
    } else {
      const footText = g.foot ? prettyDates(typeof g.foot === "function" ? g.foot() : g.foot) : "";
      form.append(h("div", { class: "group" }, g.h ? h("div", { class: "gh", text: g.h }) : null,
        isQuestion ? rows : cards(rows), footText ? h("div", { class: "gf", text: footText }) : null));
    }
  }
  const wpRes = f.kind === "answer" ? String((pre || {}).resolution || "") : "";
  const wpShow = { deposit: wpRes === "partly-paid" || wpRes === "paid-by", amount: wpRes === "partly-paid" || wpRes === "paid-amount", expect_by: wpRes === "resubmitted" };
  const rest = f.fields.filter(x => !used.has(x.key) && !(f.kind === "answer" && x.key === "resolution")
                                    && !(f.kind === "answer" && x.key in wpShow && !wpShow[x.key]));
  if (rest.length) form.append(h("div", { class: "group" }, cards(rest.map(fieldEl))));

  const drafts = load("drafts", {});
  const collect = () => {
    const out = {};
    for (const fld of f.fields) {
      const inp = inputs[fld.key];
      if (!inp) continue;
      if (fld.type === "checklist") { const t = Array.from(inp.querySelectorAll('.tick[aria-checked="true"]')).map(x => x.dataset.id); if (t.length) out[fld.key] = t; continue; }
      const val = String(inp.value || "").trim();
      if (val) out[fld.key] = val;
    }
    if (f.kind === "bankvisit" && VIEW && VIEW.corrects && pre && pre.paid) {
      out.paid = pre.paid;
      if (pre.amounts) out.amounts = pre.amounts; else delete out.amounts;
      if (pre.estimated) out.estimated = pre.estimated; else delete out.estimated;
    } else if (f.kind === "bankvisit" && out.paid) {
      const items = (SNAP && SNAP.payday && SNAP.payday.items) || [], amounts = {}, est = [];
      for (const it of items) {
        if (!out.paid.includes(it.id) || !it.amount) continue;
        amounts[it.id] = money(it.amount).toFixed(2);
        if ((it.basis || "").startsWith("estimate")) est.push(it.id);
      }
      if (Object.keys(amounts).length) out.amounts = amounts;
      if (est.length) out.estimated = est;
    }
    const sameQuestion = f.kind === "answer" && pre && out.question === pre.question;
    if (sameQuestion && CHQ_RES.has(String(pre.resolution || "")) && /^chq-/.test(String(pre.question || ""))) {
      out.resolution = pre.resolution;
    }
    if (sameQuestion && WORKPAY_RES.has(String(pre.resolution || ""))) {
      out.resolution = pre.resolution;
      if (pre.deposit && !out.deposit) out.deposit = pre.deposit;
    }
    return out;
  };
  form._collect = collect;
  let draftTimer = null, sentAlready = false;
  const AUTO_KEYS = ["date", "paid", "amounts", "estimated", "_cleared", "resolution", "deposit"];
  const typedIn = c => Object.keys(c).some(k => !AUTO_KEYS.includes(k) && (!byKey[k] || String(c[k]) !== String(autoOf(byKey[k]))))
    || (c._cleared || []).some(k => autoOf(byKey[k]) !== "");
  const forDraft = () => {
    const c = collect(), cleared = [];
    for (const fld of f.fields) if (inputs[fld.key] && fld.type !== "checklist" && !String(inputs[fld.key].value || "").trim() && autoOf(fld) !== "") cleared.push(fld.key);
    if (cleared.length) c._cleared = cleared;
    return c;
  };
  let dkey = draftKeyOf(f.kind, VIEW && VIEW.corrects, inputs.question && inputs.question.value);
  const writeDraft = () => {
    clearTimeout(draftTimer);
    if (sentAlready || !form.isConnected) return;
    const d = load("drafts", {}), c = forDraft();
    const k = draftKeyOf(f.kind, VIEW && VIEW.corrects, inputs.question && inputs.question.value);
    if (k !== dkey) { delete d[dkey]; dkey = k; }             // the question was changed: the draft moves with it
    if (typedIn(c)) d[dkey] = c; else delete d[dkey];
    save("drafts", d);
  };
  const keepDraft = () => {
    clearTimeout(draftTimer);
    DRAFT_NOW = writeDraft;
    draftTimer = setTimeout(() => { if (DRAFT_NOW === writeDraft) DRAFT_NOW = null; writeDraft(); }, 400);
  };
  form.addEventListener("input", keepDraft);
  form.addEventListener("change", keepDraft);
  form.addEventListener("click", ev => { if (ev.target.closest && ev.target.closest(".tick")) keepDraft(); });
  if (VIEW.restored) {
    form.prepend(h("div", { class: "draftbar" }, h("span", { text: "Your unsent draft is back." }),
      h("button", { class: "link", type: "button", onclick: () => { const d = load("drafts", {}); delete d[dkey]; save("drafts", d); VIEW.prefill = VIEW.corrects ? (VIEW.original || {}) : null; VIEW.restored = false; render(true); } }, "Start again")));
  }

  const syncShowIf = () => {
    for (const fld of f.fields) {
      if (!fld.show_if || !wraps[fld.key]) continue;
      const on = Object.entries(fld.show_if).every(([k, vals]) => inputs[k] && vals.includes(inputs[k].value));
      wraps[fld.key].hidden = !on;
    }
  };
  form.addEventListener("change", syncShowIf); setTimeout(syncShowIf, 0);
  if (f.kind === "reading" && inputs.what && wraps.value) {
    const unitMark = h("span", { class: "unitmark", "aria-hidden": "true" }), kmMark = h("span", { class: "unitmark", "aria-hidden": "true" });
    const ip = inputs.value; ip.before(unitMark); ip.after(kmMark);
    const syncUnit = () => { const dollars = /value$/.test(inputs.what.value); unitMark.textContent = dollars ? "$" : ""; kmMark.textContent = inputs.what.value === "odometer" ? "km" : ""; };
    form.addEventListener("change", syncUnit); syncUnit();
  }

  const syncMeal = () => {
    if (!wraps.who_why || !inputs.meal) return;
    wraps.who_why.hidden = inputs.meal.value !== "yes";
  };
  form.addEventListener("change", syncMeal); syncMeal();

  if (f.kind === "bankvisit")
    form.append(h("p", { class: "small muted", text: `This only records the day. It moves no money: send the amount yourself from corporate chequing to ${bankWords((SNAP || {}).payday).sweep_account || "the corporation's cash account"}, as a bill payment, then record the day.` }));
  const sendBtn = h("button", { class: "btn primary", type: "submit" },
    VIEW.corrects ? "Send the correction" : f.kind === "bankvisit" ? "Record the day" : "Send");
  form.append(h("div", { class: "formbar" }, sendBtn));
  const syncReady = () => {
    const missing = f.fields.some(fld => fld.required && inputs[fld.key] && !(wraps[fld.key] && wraps[fld.key].hidden)
      && fld.type !== "checklist" && !String(inputs[fld.key].value || "").trim());
    sendBtn.classList.toggle("notready", missing);
  };
  form.addEventListener("input", syncReady); form.addEventListener("change", syncReady); setTimeout(syncReady, 0);
  form.addEventListener("submit", ev => {
    ev.preventDefault();
    const fields = {}, problems = [];
    for (const w of Object.values(wraps)) if (w.classList) w.classList.remove("bad");
    for (const fld of f.fields) {
      const inp = inputs[fld.key];
      if (!inp) continue;
      if (fld.type === "checklist") {
        fields[fld.key] = Array.from(inp.querySelectorAll('.tick[aria-checked="true"]')).map(x => x.dataset.id);
        continue;
      }
      if (wraps[fld.key] && wraps[fld.key].hidden) continue;   // not asked, so not sent
      const val = String(inp.value || "").trim();
      let bad = false;
      if (fld.required && !val) { problems.push(labelOf(fld, f.kind) + " is missing"); bad = true; }
      if (val && (fld.type === "money" || fld.type === "number") && !/^-?\d{1,7}(\.\d{1,2})?$/.test(val.replace(/[,$\s]/g, ""))) { problems.push(labelOf(fld, f.kind) + ": type a number like 18.50"); bad = true; }
      if (bad && wraps[fld.key] && wraps[fld.key].classList) wraps[fld.key].classList.add("bad");
      if (val) fields[fld.key] = (fld.type === "money" || fld.type === "number") ? val.replace(/[,$\s]/g, "") : val;
    }
    if (fields.receipt) fields.receipt = fields.receipt.replace(/^(\d{4})(\d{2})(\d{2})-(.+?)-(-?\d+(?:\.\d{2})?)(\.\w+)?$/, "$1-$2-$3 $4 - $5");
    if (f.kind === "expense" && fields.meal === "yes" && !fields.who_why) { problems.push("A meal needs who was there and why it was work"); if (wraps.who_why) wraps.who_why.classList.add("bad"); }
    const priv = privateIn(fields, f.fields);
    if (priv) { problems.push(PRIVATE_MSG); if (wraps[priv] && wraps[priv].classList) wraps[priv].classList.add("bad"); }
    if (problems.length) { errors.textContent = problems.join(". ") + "."; errors.hidden = false; window.scrollTo({ top: 0, behavior: "smooth" }); return; }
    if (f.kind === "bankvisit") {
      const c = collect();
      for (const k of ["paid", "amounts", "estimated"]) { if (c[k]) fields[k] = c[k]; else delete fields[k]; }
    }
    if (demoBlocks()) return;
    sentAlready = true; clearTimeout(draftTimer);
    DRAFT_NOW = null;
    const d = load("drafts", {}); delete d[dkey]; save("drafts", d);
    submit(f.kind, fields, VIEW.corrects);
    closeView();
  });
  if (f.kind === "bankvisit") setTimeout(() => updateSweep(form), 0);
  return form;
}


const SHIFT_LABELS = { hours: "Hours worked", travel_hours: "Travel hours", patients: "Patients seen", patients_private: "Private patients", period: "The month these hours are for",
  amount: "Total pay", pay_base: "Base pay", billed_total: "Submitted, all payers", pay_ffs: "Paid, all payers", ffs_billed: "Fees MGH billed", shadow_pct: "Shadow billing %",
  pay_shadow: "Shadow billing pay", pay_travel: "Travel time paid", pay_stipend: "Stipend", pay_other: "The clinic's fee", expense_reimbursed: "Expenses paid back",
  invoice: "Invoice amount" };
function payLabel(key, place) { return (key === "pay_ffs" && place === "abp") ? SHIFT_LABELS.invoice : SHIFT_LABELS[key]; }
const PAY_KEYS = ["amount", "pay_base", "billed_total", "pay_ffs", "ffs_billed", "shadow_pct", "pay_shadow", "pay_travel", "pay_stipend", "expense_reimbursed"];
function billingPayers() { const f = shiftForm(); return (f && f.billing) || []; }
function billingKeys() { return billingPayers().flatMap(p => [{ key: p.patients, count: true }, { key: p.amount, count: false }]).filter(k => k.key); }
const PAID_KEYS = ["amount", "pay_base", "pay_ffs", "pay_shadow", "pay_travel", "pay_stipend", "pay_other"];
const HOUR_KEYS = ["hours", "travel_hours", "patients", "period"];

function shiftForm() { return formsList().find(x => x.kind === "shift"); }
function placeList() { const f = shiftForm(), p = f && f.fields.find(x => x.key === "place"); return (p && p.options) || []; }
function placeInfo(v) { return placeList().find(x => x.value === v) || null; }
function placeOfShift(fields) {
  if (!fields) return "";
  if (fields.place) return fields.place;
  const t = String(fields.type || "");
  const hit = placeList().find(pl => t.startsWith(pl.value + "-"));
  return hit ? hit.value : "";
}
function apartOf(pl, type) { return ((pl && pl.activities) || []).find(a => a.type === type) || null; }
function apartOfFields(fields) {
  if (!fields) return null;
  const pl = placeInfo(placeOfShift(fields)), d = String(fields.description || "").toLowerCase();
  return apartOf(pl, String(fields.type || "")) || ((pl && pl.activities) || []).find(a => !fields.type && a.word && new RegExp("\\b" + a.word).test(d)) || null;
}
function shiftTitle(fields) {
  const pl = placeInfo(placeOfShift(fields));
  const site = pl && !pl.site ? fields.site : "";
  const name = pl ? pl.label.replace(" consulting", "") : "Shift";
  const ap = apartOfFields(fields);
  if (ap) return [name, ap.name, fields.type ? fields.description : ""].filter(Boolean).join(" · ");
  let d = fields.description || "";
  for (const w of [site, name]) if (w && d.toLowerCase().startsWith(w.toLowerCase() + " ")) d = d.slice(w.length + 1).replace(/^./, c => c.toUpperCase());
  d = d.replace(/,\s*[^,]+$/, m => site && m.toLowerCase().includes(site.toLowerCase()) ? "" : m);
  return [name, site, d].filter(Boolean).join(" · ");
}
function mineFor(place) {
  const out = { sites: [], shifts: [], items: {} };
  for (const e of load("outbox", []).concat(load("sent", []).map(x => x.entry))) {
    if (!e || e.kind !== "shift" || !e.fields || placeOfShift(e.fields) !== place) continue;
    if (e.fields.site && !out.sites.includes(e.fields.site)) out.sites.push(e.fields.site);
    const ap = apartOfFields(e.fields);
    if (ap) {
      const its = out.items[ap.type] = out.items[ap.type] || [];
      if (e.fields.type && e.fields.description && !its.includes(e.fields.description)) its.push(e.fields.description);
    } else if (e.fields.description && !out.shifts.includes(e.fields.description)) out.shifts.push(e.fields.description);
  }
  return out;
}

function combo(o) {
  const wrap = h("div", { class: "field menu combo inline" });
  const lab = h("label", { for: o.id, text: o.label });
  const sel = h("select", { id: o.id, name: o.name });
  const txt = h("input", { id: o.id + "-new", type: "text", maxlength: 120, autocomplete: "off", autocapitalize: "words", placeholder: o.placeholder || "", hidden: true });
  const back = h("button", { class: "link small combo-back", type: "button", hidden: true }, "Choose from the list");
  const arrows = h("span", { class: "menu-arrows", "aria-hidden": "true" }, icon("updown"));
  let all = new Set(), typing = false;
  const changed = () => { if (o.onChange) o.onChange(api.value); };
  const fill = groups => {
    clear(sel); all = new Set();
    sel.append(h("option", { value: "" }, "Choose"));
    for (const [g, vals] of groups) {
      const vs = vals.filter(Boolean);
      if (!vs.length) continue;
      const parent = g ? h("optgroup", { label: g }) : sel;
      for (const v of vs) { parent.append(h("option", { value: v }, v)); all.add(v); }
      if (g) sel.append(parent);
    }
    if (!o.noNew) sel.append(h("option", { value: "__new__" }, o.newLabel || "New…"));
  };
  const setTyping = on => {
    typing = on; txt.hidden = !on; sel.hidden = on; arrows.hidden = on; back.hidden = !on || !all.size;
    lab.htmlFor = on ? txt.id : sel.id; wrap.classList.toggle("menu", !on);
  };
  sel.addEventListener("change", () => { if (sel.value === "__new__") { setTyping(true); txt.value = ""; txt.focus(); } changed(); });
  txt.addEventListener("input", changed);
  back.addEventListener("click", () => { setTyping(false); sel.value = ""; sel.focus(); changed(); });
  const api = {
    el: wrap, input: () => (typing ? txt : sel),
    get value() { return typing ? txt.value.trim() : (sel.value === "__new__" ? "" : sel.value); },
    set value(v) { if (!v && all.size) { setTyping(false); sel.value = ""; } else if (all.has(v)) { setTyping(false); sel.value = v; } else { setTyping(true); txt.value = v || ""; } },
  };
  wrap.append(lab, arrows, sel, txt, back);
  fill(o.groups || []);
  api.value = o.value || "";
  return api;
}

function numField(key, value, onInput, label) {
  const id = "f-shift-" + key;
  const name = label || SHIFT_LABELS[key] || key, inline = name.length <= 26;
  const wrap = h("div", { class: "field" + (inline ? " inline" : "") }, h("label", { for: id, text: name }));
  if (key === "period") {
    const sel = h("select", { id, name: key });
    sel.append(h("option", { value: "" }, "Choose"));
    const months = monthsAround();
    if (value && !months.some(o => o.value === value)) months.push({ value, label: keyLabel(value, true) });   // an older month, kept
    for (const o of months) sel.append(h("option", { value: o.value, selected: o.value === value }, o.label));
    wrap.classList.add("menu");
    wrap.append(h("span", { class: "menu-arrows", "aria-hidden": "true" }, icon("updown")), sel);
    sel.addEventListener("change", () => onInput(key, sel.value));
    return { el: wrap, input: sel };
  }
  const isMoney = PAY_KEYS.includes(key) && key !== "shadow_pct";
  const inp = h("input", { id, name: key, type: "text", inputmode: "decimal", autocomplete: "off", maxlength: 12,
                           placeholder: key === "hours" ? "0" : key === "amount" ? "Sum of parts" : key === "patients" ? "Incl. after midnight" : isMoney ? "0.00" : "0" });
  inp.value = value || "";
  if (inline) fitWidth(inp);
  const unit = key === "shadow_pct" ? "%" : key === "hours" || key === "travel_hours" ? "h" : "";
  wrap.append(h("div", { class: "money" }, isMoney ? h("span", { text: "$", "aria-hidden": "true" }) : null, inp, unit ? h("span", { text: unit, "aria-hidden": "true" }) : null));
  if (key === "amount") wrap.append(h("span", { class: "small muted", text: "Left blank, it is the parts added up. Paid as part of a block, on another shift? Type 0." }));
  if (key === "hours") wrap.append(h("span", { class: "small muted", text: "Left blank, your phone's record of the time at work is used." }));
  inp.addEventListener("input", () => onInput(key, inp.value));
  if (isMoney) inp.addEventListener("blur", () => { const n = money(inp.value); if (inp.value.trim() && n !== null) { inp.value = n.toLocaleString("en-CA", { minimumFractionDigits: 2, maximumFractionDigits: 2 }); onInput(key, inp.value); } });
  return { el: wrap, input: inp };
}

function buildShiftForm(f) {
  const form = h("form", { novalidate: true, class: "shiftform" });
  const pre = Object.assign({}, VIEW.prefill || {});
  const known = new Set(f.fields.map(x => x.key));
  const vals = Object.assign({}, pre);
  if (!vals.place) vals.place = placeOfShift(pre);
  { const ap = apartOfFields(pre); vals.kind = ap ? ap.type : ""; if (ap && !pre.type) vals.description = ""; }
  if (!vals.date) vals.date = todayISO();
  const origPlace = vals.place, origDesc = pre.description || "";
  const errors = h("div", { class: "errors", role: "alert", hidden: true });
  form.append(errors);
  const drafts = () => load("drafts", {});
  const dkey = draftKeyOf("shift", VIEW && VIEW.corrects);
  if (VIEW.restored) {
    form.append(h("div", { class: "draftbar" }, h("span", { text: "Your unsent draft is back." }),
      h("button", { class: "link", type: "button", onclick: () => { const d = drafts(); delete d[dkey]; save("drafts", d); VIEW.prefill = VIEW.corrects ? (VIEW.original || {}) : null; VIEW.restored = false; render(true); } }, "Start again")));
  }
  let draftTimer = null, sent = false;
  const writeDraft = () => {
    clearTimeout(draftTimer);
    if (sent || !form.isConnected) return;
    const d = drafts(), c = collect();
    const typed = Object.keys(c).filter(k => !(k === "date" && c.date === todayISO()));
    if (typed.length) d[dkey] = c; else delete d[dkey];
    save("drafts", d);
  };
  const keepDraft = () => {
    clearTimeout(draftTimer);
    DRAFT_NOW = writeDraft;
    draftTimer = setTimeout(() => { if (DRAFT_NOW === writeDraft) DRAFT_NOW = null; writeDraft(); }, 400);
  };
  const setVal = (k, v) => { vals[k] = v; keepDraft(); };

  const dated = dateField("f-shift-date", "date", vals.date, "Date", v => setVal("date", v));
  const date = dated.input, dateWrap = dated.el;
  const identity = h("div", { class: "shiftpart" });
  const moreBox = h("div", { class: "shiftpart" });
  identity.append(h("div", { class: "group" }, h("div", { class: "fields glass" }, dateWrap)));

  const places = placeList();
  const pills = h("div", { class: "pills", role: "radiogroup", "aria-label": "Where you worked" });
  for (const pl of places) {
    const b = h("button", { type: "button", role: "radio", "aria-checked": String(pl.value === vals.place), "data-place": pl.value }, pl.label.replace(" consulting", ""));
    b.addEventListener("click", () => {
      if (vals.place === pl.value) return;
      vals.place = pl.value;
      for (const x of pills.children) x.setAttribute("aria-checked", String(x === b));
      if (wraps.place) wraps.place.classList.remove("bad");
      vals.site = ""; vals.description = ""; vals.kind = "";
      const fromLedger = ((SNAP && SNAP.defaults && SNAP.defaults.shift_by_place) || {})[pl.value];
      const mineLast = load("outbox", []).concat(load("sent", []).map(x => x.entry), ((SNAP && SNAP.shifts) || []).map(x => ({ kind: "shift", fields: x.fields })))
        .filter(e => e && e.kind === "shift" && e.fields && placeOfShift(e.fields) === pl.value && e.fields.site && !/stipend/i.test(e.fields.description || ""))
        .sort((a1, b1) => String(b1.fields.date).localeCompare(String(a1.fields.date)))[0];
      const last = mineLast && (!fromLedger || String(mineLast.fields.date) >= String(fromLedger.date || "")) ? mineLast.fields : fromLedger;
      if (last && last.site && !pl.site) { vals.site = last.site; vals.siteAuto = true; }
      keepDraft(); drawRest(true);
    });
    pills.append(b);
  }
  const wraps = { place: pills };
  identity.append(h("div", { class: "group" }, h("div", { class: "gh", text: "Where" }), pills,
    h("div", { class: "gf", text: "Somewhere new? Send a note saying where, and it appears here once the MacBook has it." })));

  const rest = h("div", { class: "shiftpart" });
  identity.append(rest);
  if (VIEW.details) {
    form.append(moreBox, h("details", { class: "more glass identity" },
      h("summary", {}, h("span", {}, "Date, place and shift", " ", h("span", { class: "hint", text: "Change them only if they were wrong" })), icon("chevR")),
      h("div", { class: "identity-in" }, identity)));
  } else form.append(identity, moreBox);
  let site = null, shift = null, stipendMonth = null, act = null;
  const inputs = {};
  const actBox = h("div");
  function syncStipend() {
    if (!stipendMonth) return;
    const on = /stipend/i.test(shift ? shift.value : vals.description || "");
    stipendMonth.el.hidden = !on;
    if (on) inputs.period = stipendMonth.input; else { delete inputs.period; stipendMonth.input.value = ""; }
  }
  function drawRest(focus) {
    clear(rest); clear(moreBox);
    const pl = placeInfo(vals.place);
    site = null; shift = null; act = null;
    for (const k of Object.keys(inputs)) delete inputs[k];
    if (!pl) return;
    const mine = mineFor(pl.value);
    const box = h("div", { class: "fields glass" });
    if (!pl.site) {
      const sites = pl.sites.slice();
      site = combo({ id: "f-shift-site", name: "site", label: "Site", groups: [[null, sites]], value: vals.site || "", noNew: true, placeholder: "The town or clinic",
                     onChange: v => { setVal("site", v); if (shift) { const cur = shift.value; shift.el.replaceWith((shift = shiftCombo(pl, mine, cur)).el); } } });
      box.append(site.el);
    }
    shift = shiftCombo(pl, mine, vals.kind ? (apartOf(pl, vals.kind) || {}).name || "" : vals.description || "");
    box.append(shift.el);
    clear(actBox);
    box.append(actBox);
    stipendMonth = null;
    if (pl.value === "edlp") {
      stipendMonth = numField("period", vals.period, setVal, "The month the stipend is for");
      box.append(stipendMonth.el);
      syncStipend();
    }
    rest.append(h("div", { class: "group" }, box, pl.site ? null : h("div", { class: "gf", text: "A site not listed? Send a note saying where, and it appears here once the MacBook has it." })));
    drawMore(pl, mine, focus);
  }
  function drawMore(pl, mine, focus) {
    clear(moreBox); clear(actBox); act = null;
    for (const k of Object.keys(inputs)) if (k !== "period") delete inputs[k];
    const ap = vals.kind ? apartOf(pl, vals.kind) : null;
    if (ap) {
      const items = ap.items.concat(((mine.items || {})[ap.type] || []).filter(x => !ap.items.includes(x)));
      act = combo({ id: "f-shift-activity", name: "activity", label: `Which ${ap.item}`, groups: [[null, items]], value: vals.description || "",
                    newLabel: `A new ${ap.item}…`, placeholder: ap.item === "grant" ? "The grant's name" : ap.item === "session" ? "Medical students (CBL), Sim…" : "Its name",
                    onChange: v => setVal("description", v) });
      actBox.append(act.el);
      if (ap.teaching) {
        const id = "f-shift-shift_start";
        const tin = h("input", { id, name: "shift_start", type: "time", value: vals.shift_start || "" });
        tin.addEventListener("input", () => setVal("shift_start", tin.value));
        inputs.shift_start = tin;
        const sf = h("div", { class: "field inline" }, h("label", { for: id, text: "Start" }), tin);
        moreBox.append(h("div", { class: "group" }, h("div", { class: "fields glass" }, sf),
                         h("div", { class: "gf", text: "Its hours and pay are worked out on your MacBook." })));
        if (focus && motionOK()) { rest.classList.add("fadein"); moreBox.classList.add("fadein"); }
        return;
      }
      const nf = numField("hours", vals.hours, setVal, "Hours");
      inputs.hours = nf.input;
      nf.el.querySelector(".small") && nf.el.querySelector(".small").remove();     // no phone's record: it is not a shift
      moreBox.append(h("div", { class: "fields glass" }, nf.el));
      if (!ap.no_money) moreBox.append(noteBox());     // a kind the register protects (the practice plan) has no note
      if (focus && motionOK()) { rest.classList.add("fadein"); moreBox.classList.add("fadein"); }
      return;
    }
    const asks = pl.asks || ["hours"];
    const section = (title, hint, keys, open) => {
      const rows = keys.map(k => { const nf = numField(k, vals[k], setVal, payLabel(k, pl.value)); inputs[k] = nf.input; return nf.el; });
      if (!rows.length) return null;
      return h("details", { class: "more glass", open: open || keys.some(k => vals[k]) },
        h("summary", {}, h("span", {}, title, " ", h("span", { class: "hint", text: hint })), icon("chevR")), h("div", { class: "fields" }, rows));
    };
    const hk = HOUR_KEYS.filter(k => asks.includes(k));
    const pk = PAY_KEYS.filter(k => k !== "amount" && k !== "billed_total" && asks.includes(k)).concat(pl.no_money ? [] : ["amount"]);
    const later = VIEW.corrects ? "" : "Now, or later from Your shifts";
    moreBox.append(section(hk.includes("patients") ? "What you did" : "Hours", hk.includes("patients") ? "Hours, and how many you saw" : (later || "Optional"), hk, !!VIEW.details));
    const bill = billingSection(pl, asks);      // none at a place that sends no money: its billing is money
    if (bill) moreBox.append(bill);
    const paid = section("What it paid", later || "Optional", pk, !!VIEW.details);
    if (paid) moreBox.append(paid);
    if (!pl.no_money) moreBox.append(noteBox());
    if (focus && motionOK()) { rest.classList.add("fadein"); moreBox.classList.add("fadein"); }
  }
  function noteBox() {
    const note = h("textarea", { id: "f-shift-note", name: "note", maxlength: 500, rows: 1, placeholder: "Note", "aria-label": "Note" });
    note.value = vals.note || "";
    const grow = () => { note.rows = 1; while (note.scrollHeight > note.clientHeight + 2 && note.rows < 14) note.rows += 1; };
    note.addEventListener("input", () => { setVal("note", note.value); grow(); }); setTimeout(grow, 0);
    return h("div", { class: "fields glass" }, h("div", { class: "field bare noteline" }, h("label", { for: "f-shift-note" }, "Note"), note));
  }
  function billingSection(pl, asks) {
    const payers = billingPayers().filter(p => (!p.places.length || p.places.includes(pl.value))
                                                && asks.includes(p.patients) && asks.includes(p.amount));
    if (!payers.length) return null;
    const used = payers.filter(p => vals[p.patients] || vals[p.amount]);
    const billsHimself = pl.value === "bochner" || pl.value === "endoscopy";
    const wrap = h("details", { class: "more glass billing", open: !!used.length || billsHimself || !!VIEW.details });
    const tot = h("div", { class: "billtot" });
    const lines = h("div", { class: "billlines" });
    const sync = () => {
      clear(tot);
      let pats = 0, billed = 0, any = false;
      for (const p of payers) {
        const raw = String(vals[p.amount] || "").trim();
        const n = Number(String(vals[p.patients] || "").replace(/[^\d.-]/g, "")), m = raw ? money(raw) : null;
        if (!isNaN(n) && n) { pats += n; any = true; }
        if (m !== null) { billed += m; any = true; }
      }
      const seen = Number(String(vals.patients || "").replace(/[^\d.-]/g, ""));
      if (!any && !seen) { tot.hidden = true; return; }
      tot.hidden = false;
      const over = seen && pats > seen;
      const bits = [];
      if (seen) bits.push(h("span", { text: `${seen} seen` }), h("span", { class: "sep", text: "\u00b7" }));
      bits.push(h("b", { class: over ? "warn" : "", text: `${pats} billed by you` }));
      if (billed) bits.push(h("span", { class: "sep", text: "\u00b7" }), h("b", { text: fmt$(billed) }));
      tot.append(...bits);
      if (over) tot.append(h("div", { class: "small warn", text: `You billed ${pats} but saw ${seen}. Check the counts \u2014 it sends either way.` }));
      const typedTot = String(vals.billed_total || "").trim() ? money(vals.billed_total) : null;
      if (typedTot !== null && billed && Math.abs(typedTot - billed) > 0.005)
        tot.append(h("div", { class: "small warn", text: `The payers add to ${fmt$(billed)}, and you typed ${fmt$(typedTot)}. Check which is right \u2014 it sends either way.` }));
    };
    for (const p of payers) {
      const line = h("div", { class: "billline" });
      const who = h("span", { class: "who", text: p.label });
      const np = h("input", { type: "text", inputmode: "numeric", maxlength: 4, class: "pt", "aria-label": `${p.full}: patients`, placeholder: "\u2013" });
      const na = h("input", { type: "text", inputmode: "decimal", maxlength: 12, class: "amt", "aria-label": `${p.full}: submitted`, placeholder: "$" });
      np.value = vals[p.patients] || ""; na.value = vals[p.amount] || "";
      np.addEventListener("input", () => { setVal(p.patients, np.value.trim()); sync(); });
      na.addEventListener("input", () => { setVal(p.amount, na.value.trim()); sync(); });
      na.addEventListener("blur", () => { const n = money(na.value); if (na.value.trim() && n !== null) { na.value = n.toLocaleString("en-CA", { minimumFractionDigits: 2, maximumFractionDigits: 2 }); } });
      inputs[p.patients] = np; inputs[p.amount] = na;
      line.append(who, np, na);
      lines.append(line);
    }
    if (inputs.patients) inputs.patients.addEventListener("input", sync);
    const totalRow = asks.includes("billed_total")
      ? numField("billed_total", vals.billed_total, (k, v) => { setVal(k, v); sync(); }, "Total submitted, if you know it another way")
      : null;
    if (totalRow) {
      inputs.billed_total = totalRow.input;
      totalRow.input.placeholder = "Leave blank to add up the payers above";
    }
    wrap.append(h("summary", {}, h("span", {}, "What you billed", " ",
      h("span", { class: "hint", text: billsHimself ? "Who each patient's care was billed to" : "Only a patient you billed yourself" })), icon("chevR")),
      h("div", { class: "fields" }, tot, lines,
        h("p", { class: "foot", text: billsHimself ? "How many patients went to each, and what you submitted for them."
                                                   : `${pl.label} bills for the rest and pays you a share back, so leave those out.` }),
        totalRow ? totalRow.el : null));
    sync();
    return wrap;
  }

  function shiftCombo(pl, mine, value) {
    const s2 = site ? site.value : "";
    const here = (pl.shifts_by_site || {})[s2] || [];
    const extra = mine.shifts.filter(x => !pl.shifts.includes(x));
    const usual = here.length ? here.slice(0, 5) : (pl.usual || []);
    const groups = [[here.length ? `Usual at ${s2}` : usual.length && pl.shifts.length > 6 ? "Most used" : null, usual],
                    [usual.length ? "All" : null, pl.shifts.concat(extra)]];
    if (usual.length && pl.shifts.length <= 6) groups.splice(0, 2, [null, pl.shifts.concat(extra)]);
    const aparts = (pl.activities || []).map(a => a.name);
    if (aparts.length) groups.push(["Not a shift", aparts]);
    if (!value && pl.shifts.length === 1 && !extra.length && !aparts.length) value = pl.shifts[0];
    const c = combo({ id: "f-shift-description", name: "description", label: "Which shift", groups, value,
                      newLabel: "A new shift…", placeholder: pl.value === "mgh" ? "0630, 1st Call, 1600 Flex…" : "Its name",
                      onChange: v => {
                        const ap = (pl.activities || []).find(a => a.name === v), was = vals.kind;
                        vals.kind = ap ? ap.type : "";
                        if (ap || was) setVal("description", ap ? "" : v); else setVal("description", v);
                        if ((ap ? ap.type : "") !== was) delete vals.pay_stipend;
                        if ((ap ? ap.type : "") !== was) drawMore(pl, mine, true);
                        syncStipend(); } });
    if (value && !vals.kind) vals.description = value;
    return c;
  }
  drawRest(false);

  const collect = () => {
    const out = {};
    const put = (k, v) => { v = String(v || "").trim(); if (v) out[k] = v; };
    put("date", date.value);
    put("place", vals.place);
    const pl = placeInfo(vals.place);
    if (site) put("site", site.value);
    if (shift && vals.kind) { put("type", vals.kind); put("description", act ? act.value : vals.description); }
    else if (shift) put("description", shift.value);
    for (const [k, inp] of Object.entries(inputs)) put(k, inp.value);
    if (form.querySelector("#f-shift-note")) put("note", vals.note);
    for (const [k, v] of Object.entries(pre)) {
      if (!known.has(k) || k in out || k === "place" || k === "note" || k === "date" || k === "description" || inputs[k] || (site && k === "site")) continue;
      if (pl && pl.no_money && /^(?:amount|pay_\w+|billed_\w+|ffs_billed|shadow_pct)$/.test(k)) continue;
      if (vals.kind) continue;
      if (k === "type" && (vals.place !== origPlace || (out.description || "") !== origDesc)) continue;   // the MacBook works it out again
      if (k === "site" && vals.place !== origPlace) continue;
      if ((k === "shift_start" || k === "shift_end") && (vals.place !== origPlace || (out.description || "") !== origDesc)) continue;
      put(k, v);
    }
    return out;
  };
  form._collect = collect;

  const sendBtn = h("button", { class: "btn primary", type: "submit" }, VIEW.corrects ? "Send the change" : "Send");
  form.append(h("div", { class: "formbar" }, sendBtn));
  const syncReady = () => {
    const c = collect(), stipend = /stipend/i.test(c.description || "");
    const missing = !c.place || !c.description || (site && !c.site && !stipend)
      || ((c.place === "abp" || (c.place === "edlp" && stipend)) && !c.period)
      || (vals.kind && !(apartOf(placeInfo(c.place), vals.kind) || {}).teaching && !c.hours && !c.pay_stipend);
    sendBtn.classList.toggle("notready", !!missing);
  };
  for (const ev of ["input", "change"]) form.addEventListener(ev, syncReady);
  form.addEventListener("click", () => setTimeout(syncReady, 0));
  setTimeout(syncReady, 0);
  if (VIEW.corrects) {
    form.append(h("button", { class: "btn danger wide", type: "button", onclick: () => {
      const id = VIEW.corrects, label = VIEW.label;
      sheet("Delete this shift?", `${label}. It comes out of your books; the record keeps a copy, marked as deleted.`,
        [{ label: "Delete it", kind: "danger", run: () => {
          sent = true; clearTimeout(draftTimer); DRAFT_NOW = null;
          const d = drafts(); delete d[dkey]; save("drafts", d);
          submit("withdraw", {}, id); closeView(); } }]);
    } }, "Delete this shift"));
  }
  form.addEventListener("submit", ev => {
    ev.preventDefault();
    const fields = collect(), problems = [];
    for (const w of form.querySelectorAll(".bad")) w.classList.remove("bad");
    const bad = (el, msg) => { problems.push(msg); if (el) el.classList.add("bad"); };
    if (!fields.date) bad(dateWrap, "The date is missing");
    if (!fields.place) bad(pills, "Choose where you worked");
    else if (site && !fields.site && !/stipend/i.test(fields.description || "")) bad(site.el, "Choose the site");
    const apNow = vals.kind ? apartOf(placeInfo(fields.place), vals.kind) : null;
    if (fields.place && !fields.description) {
      if (apNow && act) bad(act.el, `Choose which ${apNow.item}, or type a new one`); else bad(shift && shift.el, "Choose which shift");
    }
    const num_ = k => Number(String(fields[k] || "").replace(/[,$\s]/g, ""));
    if (apNow && apNow.teaching) { /* its hours and pay are the MacBook's */ }
    else if (apNow && !(num_("hours") > 0)) bad(inputs.hours && inputs.hours.closest(".field"), "Type the hours it took");
    if ((fields.place === "abp" || (fields.place === "edlp" && /stipend/i.test(fields.description || ""))) && !fields.period)
      bad(inputs.period && inputs.period.closest(".field"), "Choose the month it is for");
    for (const k of PAY_KEYS.concat(["hours", "travel_hours", "patients"])) {
      if (fields[k] === undefined) continue;
      const v = fields[k].replace(/[,$\s]/g, "");
      if (!/^-?\d{1,7}(\.\d{1,2})?$/.test(v)) bad(inputs[k] && inputs[k].closest(".field"), `${SHIFT_LABELS[k]}: type a number like 18.50`);
      else fields[k] = v;
    }
    for (const { key: k, count } of billingKeys()) {
      if (fields[k] === undefined) continue;
      const v = String(fields[k]).replace(/[,$\s]/g, "");
      const el = inputs[k] && inputs[k].closest ? (inputs[k].closest(".billline") || inputs[k].closest(".field") || inputs[k]) : null;
      if (count ? !/^\d{1,4}$/.test(v) : !/^\d{1,7}(\.\d{1,2})?$/.test(v)) bad(el, count ? "Patients billed: a whole number, like 12" : "What you submitted: an amount like 2,158.80");
      else fields[k] = v;
    }
    const partsSum = PAID_KEYS.slice(1).filter(k => fields[k] !== undefined).reduce((a1, k) => a1 + Number(fields[k]), 0);
    if (fields.amount !== undefined && PAID_KEYS.slice(1).some(k => fields[k] !== undefined) && Math.abs(partsSum - Number(fields.amount)) > 0.01)
      bad(inputs.amount && inputs.amount.closest(".field"), `Total pay is ${fmt$(fields.amount)} but the parts add up to ${fmt$(partsSum)}: leave the total blank, or make them agree`);
    const priv = privateIn(fields, (shiftForm() || {}).fields);
    if (priv) bad(inputs[priv] && inputs[priv].closest && inputs[priv].closest(".field"), PRIVATE_MSG);
    const hasStart = fields.place !== "abp" && !/stipend/i.test(fields.description || "") && !apNow;   // "2026 forms drive" starts at no time
    const st = hasStart ? /\b(\d{2})(\d{2})\b/.exec(fields.description || "") : null;
    if (!problems.length && fields.date > todayISO() && !VIEW.corrects)
      bad(date.closest(".field"), "This shift is dated after today, so the MacBook would hold it. Check the date, or send it once it has started");
    const askedFor = [fields.date, fields.place, fields.site, fields.description, fields.period].join("|");
    if (!problems.length && fields.date === todayISO() && !VIEW.corrects) {
      const now = new Date(), nowMin = now.getHours() * 60 + now.getMinutes();
      const startMin = st ? +st[1] * 60 + +st[2] : null;
      if (startMin !== null && startMin < 24 * 60 && startMin > nowMin + 60) {
        bad(date.closest(".field"), `This ${st[0]} shift starts more than an hour from now, so the MacBook would hold it. If you worked it last night, tap Yesterday; otherwise send it after it starts`);
      } else if (startMin === null && !apNow && /\bcall\b/i.test(fields.description || "") && now.getHours() < 12 && form._callOk !== askedFor) {
        form._callOk = askedFor;
        bad(date.closest(".field"), "A call sent this morning is usually last night's: tap Yesterday if so; tap Send again to keep today");
      }
    }
    if (!problems.length && !VIEW.corrects && form._dupOk !== askedFor && fields.place === "abp" && fields.period) {
      const twin = allShifts().find(x => x.fields.place === "abp" && String(x.fields.period || "").slice(0, 7) === String(fields.period).slice(0, 7));
      if (twin) {
        form._dupOk = askedFor;
        bad(inputs.period && inputs.period.closest(".field"), `ABP is one entry a month, and ${keyLabel(String(fields.period).slice(0, 7), true)} has one already. Open it under Your shifts and change its hours; tap Send again to send this one anyway, and the MacBook will hold it for a check`);
      }
    }
    if (!problems.length && !VIEW.corrects && form._dupOk !== askedFor && !/stipend/i.test(fields.description || "") && fields.place !== "abp") {
      const norm = x => String(x || "").toLowerCase().replace(/\s*\b(we|covered)\b/g, "").replace(/\s+/g, " ").trim();
      const startOf = f => { const d = String(f.shift_start || "").replace(/\D/g, ""); return d ? d.padStart(4, "0") : ""; };
      const kindOf = f => { const ap = apartOfFields(f); return ap ? [ap.type, Number(String(f.hours || "").replace(/,/g, "")) || "", Number(String(f.pay_stipend || "").replace(/[,$]/g, "")) || "", String(f.note || "").toLowerCase().split(/\s+/).filter(Boolean).join(" "), ap.teaching ? startOf(f) : ""].join("|") : ""; };
      const twin = allShifts().find(x => x.fields.place === fields.place && x.fields.date === fields.date
        && norm(x.fields.site) === norm(fields.site) && norm(x.fields.description) === norm(fields.description) && kindOf(x.fields) === kindOf(fields));
      if (twin) {
        form._dupOk = askedFor;
        bad(date.closest(".field"), apNow && apNow.teaching
          ? `You already sent ${fields.description} for ${shortDate(fields.date)}${fields.shift_start ? " at this start" : ""}. A second session that day? Give it its start, and send. Tap Send again to send this as it is: the MacBook will hold it for a check`
          : apNow
          ? `You already sent ${fields.description} for ${shortDate(fields.date)} with these hours. A second session of the same length? Add a note that tells it apart ("afternoon"), and send. Tap Send again to send this as it is: the MacBook will hold it for a check`
          : `You already sent this ${fields.description} shift for ${shortDate(fields.date)}. To change it, open it under Your shifts. Tap Send again to send it anyway: the MacBook will hold it for a check`);
      }
    }
    if (problems.length) {
      errors.textContent = problems.join(". ") + "."; errors.hidden = false;
      const first = form.querySelector(".bad");
      for (let d = first && first.closest("details"); d; d = d.parentElement && d.parentElement.closest("details")) d.open = true;
      window.scrollTo({ top: 0, behavior: motionOK() ? "smooth" : "auto" });
      return;
    }
    if (demoBlocks()) return;
    sent = true; clearTimeout(draftTimer); DRAFT_NOW = null;
    const d = drafts(); delete d[dkey]; save("drafts", d);
    submit("shift", fields, VIEW.corrects);
    closeView();
  });
  return form;
}


function allShifts() {
  const list = new Map(), gone = new Set();
  const heldFor = new Set();
  for (const x of (SNAP && SNAP.shifts) || []) {
    if (x.status === "held" && x.corrects) { heldFor.add(x.corrects); continue; }
    list.set(x.id, { id: x.id, fields: x.fields || {}, state: x.status === "held" ? "held" : "filed" });
  }
  const seen = new Set((SNAP && SNAP.shifts_seen) || []);
  const local = load("outbox", []).map(e => [e, "unsent"]).concat(load("sent", []).map(x => [x.entry, "sent"]));
  for (const [e, state] of local) {
    if (!e || (state === "sent" && seen.has(e.id) && !list.has(e.id))) continue;
    if (e.corrects) gone.add(e.corrects);
    if (e.kind !== "shift" || list.has(e.id)) continue;
    list.set(e.id, { id: e.id, fields: e.fields || {}, state });
  }
  for (const x of list.values()) if (heldFor.has(x.id)) x.changeHeld = true;
  return [...list.values()].filter(x => !gone.has(x.id)).sort((a1, b1) => String(b1.fields.date || "").localeCompare(String(a1.fields.date || "")));
}
function missingOf(x) {
  const pl = placeInfo(placeOfShift(x.fields)), asks = (pl && pl.asks) || [];
  const out = [];
  const ap_ = apartOfFields(x.fields);
  if (ap_ && ap_.teaching) return [];
  if (ap_) return x.fields.hours ? [] : ["hours"];
  if (!(pl && pl.no_money) && !PAID_KEYS.some(k => String(x.fields[k] || "").trim() !== "")) out.push("pay");
  if (asks.includes("patients") && !((pl && pl.optional) || []).includes("patients") && !x.fields.patients) out.push("patients");
  if (!x.fields.hours) out.push("hours");
  return out;
}

function renderShifts() {
  const p = h("div", { class: "page narrow" });
  p.append(head("Your shifts", "Every shift you have sent from this page. Tap one to add its hours, patients or pay, however long ago it was."));
  const all = allShifts();
  if (!all.length) { p.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "None yet. Shifts you send from Add appear here." }))); return p; }
  const needs = all.filter(x => missingOf(x).some(m => m !== "hours"));
  let which = VIEW.filter === "needs" && needs.length ? "needs" : "all";
  const holder = h("div", { class: "page" });
  const draw = v => {
    VIEW.filter = v;
    clear(holder);
    const rows = v === "needs" ? needs : all;
    let month = "", ul = null;
    for (const x of rows) {
      const m = String(x.fields.date || "").slice(0, 7);
      if (m !== month || !ul) {          // a first row with no date opens its own list too (2026-12-08: it threw)
        month = m;
        ul = h("div", { class: "list glass" });
        holder.append(h("section", { class: "section" }, h("h2", { text: m ? keyLabel(m, true) : "No date" }), ul));
      }
      const miss = missingOf(x), f = x.fields;
      const have = [f.hours ? `${f.hours} h` : "", f.patients && Number.isFinite(Number(f.patients)) ? plural(Number(f.patients), "patient") : "",
                    PAID_KEYS.some(k => f[k]) ? fmtWhole$(Math.round(f.amount ? money(f.amount) : PAID_KEYS.slice(1).reduce((a1, k) => a1 + (money(f[k] || 0) || 0), 0))) : ""].filter(Boolean).join(" · ");
      const held = x.state === "held" || x.changeHeld;
      const word = held ? (x.changeHeld ? "A change is held: see Today" : "Held: see Today") : x.state === "unsent" ? "Not sent yet" : x.state === "sent" ? "Sent, waiting for the MacBook" : "";
      const tone = held ? "prob" : x.state === "unsent" ? "local hollow" : x.state === "sent" ? "local" : "";
      const toAdd = [miss.includes("pay") ? "pay" : "", miss.includes("patients") ? "patients" : ""].filter(Boolean);
      const ap = apartOfFields(f);
      const u = { payer: placeOfShift(f), site: f.site || "", description: ap ? [ap.name, f.type ? f.description : ""].filter(Boolean).join(" \u00b7 ") : f.description || "" };
      const sub = [unitWhat(u), have].filter(Boolean).join(" · ");
      const dt = dateOf(f.date);
      ul.append(h("button", { class: "row shrow", type: "button", onclick: () => openView({ type: "form", kind: "shift", corrects: x.id, prefill: load("drafts", {})[draftKeyOf("shift", x.id)] || f, original: f, restored: !!load("drafts", {})[draftKeyOf("shift", x.id)], details: true,
                                                                                         label: `${shiftTitle(f)}, ${shortDate(f.date)}` }) },
        h("span", { class: "day", "aria-hidden": "true" }, h("span", { class: "wd", text: dt ? dt.toLocaleDateString("en-CA", { weekday: "short" }) : "" }),
          h("span", { class: "dn", text: dt ? String(dt.getDate()) : "" }), h("span", { class: "mo", text: dt ? dt.toLocaleDateString("en-CA", { month: "short" }) : "" })),
        h("span", { class: "main" }, h("span", { class: "title clamp", text: unitPlace(u) }), sub ? h("span", { class: "meta shdid" }, h("span", { class: "shdidt", text: sub })) : null,
          toAdd.length ? h("span", { class: "meta toadd", text: `Add ${toAdd.join(" and ")}` }) : null),
        tone ? h("span", { class: "sdot " + tone, role: "img", "aria-label": word, title: word }) : h("span"),
        icon("chevR")));
    }
    if (!rows.length) holder.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "Every shift has its pay and patients." })));
  };
  if (needs.length) {
    const pulls = () => h("div", { class: "pulls" }, pullDown(which === "needs" ? "Needs details" : "All shifts", [[["all", "All shifts", all.length], ["needs", "Needs details", needs.length]]], which,
      k => { which = k; VIEW.filter = k; p.querySelector(".pulls").replaceWith(pulls()); draw(k); }, "Which shifts", { active: which === "needs" }));
    p.append(pulls());
    swipeAlong(h("div"), holder, BACK, null);
  }
  p.append(holder);
  draw(which);
  p.append(h("p", { class: "foot", text: "Blue is a shift the MacBook has not filed yet, hollow until it is sent; red is one held, which Today explains. Shifts typed in the Work tab are changed there. A change here replaces the shift in your books; the record keeps both, marked." }));
  return p;
}

function pickQuestion(hidden, redraw) {
  const qs = openQuestions();
  const box = sheet("Which question?", null, []);
  const ul = h("div", { class: "list glass" });
  for (const q of qs) ul.append(h("button", { class: "row plain", type: "button", onclick: () => { hidden.value = q.id; box.close(); redraw(); } },
    h("span", { class: "main" }, h("span", { class: "title", text: prettyDates(receiptOf(q) ? `${receiptOf(q).what}, ${receiptOf(q).amount}, ${shortDate(receiptOf(q).date)}` : q.text) }), q.due ? h("span", { class: "meta", text: "Due " + shortDate(q.due) }) : null), icon("chevR")));
  box.insertBefore(ul, box.querySelector(".acts"));
}

function sweepSum(pd, typed, today) {
  const beforeDay = !!(pd.visit && today < pd.visit);
  const gone = it => !beforeDay && !!(it.leaves && it.leaves.at_once);
  const isEst = it => (it.basis || "").startsWith("estimate");
  const billsTo = beforeDay ? pd.visit : (pd.next_visit || "9999");
  const from = billsFrom(today);
  const reserve = (pd.reserve || []).filter(r => !r.due || (r.due >= from && r.due <= billsTo));
  const items = pd.items || [];
  const estOpen = items.filter(it => !gone(it) && money(it.amount) && isEst(it)).length + reserve.filter(r => money(r.amount) && isEst(r)).length;
  const lines = [];
  for (const it of items) if (!gone(it) && money(it.amount)) lines.push({ kind: "item", it, amount: money(it.amount), est: isEst(it) });
  const cardsOpen = [];
  for (const c of (pd.cards || [])) {
    const v = c.field ? typed(c.field) : null;
    if (v === null) cardsOpen.push(c); else if (v > 0) lines.push({ kind: "card", c, amount: v, est: false });
  }
  for (const r of reserve) if (money(r.amount) !== null) lines.push({ kind: "bill", r, amount: money(r.amount), est: isEst(r) });
  lines.push({ kind: "cushion", amount: money(pd.cushion) || 0, est: false });
  const unreadable = [...items.filter(it => !gone(it) && money(it.amount) === null).map(it => it.what || "a payment"),
                      ...reserve.filter(r => money(r.amount) === null).map(r => r.what || "a bill"),
                      ...(money(pd.cushion) === null ? ["the cushion"] : [])];
  const bal = typed("balance");
  const out = { beforeDay, billsTo, reserve, lines, cardsOpen, gone, isEst, balance: bal, unreadable, wait: cardsOpen.length > 0 || unreadable.length > 0 };
  out.soon = (pd.soon_after || []).filter(r => r.due > billsTo && r.due <= plusDays(billsTo, 14));
  if (bal === null || unreadable.length) return out;
  let left = bal;
  for (const l of lines) left -= l.amount;
  out.left = left;
  out.amount = left > 0 ? Math.round(left * 100) / 100 : 0;
  out.approx = !out.wait && estOpen > 0;
  out.shown = out.approx ? Math.max(0, Math.floor(out.amount)) : out.amount;
  out.short = !out.wait && left < 0 ? Math.ceil(-left) : 0;
  return out;
}

function updateSweep(form) {
  const box = form.querySelector("#sweep");
  if (!box || !SNAP || !SNAP.payday) return;
  const pd = SNAP.payday;
  clear(box);
  const typed = name => { const el = form.querySelector(`[name="${name}"]`); const s = el ? String(el.value || "").trim() : ""; return s ? money(s) : null; };
  const S = sweepSum(pd, typed, todayISO());
  const { beforeDay, billsTo, reserve, gone, isEst } = S;
  const bal = S.balance;
  const shortly = w => w.split(/[:;.]\s|, | about | for the /)[0].split(/[:;]/)[0];
  const billWords = w => { const t = shortly(plainWords(w)).replace(/\s+of\s*$/, "").trim(); return t.replace(/^The /, "the "); };
  const itemName = w => { const m = /^Pay [^:]+: (?:the )?(.*)$/.exec(w); return m ? m[1].replace(/^./, c => c.toUpperCase()) : shortly(w); };
  const words = l => {
    if (l.kind === "item") return itemName(l.it.what) + (beforeDay ? `, due at the sitting on ${shortDate(pd.visit)}` : ", sent; it leaves chequing the next business day");
    if (l.kind === "card") return `${l.c.name} balance, ${!l.c.pays_itself ? "still owing" : l.c.fill === "owing-now" ? "pays itself on its due day" : "pays itself next month"}`;
    if (l.kind === "bill") {
      const r = l.r, nm = billWords(r.what).replace(/\s+due$/, "").replace(/^./, c => c.toUpperCase()), saysDue = /\bdue\b/i.test(nm);
      const when = r.due === todayISO() ? (saysDue ? " today" : ", a bill due today") + " (kept back unless you see it has already left)"
        : (saysDue ? " on " : ", a bill due ") + shortDate(r.due);
      return nm + when;
    }
    return "The cushion, always left in chequing";
  };
  const cardsOpen = S.cardsOpen.map(c => c.name);
  const cardNames = cardsOpen.join(" and ") + (cardsOpen.length > 1 ? " balances" : " balance");
  box.append(h("h3", { text: `What to send to ${bankWords(pd).sweep_dealer || "the corporation's cash account"}` }));
  if (/not yet approved/i.test(pd.rule || "")) box.append(h("p", { class: "small muted", text: "A suggestion only: the plan it follows (pay everything first, send the rest, keep a cushion) is still waiting for your yes." }));
  if (!pd.ready) box.append(h("p", { class: "small warnline", text: "Step 2 is not done: the two payments above are last month's figures, so the amount worked out here will change. Do not send anything until steps 2 and 3 are done." }));
  if (bal === null) { box.append(h("p", { class: "small muted", text: "Type the chequing balance above, and the amount to send is worked out here." })); return; }
  const goneNow = pd.items.filter(it => gone(it) && money(it.amount)).map(it => itemName(it.what).replace(/^./, c => c.toLowerCase()) + ", " + fmt$(it.amount));
  for (const c of (pd.cards || [])) if (!beforeDay && !c.pays_itself && c.statement && c.statement.balance && c.field && typed(c.field) !== null) goneNow.push(`the ${c.name} statement, ${fmt$(c.statement.balance)}`);
  if (goneNow.length) box.append(h("p", { class: "small warnline", text: `Taken as already out of the balance above: ${goneNow.join(" and ")}, which ${goneNow.length > 1 ? "leave" : "leaves"} chequing at once. Type the balance after you have sent ${goneNow.length > 1 ? "them" : "it"}, or the amount worked out here is too big by that much.` }));
  box.append(h("div", { class: "line" }, h("span", { text: "Chequing balance" }), h("span", { class: "amt", text: fmt$(bal) })));
  box.append(h("div", { class: "sh", text: "Kept back" }));
  const anyEstLine = S.lines.some(l => l.est);
  for (const l of S.lines) {
    const a = l.amount, e = l.est, round = l.kind === "cushion";
    box.append(h("div", { class: "line muted" }, h("span", { text: words(l) }),
      h("span", { class: "amt" }, e ? h("span", { class: "bd estimate", "aria-hidden": "true" }) : null,
        h("span", { text: "−" + (e || (round && anyEstLine) ? fmtWhole$(Math.round(a)) : fmt$(a)).replace("−", "") }), e ? h("span", { class: "sr", text: " (an estimate)" }) : null)));
  }
  if (S.lines.some(l => l.kind === "bill")) box.append(h("p", { class: "small muted", text: "The bills are the ones on Today's Coming up." }));
  for (const l of S.lines.filter(l => l.kind === "bill" && l.est && l.r.assumption))
    box.append(h("p", { class: "small muted", text: `${billWords(l.r.what).replace(/^./, c => c.toUpperCase())} is kept back on an assumption, to be looked at again by ${shortDate(l.r.revisit)}: ${plainWords(l.r.assumption).replace(/^./, c => c.toLowerCase())}.` }));
  if (cardsOpen.length) box.append(h("div", { class: "line muted" }, h("span", { text: cardNames.replace(/^./, c => c.toUpperCase()) + ", not typed yet" }), h("span", { class: "amt", text: "not counted" })));
  const v = S.amount, wait = S.wait, approx = S.approx, shown = S.shown;
  box.append(h("div", { class: "res" + (wait ? " wait" : "") }, h("span", { text: "Amount to send" }),
    wait ? h("span", { class: "v num rounded", text: S.unreadable.length ? "can't work it out" : "once the card balances are typed" })
         : h("span", { class: "est-wrap" }, h("span", { class: "v num rounded" + (approx ? " approx" : ""), text: (approx ? "~" + fmtWhole$(shown) : fmt$(v)) }))));
  if (approx) {
    const unpaidEst = pd.items.filter(it => !gone(it) && money(it.amount) && isEst(it));
    box.append(h("p", { class: "small muted", text: "Approximate, rounded down: the ringed amounts are estimates." +
      (unpaidEst.length ? ` ${unpaidEst.map(it => "The " + itemName(it.what).toLowerCase()).join(" and ")} becomes exact once this month's calculation is read (step 2).` : "") }));
  }
  if (S.unreadable.length) box.append(h("p", { class: "small warnline", text: `Can't work it out: ${S.unreadable.map(w => shortly(plainWords(w))).join(" and ")} ${S.unreadable.length > 1 ? "have amounts" : "has an amount"} this page cannot read. Send nothing until the MacBook's next round puts it right.` }));
  else if (wait) box.append(h("p", { class: "small muted", text: `Type the ${cardNames} above (0 if nothing is owing). The amount to send appears then.` }));
  else if (v > 0 && !pd.ready) box.append(h("p", { class: "small muted", text: "Once step 2 is done and this page has the month's own figures, a button here puts the amount in the box below." }));
  else if (v > 0) {
    const use = h("button", { class: "btn small tinted", type: "button" }, `Put ${approx ? fmtWhole$(shown) : fmt$(v)} in the box below`);
    use.addEventListener("click", () => { const s2 = form.querySelector('[name="sweep"]'); if (s2) { s2.value = (approx ? shown : v).toFixed(2); s2.dispatchEvent(new Event("input", { bubbles: true })); s2.focus(); } });
    box.append(use);
  } else if (S.short > 0) {
    const short = S.short;
    const big = reserve.filter(r => money(r.amount)).sort((a, b) => money(b.amount) - money(a.amount))[0];
    const keep = bankWords(pd).short_hold ? " " + bankWords(pd).short_hold : "";
    box.append(h("p", { class: "small warnline", text: `Nothing to send, and chequing is ${fmtWhole$(short)} short of what is still to leave before the next banking day, the cushion included${big ? ` (the largest: ${billWords(big.what)}, ${isEst(big) ? "~" : ""}${fmtWhole$(Math.round(money(big.amount)))}${isEst(big) ? " (an estimate)" : ""} on ${shortDate(big.due)})` : ""}. This should not happen: the sweep keeps back every bill to the next banking day and a cushion, so a bill was missed or money came in late.${keep} Tell a session before anything is due.` }));
  } else box.append(h("p", { class: "small muted", text: "Nothing to send this month: the balance does not cover what is still due plus the cushion." }));
  for (const r of S.soon) box.append(h("p", { class: "small warnline", text: `Just after the next banking day: ${billWords(r.what)}, ${r.label === "estimate" ? "~" : ""}${fmtWhole$(Math.round(money(r.amount)))}${r.label === "estimate" ? " (an estimate)" : ""} on ${shortDate(r.due)}. The next banking day's chequing must hold it; keeping some of it back now means chequing is not short then.` }));
}


const BASIS_NAME = { verified: "Verified", derived: "Derived", recorded: "Recorded", measured: "Measured", estimate: "Estimate" };
const MEANS_LONG = {
  verified: "Read from a document, such as a bank statement or a tax notice, or from an authoritative screen.",
  derived: "Worked out from other figures, by a method written down in the Finance System.",
  recorded: "Typed by you, in the workbook or on this page. It becomes verified once a document ties to it.",
  measured: "Logged by an instrument without anyone typing it, such as your phone's record of time at work.",
  estimate: "Rests on an assumption, which is written down beside it.",
};
function basisOf(label) { const m = /^(verified|derived|recorded|measured|estimate)/.exec(String(label || "").trim()); return m ? m[1] : ""; }
const LABEL_ORDER = ["verified", "derived", "measured", "recorded", "estimate"];
function weakestLabel(labels, unknown) {
  return labels.map(l => basisOf(l) || unknown).reduce((w, l) => LABEL_ORDER.indexOf(l) > LABEL_ORDER.indexOf(w) ? l : w, "verified");
}

function basisDot(basis, extra) {
  const b = basisOf(basis);
  if (!b) return null;
  const btn = h("button", { class: "bdot " + b, type: "button", "aria-label": `${BASIS_NAME[b]}: what this means`, "aria-haspopup": "dialog" }, h("span", { class: "d" }));
  btn.addEventListener("click", ev => { ev.stopPropagation(); ev.preventDefault(); if (closePop.anchor === btn) { closePop(); return; } explain(btn, b, extra); });
  btn.addEventListener("keydown", ev => { if (ev.key === "Enter" || ev.key === " ") ev.stopPropagation(); });
  return btn;
}
function explain(anchor, b, extra) {
  closePop();
  const pop = h("div", { class: "pop", role: "dialog", tabindex: "-1", "aria-label": BASIS_NAME[b] },
    h("div", { class: "pop-h" }, h("span", { class: "bd " + b }), h("strong", { text: BASIS_NAME[b] })),
    h("p", { text: MEANS_LONG[b] }),
    (extra || []).filter(Boolean).map(t => h("p", { class: "pop-x", text: capFirst(prettyDates(String(t).replace(BASIS_TAG, ""))) })),
    h("div", { class: "pop-all", "aria-label": "The five labels" }, Object.keys(BASIS_NAME).map(k => h("span", { class: k === b ? "on" : "" }, h("span", { class: "bd " + k }), BASIS_NAME[k]))));
  document.body.append(pop);
  const r = anchor.getBoundingClientRect(), pw = pop.offsetWidth, ph = pop.offsetHeight;
  const left = Math.min(window.innerWidth - pw - 12, Math.max(12, r.right - pw + 10));
  let top = r.bottom + 8;
  if (top + ph > window.innerHeight - 12) top = Math.max(12, r.top - ph - 8);
  pop.style.left = left + "px"; pop.style.top = top + "px";
  pop.style.setProperty("--ax", Math.max(14, Math.min(pw - 14, r.left + r.width / 2 - left)) + "px");
  if (top < r.top) pop.classList.add("above");
  const off = ev => { if (!pop.contains(ev.target) && ev.target !== anchor && !anchor.contains(ev.target)) closePop(); };
  const esc = ev => { if (ev.key === "Escape") { closePop(); anchor.focus(); } };
  const away = () => closePop();
  document.addEventListener("pointerdown", off, true);
  document.addEventListener("keydown", esc);
  window.addEventListener("scroll", away, { passive: true });
  closePop.anchor = anchor;
  try { pop.focus({ preventScroll: true }); } catch (e) { /* ignore */ }
  closePop.cleanup = () => { document.removeEventListener("pointerdown", off, true); document.removeEventListener("keydown", esc); window.removeEventListener("scroll", away); };
}
function closePop() {
  if (ASIDE) return;            // a neighbour drawn aside for the swipe must not close a bubble on the screen (r2-page-01)
  for (const p of document.querySelectorAll(".pop")) p.remove();
  if (closePop.cleanup) closePop.cleanup();
  closePop.cleanup = null; closePop.anchor = null;
}
function capFirst(t) { t = String(t || ""); return t ? t[0].toUpperCase() + t.slice(1) : ""; }
function sentence(t) { t = String(t || "").trim(); return t ? t[0].toUpperCase() + t.slice(1).replace(/\.?$/, ".") : ""; }
function whyLines(o) {
  return [o.as_of ? "As of " + (dateOf(o.as_of) ? prettyDates(o.as_of) : o.as_of) + "." : "",
          o.source ? plainSource(o.source) + "." : "", o.note ? plainWords(o.note).replace(/\.?$/, ".") : "",
          o.provisional ? sentence(plainWords(o.provisional)) : "",
          ["corp_market", "household"].includes(o.id || o.series) ? "Before the tax paid to take money out of the corporation." : ""];
}

function ov(id) { return ((SNAP && SNAP.overview) || []).find(o => (o.id || o.series) === id) || null; }

function tapArea(host, label, fn) {
  host.classList.add("tap-host");
  host.prepend(h("button", { class: "tap-hit", type: "button", "aria-label": label, onclick: fn }));
  return host;
}

function figCard(o, opts) {
  opts = opts || {};
  const tap = !!opts.onOpen;
  const card = h("div", { class: "fig glass" + (opts.hero ? " hero" : "") + (opts.wide ? " wide" : "") + (tap ? " tappable" : "") });
  card.append(h("div", { class: "ftop" }, h("span", { class: "l", text: opts.label || o.label }),
    basisDot(opts.basis || o.basis, opts.why || whyLines(o)),
    tap ? h("span", { class: "chev-go", "aria-hidden": "true" }, icon("chevR")) : null));
  if (!opts.noValue) card.append(h("span", { class: "v rounded" + (opts.hero ? "" : " num") }, opts.about ? h("span", { class: "about", text: "~" }) : null, opts.value || wholeValue(o.value)));
  if (opts.change && opts.hero) card.append(h("span", { class: "fchange" }, opts.change));
  const ser = opts.series;
  if (opts.body && ser && ser.points.length >= 4) {
    card.append(h("span", { class: "spark" }, chart([sparkOf(ser, o)], { form: ser.form, unit: ser.unit, spark: true, height: 64 })));
    card.append(h("span", { class: "spark" }, opts.body));
  } else
  card.append(opts.body ? h("span", { class: "spark" }, opts.body)
    : ser && ser.points.length >= 4 ? h("span", { class: "spark" }, chart([sparkOf(ser, o)], { form: ser.form, unit: ser.unit, spark: true, height: opts.hero ? 56 : 34 }))
    : h("span", { class: "spark none" }));
  card.append(h("span", { class: "fmeta" }, opts.meta || null));
  if (tap) tapArea(card, `${opts.label || o.label}, ${opts.about ? "~" : ""}${opts.value || wholeValue(o.value)}. Open`, () => opts.onOpen());
  return card;
}
function balance(grid) {
  const small = Array.from(grid.children).filter(c => !c.classList.contains("hero") && !c.classList.contains("wide"));
  if (small.length % 2) small[small.length - 1].classList.add("wide");
  return grid;
}

function segControl(choices, value, onPick, label, cls) {
  const segs = h("div", { class: "segs" + (cls ? " " + cls : ""), role: "radiogroup", "aria-label": label });
  for (const [v, lab] of choices) {
    const b = h("button", { type: "button", role: "radio", "aria-checked": String(v === value) }, lab);
    b.addEventListener("click", () => { for (const x of segs.children) x.setAttribute("aria-checked", String(x === b)); onPick(v); });
    segs.append(b);
  }
  return segs;
}
function pullDown(label, groups, value, onPick, name, opts) {
  opts = opts || {};
  const btn = h("button", { class: "pull" + (opts.active ? " on" : ""), type: "button", "aria-haspopup": "menu", "aria-expanded": "false", "aria-label": `${name}: ${label}` },
    h("span", { text: label }), icon("chevD"));
  btn.addEventListener("click", ev => {
    ev.stopPropagation();
    closePullDown();
    const scrim = h("div", { class: "pullscrim" });
    const menu = h("div", { class: "pullmenu", role: "menu", "aria-label": name });
    groups.forEach((g, gi) => {
      if (gi) menu.append(h("div", { class: "pullgap", role: "separator" }));
      for (const [v, words, aside] of g) {
        const on = Array.isArray(value) ? value.includes(v) : v === value;
        const it = h("button", { class: "pullitem", type: "button", role: "menuitemradio", "aria-checked": String(on) },
          h("span", { class: "tick" }, on ? icon("check") : null), h("span", { class: "w", text: words }), aside != null ? h("span", { class: "a num", text: String(aside) }) : null);
        it.addEventListener("click", e => {
          e.stopPropagation(); closePullDown(); onPick(v);
          setTimeout(() => { const nb = Array.from(document.querySelectorAll("#main .pull")).find(b => (b.getAttribute("aria-label") || "").startsWith(name + ":")); if (nb) nb.focus({ preventScroll: true }); }, 0);
        });
        menu.append(it);
      }
    });
    scrim.addEventListener("click", e => { e.stopPropagation(); closePullDown(); });
    document.body.append(scrim, menu);
    const r = btn.getBoundingClientRect(), mw = menu.offsetWidth, mh = menu.offsetHeight;
    const left = Math.min(window.innerWidth - mw - 12, Math.max(12, r.left));
    let top = r.bottom + 8;
    if (top + mh > window.innerHeight - 12) top = Math.max(12, r.top - mh - 8);
    menu.style.left = left + "px"; menu.style.top = top + "px";
    menu.style.transformOrigin = `${Math.max(0, r.left + r.width / 2 - left)}px ${top < r.top ? "100%" : "0"}`;
    btn.setAttribute("aria-expanded", "true");
    closePullDown.btn = btn;
    const first = menu.querySelector('[aria-checked="true"]') || menu.querySelector(".pullitem");
    if (first && ev.detail === 0) first.focus({ preventScroll: true });
    closePullDown.keys = e => {
      if (e.key === "Escape" || e.key === "Tab") { e.preventDefault(); closePullDown(); btn.focus(); return; }
      const its = Array.from(menu.querySelectorAll(".pullitem")), i = its.indexOf(document.activeElement);
      const to = e.key === "ArrowDown" ? (i + 1) % its.length : e.key === "ArrowUp" ? (i <= 0 ? its.length - 1 : i - 1)
               : e.key === "Home" ? 0 : e.key === "End" ? its.length - 1 : null;
      if (to !== null && its.length) { e.preventDefault(); its[to].focus(); }
    };
    document.addEventListener("keydown", closePullDown.keys);
  });
  return btn;
}
function closePullDown() {
  for (const x of document.querySelectorAll(".pullscrim, .pullmenu:not(.leaving)")) {
    if (x.classList.contains("pullmenu") && motionOK()) { x.classList.add("leaving"); setTimeout(() => x.remove(), 160); } else x.remove();
  }
  if (closePullDown.btn) closePullDown.btn.setAttribute("aria-expanded", "false");
  if (closePullDown.keys) document.removeEventListener("keydown", closePullDown.keys);
  closePullDown.btn = null; closePullDown.keys = null;
}
function chipRow(choices, value, onPick, label) {
  const row = h("div", { class: "chips", role: "radiogroup", "aria-label": label });
  for (const [v, lab] of choices) {
    const b = h("button", { class: "chip-b", type: "button", role: "radio", "aria-checked": String(v === value) }, lab);
    b.addEventListener("click", () => {
      for (const x of row.children) x.setAttribute("aria-checked", String(x === b));
      const r = b.getBoundingClientRect(), rr = row.getBoundingClientRect();
      if (r.left < rr.left) row.scrollLeft -= rr.left - r.left + 16; else if (r.right > rr.right) row.scrollLeft += r.right - rr.right + 16;
      onPick(v);
    });
    row.append(b);
  }
  const edge = () => { row.classList.toggle("more-r", row.scrollLeft + row.clientWidth < row.scrollWidth - 4); row.classList.toggle("more-l", row.scrollLeft > 4); };
  row.addEventListener("scroll", edge, { passive: true });
  setTimeout(() => { const on = row.querySelector('[aria-checked="true"]'); if (on && on.offsetLeft + on.offsetWidth > row.clientWidth) row.scrollLeft = on.offsetLeft - 16; edge(); }, 0);
  return row;
}
function meter(parts, total, cls) {
  const bar = h("div", { class: "meter" + (cls ? " " + cls : ""), role: "img",
                         "aria-label": parts.map(pt => `${pt.label} ${fmtWhole$(Math.round(pt.value))}`).join(", ") + (total ? ` of ${fmtWhole$(Math.round(total))}` : "") });
  const whole = total || parts.reduce((a, pt) => a + Math.max(0, pt.value), 0) || 1;
  for (const pt of parts) if (pt.value > 0) bar.append(h("span", { class: "mseg " + (pt.cls || ""), style: `flex-grow:${pt.value / whole}` }));
  const rest = whole - parts.reduce((a, pt) => a + Math.max(0, pt.value), 0);
  if (total && rest > 0.5) bar.append(h("span", { class: "mseg rest", style: `flex-grow:${rest / whole}` }));
  return bar;
}
function hbars(rows, fmtV, onPick) {
  const max = Math.max(...rows.map(r => r.value), 1), anyOn = rows.some(r => r.on);
  const box = h("div", { class: "hbars" });
  for (const r of rows) {
    const inner = [h("span", { class: "hb-lab" }, h("span", { class: "hb-l", text: r.label }), r.sub ? h("span", { class: "hb-s", text: r.sub }) : null),
                   h("span", { class: "hb-t" }, h("span", { class: "hb-f" + (anyOn && !r.on ? " dim" : ""), style: `width:${Math.max(1.5, r.value / max * 100)}%` })),
                   h("span", { class: "hb-v num", text: (r.est ? "~" : "") + fmtV(r.value) }), onPick && r.key ? icon("chevR") : null];
    box.append(onPick && r.key ? h("button", { class: "hb tap", type: "button", onclick: () => onPick(r.key) }, inner) : h("div", { class: "hb" }, inner));
  }
  return box;
}
function withCommute() { return load("pph_commute", true) !== false; }
const COMMUTE_WORDS = { measured: "measured by your phone", recorded: "typed by you", derived: "worked out from one leg the phone saw, or the usual round trip there",
                        estimate: "an estimate" };
function commuteFrom(src) {
  const parts = String(src || "").split(",").map(x => x.trim()).filter(Boolean).map(x => {
    const m = /^(\w+) (\d+%)$/.exec(x); return m ? `${m[2]} ${COMMUTE_WORDS[m[1]] || m[1]}` : x;
  });
  if (parts.length === 1) return parts[0].replace(/^100% /, "all ");
  return parts.length ? parts.join(", ") : "";
}
function commuteShort(src) {
  const parts = String(src || "").split(",").map(x => x.trim()).filter(Boolean);
  const m = parts.length === 1 ? /^(\w+) /.exec(parts[0]) : null;
  return m ? (COMMUTE_WORDS[m[1]] || m[1]).replace(/, or the usual round trip there$/, "") : parts.length ? "mixed" : "none";
}
function sumPart() { const v = load("sumpart", "total"); return ["total", "personal", "corporation", "cards"].includes(v) ? v : "total"; }

function renderSummary() {
  const p = h("div", { class: "page" });
  p.append(head("Summary", "", true));
  if (!SNAP || !((SNAP.overview || []).length)) { p.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "No figures yet." }))); return p; }
  const part = sumPart();
  const holder = h("div", { class: "page" });
  const draw = v => {
    clear(holder);
    const body = v === "personal" ? summaryPersonal() : v === "corporation" ? summaryCorp()
               : v === "cards" ? summaryCards() : summaryTotal();
    if (motionOK()) { body.classList.add("fadein"); }
    holder.append(body);
  };
  const parts = segControl([["total", "Total"], ["corporation", "Corporation"], ["personal", "Personal"], ["cards", "Cards"]], part,
    v => { save("sumpart", v); closePop(); draw(v); }, "Which part of the Summary", "partseg");
  p.append(parts, holder);
  draw(part);
  swipeAlong(parts, holder, () => tabStep(-1), () => tabStep(1));
  return p;
}
function openTrendOf(id) {
  const idx = ((SNAP && SNAP.overview) || []).findIndex(o => (o.id || o.series) === id);
  const o = SNAP.overview[idx];
  if (o && o.series && SNAP.series && SNAP.series[o.series]) openView({ type: "trend", figId: id, title: o.label });
}

function householdNow() {
  const nw = (SNAP && SNAP.networth) || {};
  if (nw.now) return { date: nw.now.date, total: money(nw.now.household), corp: money(nw.now.corporation), pers: money(nw.now.personal),
                       cash: money(nw.now.cash || 0), cashFrom: nw.now.cash_from, cashBasis: nw.now.cash_label || "recorded", cashNote: nw.now.cash_note,
                       since: money(nw.now.personal_since), hsince: money(nw.now.household_since == null ? nw.now.personal_since : nw.now.household_since), from: nw.now.personal_from, basis: nw.now.basis || "estimate", corpBasis: nw.now.corporation_label, note: nw.now.note, est: nw.now.basis !== "verified",
                       aboutNow: !!nw.now.about_now, corpFrom: nw.now.corporation_from || nw.now.date, corpNote: nw.now.corporation_note, persNote: nw.now.personal_note, persLabel: nw.now.personal_label };
  const me = nw.month_end;
  if (me) return { date: me.date, total: money(me.household), corp: money(me.corporation), pers: money(me.personal), since: 0, from: me.date,
                   cash: money(me.cash || 0), cashFrom: me.date, cashBasis: me.cash_label || "recorded",
                   basis: "derived", corpBasis: me.corporation_label, persBasis: "verified", est: false };
  if (nw.household) return { date: nw.date, total: money(nw.household), corp: money(nw.corporation), pers: money(nw.personal), since: 0, from: nw.date,
                             cash: money(nw.cash || 0), cashFrom: nw.date, cashBasis: "recorded",
                             basis: "recorded", corpBasis: nw.corporation_label, est: false };
  return null;
}
function householdWhy(n) {
  const nw = (SNAP && SNAP.networth) || {};
  const counts = "It counts the corporation, at market, your TFSA, RRSP and FHSA, your chequing, the joint savings, and your personal cards as debts. Before the tax paid to take money out of the corporation.";
  if (n.aboutNow) return [`About now, ${prettyDates(n.date)}: the statements to ${prettyDates(n.from)}, carried to today.`, counts,
          `The corporation: ${n.corpNote}.`, `Your accounts: ${n.persNote}.`, n.cashNote ? `Your cash and cards: ${n.cashNote}.` : "", `An estimate: ${n.note}.`];
  return [`At ${prettyDates(n.date)}${n.est ? ", the corporation's latest month-end with a bank and Questrade statement" : ""}.`, counts,
          n.est ? `An estimate: ${n.note}.` : "", nw.household && n.est ? `At ${prettyDates(nw.date)}, the last year end with every account's value, it was ${fmtWhole$(Math.round(money(nw.household)))}.` : ""];
}
function summaryTotal() {
  const out = h("div", { class: "page" }), S = (SNAP && SNAP.series) || {}, nw = SNAP.networth || {};
  const n = householdNow();
  if (!n) return out;
  const worthLast = ((S.net_worth || {}).points || []).slice(-1)[0];
  const headIsN = !worthLast || worthLast[0] === n.date || Math.abs(worthLast[1] - n.total) < 0.5;
  const up = nw.household && headIsN && n.date !== nw.date ? Math.round((n.total - money(nw.household)) / 1000) * 1000 : null;
  const g = h("div", { class: "figs" });
  const tmc = moneyCard({
    worth: "net_worth", put: "put_in_total", label: "Net worth and investments", nets: true,
    worthLabel: "What it is all worth",
    basis: (S.net_worth || {}).basis,
    why: householdWhy(n).concat(n.hsince ? [n.hsince > 0 ? `Includes ${fmtWhole$(Math.round(n.hsince))} put in since ${prettyDates(n.from)}, which no statement covers yet.`
                                                      : `Includes ${fmtWhole$(Math.round(-n.hsince))} taken out since ${prettyDates(n.from)}, net, which no statement covers yet.`] : []),
    foot: "The corporation whole, your TFSA, RRSP and FHSA, your chequing, the joint savings, less your cards. " + (demoShown() ? "Not the car." : "Not the car or the condo."),
    onOpen: () => openView({ type: "networth" }),
    change: up !== null ? changeWords(up, nw.date) : null });
  if (tmc) g.append(tmc);
  else {
    g.append(figCard({ label: "Household net worth", basis: n.basis }, { hero: true, label: `Household net worth, ${prettyDates(n.date)}`, value: fmtWhole$(Math.round(n.total)), about: n.est,
      series: S.household, onOpen: () => openTrendOf("household"), why: householdWhy(n),
      meta: [up !== null ? h("span", { class: "delta", text: `${upDown(up)} since ${prettyDates(nw.date)}.` }) : null,
             h("span", { class: "asof", text: "Before the tax paid to take money out of the corporation." })] }));
    const old = moneyCard({ worth: "total_market", put: "put_in_total", label: "Everything invested", nets: true,
                            foot: "The corporation's investments and yours together. Not the car, and not cash." });
    if (old) g.append(old);
  }
  out.append(balance(g));
  const pct = v => Math.round(v / n.total * 100) + "%";
  const row = (cls, label, sub, v, basis, why, part) => tapArea(h("div", { class: "row legendrow" },
    h("span", { class: "sw2 " + cls }), h("span", { class: "main" }, h("span", { class: "title", text: label }), h("span", { class: "meta", text: sub })),
    h("span", { class: "amt", text: fmtWhole$(Math.round(v)) }), basisDot(basis, why)), `${label}, ${fmtWhole$(Math.round(v))}. Show in detail`, () => { save("sumpart", part); render(); window.scrollTo(0, 0); });
  const oneDate = new Set(Object.values(((SNAP.networth || {}).now || {}).personal_dates || { x: n.from })).size === 1;
  const valueWord = oneDate ? `${monthDay(n.from)} value` : "latest values";
  const persSub = n.aboutNow ? `${pct(n.pers)} · about now` : n.since ? `${pct(n.pers)} · ${valueWord} + ${fmtWhole$(Math.round(n.since))} put in to ${monthDay(n.date)}` : `${pct(n.pers)} · ${valueWord}`;
  out.append(h("section", { class: "section" }, h("h2", { text: "Breakdown" }),
    h("div", { class: "card glass splitcard" },
      meter([{ value: n.corp, cls: "s0", label: "Corporation" }, { value: n.pers, cls: "s1", label: "TFSA, RRSP, FHSA" }, { value: n.cash || 0, cls: "grey", label: "Cash, less cards" }]),
      h("div", { class: "list flat" },
        row("s0", "Corporation", `${pct(n.corp)} · ${n.aboutNow ? "about now" : "at market, " + monthDay(n.date)}`, n.corp, n.corpBasis,
            (n.aboutNow ? [`About now: ${n.corpNote}.`] : [`At ${prettyDates(n.date)}.`]).concat(["Its investments and chequing, plus money on its way from chequing to Questrade, less what it owes on its Visa.", "Before the tax paid to take money out of the corporation, and before a payroll remittance still to be paid."]), "corporation"),
        row("s1", "TFSA, RRSP, FHSA", persSub, n.pers, n.aboutNow ? (n.persLabel || "estimate") : n.since ? "estimate" : Object.entries(((SNAP.networth || {}).now || {}).personal_dates || {}).some(([a, d]) =>
              ((regOf(a) || {}).values || []).some(v => v[0] === d && basisOf(v[2]) !== "verified")) ? "recorded" : (n.persBasis || nw.personal_label),
            n.aboutNow ? [`About now: ${n.persNote}.`] : [oneDate ? `Their values at ${prettyDates(n.from)}, from each account's own Questrade statement${n.persBasis ? "" : " (or a reading you sent from this page)"}.`
                     : `Each at its latest value: ${Object.entries(((SNAP.networth || {}).now || {}).personal_dates || {}).map(([a, d]) => `${({ "qt-tfsa": "TFSA", "qt-rrsp": "RRSP", "qt-fhsa": "FHSA" })[a]} ${monthDay(d)}`).join(", ")}, from each account's own Questrade statement (or a reading you sent from this page).`,
             n.since ? `Plus ${fmtWhole$(Math.round(n.since))} you put in between then and ${prettyDates(n.date)}, from your Registered Contributions tab and this page. How their investments moved since is not known until the next statements, so this is an estimate.` : ""], "personal"),
        n.cash ? tapArea(h("div", { class: "row legendrow" }, h("span", { class: "sw2 grey" }),
          h("span", { class: "main" }, h("span", { class: "title", text: "Cash, less cards" }), h("span", { class: "meta", text: `${pct(n.cash)} · ${monthDay(n.cashFrom || n.date)}` })),
          h("span", { class: "amt", text: (n.cash < 0 ? "−" : "") + fmtWhole$(Math.round(Math.abs(n.cash))) }),
          basisDot(n.cashBasis || "recorded", [n.cashNote ? sentence(plainWords(n.cashNote)) : `At ${prettyDates(n.cashFrom || n.date)}.`,
            "Your chequing from its statements, the joint savings from the bank's list, counted whole, less what your personal cards owed" +
              (demoShown() ? "." : ": the MBNA from its statements, the others from YNAB.")])),
          `Cash, less cards, ${fmtWhole$(Math.round(n.cash))}. Show in detail`, () => openView({ type: "networth", view: "cash" })) : null)),
      h("p", { class: "foot", text: "Choose either line to see it in detail." })));
  { const y = ytdCard(); if (y) out.append(y); }
  const g2 = h("div", { class: "figs" });
  if (!tmc) { const rt = returnsCard(); if (rt) g2.append(rt); }
  if (g2.children.length) out.append(balance(g2));
  return out;
}

const YTD_NAMES = { "work income": "Income", "corporate expenses": "Corporate expenses", "personal spending": "Personal spending", "invested": "Invested" };
const YTD_ORDER = Object.keys(YTD_NAMES);
function ytdTitle(m) {
  const y = (SNAP && SNAP.ytd) || {}, name = YTD_NAMES[m] || m;
  return /\d{4}/.test(y.months || "") && String(y.months).startsWith("February") && String(y.months).includes("January") ? `${name}, ${y.year}` : `${name} so far`;
}
function ytdWhen(y) { return /\d{4}/.test(y.months) ? `${y.months} · against the same months a year before` : `${y.months} ${y.year} · against ${Number(y.year) - 1}`; }
const YTD_WHAT = { "work income": "Deposits, in the year of the work they pay for.",
                   "corporate expenses": "What the corporation spent.",
                   "personal spending": "Your everyday cost of living, from YNAB.",
                   "invested": "The corporation's, your TFSA, RRSP, FHSA and the joint savings." };
function sameMonths(one) { return one ? "the same month" : "the same months"; }
function ytdRise(thisY, lastY, change, one) {
  if (thisY === "" || lastY === "" || thisY === undefined || lastY === undefined) return "";
  const before = money(lastY), diff = change !== undefined && change !== "" ? money(change) : money(thisY) - before;
  if (Math.round(diff) === 0) return `The same as ${sameMonths(one)} a year before (${compact(before, "$", true)}).`;
  return `${compact(Math.abs(diff), "$", true)} ${diff >= 0 ? "more" : "less"} than ${sameMonths(one)} a year before (${compact(before, "$", true)}).`;
}
function ytdWhy(r) {
  const y = (SNAP && SNAP.ytd) || {}, inv = r.measure === "invested";
  const ch = r.change === "" ? null : money(r.change);
  const parts = (y.rows || []).filter(p => p.measure === r.measure && p.part);
  return [ch === null || Math.round(ch) === 0 ? "" : `${ch > 0 ? "Up" : "Down"} ${fmtWhole$(Math.round(Math.abs(ch)))} on the same months a year before.`,
          inv && r.share_this_year ? `${r.share_this_year}% of income${r.share_last_year ? `, against ${r.share_last_year}% the same months a year before` : ""}.`
            : inv && r.share_last_year ? `${r.share_last_year}% of income the same months a year before.` : "",
          r.note && !inv ? r.note.replace(/^./, c => c.toUpperCase()) + "." : "",
          r.months && r.months !== y.months ? `Counted ${r.months}, past the other lines: the deposits YNAB has seen since the last statement count until the statement comes.` : "",
          `${plainSource(r.source)}.`]
    .concat(parts.map(p => `${p.part.replace(/^./, c => c.toUpperCase())}: ${fmtWhole$(Math.round(money(p.this_year)))} against ${fmtWhole$(Math.round(money(p.last_year)))}.`))
    .filter(Boolean);                                       // the share since the start is What you invest's, one tap away
}
function ytdCard() {
  const y = (SNAP && SNAP.ytd) || {};
  if (!(y.rows || []).length) return ytdWaiting();
  const at = m => YTD_ORDER.includes(m) ? YTD_ORDER.indexOf(m) : YTD_ORDER.length;
  const lines = y.rows.filter(r => !r.part).sort((a, b) => at(a.measure) - at(b.measure));
  const prev = Number(y.year) - 1;
  const list = h("div", { class: "list flat" });
  for (const r of lines) {
    if (r.this_year === "") continue;                        // nothing to show for this year: no line, never "$0"
    const ch = r.change === "" ? null : money(r.change), pct = r.change_pct !== "" ? Number(r.change_pct) : null;
    const word = ch === null ? "" : Math.round(ch) === 0 ? "no change"
      : `${ch > 0 ? "▲" : "▼"}\u00a0${pct !== null && Math.abs(pct) >= 0.05 ? Math.abs(pct).toFixed(1) + "%" : fmtWhole$(Math.round(Math.abs(ch)))}`;
    const name = YTD_NAMES[r.measure] || r.measure, amt = fmtWhole$(Math.round(money(r.this_year)));
    const share = r.measure === "invested" && r.share_this_year !== "" && r.share_this_year !== undefined ? `${r.share_this_year}% of income` : "";
    const further = r.months && r.months !== y.months ? ` · ${String(r.months).replace(/^February( \d{4})? to /, "to ").replace(/(\d+) (?=[A-Z])/, "$1\u00a0")}` : "";
    const meta = (r.last_year === "" ? "" : `${prev}: ${fmtWhole$(Math.round(money(r.last_year)))}`) + (word ? ` · ${word}` : "") + further;
    const row = h("div", { class: "row ytdrow" },
      h("span", { class: "main" }, h("span", { class: "title", text: name }), h("span", { class: "meta", text: meta })),
      h("span", { class: "amt" }, amt, share ? h("span", { class: "share", text: share }) : ""), basisDot(r.basis, ytdWhy(r)));
    const spoken = `${name}, ${amt}${share ? ", " + share : ""}; ${r.last_year === "" ? "" : `${prev}, ${fmtWhole$(Math.round(money(r.last_year)))}; `}${ch === null ? "" : Math.round(ch) === 0 ? "no change" : `${ch > 0 ? "up" : "down"} ${pct !== null && Math.abs(pct) >= 0.05 ? Math.abs(pct).toFixed(1) + " percent" : fmtWhole$(Math.round(Math.abs(ch)))}`}. Show month by month`;
    list.append(tapArea(row, spoken, () => openView({ type: "ytd", measure: r.measure })));
  }
  if (!list.children.length) return ytdWaiting();          // rows, but none with a figure for this year (the fifth review)
  return h("section", { class: "section" }, h("h2", { text: "This year against last" }),
    h("div", { class: "card glass" }, h("p", { class: "ytdcap", text: ytdWhen(y) }), list),
    h("p", { class: "foot", text: "Choose a line to see it month by month." }));
}

function ytdWaiting() {
  const B = (SNAP && SNAP.saving) || {};
  if (!(B.years || []).length || !B.life || B.life.pct === undefined) return null;
  const row = h("div", { class: "row ytdrow" },
    h("span", { class: "main" }, h("span", { class: "title", text: "Invested" }), h("span", { class: "meta", text: `Since ${B.since}` })),
    h("span", { class: "amt", text: pctText(B.life.pct) }),
    basisDot(B.basis, [`Since ${B.since}: ${pctText(B.life.pct)} of everything the corporation earned was invested.`, `${plainSource(B.source)}.`, B.note]));
  return h("section", { class: "section" }, h("h2", { text: "This year against last" }),
    h("div", { class: "card glass" }, h("p", { class: "ytdcap", text: "Not every statement is read yet" }),
      h("div", { class: "list flat" }, tapArea(row, `Invested since ${B.since}, ${pctText(B.life.pct)}. Show what you invest`, () => openView({ type: "saving" })))),
    h("p", { class: "foot", text: "This year is compared once every statement and YNAB is read. Choose Invested to see what you invest, year by year." }));
}

function ytdMore(m, y) {
  const lastMonth = (((y.months_rows || []).filter(x => x.measure === m && !x.part).pop()) || {}).this_month || "";
  if (m === "work income" && SNAP && SNAP.income && (SNAP.income.years || {})[y.year]) {
    const through = SNAP.income.years[y.year].through, running = SNAP.income.years[y.year].so_far;
    return ["Income", through && lastMonth && through !== lastMonth
      ? `Every year, month by month. It counts to ${keyLabel(through, true)}; this page, to ${keyLabel(lastMonth, true)}.`
      : `Every year, month by month${running ? ", and what this one is expected to reach" : ""}.`, "income", y.year];
  }
  if (m === "personal spending" && ((SNAP && SNAP.spending) || {}).months) {
    const now = new Date(), here = `${now.getFullYear()}-${pad(now.getMonth() + 1)}`;   // this month on the phone's clock, not UTC's
    void here;
    return ["What you spend", "This year so far, January included, and where it goes: by category, by group and month by month.", "spending"];
  }
  const B = (SNAP && SNAP.saving) || {};
  if (m === "invested" && (B.years || []).length && B.life && B.life.pct !== undefined) {
    const row = B.years.find(z => z.year === y.year);
    const crosses = lastMonth && lastMonth.slice(0, 4) !== String(y.year);
    const lm = lastMonth ? keyLabel(lastMonth, true).replace(/ \d{4}$/, "") : "";
    return ["What you invest", `Your Income and Investment tab, by calendar year${crosses ? `, January ${y.year} to December, not February to January`
      : `: every contribution you have typed${lm && lm !== "December" ? `, any after ${lm} included` : ""}; January too`}; not the joint savings${row && row.pct !== null && row.pct !== undefined ? `. It shows ${pctText(row.pct)} for ${y.year}` : ""}. Each year since ${B.years[0].year}${B.years[0].year !== String(B.since) ? `, and the share since ${B.since}` : ""}.`, "saving"];
  }
  return null;
}
function renderYtd() {
  const y = (SNAP && SNAP.ytd) || {}, m = VIEW.measure, name = YTD_NAMES[m] || m, prev = Number(y.year) - 1;
  const r = (y.rows || []).find(x => x.measure === m && !x.part);
  const p = h("div", { class: "page narrow" });
  p.append(head(ytdTitle(m), YTD_WHAT[m] || ""));          // "so far" or its year, so it is not taken for the fuller page of the same name
  if (!r || r.this_year === "") { p.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "Not available yet." }))); return p; }
  const top = h("div", { class: "trend-top" },
    h("div", { class: "ftop" }, h("span", { class: "l", text: ytdWhen(y) }), basisDot(r.basis, [r.note && m !== "invested" ? r.note.replace(/^./, c => c.toUpperCase()) + "." : "", `${plainSource(r.source)}.`].filter(Boolean))),
    h("div", { class: "v rounded", text: fmtWhole$(Math.round(money(r.this_year))) }));
  const mr = (y.months_rows || []).filter(x => x.measure === m && !x.part), one = mr.length === 1;
  const rise = ytdRise(r.this_year, r.last_year, r.change, one);
  if (rise) top.append(h("div", { class: "fmeta rise", text: rise }));
  const has = v => v !== "" && v !== undefined;
  if (m === "invested" && has(r.share_this_year))
    top.append(h("div", { class: "fmeta", text: `${r.share_this_year}% of income${has(r.share_last_year) ? `, against ${r.share_last_year}% ${sameMonths(one)} a year before` : ""}.` }));
  else if (m === "invested" && has(r.share_last_year))   // as the dot says it (the eighth review)
    top.append(h("div", { class: "fmeta", text: `${r.share_last_year}% of income ${sameMonths(one)} a year before.` }));
  p.append(top);
  const v = x => x === "" || x === undefined ? "—" : fmtWhole$(Math.round(money(x)));
  if (mr.length) {
    const sec = h("section", { class: "card glass" }, h("h3", { text: "Month by month" }),
      h("div", { class: "trio" }, h("span", { text: "Month" }), h("span", { class: "tv", text: y.year }), h("span", { class: "tv", text: String(prev) }),
        mr.map(x => [h("span", { class: "ty ytdmonth", text: x.this_month.slice(0, 4) === String(y.year) ? keyLabel(x.this_month, true).replace(/ \d{4}$/, "") : keyLabel(x.this_month, true) }), h("span", { class: "tv", text: v(x.this_year) }), h("span", { class: "tv faint", text: v(x.last_year) })]),
        h("span", { class: "ty", text: "Total" }), h("span", { class: "tv ytdtotal", text: v(r.this_year) }), h("span", { class: "tv faint ytdtotal", text: v(r.last_year) })));
    sec.append(h("p", { class: "small muted", text: (m === "work income" ? "Each month is the money that arrived in it, as Income shows it. January's deposits belong to the year before, as your accountant counts them. "
      : mr.length && mr[mr.length - 1].this_month.slice(0, 4) !== String(y.year)
        ? "It runs February to January, as Income's year does, so every line covers the same months. "
        : "It starts in February, as Income does, so every line covers the same months; January is left out of both years. ")
      + "Each figure is rounded to the dollar, so the months can add to a dollar off the total." }));
    p.append(sec);
  }
  const parts = (y.rows || []).filter(x => x.measure === m && x.part);
  if (parts.length) p.append(h("section", { class: "card glass" }, h("h3", { text: "What it is made of" }),
    h("div", { class: "list flat ytdparts" }, parts.map(x => h("div", { class: "row amtrow" },
      h("span", { class: "main" }, h("span", { class: "title", text: x.part.replace(/^./, c => c.toUpperCase()) }),
        h("span", { class: "meta", text: `${prev}: ${v(x.last_year)}${x.note ? " · " + x.note : ""}` })),
      h("span", { class: "amt", text: v(x.this_year) }), basisDot(x.basis, [`${plainSource(x.source)}.`]))))));
  const more = ytdMore(m, y);
  if (more) {
    const row = h("div", { class: "row plain" }, h("span", { class: "main" }, h("span", { class: "title link", text: more[0] }), h("span", { class: "meta", text: more[1] })), icon("chevR"));
    p.append(h("div", { class: "list glass ytdmore" }, tapArea(row, `${more[0]}. ${more[1]}`, () => openView(more[3] ? { type: more[2], year: more[3] } : { type: more[2] }))));
  }
  p.append(h("p", { class: "foot", text: `${plainSource(r.source)}. Whole months only.` }));
  return p;
}

function pctText(v) { return Math.round(Number(v) * 100) + "%"; }
function runningYear(y) { return Number(y) >= new Date().getFullYear(); }
function yearAt(y) { return runningYear(y) ? `${y} so far` : `End of ${y}`; }          // a card's or page's label
function yearIn(y) { return runningYear(y) ? `in ${y} so far` : `at the end of ${y}`; } // inside a sentence
const RETURNS_SIDES = {
  undefined: { inKey: "in", valKey: "value", label: "What you put in, and what it is worth",
               what: "every dollar the corporation and you moved into investments",
               foot: "The corporation's investments and yours together. Not the car, and not cash." },
  corp: { inKey: "corp_in", valKey: "corp_value", label: "What the corporation put in, and what it is worth",
          what: "every dollar the corporation moved into its investments",
          foot: "The corporation's investments only. Not its chequing account." },
  personal: { inKey: "personal_in", valKey: "personal_value", label: "What you put in, and what it is worth",
              what: "every dollar you put into your TFSA, RRSP and FHSA",
              foot: "Your TFSA, RRSP and FHSA. Not the car, and not cash." },
};

const MONEY_HUE = { put: "s0", worth: "s1", all: "s2" };

function moneyCard(opts) {
  const S = (SNAP && SNAP.series) || {}, worth = S[opts.worth], put = S[opts.put], all = opts.all ? S[opts.all] : null;
  if (!worth || !worth.points.length) return null;
  const o = ov(opts.worth) || { label: opts.label, basis: worth.basis };
  const last = k => { const p = (S[k] || {}).points; return p && p.length ? p[p.length - 1] : null; };
  const lw = last(opts.worth), la = opts.all ? last(opts.all) : null;
  const head = la ? la[1] : lw[1];
  const an = (all || worth).about_now, est = !!(an && String((la || lw)[0]) >= an.date);
  const anWhy = est ? [`About now, ${prettyDates(an.date)}: the statements to ${prettyDates(an.from)}, carried to today${an.price_day ? " at VEQT's close of " + prettyDates(an.price_day) : ""}.`, `About now: ${an.note}.`, `The statements stop at ${prettyDates(an.from)}; the dashed end of the line is today's estimate, and the next statement replaces it.`] : [];
  const putLabel = opts.nets ? "Put in, less taken out" : "Put in";
  const worthLabel = opts.worthLabel || (all ? "Invested" : "What it is worth");
  const sers = [];
  if (all) sers.push({ ...all, label: "All of it", cls: MONEY_HUE.all });
  sers.push({ ...worth, label: worthLabel, cls: MONEY_HUE.worth }, { ...put, label: putLabel, cls: MONEY_HUE.put });
  const money$ = v => v == null ? "—" : fmtWhole$(Math.round(v));
  const rows = (key, S2) => {
    const get = lab => { const s2 = S2.find(x => x.label === lab); if (!s2) return null;
                         const p = s2.points.find(q => q[0] === key); return p ? p[1] : null; };
    const iOf = lab => sers.findIndex(x => x.label === lab);
    const a = all ? get("All of it") : null;
    const w = get(worthLabel);
    const pv = get(putLabel);
    const out = [];
    if (all) out.push({ swatch: iOf("All of it"), name: "All of it", value: money$(a) });
    out.push({ swatch: iOf(worthLabel), name: all ? "Invested" : "Worth", value: money$(w) });
    if (pv != null && pv < 0) out.push({ swatch: iOf(putLabel), name: "Taken out more than put in", value: money$(-pv) });
    else out.push({ swatch: iOf(putLabel), name: "Put in", value: money$(pv) });
    if (w != null && pv != null && pv > 0) out.push({ name: "Growth", value: money$(w - pv), cls: "up" });
    if (all && a != null && w != null) out.push({ name: "Cash", value: money$(a - w), cls: "cash" });
    return out;
  };
  const body = chart(sers, { form: "line", unit: "$", height: 128, legend: true, tip: rows });
  return figCard(o, { hero: true, label: opts.label, value: fmtWhole$(Math.round(head)), body, about: est, change: opts.change,
    basis: est ? "estimate" : opts.basis, why: est ? anWhy.concat(opts.why || [], opts.whyMore || []) : opts.whyMore ? (opts.why || whyLines(o)).concat(opts.whyMore) : opts.why,
    onOpen: opts.onOpen || (() => openView({ type: "trend", keys: [opts.all, opts.worth, opts.put].filter(Boolean), title: opts.label,
      hues: [opts.all && MONEY_HUE.all, MONEY_HUE.worth, MONEY_HUE.put].filter(Boolean) })),
    meta: (opts.meta || []).concat([h("span", { class: "asof", text: opts.foot })]) });
}

function returnsCard(side) {
  const B = (SNAP && SNAP.returns) || {}, K = RETURNS_SIDES[side];
  if (!(B.years || []).length || !K) return null;
  const r = B.years[B.years.length - 1];
  if (r[K.inKey] === null || r[K.inKey] === undefined || r[K.valKey] === null || r[K.valKey] === undefined) return null;
  const put = money(r[K.inKey]), val = money(r[K.valKey]), gain = val - put;
  const why = [runningYear(r.year) ? `${r.year} so far: the year is still running, so this is its latest statement.` : `At the end of ${r.year}.`,
               `${plainSource(B.source)}.`,
               `What you put in is ${K.what}; what it is worth is what those investments were worth at that date.`,
               "The gap between the two is worked out from them.", B.note];
  const body = h("div", {},
    meter([{ value: put, cls: "s0", label: "Put in" }, { value: Math.max(0, gain), cls: "s1", label: "Growth" }]),
    h("div", { class: "legend3" },
      h("span", {}, h("span", { class: "sw2 s0" }), "Put in ", h("b", { text: compact(put, "$") })),
      h("span", {}, h("span", { class: "sw2 s1" }), gain >= 0 ? "Growth " : "Fallen ", h("b", { text: compact(Math.abs(gain), "$") }))));
  return figCard({ label: K.label, basis: B.basis }, {
    hero: true, label: K.label, value: fmtWhole$(Math.round(val)), why, body,
    onOpen: () => openView({ type: "returns" }),
    meta: [h("span", { class: "delta", text: `${gain >= 0 ? "Worth" : "Down"} ${compact(Math.abs(gain), "$")} ${gain >= 0 ? "more than you put in" : "on what you put in"}, ${yearIn(r.year)}.` }),
           h("span", { class: "asof", text: K.foot })] });
}

function incomeVsLastYear() {
  const I = (SNAP && SNAP.income) || {}, wy = I.work_year || String(new Date().getFullYear()), cur = (I.years || {})[wy];
  if (!cur || !I.same_months_last_year) return "";
  const d = money(I.same_months_this_year || cur.total) - money(I.same_months_last_year);
  const now = new Date(), here = `${now.getFullYear()}-${pad(now.getMonth() + 1)}`;
  const ms = cur.months || [], n = (I.same_months || []).length || (I.same_months_this_year && ms.filter(x => x[0] < here).length) || ms.length, sm = sameMonths(n === 1);
  if (Math.round(d) === 0) return `The same as ${sm} of ${Number(wy) - 1}`;
  return `${d >= 0 ? "Up" : "Down"} ${compact(Math.abs(d), "$", true)} on ${sm} of ${Number(wy) - 1}`;
}
function summaryCorp() {
  const out = h("div", { class: "page" }), S = (SNAP && SNAP.series) || {};
  const g = h("div", { class: "figs" });
  const cmc = moneyCard({ worth: "invest_market", put: "put_in_corp", all: "corp_market",
                          label: "The corporation",
                          foot: "All of it: its investments, its chequing account and money on its way, less the Visa owed." });
  if (cmc) g.append(cmc);
  else { const cm = ov("corp_market");
         if (cm) g.append(figCard(cm, { hero: true, series: S.corp_market, onOpen: () => openTrendOf("corp_market"), meta: [deltaOf(S.corp_market, "corp_market")] })); }
  out.append(balance(g));
  const g2 = h("div", { class: "figs" });
  const inc = ov("income");
  const exp = ((SNAP && SNAP.income) || {}).expected;
  if (inc) g2.append(figCard(inc, { label: inc.label.replace("Income into the corporation", "Income").replace(/ so far$/, ""), series: S.income, onOpen: () => openView({ type: "income" }),
    meta: [h("span", { class: "asof" }, exp ? h("span", { class: "expect" }, h("span", { class: "bd estimate", "aria-hidden": "true" }), `~${compact(money(exp.total), "$")} expected by Jan 31`) : (incomeVsLastYear() || "Every year, by month"))] }));
  const { hours: whc } = workRateCards();      // (its Pay per hour card went with step 7 of the base-pay job)
  if (whc) g2.append(whc);
  const cs = ov("cra_sent");
  if (cs) {
    const C = (SNAP && SNAP.cra_sent) || {};
    const card = figCard(cs, { label: String(cs.label || "").replace(/ so far$/, ""), series: S.cra_sent, onOpen: () => openView({ type: "cra" }),
      meta: [h("span", { class: "asof", text: `Payroll and tax · CRA to ${monthDay(C.through || cs.as_of)}` })] });
    card.classList.add("cra");
    g2.append(card);
  }
  if (g2.children.length === 4 && cs) g2.classList.add("cra-last");
  out.append(balance(g2));
  return out;
}
function workRateCards() {
  const out = {}, S = (SNAP && SNAP.series) || {};
  const wh = ov("work_hours");
  const lagNote = o => daysFrom(o.mgh_through || o.as_of) < -35 ? `MGH counted to ${monthDay(o.mgh_through || o.as_of)}` : "";
  if (wh) out.hours = figCard(wh, { label: wh.label.replace(/ · .*/, ""), value: wholeValue(wh.value) + " h", series: S.work_hours, onOpen: () => openView({ type: "work", metric: "hours" }),
    meta: [h("span", { class: "asof", text: lagNote(wh) || "By year, by place" })] });
  return out;
}

const MOVE_STATE = {
  arrived: { word: "On the statement", cls: "off" },
  paid: { word: "Paid", cls: "off" },
  left: { word: "On its way", cls: "ok" },
  waiting: { word: "Waiting for the statement", cls: "unk" },
  late: { word: "Not on the statement", cls: "act" },
  explained: { word: "Explained", cls: "off" },
};
const MOVE_ORDER = { late: 0, left: 1, waiting: 2, explained: 3, arrived: 4, paid: 4 };
function moveMeta(m) {
  const month = iso => new Date(iso + "T12:00:00").toLocaleString("en-CA", { month: "long" });
  const today = new Date().toLocaleDateString("en-CA");      // his own day (en-CA is YYYY-MM-DD), not UTC's
  const doc = m.to === "cra-rp" ? "CRA's account" : "the statement";
  const from = m.from === "scotia-corp-chq" && m.kind !== "sweep" ? "the corporation" : "chequing";
  return m.status === "arrived"
      ? `Sent ${monthDay(m.sent)}${m.arrived_on !== m.sent ? `, in ${doc} ${monthDay(m.arrived_on)}` : ""}`
    : m.status === "paid" ? `Sent ${monthDay(m.sent)}, left ${from} ${monthDay(m.left_on)}`
    : m.status === "left" ? `Sent ${monthDay(m.sent)}, left ${from} ${monthDay(m.left_on)}`
    : m.status === "explained" ? `Sent ${monthDay(m.sent)}, explained`
    : m.status === "late" ? `Sent ${monthDay(m.sent)}; ${m.to === "cra-rp" ? "CRA's account since does" : "the statements filed since do"} not show it`
    : m.filed_to && m.filed_to >= m.expected_by ? `Sent ${monthDay(m.sent)}; not in ${m.to === "cra-rp" ? "CRA's account" : "the statements"} to ${monthDay(m.filed_to)}; the next will show it if it landed late`
    : m.expected_by < today ? `Sent ${monthDay(m.sent)}; ${m.to === "cra-rp" ? "CRA's next download" : `${month(m.expected_by)}'s statement`} will show it`
    : `Sent ${monthDay(m.sent)}, should land by ${monthDay(m.expected_by)}`;
}
const MOVE_SHORT = { arrived: "Landed", paid: "Paid", left: "On its way", waiting: "Waiting", late: "Not shown", explained: "Explained" };
const MOVE_CRA = { arrived: "At CRA", waiting: "Waiting", late: "Not at CRA" };
function moveRow(m, title, short) {
  const base = MOVE_STATE[m.status] || { word: m.status, cls: "ok" };
  const s = short ? { cls: base.cls, word: (m.to === "cra-rp" && MOVE_CRA[m.status]) || MOVE_SHORT[m.status] || base.word } : base;
  return h("div", { class: "row plain" },
    h("span", { class: "main" }, h("span", { class: "title", text: title }), h("span", { class: "meta", text: moveMeta(m) })),
    h("span", { class: "est-wrap" }, h("span", { class: "cchip " + s.cls, text: s.word }),
      basisDot(m.label, [plainWords(m.note) + ".", `Logged in ${plainWords(m.source)}.`])));
}
function movesSection(accts, title, nowName, rowName) {
  const M = (SNAP && SNAP.moves) || {};
  const mine = (M.moves || []).filter(m => accts.includes(m.to) || accts.includes(m.from));
  if (!mine.length) return null;
  const shown = mine.slice().reverse().sort((x, y) => (MOVE_ORDER[x.status] ?? 4) - (MOVE_ORDER[y.status] ?? 4)).slice(0, 8);
  const rows = shown.map(m => moveRow(m, `${fmtWhole$(Math.round(money(m.amount)))} ${accts.includes(m.to) ? "into" : "out of"} ${rowName}`, true));
  const weakest = weakestLabel(shown.map(m => m.label), "recorded");
  const sec = h("section", { class: "card glass" },
    h("div", { class: "ftop" }, h("h3", { text: title }),
      basisDot(weakest, ["What was logged the day it was sent, matched to the statement that later shows it: the same amount to the cent, within the business days that route has taken before. A row not yet on a statement rests on the log alone.",
                            `${plainSource(M.source || "")}.`])),
    h("div", { class: "list flat" }, rows));
  const an = accts.length === 1 && (((SNAP && SNAP.about_now) || {}).accounts || {})[accts[0]];
  if (an) sec.append(nowLine({ statement_value: an.base, statement_date: an.base_date, on_its_way: 0, now: an.now, now_label: an.label || "estimate", note: an.note, reading_time: an.reading_time || "" }, nowName, !an.reading_time));
  return sec;
}

function nowLine(nowRow, nowName, withPrice) {
  return h("div", { class: "list flat" }, h("div", { class: "row plain" },
    h("span", { class: "main" }, h("span", { class: "title", text: `${nowName}, about now` }),
      h("span", { class: "meta", text: (nowRow.reading_time ? `Questrade's own figure, ${prettyDates(nowRow.reading_time.slice(0, 10))} at ${nowRow.reading_time.slice(11, 16)}`
        : `From ${fmtWhole$(Math.round(money(nowRow.statement_value)))} on ${prettyDates(nowRow.statement_date)}`
        + (money(nowRow.on_its_way) ? `, ${fmtWhole$(Math.round(money(nowRow.on_its_way)))} on its way` : ""))
        + (nowRow.reading_time && nowRow.now_label === "verified" ? "" : ", plus what was sent since") })),
    h("span", { class: "est-wrap" }, h("span", { class: "amt", text: fmtWhole$(Math.round(money(nowRow.now))) }),
      basisDot(nowRow.now_label, [nowRow.note + ".", withPrice ? "Carried at VEQT's latest price." : ""].filter(Boolean)))));
}


function owedRule(all) {
  const legacy = !all.some(m => m.kind === "owed" && "owed_now" in m);
  const owes = m => m.kind === "owed" && (legacy ? ["waiting", "late"].includes(m.status) && !m.left_on : m.owed_now === "yes");
  return { owes, pending: m => m.kind === "owed" && !owes(m) && ["waiting", "late", "left"].includes(m.status) };
}
function owedByCorpCard() {
  const M = (SNAP && SNAP.moves) || {};
  const all = M.moves || [], rule = owedRule(all), owed = all.filter(rule.owes), pending = all.filter(rule.pending);
  const total = money(M.owed_total || 0), nf = Number(M.owed_foreign || 0);
  if (!owed.length && !pending.length && !(total > 0) && !nf) return null;
  const order = { late: 0, waiting: 1, explained: 2, left: 3 };
  const sorted = xs => xs.slice().reverse().sort((x, y) => (order[x.status] ?? 4) - (order[y.status] ?? 4));
  const shown = sorted(owed).concat(sorted(pending));
  const labels = shown.map(m => m.label).concat(M.owed_label ? [M.owed_label] : []);
  const weakest = weakestLabel(labels, "recorded");
  const one = shown.length === 1;
  const rowOf = m => {
    const cur = (String(m.source || "").match(/\(in ([A-Z]{3})\)$/) || [])[1];
    const what = prettyDates(String(m.source || "").replace(/^ledger\/corp-expenses\.csv: /, "").replace(/^the year tab's \d{4}-\d{2}: /, "")
      .replace(/^the web page: /, "").replace(/ \(in [A-Z]{3}\)$/, ""));
    const amt = cur ? `${money(m.amount).toFixed(2)} ${cur}` : fmt$(money(m.amount));
    const st = m.status === "late" && m.left_on ? ["not arrived", "overdue"] : m.status === "late" ? ["late", "overdue"]
      : m.status === "left" ? ["on its way", ""] : !rule.owes(m) ? ["may not be owed", "warnword"] : null;
    return h("div", Object.assign({ class: "row plain" }, rule.owes(m) ? { "data-owed": "1" } : {}),
      h("span", { class: "main" }, h("span", { class: "title", text: capFirst(what) }),
        h("span", { class: "meta" }, m.left_on ? `Paid ${monthDay(m.sent)}, paid back ${monthDay(m.left_on)}` : `Paid ${monthDay(m.sent)}`,
          st ? " · " : null, st ? h("span", { class: st[1], text: st[0] }) : null)),
      h("span", { class: "est-wrap" }, h("span", { class: "amt", text: amt }),
        one || (!st && basisOf(m.label) === basisOf(weakest)) ? null : basisDot(m.label, [sentence(plainWords(m.note))])));
  };
  const whole = owed.length === 1 && !nf && Math.abs(money(owed[0].amount) - total) < 0.005;
  const foot = !(total > 0) && !nf ? "" : whole ? ""
    : nf ? (total > 0 ? `${fmt$(total)} owed to you now, and ${nf === 1 ? "one" : nf} in another currency.` : `Owed to you now: ${nf === 1 ? "one expense" : nf + " expenses"} in another currency.`)
    : `${fmt$(total)} owed to you now.`;
  const owesYou = owed.length || total > 0 || nf;
  return h("section", { class: "card glass" },
    h("div", { class: "ftop" }, h("h3", { text: owesYou ? "The corporation owes you" : "Not yet settled with the corporation" }),
      basisDot(weakest, ["What you paid for the corporation yourself, from your receipts and the page, until the corporation's transfer that pays it back arrives in your chequing or the savings. It is due the day you paid.",
                          "Not the shareholder loan on the balance sheet, which is a car allowance and the card's cash back.",
                          nf ? "One in another currency has its dollars known when it is paid back." : "",
                          one ? `${capFirst(plainWords(shown[0].note))}.` : ""])),
    owed.length ? h("div", { class: "list flat owedrows" }, sorted(owed).map(rowOf)) : null,
    foot ? h("p", { class: "foot", text: foot }) : null,
    pending.length && owesYou ? h("div", { class: "owedsub", text: "Not yet settled" }) : null,
    pending.length ? h("div", { class: "list flat owedrows" }, sorted(pending).map(rowOf)) : null);
}

function readingFlagCard(f) {
  const name = ({ "qt-tfsa": "TFSA", "qt-rrsp": "RRSP", "qt-fhsa": "FHSA" })[f.account] || f.account;
  const what = ({ "qt-tfsa": "tfsa-value", "qt-rrsp": "rrsp-value", "qt-fhsa": "fhsa-value" })[f.account];
  const exp = String(f.expected || "").split(" to ").map(x => fmtWhole$(Math.round(money(x))));
  const text = `${fmtWhole$(Math.round(money(f.value)))} is far from what your statements say, ~${exp.join(" to ")}. Mistyped? Correct it. `
    + "If it is right (a market fall, or money moved that was not logged), tap It is right. Until then the figures above leave it out.";
  return h("section", { class: "card glass readflag" },
    h("div", { class: "ftop" }, h("h3", { text: `Your ${name} reading of ${monthDay(f.date)} looks mistyped` }),
      basisDot("recorded", ["What you typed on this page, checked against your Questrade statements.",
                            "It is left out of the figures above until you correct it or say it is right."])),
    h("p", { class: "foot", text }),
    h("div", { class: "acts" },
      h("button", { class: "btn tinted", type: "button", onclick: () => startCorrect({ kind: "reading", id: f.entry, fields: { what, date: f.date, value: f.value }, summary: `${name} ${f.value}` }, "numbers") }, "Correct it"),
      h("button", { class: "btn gray", type: "button", onclick: () => submit("answer", { question: "reading-" + f.entry, answer: "The reading is right.", resolution: "reading-right" }, "", "Marked right.") }, "It is right")));
}

const ACCOUNTS = [["qt-tfsa", "TFSA"], ["qt-rrsp", "RRSP"], ["qt-fhsa", "FHSA"]];
function regOf(a) { return (SNAP && SNAP.registered && SNAP.registered.accounts && SNAP.registered.accounts[a]) || null; }
function leftBasis(acct) { return acct.left_basis || (basisOf(acct.room_basis) === "estimate" ? "estimate" : "recorded"); }
function roomWhy(acct) {
  return ["The year's room, less what has gone in this year." + (leftBasis(acct) === "estimate" ? " An estimate, because the year's limit is not yet confirmed on CRA's site." : ""),
          `The room is ${BASIS_NAME[basisOf(acct.room_basis)] ? BASIS_NAME[basisOf(acct.room_basis)].toLowerCase() : acct.room_basis}: ${plainWords(acct.room_note)}`,
          `What went in is recorded: ${plainSource(SNAP.registered.source).replace(/^From /, "")}.`];
}
function lastValue(acct) { const v = (acct && acct.values) || []; return v.length ? v[v.length - 1] : null; }
function roomBar(put, room) {
  const f = room > 0 ? Math.min(1, Math.max(0, put / room)) : 0;
  const bar = h("div", { class: "meter roombar", role: "img", "aria-label": `${fmtWhole$(Math.round(put))} put in of ${fmtWhole$(Math.round(room))}` });
  if (put > 0) bar.append(h("span", { class: "mseg", style: `flex-grow:${f};background:hsl(${Math.round(120 * f)} 72% 47%)` }));
  if (f < 1) bar.append(h("span", { class: "mseg rest", style: `flex-grow:${1 - f}` }));
  return bar;
}

const MONTH_FULL = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
function salaryCard(sal, S) {
  const paid = money(sal.value), target = money(sal.rrsp_target), expected = sal.expected ? money(sal.expected) : null;
  const yr = (sal.as_of || "").slice(0, 4), nextYr = sal.rrsp_year, left = Number(sal.months_left || 0);
  const whole = Math.max(target, expected || 0, paid) || 1;
  const bar = h("div", { class: "meter salbar", role: "img", "aria-label": `${fmtWhole$(Math.round(paid))} paid of ${fmtWhole$(Math.round(target))}` });
  bar.append(h("span", { class: "mseg s0", style: `flex-grow:${paid / whole}` }));
  if (expected && expected > paid) bar.append(h("span", { class: "mseg s0 planned", style: `flex-grow:${(expected - paid) / whole}` }));
  const short = expected !== null ? target - expected : 0;
  if (short > 0.5) bar.append(h("span", { class: "mseg gap", style: `flex-grow:${short / whole}` }));
  else if (!expected && target > paid) bar.append(h("span", { class: "mseg rest", style: `flex-grow:${(target - paid) / whole}` }));
  const firstLeft = Number((sal.as_of || "").slice(5, 7));   // the month after the last one paid, 0-based
  const span = left > 0 ? (left === 1 ? MONTH_FULL[firstLeft] : `${MONTH_FULL[firstLeft]} to December`) : "";
  const room = sal.rrsp_limit ? ` is the full ${fmtWhole$(Number(sal.rrsp_limit))}` : " is full";
  const why = [(sal.last_pay ? `To ${MONTH_FULL[Number((sal.last_pay_month || sal.last_pay).slice(5, 7)) - 1]}'s pay, ${sal.last_pay > todayISO() ? "which goes out" : "paid"} ${prettyDates(sal.last_pay)}.` : `Paid to ${prettyDates(sal.as_of)}.`) + ` ${plainSource(sal.source)}.`,
    expected ? `Expected for ${yr}: what is paid, and ${left} month${left === 1 ? "" : "s"} still to come${money(sal.monthly) > 0 ? ` at ${fmtWhole$(Math.round(money(sal.monthly)))}` : ""}, an estimate until they are paid.` : "",
    `${fmtWhole$(Math.round(target))} fills ${nextYr}'s RRSP room${sal.rrsp_limit ? " of " + fmtWhole$(Number(sal.rrsp_limit)) : ""} from your salary alone. The room is ${sal.rrsp_rate ? sal.rrsp_rate + "%" : "a share"} of ${yr}'s salary after your employment expenses; any consulting income adds room on top and never lowers the salary.`
    + (basisOf(sal.rrsp_target_basis) === "estimate" ? ` An estimate: it takes this year's employment expenses to be last year's.` : "")];
  let note = null;
  if (paid >= target - 0.5) note = ["ok", `Fills ${nextYr}'s RRSP room`];
  else if (expected !== null && short > 0.5 && left > 0)
    note = ["short", `${fmtWhole$(Math.ceil(short / left))} more ${left > 1 ? "a month" : "in " + span} fills ${nextYr}'s RRSP room`];
  else if (expected !== null && short > 0.5) note = ["short", `${fmtWhole$(Math.round(short))} short of filling ${nextYr}'s RRSP room`];
  else if (expected !== null) note = ["ok", `On track to fill ${nextYr}'s RRSP room`];
  else note = ["", `The salary that fills ${nextYr}'s RRSP room`];
  const noteParts = [sal.rrsp_target_basis, paid >= target - 0.5 || expected === null ? null : (sal.expected_basis || "estimate")]
    .filter(Boolean);
  const noteBasis = noteParts.length ? weakestLabel(noteParts, "estimate") : null;
  const noteEl = h("div", { class: "salnote" + (note[0] ? " " + note[0] : "") }, h("span", { text: note[1] }),
    basisDot(noteBasis || "estimate", [why[1],expected !== null ? `The payroll plan pays ${fmtWhole$(Math.round(expected))} this year${short > 0.5 ? `, ${fmtWhole$(Math.round(short))} short of filling ${nextYr}'s RRSP room` : expected - target > 0.5 ? `, ${fmtWhole$(Math.round(expected - target))} more than ${nextYr}'s RRSP room needs` : ""}.` : "",
      short > 0.5 && sal.monthly_needed && span ? `Pay ${fmtWhole$(Number(sal.monthly_needed))}${left > 1 ? " a month" : ""} for ${span}${money(sal.monthly) > 0 ? `, ${fmtWhole$(Number(sal.monthly_needed) - Math.round(money(sal.monthly)))} more than now,` : ","} and ${nextYr}'s RRSP room${room}.` : "",
      why[2]]));
  const D = (SNAP && SNAP.dividends) || {}, dp = D.paid || {};
  const dThis = money(dp[yr]) || 0, dn = D.next;
  const nextWords = dn ? `next due ${dn.date.slice(0, 4) === yr ? monthDay(dn.date) : prettyDates(dn.date)}${dn.set ? `, ${fmtWhole$(Math.round(money(dn.amount)))}` : ""}` : "";
  const divBasis = dn && dn.set && basisOf(dn.label) === "estimate" ? "estimate" : "recorded";
  const divLine = (Object.keys(dp).length || dn) ? h("div", { class: "divrow" }, h("span", {},
    "Dividends: ", [dThis ? `${fmtWhole$(Math.round(dThis))} paid in ${yr}` : nextWords ? "" : `none paid yet in ${yr}`, nextWords].filter(Boolean).join("; ")),
    basisDot(divBasis, [D.source ? plainSource(D.source) + "." : "", dn && !dn.set ? `The one due ${prettyDates(dn.date)} has no amount set yet.` : "",
      ...Object.keys(dp).filter(k => k < yr && money(dp[k])).sort().reverse().map(k => `${k}: ${fmtWhole$(Math.round(money(dp[k])))}.`)])) : null;
  const card = h("div", { class: "fig hero glass tappable salcard" },
    h("div", { class: "ftop" }, h("span", { class: "l", text: `Your pay, ${yr}` }), basisDot(sal.basis, [why[0], "Before tax and deductions."]),
      h("span", { class: "chev-go", "aria-hidden": "true" }, icon("chevR"))),
    h("div", { class: "salhead" }, h("span", { class: "v rounded", text: fmtWhole$(Math.round(paid)) }),
      h("span", { class: "salof" }, sal.last_pay > todayISO() ? "salary of " : "salary paid of ", h("b", { text: fmtWhole$(Math.round(target)) }))),
    bar, noteEl, divLine,
    null);
  tapArea(card, `Your salary, ${fmtWhole$(Math.round(paid))} ${sal.last_pay > todayISO() ? "with the pay going out" : "paid"} of ${fmtWhole$(Math.round(target))}. Open`, () => openTrendOf("salary"));
  return card;
}

function summaryPersonal() {
  const out = h("div", { class: "page" }), S = (SNAP && SNAP.series) || {};
  const g = h("div", { class: "figs" });
  const pmLast = (((S.personal_market || {}).points) || []).slice(-1)[0];
  const pmc = moneyCard({ worth: "personal_market", put: "put_in_personal", label: "Your registered accounts",
                          nets: true, whyMore: ["Your TFSA, RRSP and FHSA. Not the car, and not cash."],
                          foot: pmLast && !(S.personal_market || {}).about_now ? `At ${monthDay(pmLast[0])}, from the statements` : "" });
  if (pmc) g.append(pmc);
  const AN = (SNAP && SNAP.about_now) || {}, anA = AN.accounts || {};
  const aboutNow = !!(S.personal_market || {}).about_now && ACCOUNTS.every(([a]) => !regOf(a) || anA[a]);
  const vals = ACCOUNTS.map(([a, n]) => [a, n, aboutNow && anA[a] ? [AN.date, money(anA[a].now), anA[a].label || "estimate"] : lastValue(regOf(a))]).filter(x => x[2]);
  const tabTo = ACCOUNTS.map(([a]) => (regOf(a) || {}).last_row || "").sort().pop();
  if (vals.length) {
    const at = vals[0][2][0], total = vals.reduce((s2, x) => s2 + x[2][1], 0);
    const same = vals.every(x => x[2][0] === at);
    const y = SNAP.registered.year || new Date().getFullYear();   // the summary's year, not the phone's clock (P10, P2)
    const withRoom = vals.filter(([a]) => regOf(a) && regOf(a).room_this_year !== undefined && regOf(a).left !== undefined);
    const rows = h("div", { class: "list flat regrows" }, vals.map(([a, n, v], i) => {
      const acct = regOf(a) || {}, hasRoom = acct.room_this_year !== undefined && acct.left !== undefined;
      const room = money(acct.room_this_year), put = money(acct.this_year), left = money(acct.left) || 0;
      return h("button", { class: "row regrow", type: "button", onclick: ev => { ev.stopPropagation(); openView({ type: "account", account: a }); } },
        h("span", { class: "main" }, h("span", { class: "regname" }, h("span", { class: "sw2 s" + i }), n),
          h("span", { class: "regval rounded" }, aboutNow && basisOf(v[2]) === "estimate" ? h("span", { class: "about", text: "~" }) : null, fmtWhole$(Math.round(v[1])))),
        hasRoom ? h("span", { class: "regyear" }, roomBar(put, room),
          h("span", { class: "small muted" }, left > 0.5 ? h("b", { text: `${fmtWhole$(Math.round(left))} left` }) : h("b", { class: "regfull", text: "Full" }),
            ` for ${y}`)) : h("span", {}),
        icon("chevR"));
    }));
    const since = ACCOUNTS.reduce((s2, [a]) => s2 + (money((regOf(a) || {}).since_value) || 0), 0);
    const roomBasis = withRoom.some(([a]) => leftBasis(regOf(a)) === "estimate") ? "estimate" : "recorded";
    const weakest = weakestLabel(vals.map(x => x[2][2]).concat(withRoom.length ? [roomBasis] : []), "recorded");
    const anyReading = vals.some(x => basisOf(x[2][2]) !== "verified");
    const why = aboutNow ? [(ACCOUNTS.some(([a2]) => (anA[a2] || {}).reading_time) ? "Questrade's own figures where it has read them since VEQT's last close; otherwise the statements, what you logged since, and VEQT's price." : "About now: the statements, what you logged since, and VEQT's price."),
                            ...vals.map(([a, n]) => `${n}: ${anA[a].note}.`)]
      : [same ? `At ${prettyDates(at)}.` : "Each at its latest value: " + vals.map(([a, n, v]) => `${n} ${prettyDates(v[0])}`).join(", ") + ".",
         "From each account's own Questrade statement, or a value you read off Questrade and sent from this page (Add › A reading).",
         since > 0 ? `${fmtWhole$(Math.round(since))} more has gone in since ${anyReading ? "these values" : "the statements"}.`
           : since < 0 ? `${fmtWhole$(Math.round(-since))} more has come out than gone in since ${anyReading ? "these values" : "the statements"}.` : ""];
    if (withRoom.length) why.push(`The bar is what has gone into each account in ${y}, against its room for the year, counted${tabTo ? " to " + prettyDates(tabTo) : ""} from your Registered Contributions tab${withRoom.some(([a]) => (regOf(a).waiting || []).length) ? " and this page" : ""}.`,
      ...withRoom.map(([a, n]) => `${n}: ${roomWhy(regOf(a))[1]}`));
    const name = aboutNow ? "Each account" : same ? `Each account, ${monthDay(at)}` : "Each account, latest values";
    g.append(figCard({ label: name, basis: weakest },
      { hero: true, noValue: !!pmc && aboutNow, label: name, value: fmtWhole$(Math.round(total)), about: aboutNow, why, body: rows }));
  }
  const flags = ((SNAP.registered || {}).reading_flags || []).map(readingFlagCard);
  let g2 = g;
  if (flags.length) { out.append(balance(g)); for (const f of flags) out.append(f); g2 = h("div", { class: "figs" }); }
  const sal = ov("salary");
  if (sal && sal.rrsp_target) g2.append(salaryCard(sal, S));
  else if (sal) g2.append(figCard(sal, { label: sal.label.replace("Salary paid", "Your salary"), series: S.salary, onOpen: () => openTrendOf("salary"),
    meta: [h("span", { class: "asof", text: "Before tax and deductions" })] }));
  const sp = ov("spending");
  const spendable = ((SNAP && SNAP.spending) || {}).months;
  if (sp) g2.append(figCard(sp, { label: "Spending", onOpen: spendable ? () => openView({ type: "spending" }) : null,
    meta: [h("span", { class: "asof", text: "A month, lately" })] }));
  const car = vehicleCard(); if (car) g2.append(car);
  out.append(balance(g2));
  const owedCard = owedByCorpCard();
  if (owedCard) out.append(owedCard);
  const ins = insuranceRow();
  if (ins) out.append(ins);
  return out;
}

function policies() { return ((SNAP && SNAP.policies) || {}).policies || []; }
const policyHeld = p => /^in force/i.test(p.status);
const policyGap = p => /gap/i.test(p.status);
function insuranceRow() {
  const pols = policies();
  if (!pols.length) return null;
  const held = pols.filter(policyHeld).length, gaps = pols.filter(policyGap).length;
  const ended = pols.filter(x => !policyHeld(x) && !/none/i.test(x.status) && !policyGap(x));
  const warn = [gaps ? (gaps === 1 ? "1 gap" : `${gaps} gaps`) : "",
                ended.length === 1 ? `1 ${String(ended[0].status).split(/[\s(,;]/)[0].toLowerCase()}` : ended.length ? `${ended.length} not in force` : ""].filter(Boolean).join(" · ");
  return h("div", { class: "list glass" }, h("button", { class: "row plain", type: "button", onclick: () => openView({ type: "insurance" }) },
    h("span", { class: "main" }, h("span", { class: "title", text: "Insurance" }),
      h("span", { class: "meta" }, held ? `${held} held` : "None held", warn ? " · " : null, warn ? h("span", { class: "warnword", text: warn }) : null)),
    h("span", { class: "trail" }, icon("chevR"))));
}
function renderInsurance() {
  const p = h("div", { class: "page narrow" }), pols = policies();
  p.append(head("Insurance"));
  const per = f => ({ monthly: "a month", quarterly: "a quarter", annual: "a year", yearly: "a year" })[f] || f;
  const said = x => sentence(plainWords((/\((.*)\)\s*$/.exec(x.label || "") || [])[1] || "").replace(/\bAlvin has\b/g, "you have").replace(/\bAlvin's\b/g, "your").replace(/\bAlvin\b/g, "you"));
  const name = x => String(x.kind || "").replace(/^./, c => c.toUpperCase());
  const row = (x, meta, chip, warn) => h("div", { class: "row plain" },
    h("span", { class: "main" }, h("span", { class: "title", text: name(x) }), meta ? h("span", { class: "meta" + (warn ? " warnword" : ""), text: meta }) : null),
    h("span", { class: "est-wrap" }, chip, basisDot(x.label, [x.insurer ? `${x.insurer}.` : "", said(x)])));
  const heldRows = pols.filter(policyHeld).map(x => row(x, [String(x.insurer || "").replace(/\s*\(.*\)\s*$/, ""),
    money(x.premium) ? `${fmtWhole$(Math.round(money(x.premium)))} ${per(x.premium_frequency)}` : "",
    x.payer === "maypc" ? "the corporation pays" : x.payer === "alvin" ? "you pay" : ""].filter(Boolean).join(" · ")));
  const notRows = pols.filter(x => !policyHeld(x)).map(x => row(x,
    /none/i.test(x.status) ? (/unconfirmed/i.test(x.label) ? "Not confirmed" : "") : capFirst(prettyDates(String(x.status).replace(/\s*\(.*\)\s*$/, ""))),
    policyGap(x) ? h("span", { class: "chip orange", text: "Gap" }) : null, !/none/i.test(x.status)));
  if (heldRows.length) p.append(h("section", { class: "section" }, h("h2", { text: "Held" }), h("div", { class: "list glass" }, heldRows)));
  if (notRows.length) p.append(h("section", { class: "section" }, h("h2", { text: "Not held" }), h("div", { class: "list glass" }, notRows)));
  if (!pols.length) p.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "Not available yet." })));
  p.append(h("p", { class: "foot", text: "As your insurance record lists them. Tell a session when an insurer or a premium changes." }));
  return p;
}

function vehicleCard() {
  const V = (SNAP && SNAP.vehicle) || {};
  const last = (V.readings || [])[(V.readings || []).length - 1];
  if (!last) return null;
  const y = (V.per_year || [])[(V.per_year || []).length - 1];
  return figCard({ label: V.name, basis: V.basis }, {
    label: V.name, value: Math.round(last.km).toLocaleString("en-CA") + " km",
    why: [`At ${prettyDates(last.date)}.`, `${plainSource(V.source)}.`, V.note],
    onOpen: () => openView({ type: "vehicle" }),
    meta: [h("span", { class: "asof", text: (V.held || []).length ? "A reading you sent looks mistyped: open to answer"
      : y ? `${y.km.toLocaleString("en-CA")} km in ${y.year}` : `At ${prettyDates(last.date)}` })] });
}



const CARD_STATE = {
  ACT: { word: "Needs you", cls: "act" },
  MISSED: { word: "Missed", cls: "act" },
  UNKNOWN: { word: "Not known", cls: "unk" },
  "CHECK FIRST": { word: "Check first", cls: "unk" },
  "NOT ELIGIBLE": { word: "Not eligible", cls: "off" },
  "ON TRACK": { word: "On track", cls: "ok" },
  WATCH: { word: "Watching", cls: "ok" },
  DONE: { word: "Done", cls: "off" },
  EXPLAINED: { word: "Settled", cls: "off" },
  ASKED: { word: "Asked", cls: "off" },
};
const CARD_ITEM = {
  "minimum-spend": "Spending for its welcome bonus", "spend-record": "What it has been charged",
  "ynab-link": "YNAB's link to the bank",
  "annual-fee": "Its yearly fee", "close-by": "Whether to keep it", points: "Points", gap: "Something to settle",
  "you-told-us": "Something you sent", nothing: "Nothing to watch",
  "stale-note": "A note that closes nothing",
  "next-card": "Worth opening",
  "keep-until": "The day it is safe to close", "first-fee-refund": "Asking the first year's fee back",
  "fee-while-kept": "A fee worth paying to keep it",
};
function cardItemName(item) {
  return CARD_ITEM[item] || String(item || "").replace(/-/g, " ").replace(/^./, c => c.toUpperCase());
}
function cardChip(status, item) {
  const s = CARD_STATE[status] || { word: status, cls: "ok" };
  const word = item === "across-cards" ? ({ UNKNOWN: "Not counted" })[status] || ""
    : item !== "next-card" ? s.word
    : ({ ACT: "Ending soon", WATCH: "Open to you", "CHECK FIRST": "Check first", "NOT ELIGIBLE": "Not eligible" })[status] || s.word;
  return word ? h("span", { class: "cchip " + s.cls, text: word }) : null;
}
function cardLead(it) {
  if (!it) return "";
  const $ = v => fmtWhole$(Math.round(Number(String(v).replace(/[$,]/g, "")) || 0));
  if (it.item === "minimum-spend" && it.need) {
    const toGo = Number(it.need) - Number(it.spent || 0);
    if (it.status === "DONE") return "Its welcome bonus is earned.";
    if (it.status === "MISSED") return `Its ${$(it.need)} was not spent in time.`;
    if (toGo <= 0) return "The spending is done; waiting for the points.";
    const more = Math.min(Math.max(0, Number(it.planned || 0) - Number(it.spent || 0)), toGo);
    return `${$(it.spent || 0)} of ${$(it.need)}${it.due ? " by " + monthDay(it.due) : ""}` + (more >= 0.5 ? `, ${$(more)} more planned.` : ".");
  }
  if (it.item === "close-by") {
    if (it.due && it.due < todayISO()) return `That day passed on ${monthDay(it.due)}.`;
    return `Keep it, or close it${it.due ? " by " + monthDay(it.due) : ""}?`;
  }
  if (it.item === "fee-while-kept") return `${$(it.figure)}${it.due ? (it.due < todayISO() ? " on " : " due ") + monthDay(it.due) : ""}, worth paying: keep the card.`;
  if (it.item === "you-told-us") return "Something you sent is not in your books yet.";
  if (it.item === "nothing") return "Nothing about it is on a date.";
  if (it.item === "annual-fee") return `${$(it.figure)} a year${it.due ? ", next on " + monthDay(it.due) : ""}.`;
  if (it.item === "points") {
    if (!it.figure) return `No ${it.unit || "points"} balance sent yet.`;
    return /cash back|money/i.test(it.unit || "")
      ? `${$(it.figure)} paid${it.due ? " " + monthDay(it.due) : ""}; since, not known.`
      : `${money(it.figure) !== null ? Math.round(money(it.figure)).toLocaleString("en-CA") : it.figure} ${it.unit || "points"}.`;
  }
  const m = /^[\s\S]*?\.(?=\s|$)/.exec(String(it.note || ""));
  return m ? m[0] : String(it.note || "");
}
function spendBar(it, bare) {
  const need = Number(it.need), spent = Number(it.spent || 0), planned = Number(it.planned || 0);
  if (!need) return null;
  const room = Math.max(0, need - spent);
  const extra = Math.min(Math.max(0, planned - spent), room * 0.92);
  const bar = meter([{ value: spent, cls: "s0", label: "Charged so far" },
                     { value: extra, cls: "s1 planned", label: "Planned, not yet charged" }], need);
  const money$ = v => fmtWhole$(Math.round(v));
  if (bare) return h("div", { class: "spendbar" }, bar);
  return h("div", { class: "spendbar" }, bar,
    h("div", { class: "legend3" },
      h("span", {}, h("span", { class: "sw2 s0" }), "Charged ", h("b", { text: money$(spent) })),
      planned > spent ? h("span", {}, h("span", { class: "sw2 s1 planned" }), "Planned ",
                          h("b", { text: money$(Math.min(planned - spent, room)) }),
                          planned - spent > room + 1 ? h("span", { class: "muted", text: ` of ${money$(planned - spent)}` }) : null) : null,
      h("span", { class: "muted" }, "Needs ", h("b", { text: money$(need) }), it.due ? ` by ${monthDay(it.due)}` : "")));
}


function summaryCards() {
  const out = h("div", { class: "page" });
  const b = (SNAP && SNAP.cards) || {};
  if (b.failed) {
    out.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "The MacBook could not work out the card figures, so nothing here is up to date. Ask a session to look: " + b.failed })));
    return out;
  }
  const cards = b.cards || [];
  if (!cards.length) {
    out.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "No cards yet." })));
    return out;
  }
  const needs = b.needs || [];
  const named = needs.length === 1 ? cards.filter(c => c.name === needs[0]) : [];
  const one = named.length === 1 ? named[0] : null;      // two cards of one name (closed and opened again): words only
  const lead = h("div", { class: "card glass leadline" + (needs.length ? " act" : "") },
    h("p", { class: one ? "lead-go" : "" }, needs.length ? (needs.length === 1 ? `${needs[0]} needs you.` : `${needs.length} cards need you.`)
                                : "Every card is on course. Nothing needs you today.",
      one ? h("span", { class: "chev-go", "aria-hidden": "true" }, icon("chevR")) : null),
    h("p", { class: "small muted", text: "Churning means opening a card for the points it pays for joining, spending enough to earn them, and closing it before the next yearly fee. These three dates are what this page watches." }));
  if (one) tapArea(lead.querySelector("p"), `Open ${one.name}`, () => openView({ type: "card", card: one.id, title: one.name }));
  out.append(lead);

  const open = cards.filter(c => c.open), shut = cards.filter(c => !c.open);
  const cardRow = c => {
    const items = c.items || [];
    const it = items[0];
    const ms = items.find(x => x.item === "minimum-spend" && x.need && x.due >= todayISO()
                               && !["DONE", "MISSED", "EXPLAINED"].includes(x.status));
    const sec = h("section", { class: "card glass cardcard" },
      h("div", { class: "ftop" },
        h("span", { class: "l" }, h("span", { class: "cname", text: c.name }), h("span", { class: "cwhose", text: c.whose })),
        basisDot(it ? it.basis : "recorded", [it ? cardItemName(it.item) : "", it ? plainWords(it.note) : "",
                                              "Worked out on the MacBook, from what you have typed and the issuers' own pages."]),
        h("span", { class: "chev-go", "aria-hidden": "true" }, icon("chevR"))),
      h("div", { class: "cardline" }, cardChip(it ? it.status : c.status, it ? it.item : ""), h("span", { class: "clead", text: cardLead(it) })));
    if (ms) sec.append(spendBar(ms, true));
    return tapArea(sec, `${c.name}. Open`, () => openView({ type: "card", card: c.id, title: c.name }));
  };
  out.append(h("section", { class: "section" }, h("h2", { text: "Your cards" }),
    open.length ? open.map(cardRow) : h("div", { class: "card glass" }, h("p", { class: "muted", text: "No card is open." }))));

  const across = b.across || [];
  if (across.length) {
    const sec = h("section", { class: "section" }, h("h2", { text: "Across all your cards" }));
    const list = h("div", { class: "list glass" });
    for (const a of across) {
      const chip = cardChip(a.status, "across-cards");
      const r = h("button", { class: "row nextcard acrossrow", type: "button" },
        h("span", { class: "main" }, h("span", { class: "title", text: a.what.replace(/ earned$/, "") }),
          chip ? h("span", { class: "meta" }, chip) : null),
        h("span", { class: "amt", text: a.figure ? (a.unit === "CAD" ? fmtWhole$(Math.round(Number(String(a.figure).replace(/[$,]/g, "")))) : a.figure) : "" }),
        h("span", { class: "chev" }, icon("chevR")));
      const why = h("p", { class: "small muted detail", text: plainWords(a.note), hidden: true });
      r.addEventListener("click", () => { why.hidden = !why.hidden; r.classList.toggle("open", !why.hidden); });
      list.append(h("div", { class: "rowpair" }, r, why));
    }
    sec.append(list);
    out.append(sec);
  }
  const nxt = (b.next || []).filter(x => x.id);
  if (nxt.length) {
    const sec = h("section", { class: "section" }, h("h2", { text: "Worth opening next" }));
    const list = h("div", { class: "list glass" });
    const OPEN_ORDER = { ACT: 0, WATCH: 0, "CHECK FIRST": 1, "NOT ELIGIBLE": 2 };
    const ranked = nxt.map((o, i) => [o, i]).sort((p, q) => (OPEN_ORDER[p[0].status] ?? 1) - (OPEN_ORDER[q[0].status] ?? 1) || p[1] - q[1]).map(x => x[0]);
    for (const o of ranked) {
      const r = h("button", { class: "row nextcard", type: "button" },
        h("span", { class: "main" }, h("span", { class: "title", text: o.card }),
          h("span", { class: "meta" }, cardChip(o.status, "next-card"),
            / does NOT fit/.test(o.note || "") ? h("span", { class: "cchip off", text: "More than you spend" }) : null)),
        h("span", { class: "amt", text: o.figure ? fmtWhole$(Math.round(Number(String(o.figure).replace(/[$,]/g, "")))) : "Not known" }),
        h("span", { class: "chev" }, icon("chevR")));
      const why = h("p", { class: "small muted detail", text: plainWords(o.note), hidden: true });
      r.addEventListener("click", () => { why.hidden = !why.hidden; r.classList.toggle("open", !why.hidden); });
      list.append(h("div", { class: "rowpair" }, r, why));
    }
    const tail = (b.next || []).find(x => !x.id);
    sec.append(list, h("p", { class: "foot", text: "What each is worth after the fees it costs to collect its bonus. Tap one for why." + (tail ? " " + tail.note : "") }));
    out.append(sec);
  }
  if (shut.length) {
    const d = h("details", { class: "fold" }, h("summary", { text: `Cards you have closed (${shut.length})` }),
      h("div", { class: "list" }, shut.map(cardRow)));
    out.append(h("section", { class: "section" }, d));
  }
  out.append(h("p", { class: "small muted asof", text: `Worked out ${b.as_of ? prettyDates(b.as_of) : "on the MacBook"}. Nothing here is a decision: opening or closing a card is written down and waits for your yes.` }));
  return out;
}

function renderCard() {
  const b = (SNAP && SNAP.cards) || {};
  const c = (b.cards || []).find(x => x.id === VIEW.card);
  const p = h("div", { class: "page narrow" });
  if (!c) { p.append(head("Not available", "This card's figures have not arrived yet.")); return p; }
  p.append(head(c.name, c.whose === "yours" ? "Your card" : "The corporation's card"));
  for (const it of c.items || []) {
    const sec = h("section", { class: "card glass" },
      h("div", { class: "ftop" }, h("h3", { text: cardItemName(it.item) }),
        basisDot(it.basis, [it.due ? "By " + prettyDates(it.due) + "." : "", "Worked out on the MacBook."])),
      h("div", { class: "cardline" }, cardChip(it.status, it.item),
        it.figure ? h("span", { class: "camt num", text: (it.unit === "CAD" || /cash back|money/i.test(it.unit || "")
          ? fmtWhole$(Math.round(Number(String(it.figure).replace(/[$,]/g, "")))) : `${it.figure} ${it.unit || ""}`.trim()) }) : null),
      h("p", { class: "small", text: prettyDates(plainWords(it.note)) }));
    if (it.item === "minimum-spend" && it.need && it.due >= todayISO()
        && !["DONE", "MISSED", "EXPLAINED"].includes(it.status)) sec.append(spendBar(it));
    p.append(sec);
  }
  return p;
}

function renderAccount() {
  const a = VIEW.account, acct = regOf(a);
  const p = h("div", { class: "page narrow" });
  if (!acct) { p.append(head("Not available", "This account's figures have not arrived yet.")); return p; }
  const y = SNAP.registered.year || new Date().getFullYear();
  p.append(head(acct.name));
  const src = SNAP.registered.source;
  const room = money(acct.room_this_year), put = money(acct.this_year);
  const tfsa = a === "qt-tfsa";
  if (acct.room_this_year !== undefined && acct.left !== undefined) {
    const left = money(acct.left) || 0;            // models/registered-room's figure (P2)
    p.append(h("div", { class: "trend-top" },
      h("div", { class: "ftop" }, h("span", { class: "l", text: `Room left for ${y}` }), basisDot(leftBasis(acct), roomWhy(acct))),
      h("div", { class: "v rounded", text: fmtWhole$(Math.round(left)) }),
      h("div", { class: "fmeta" }, h("span", { class: "asof", text: `Counting what went in up to ${acct.last_row ? prettyDates(acct.last_row) : "now"}, the last row in your Registered Contributions tab${(acct.waiting || []).length ? ", and what you sent from here" : ""}.` + (tfsa ? " Check CRA My Account before putting money in: going over is taxed." : "") }))));
    const card = h("section", { class: "card glass roomcard" }, h("h3", { text: `This year` }),
      meter([{ value: put, cls: "s0", label: "Put in" }], room),
      h("div", { class: "legend3" },
        h("span", {}, h("span", { class: "sw2 s0" }), "Put in ", h("b", { text: fmtWhole$(Math.round(put)) }), ` of ${fmtWhole$(Math.round(room))}`),
        h("span", {}, h("span", { class: "sw2 rest" }), "Left ", h("b", { text: fmtWhole$(Math.round(left)) }))));
    if (tfsa) card.append(h("p", { class: "small muted", text: basisOf(acct.room_basis) === "verified" ? plainWords(acct.room_note)
      : `The room is what CRA's rule leaves at January 1: each year's limit since ${acct.room_since}, plus what came out before this year, less what went in before this year.` }));
    if (acct.waiting && acct.waiting.length) card.append(h("p", { class: "small muted", text: `Counted here and not yet in your Registered Contributions tab: ${acct.waiting.map(w => `${fmtWhole$(w.amount)} on ${shortDate(w.date)}`).join(", ")}.` }));
    p.append(card);
  }
  const years = acct.by_year || [];
  if (years.length) {
    const ser = { label: "Put in", unit: "$", form: "bars", basis: "recorded", source: src, points: years.map(r => [r[0], r[1]]) };
    const sec = h("section", { class: "card glass" }, h("div", { class: "ftop" }, h("h3", { text: "Every year" }), basisDot("recorded", [`${plainSource(src)}.`, "Each year's total of the rows you typed."])));
    sec.append(chart([ser], { form: "bars", unit: "$", height: 170, axis: true, hover: true }));
    const lifeRoom = acct.lifetime_room ? money(acct.lifetime_room) : null;
    const opening = (acct.opening || []).reduce((s2, o) => s2 + money(o.amount), 0);
    const net = money(acct.lifetime_used);
    const facts = [["Last year", fmtWhole$(Math.round(money(acct.last_year)))], ["This year", fmtWhole$(Math.round(put || 0))]];
    if (!lifeRoom) facts.push(["Every year", fmtWhole$(Math.round(money(acct.put_in)))]);
    sec.append(h("div", { class: "facts" }, facts.map(([k, v]) => h("div", {}, h("span", { class: "k", text: k }), h("span", { class: "fv num", text: v })))));
    if (lifeRoom) {
      sec.append(h("div", { class: "life" },
        h("div", { class: "life-h" }, h("span", { text: tfsa ? `Over its life, since ${acct.room_since}` : "Over its life" }),
          h("span", { class: "num" }, h("b", { text: fmtWhole$(Math.round(net)) }), ` of ${fmtWhole$(Math.round(lifeRoom))}`)),
        meter([{ value: net, cls: "s1", label: tfsa ? "In, less what came out" : "Put in" }], lifeRoom, "thin"),
        tfsa ? h("div", { class: "legend3" }, h("span", {}, "Put in ", h("b", { text: fmtWhole$(Math.round(money(acct.put_in))) })),
          opening ? h("span", {}, `Moved in, ${(acct.opening[0].date || "").slice(0, 4)} `, h("b", { text: fmtWhole$(Math.round(opening)) })) : null,
          h("span", {}, "Taken out ", h("b", { text: fmtWhole$(Math.round(money(acct.taken_out))) })),
          h("span", { class: "muted" }, "Room since " + acct.room_since + " ", h("b", { text: fmtWhole$(Math.round(lifeRoom)) }))) : null,
        h("p", { class: "small muted", text: tfsa ? "The bar is what went in, less what came out, against every year's limit added up. A year can take more than its own limit: room not used carries forward, and what comes out is room again the next January."
                                                    + (opening ? " Moved in is the account brought over from an earlier institution: what went in there, less what came out, not a year's contribution." : "")
                                                   : `An FHSA takes ${fmtWhole$(Math.round(lifeRoom))} over its life${money(acct.annual_limit) ? `, at most ${fmtWhole$(Math.round(money(acct.annual_limit)))} a year` : ""}.` })));
    }
    const list = h("div", { class: "list flat", hidden: true },
      years.slice().reverse().map(r => h("div", { class: "row plain" }, h("span", { class: "title", text: r[0] }),
        h("span", { class: "amt num", text: fmtWhole$(Math.round(r[1])) + (r[2] ? ` in, ${fmtWhole$(Math.round(r[2]))} out` : "") }))));
    const toggle = h("button", { class: "btn small gray", type: "button" }, "Show as a list");
    toggle.addEventListener("click", () => { list.hidden = !list.hidden; toggle.textContent = list.hidden ? "Show as a list" : "Hide the list"; });
    sec.append(h("div", { class: "trend-actions" }, toggle), list);
    p.append(sec);
  }
  const vs = acct.values || [];
  if (vs.length) {
    const lv = vs[vs.length - 1];
    p.append(h("div", { class: "list glass" },
      h("div", { class: "row plain" }, h("span", { class: "main" }, h("span", { class: "title", text: `Value at ${prettyDates(lv[0])}` }),
        h("span", { class: "meta", text: vs.length > 1 ? `${fmtWhole$(Math.round(vs[vs.length - 2][1]))} at ${prettyDates(vs[vs.length - 2][0])}` : "" })),
        h("span", { class: "est-wrap" }, h("span", { class: "amt", text: fmtWhole$(Math.round(lv[1])) }), basisDot(lv[2], [String(lv[2] || "").startsWith("verified") ? "From this account's own Questrade statement." : "A value you read off Questrade and sent from this page."])))));
  }
  const mv = movesSection([a], "Money you sent, and what the statement shows", `Your ${acct.name}`, `the ${acct.name}`);
  if (mv) p.append(mv);
  p.append(h("button", { class: "btn tinted wide", type: "button", onclick: () => startForm("registered", { account: a, direction: "contribution" }) }, `Record money into or out of your ${acct.name}`));
  p.append(h("p", { class: "foot", text: `${plainSource(src)}.${SNAP.registered.values_source ? " " + plainSource(SNAP.registered.values_source) + "." : ""} Last row ${acct.last_row ? prettyDates(acct.last_row) : "none"}. What you send from this page is counted as soon as the MacBook has it.` }));
  return p;
}


function renderSaving() {
  const B = (SNAP && SNAP.saving) || {}, p = h("div", { class: "page narrow" });
  p.append(head("What you invest", "Of what was earned, how much was put into investments."));
  if (!(B.years || []).length) { p.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "Not available yet." }))); return p; }
  const life = B.life || {}, income = money(life.income), invested = money(life.investment);
  p.append(h("div", { class: "trend-top" },
    h("div", { class: "ftop" }, h("span", { class: "l", text: `Since ${B.since}` }), basisDot(B.basis, [`${plainSource(B.source)}.`, B.note])),
    h("div", { class: "v rounded", text: pctText(life.pct) }),
    life.income !== undefined && life.investment !== undefined ? h("div", { class: "fmeta" }, h("span", { class: "asof", text: `${fmtWhole$(Math.round(invested))} invested of ${fmtWhole$(Math.round(income))} earned.` })) : ""));
  const sec = h("section", { class: "card glass" }, h("h3", { text: "Year by year" }),
    hbars(B.years.map(y => ({ key: y.year, label: y.year, value: Number(y.pct) || 0,
                              sub: `${compact(money(y.corp_invested) + money(y.personal_invested), "$")} of ${compact(money(y.corp_income), "$")}` })), pctText));
  sec.append(h("p", { class: "small muted", text: B.note }));
  p.append(sec);
  const side = h("section", { class: "card glass" }, h("h3", { text: "The corporation, and you" }));
  const rows = h("div", { class: "trio" },
    h("span", { text: "Year" }), h("span", { class: "tv", text: "The corporation" }), h("span", { class: "tv", text: "You" }),
    B.years.slice().reverse().map(y => [
      h("span", { class: "ty", text: y.year }),
      h("span", { class: "tv", text: y.corp_pct === null ? "—" : pctText(y.corp_pct) }),
      h("span", { class: "tv", text: y.personal_pct === null ? "—" : pctText(y.personal_pct) })]));
  side.append(rows, h("p", { class: "small muted", text: "The corporation's share is what it invested of what it earned before tax. Yours is what went into your TFSA, RRSP and FHSA, against your gross salary that year." }));
  p.append(side);
  p.append(h("p", { class: "foot", text: `${plainSource(B.source)}. Typed by you, or worked out by that tab's own formulas from cells you typed.` }));
  return p;
}

function renderReturns() {
  const B = (SNAP && SNAP.returns) || {}, p = h("div", { class: "page narrow" });
  p.append(head("What it is worth", "What was put in, against what it is worth. The year still running is at its latest statement."));
  if (!(B.years || []).length) { p.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "Not available yet." }))); return p; }
  const r = B.years[B.years.length - 1], put = money(r.in), val = money(r.value);
  p.append(h("div", { class: "trend-top" },
    h("div", { class: "ftop" }, h("span", { class: "l", text: yearAt(r.year) }), basisDot(B.basis, [`${plainSource(B.source)}.`, B.note])),
    h("div", { class: "v rounded", text: fmtWhole$(Math.round(val)) }),
    h("div", { class: "fmeta" }, h("span", { class: "asof", text: `${fmtWhole$(Math.round(put))} put in. ${val >= put ? `Worth ${fmtWhole$(Math.round(val - put))} more` : `Down ${fmtWhole$(Math.round(put - val))} on what was put in`}.` }))));
  const src = B.source;
  const line = (label, key) => ({ label, unit: "$", form: "line", basis: B.basis, source: src,
                                  points: B.years.filter(y => y[key] !== null && y[key] !== undefined).map(y => [y.year, money(y[key])]) });
  const sec = h("section", { class: "card glass" }, h("h3", { text: "Every year" }),
    chart([line("What it is worth", "value"), line("What was put in", "in")],
          { form: "line", unit: "$", height: 190, legend: true, axis: true, hover: true }));
  p.append(sec);
  const both = h("section", { class: "card glass" }, h("h3", { text: "The corporation, and you" }));
  const part = (name, ik, vk) => {
    const y = B.years[B.years.length - 1], pin = money(y[ik]), pv = money(y[vk]);
    if (!pin && !pv) return null;
    const grew = Math.max(0, pv - pin);
    return h("div", { class: "life" },
      h("div", { class: "life-h" }, h("span", { text: name }), h("span", { class: "num" }, h("b", { text: fmtWhole$(Math.round(pv)) }))),
      meter([{ value: pin, cls: "s0", label: "Put in" }, { value: grew, cls: "s1", label: "Growth" }]),
      h("div", { class: "legend3" },
        h("span", {}, h("span", { class: "sw2 s0" }), "Put in ", h("b", { text: fmtWhole$(Math.round(pin)) })),
        h("span", {}, h("span", { class: "sw2 s1" }), pv >= pin ? "Growth " : "Fallen ", h("b", { text: fmtWhole$(Math.round(Math.abs(pv - pin))) }))));
  };
  both.append(part("The corporation", "corp_in", "corp_value"), part("You", "personal_in", "personal_value"));
  const list = h("div", { class: "list flat", hidden: true },
    B.years.slice().reverse().map(y => h("div", { class: "row plain" }, h("span", { class: "title", text: y.year }),
      h("span", { class: "amt num", text: `${fmtWhole$(Math.round(money(y.value)))} of ${fmtWhole$(Math.round(money(y.in)))}` }))));
  const toggle = h("button", { class: "btn small gray", type: "button" }, "Show as a list");
  toggle.addEventListener("click", () => { list.hidden = !list.hidden; toggle.textContent = list.hidden ? "Show as a list" : "Hide the list"; });
  both.append(h("div", { class: "trend-actions" }, toggle), list);
  p.append(both);
  p.append(h("p", { class: "foot", text: `${plainSource(src)}. ${B.note}` }));
  return p;
}

const SPEND_DEFAULT = "this-year";
function spendDefault(B) { return spendMonths(B, SPEND_DEFAULT).length ? SPEND_DEFAULT : "12m"; }
const SPEND_SPANS = [["this-month", "This month so far", "This month"], ["3m", "Last 3 months", "3 months"], ["6m", "Last 6 months", "6 months"],
  ["12m", "Last 12 months", "12 months"], ["this-year", "This year", "This year"], ["last-year", "Last year", "Last year"], ["all", "All months", "All"]];
const SPEND_GROUPS = ["Bills", "Everyday", "Irregular", "Retired", "To sort", "Savings and investing", "Work"];
const SPEND_HUE = { Bills: "s0", Everyday: "s1", Irregular: "s2", "Savings and investing": "s3", Retired: "hatch", "To sort": "todo", Work: "grey" };
function spendGroupOf(c) { return c.group === "Saving" || c.group === "Investing" ? "Savings and investing" : c.group; }
function spendHue(g) { return SPEND_HUE[g] || "grey"; }
function spendInScope(c, scope) {
  if (scope === "burn") return c.kind === "burn" || c.kind == null;     // a kind the writer does not know is counted and named, never dropped
  if (scope === "all") return true;
  if (scope.startsWith("g:")) return spendGroupOf(c) === scope.slice(2);
  if (scope.startsWith("c:")) return c.name === scope.slice(2);
  return false;
}
function spendMonths(B, span) {
  if (/^\d{4}-\d{2}$/.test(span)) return (B.months || []).some(m => m.month === span) ? [span] : [];
  const s = (B.spans || {})[span];
  return s ? s.burn.months : [];
}
function spendSpanOk(B, span) { return /^\d{4}-\d{2}$/.test(span) ? spendMonths(B, span).length > 0 : !!(B.spans || {})[span]; }
function spendTotal(B, span, scope) {
  const months = spendMonths(B, span);
  const sent = !/^\d{4}-\d{2}$/.test(span) && (scope === "burn" || scope === "all") ? ((B.spans || {})[span] || {})[scope] : null;
  if (sent) return { months, total: money(sent.total), average: sent.average == null ? null : money(sent.average), partial: !!sent.partial };
  const idx = (B.columns || []).map((c, i) => spendInScope(c, scope) ? i : -1).filter(i => i >= 0);
  const by = Object.fromEntries((B.months || []).map(m => [m.month, m]));
  let total = 0;
  for (const k of months) {
    const m = by[k];
    if (!m) continue;
    total += scope === "burn" && m.burn != null && idx.every(i => (B.columns[i].kind || "burn") === "burn") ? money(m.burn)
           : scope === "all" && m.all != null ? money(m.all) : idx.reduce((a, i) => a + money(m.cells[i] || 0), 0);
  }
  total = Math.round(total * 100) / 100;
  return { months, total, average: months.length ? Math.round(total / months.length * 100) / 100 : null, partial: months.includes(B.in_progress) };
}
function spendByColumn(B, months, scope) {
  const want = new Set(months), out = [];
  (B.columns || []).forEach((c, i) => {
    if (!spendInScope(c, scope)) return;
    const v = (B.months || []).filter(m => want.has(m.month)).reduce((a, m) => a + money(m.cells[i] || 0), 0);
    out.push({ i, name: c.name, group: spendGroupOf(c), kind: c.kind, value: Math.round(v * 100) / 100, purpose: c.purpose || "" });
  });
  return out;
}
function spendShares(values) {
  const tot = values.reduce((a, v) => a + v, 0);
  if (!(tot > 0)) return values.map(() => 0);
  const raw = values.map(v => v / tot * 100), base = raw.map(Math.floor);
  let left = 100 - base.reduce((a, v) => a + v, 0);
  raw.map((v, i) => [v - base[i], i]).sort((a, b) => b[0] - a[0]).forEach(([, i]) => { if (left > 0) { base[i] += 1; left -= 1; } });
  return base;
}
function shareWords(p, raw) { return raw > 0 && p === 0 ? "under 1%" : `${p}%`; }
function spendSpanWords(B, months, span) {
  if (!months.length) return "";
  const a = months[0], b = months[months.length - 1], soFar = b === B.in_progress;
  const mon = k => keyLabel(k).replace(".", "");
  if (months.length === 1) return soFar ? `${keyLabel(a, true).replace(/ \d{4}$/, "")} so far` : keyLabel(a, true);
  const end = `${mon(b)} ${b.slice(0, 4)}${soFar ? " so far" : ""}`;
  if (span === "all" && B.first_day && B.first_day.slice(0, 7) === a) return `From ${monthDay(B.first_day)} to ${end}`;
  return a.slice(0, 4) === b.slice(0, 4) ? `${mon(a)} to ${end}` : `${mon(a)} ${a.slice(0, 4)} to ${end}`;
}
function spendWhy(B, months) {
  const now = B.in_progress, partial = months.includes(now);
  return ["From YNAB, where you sort each line yourself." + (B.read_day ? ` Read ${monthDay(B.read_day)}.` : ""),
          partial && B.partial_to ? `${keyLabel(now, true).replace(/ \d{4}$/, "")} is counted to ${monthDay(B.partial_to)}.` : "",
          "A month counts as whole once YNAB is read in the month after it."];
}
function spendScopeWords(B, scope, short) {
  if (scope === "burn") return "Cost of living";
  if (scope === "all") return short ? "Everything" : "Everything YNAB counts";
  if (scope.startsWith("g:")) return short && scope.length > 20 ? scope.slice(2).split(" ")[0] : scope.slice(2);
  const n = scope.slice(2);
  return short && n.length > 18 ? n.slice(0, 17) + "…" : short ? n : `Only ${n}`;
}
function spendPulls(B, V, redraw, withScope) {
  const spans = [SPEND_SPANS.map(([v, w]) => [v, w]), (B.years || []).map(y => [y, y])].filter(g => g.length);
  const span = V.span, scope = V.scope;
  const spanShort = (SPEND_SPANS.find(x => x[0] === span) || [span, span, span])[2];
  const line = h("div", { class: "pulls" }, pullDown(spanShort, spans, span, v => { V.span = v; redraw(); }, "Months", { active: span !== spendDefault(B) }));
  if (withScope) {
    const groups = SPEND_GROUPS.filter(g => g !== "To sort" && g !== "Work" && (B.columns || []).some(c => spendGroupOf(c) === g));
    const sg = [[["burn", "Cost of living"], ["all", "Everything YNAB counts"]], groups.map(g => ["g:" + g, g])];
    if (V.lastCat && (B.columns || []).some(c => c.name === V.lastCat)) sg.push([["c:" + V.lastCat, `Only ${V.lastCat}`]]);
    line.append(pullDown(spendScopeWords(B, scope, true), sg, scope, v => { V.scope = v; redraw(); }, "Categories", { active: scope !== "burn" }));
  }
  return line;
}
function spendCheckChoices(B, V) {
  const said = [];
  if (!spendSpanOk(B, V.span)) { V.span = spendDefault(B); said.push(`The months chosen are not in YNAB's figures any more, so ${V.span === SPEND_DEFAULT ? "this year so far is" : "the last 12 months are"} shown.`); }
  if (V.scope && V.scope.startsWith("c:") && !(B.columns || []).some(c => c.name === V.scope.slice(2))) {
    said.push(`${V.scope.slice(2)} is not one of YNAB's categories any more (renamed or removed there), so the cost of living is shown.`);
    V.scope = "burn";
  }
  if (V.scope && V.scope.startsWith("g:") && !(B.columns || []).some(c => spendGroupOf(c) === V.scope.slice(2))) { V.scope = "burn"; }
  return said;
}

function donut(slices, centre, onPick) {
  const R = 128, W = 24, C = 140, n = ++RING_N;
  const box = h("div", { class: "ring" });
  const tot = slices.reduce((a, s) => a + Math.max(0, s.value), 0);
  const svg = sv("svg", { viewBox: "0 0 280 280", role: "img", "aria-label": slices.map(s => `${s.label} ${fmtWhole$(Math.round(s.value))}`).join(", ") });
  svg.append(sv("defs", {}, sv("pattern", { id: `ring-hatch-${n}`, width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
    sv("rect", { class: "hatch-ground", width: 6, height: 6 }), sv("rect", { class: "hatch-line", width: 3, height: 6 }))));
  const live = slices.filter(s => s.value > 0);
  if (live.length === 1) {
    const c = sv("circle", { class: "arc " + live[0].cls, cx: C, cy: C, r: R, "data-key": live[0].key });
    if (live[0].cls === "hatch") c.setAttribute("stroke", `url(#ring-hatch-${n})`);
    svg.append(c);
  } else if (tot > 0) {
    const gap = 2 / R;                                   // two points of arc, in radians at the band's middle
    let a0 = -Math.PI / 2;
    for (const s of live) {
      const span = s.value / tot * 2 * Math.PI, a1 = a0 + span;
      if (span > gap) {
        const p = a => [C + R * Math.cos(a), C + R * Math.sin(a)];
        const [x0, y0] = p(a0 + gap / 2), [x1, y1] = p(a1 - gap / 2), big = span - gap > Math.PI ? 1 : 0;
        const arc = sv("path", { class: "arc " + s.cls, d: `M${x0.toFixed(2)},${y0.toFixed(2)} A${R},${R} 0 ${big} 1 ${x1.toFixed(2)},${y1.toFixed(2)}`, "data-key": s.key });
        if (s.cls === "hatch") arc.setAttribute("stroke", `url(#ring-hatch-${n})`);
        if (onPick) arc.addEventListener("click", ev => { ev.stopPropagation(); onPick(s.key); });
        svg.append(arc);
      }
      a0 = a1;
    }
  }
  for (const a of svg.querySelectorAll(".arc")) a.setAttribute("stroke-width", W);
  box.append(svg, h("div", { class: "mid" }, centre));
  return box;
}

function spendParts(B, months, scope, mode) {
  const cols = spendByColumn(B, months, scope);
  let items;
  if (mode === "groups") {
    const by = {};
    for (const c of cols) { const g = by[c.group] || (by[c.group] = { key: "g:" + c.group, name: c.group === "Work" ? "Work, paid back later" : c.group, group: c.group, value: 0, order: SPEND_GROUPS.indexOf(c.group) }); g.value += c.value; }
    items = Object.values(by).map(g => ({ ...g, value: Math.round(g.value * 100) / 100, cls: spendHue(g.group) }));
  } else items = cols.map(c => ({ key: "c:" + c.name, name: c.name, group: c.group, value: c.value, order: c.i, cls: spendHue(c.group), purpose: c.purpose }));
  const out = items.filter(x => x.value > 0.005).sort((a, b) => b.value - a.value || a.order - b.order);
  const back = items.filter(x => x.value < -0.005).sort((a, b) => a.value - b.value || a.order - b.order);
  let named = out, fold = [];
  if (mode !== "groups") {
    const todo = out.filter(x => x.group === "To sort"), work = out.filter(x => x.group === "Work");
    const rest = out.filter(x => x.group !== "To sort" && x.group !== "Work");
    const keep = rest.length <= 5 ? rest.length : rest.length === 6 ? 4 : 5;
    named = rest.slice(0, keep);
    fold = rest.slice(keep).concat(work);
    if (fold.length === 1) { named = named.concat(fold); fold = []; }
    named = named.concat(todo).sort((a, b) => b.value - a.value || a.order - b.order);
  }
  const foldValue = Math.round(fold.reduce((a, x) => a + x.value, 0) * 100) / 100;
  const slices = named.map(x => ({ key: x.key, label: x.name, value: x.value, cls: x.cls })).concat(fold.length ? [{ key: "fold", label: "Everything else", value: foldValue, cls: "grey" }] : []);
  slices.sort((a, b) => b.value - a.value);
  if (mode !== "groups") {
    let k = 0;
    const own = {};
    for (const sl of slices) if (!["todo", "hatch", "grey"].includes(sl.cls)) { sl.cls = "r" + Math.min(k++, 4); own[sl.key] = sl.cls; }
    for (const x of named) if (own[x.key]) x.cls = own[x.key];
  }
  const went = Math.round(out.reduce((a, x) => a + x.value, 0) * 100) / 100, came = Math.round(-back.reduce((a, x) => a + x.value, 0) * 100) / 100;
  return { named, fold, foldValue, back, slices, went, came };
}

function spendBreakdown(B, V, months, span, mode, opts) {
  opts = opts || {};
  const wrap = h("div", { class: "spendbreak" });
  const scope = V.scope;
  const T = /^\d{4}-\d{2}$/.test(span) ? spendTotalMonth(B, span, scope) : spendTotal(B, span, scope);
  const P = spendParts(B, months, scope, mode);
  const label = opts.label || `What you spent · ${spendSpanWords(B, months, span)}`;
  const card = h("section", { class: "card glass ringcard" }, h("div", { class: "ftop" }, h("span", { class: "l", text: label }), basisDot(B.basis, spendWhy(B, months))));
  if (!months.length || (!P.went && !P.came)) {
    card.append(h("p", { class: "muted ringnone", text: span === "this-month" || (months.length === 1 && months[0] === B.in_progress) ? "Nothing yet this month." : "Nothing in these months." }));
    wrap.append(card);
    return wrap;
  }
  const rows = {};
  const shares = spendShares(P.slices.map(s => s.value));
  const shareOf = Object.fromEntries(P.slices.map((s, i) => [s.key, [shares[i], s.value]]));
  const net = T.total;
  const centre = h("div", { class: "ringmid", "aria-live": "polite" });
  const setCentre = key => {
    clear(centre);
    const sl = key && P.slices.find(x => x.key === key);
    if (sl) centre.append(h("div", { class: "ringname", text: sl.label.replace(/\//g, "/\u200b") }), h("div", { class: "v rounded", text: fmtWhole$(Math.round(sl.value)) }),
      h("div", { class: "fmeta", text: shareWords(...(shareOf[sl.key] || [0, 0])) }));
    else {
      centre.append(h("div", { class: "v rounded", text: fmtWhole$(Math.round(Math.abs(net))) }));
      if (net < 0) centre.append(h("div", { class: "fmeta", text: "came back" }));   // append(null) writes "null"
    }
  };
  setCentre(null);
  let chosen = null;
  const pick = key => {
    const row = rows[key], on = chosen !== key;
    chosen = on ? key : null;
    for (const [k, r] of Object.entries(rows)) { r.classList.toggle("on", !!(on && row && k === key)); r.classList.toggle("dim", !!(on && row && k !== key)); }
    for (const a of card.querySelectorAll(".arc")) a.classList.toggle("dim", on && a.getAttribute("data-key") !== key);
    setCentre(chosen);
    if (on && row && row.hidden && foldMore) foldMore.click();
  };
  if (P.went > 0) card.append(donut(P.slices, centre, k => pick(k === "fold" ? "fold" : k)));
  else card.append(h("div", { class: "ringnone" }, centre));
  const list = h("div", { class: "list flat spendlist" });
  const rowOf = (x, foldSw) => {
    const sh = shareOf[x.key] || [Math.round(x.value / (P.went || 1) * 100), x.value];
    const todo = x.group === "To sort";
    const amt = h("span", { class: "amt", text: fmtWhole$(Math.round(x.value)) });
    const kids = [h("span", { class: "sw2 " + (todo ? "blank" : foldSw ? "grey" : x.cls) }),
      h("span", { class: "main" }, h("span", { class: "title", text: x.name }),
        h("span", { class: "meta", text: todo ? "Not sorted yet in YNAB" : foldSw ? "In everything else" : shareWords(sh[0], sh[1]) })),
      todo ? h("span", { class: "est-wrap" }, amt, h("span", { class: "sdot ask", role: "img", "aria-label": "To sort in YNAB" })) : amt];
    let row;
    if (mode === "groups") {
      row = h("div", { class: "row legendrow spendrow" }, ...kids, h("span"));
      if (x.group !== "Work") tapArea(row, `${x.name}, ${fmtWhole$(Math.round(x.value))}. Show its categories`, () => { V.sview = "categories"; V.scope = "g:" + x.group; V.redraw(); });
    } else {
      row = h("div", { class: "row legendrow spendrow" }, ...kids, icon("chevR"));
      tapArea(row, `${x.name}, ${fmtWhole$(Math.round(x.value))}. Open`, () => openSpendCategory(B, V, x.name, span));
    }
    rows[x.key] = row;
    return row;
  };
  for (const x of P.named) list.append(rowOf(x));
  let foldMore = null;
  if (P.fold.length) {
    const sub = P.fold.map(x => { const r = rowOf(x, true); r.hidden = true; return r; });
    const fsh = shareOf.fold || [0, P.foldValue];
    foldMore = h("button", { class: "row legendrow spendrow rowfold", type: "button" }, h("span", { class: "sw2 grey" }),
      h("span", { class: "main" }, h("span", { class: "title link", text: "Everything else" }), h("span", { class: "meta", text: `${plural(P.fold.length, "category", "categories")} · ${shareWords(fsh[0], fsh[1])}` })),
      h("span", { class: "amt", text: fmtWhole$(Math.round(P.foldValue)) }), icon("chevD"));
    foldMore.addEventListener("click", () => { sub.forEach(r => { r.hidden = false; }); foldMore.remove(); delete rows.fold; });
    rows.fold = foldMore;
    list.append(foldMore, ...sub);
  }
  card.append(list);
  if (P.came > 0 && P.went > 0) card.append(h("p", { class: "foot", text: `${fmtWhole$(Math.round(P.went))} went out and ${fmtWhole$(Math.round(P.came))} came back.` }));
  wrap.append(card);
  if (P.back.length) {
    const bl = h("div", { class: "list glass" }, P.back.map(x => {
      const row = h("div", { class: "row amtrow" }, h("span", { class: "main" }, h("span", { class: "title", text: x.name }), h("span", { class: "meta", text: x.group === "Work" ? "Paid back by the corporation" : "More came back than went out" })),
        h("span", { class: "amt", text: fmtWhole$(Math.round(-x.value)) }), mode === "groups" ? h("span") : icon("chevR"));
      if (mode !== "groups") tapArea(row, `${x.name}, ${fmtWhole$(Math.round(-x.value))} back. Open`, () => openSpendCategory(B, V, x.name, span));
      return row;
    }));
    wrap.append(h("section", { class: "section" }, h("h2", { text: "Money back" }), bl));
  }
  return wrap;
}
function spendTotalMonth(B, month, scope) {
  const m = (B.months || []).find(x => x.month === month);
  if (!m) return { months: [], total: 0, average: null, partial: false };
  const t = scope === "burn" ? money(m.burn) : scope === "all" ? money(m.all) : spendByColumn(B, [month], scope).reduce((a, c) => a + c.value, 0);
  return { months: [month], total: Math.round(t * 100) / 100, average: Math.round(t * 100) / 100, partial: month === B.in_progress };
}
function openSpendCategory(B, V, name, span) {
  V.lastCat = name;
  openView({ type: "category", key: name, months: /^\d{4}-\d{2}$/.test(span) ? (V.span || spendDefault(B)) : span });
}
function againstAverage(v, avg) {
  const d = v - avg;
  if (Math.round(d) === 0) return "the average";
  const p = avg > 0 ? Math.abs(d) / avg * 100 : null;
  return `${d > 0 ? "+" : "−"}${fmtWhole$(Math.round(Math.abs(d)))}${p == null ? "" : ` (${p < 0.5 ? "under 1%" : Math.round(p) + "%"})`}`;
}
function spendMonthValues(B, months, scope) {
  return months.map(k => [k, spendTotalMonth(B, k, scope).total]);
}

function spendTrends(B, V, months, span) {
  const wrap = h("div", { class: "spendtrend" }), scope = V.scope;
  const T = spendTotal(B, span, scope);
  if (!months.length) { wrap.append(h("section", { class: "card glass" }, h("p", { class: "muted", text: "Nothing in these months." }))); return wrap; }
  const one = months.length === 1;
  const avg = T.average == null ? 0 : T.average;
  const top = h("div", { class: "trend-top" },
    h("div", { class: "ftop" }, h("span", { class: "l", text: `${one ? "What you spent" : "A month, on average"} · ${spendSpanWords(B, months, span)}` }), basisDot(B.basis, spendWhy(B, months))),
    h("div", { class: "v rounded", text: fmtWhole$(Math.round(one ? T.total : avg)) }));
  if (!one) top.append(h("div", { class: "fmeta" }, h("span", { class: "asof", text: `${fmtWhole$(Math.round(T.total))} over ${plural(months.length, "month")}.` })));
  wrap.append(top);
  const byGroup = {};
  const single = scope.startsWith("g:") || scope.startsWith("c:");
  const cols = (B.columns || []).map((c, i) => [c, i]).filter(([c]) => spendInScope(c, scope));
  for (const k of months) {
    const m = (B.months || []).find(x => x.month === k);
    for (const [c, i] of cols) {
      const g = single ? (scope.startsWith("c:") ? c.name : spendGroupOf(c)) : spendGroupOf(c);
      (byGroup[g] = byGroup[g] || {})[k] = ((byGroup[g] || {})[k] || 0) + money((m && m.cells[i]) || 0);
    }
  }
  const order = Object.keys(byGroup).sort((a, b) => (SPEND_GROUPS.indexOf(a) + 1 || 99) - (SPEND_GROUPS.indexOf(b) + 1 || 99));
  const hueOf = g => scope.startsWith("c:") ? spendHue(spendGroupOf((B.columns || []).find(c => c.name === g) || {})) : spendHue(g);
  const sers = order.filter(g => months.some(k => (byGroup[g][k] || 0) > 0.005))
    .map(g => ({ label: g === "Work" ? "Work, paid back later" : g, unit: "$", form: "bars", cls: hueOf(g), points: months.map(k => [k, Math.max(0, Math.round((byGroup[g][k] || 0) * 100) / 100)]) }));
  if (sers.length) {
    const tip = key => {
      const out = order.filter(g => Math.abs(byGroup[g][key] || 0) >= 0.5).map(g => {
        const v = byGroup[g][key] || 0;
        return { swatch: hueOf(g), name: g === "Work" ? "Work" : g, value: v < 0 ? `${fmtWhole$(Math.round(-v))} back` : fmtWhole$(Math.round(v)) };
      });
      if (out.length > 1) out.push({ name: "Net", value: fmtWhole$(Math.round(spendTotalMonth(B, key, scope).total)) });
      return out;
    };
    wrap.append(h("div", { class: "card glass chartcard" }, chart(sers, { form: "bars", unit: "$", height: 220, legend: sers.length > 1, axis: true, hover: true, stack: true,
      rule: one || !(avg > 0) ? null : { value: avg, label: "average" }, tip })));
  }
  const vals = spendMonthValues(B, months, scope).reverse();
  const list = h("div", { class: "list glass" }, h("div", { class: "row plain listhead" }, h("span", { text: "Month" }), h("span", { class: "amt", text: one ? "" : "Against the average month" })));
  for (const [k, v] of vals) {
    const row = h("div", { class: "row amtrow" }, h("span", { class: "main" }, h("span", { class: "title", text: keyLabel(k, true) }), k === B.in_progress ? h("span", { class: "meta", text: "So far" }) : null),
      h("span", { class: "amtstack" }, h("span", { class: "amt", text: fmtWhole$(Math.round(v)) }), one ? null : h("span", { class: "meta", text: againstAverage(v, avg) })), icon("chevR"));
    tapArea(row, `${keyLabel(k, true)}, ${fmtWhole$(Math.round(v))}. Open`, () => openView({ type: "spending-month", month: k, scope, span: V.span }));
    list.append(row);
  }
  wrap.append(h("section", { class: "section" }, h("h2", { text: "Each month" }), list));
  return wrap;
}

function renderSpending() {
  const B = (SNAP && SNAP.spending) || {}, p = h("div", { class: "page narrow" });
  p.append(head("What you spend", ""));
  if (!(B.months || []).length) { p.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "Not available yet." }))); return p; }
  const V = VIEW;
  V.sview = V.sview || "categories"; V.span = V.span || spendDefault(B); V.scope = V.scope || "burn";
  const holder = h("div", { class: "page" });
  const segs = segControl([["categories", "Categories"], ["groups", "Groups"], ["trends", "Trends"]], V.sview, v => { V.sview = v; draw(); }, "View");
  let pullsEl = h("div", { class: "pulls" });
  const draw = () => {
    for (const b of segs.children) b.setAttribute("aria-checked", String(b.textContent.toLowerCase() === V.sview));
    const said = spendCheckChoices(B, V);
    const np = spendPulls(B, V, draw, true); pullsEl.replaceWith(np); pullsEl = np;
    clear(holder);
    if (said.length) holder.append(h("p", { class: "foot orange", text: said.join(" ") }));
    const months = spendMonths(B, V.span);
    holder.append(V.sview === "trends" ? spendTrends(B, V, months, V.span) : spendBreakdown(B, V, months, V.span, V.sview));
    holder.append(h("p", { class: "foot", text: "From the Spending tab of your workbook, which is written from your YNAB budget each day, so a change you make in YNAB comes through by the next day. "
      + (V.scope === "burn" ? "Money into your TFSA, RRSP and FHSA, and the joint savings, is not spending and is not here." : "") }));
  };
  V.redraw = draw;
  p.append(segs, pullsEl, holder);
  draw();
  swipeAlong(segs, holder, BACK, null);
  return p;
}

function renderSpendingMonth() {
  const B = (SNAP && SNAP.spending) || {}, V = VIEW, p = h("div", { class: "page narrow" });
  p.append(head(keyLabel(V.month, true), ""));
  if (!(B.months || []).some(m => m.month === V.month)) { p.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "This month is not in YNAB's figures." }))); return p; }
  V.scope = V.scope || "burn";
  if (V.scope.startsWith("c:") && !(B.columns || []).some(c => c.name === V.scope.slice(2))) V.scope = "burn";
  V.redraw = () => render();
  const scopeWords = spendScopeWords(B, V.scope, false);
  p.append(spendBreakdown(B, V, [V.month], V.month, "categories", { label: `${scopeWords} · ${V.month === B.in_progress ? "so far" : "the whole month"}` }));
  p.append(h("p", { class: "foot", text: `${plainSource(B.source)}.` }));
  return p;
}

function renderCategory() {
  const B = (SNAP && SNAP.spending) || {}, V = VIEW, p = h("div", { class: "page narrow" });
  const c = (B.columns || []).find(x => x.name === V.key);
  if (!c) { p.append(head(V.key || "A category", ""), h("div", { class: "card glass" }, h("p", { class: "muted", text: "This category is not in YNAB's figures any more." }))); return p; }
  p.append(head(c.name, spendGroupOf(c) === "Savings and investing" ? "Savings and investing" : spendGroupOf(c)));
  V.months = V.months && spendSpanOk(B, V.months) ? V.months : spendDefault(B);
  V.span = V.months; V.scope = "c:" + c.name;
  const holder = h("div", { class: "page" });
  const draw = () => {
    V.months = V.span;
    clear(holder);
    const months = spendMonths(B, V.span);
    const T = spendTotal(B, V.span, V.scope);
    const top = h("div", { class: "trend-top" },
      h("div", { class: "ftop" }, h("span", { class: "l", text: spendSpanWords(B, months, V.span) }), basisDot(B.basis, spendWhy(B, months))),
      h("div", { class: "v rounded", text: (T.total < 0 ? "−" : "") + fmtWhole$(Math.round(Math.abs(T.total))) }));
    if (c.purpose) top.append(h("div", { class: "fmeta" }, h("span", { class: "asof", text: plainWords(c.purpose) })));
    holder.append(top);
    if (!months.length) { holder.append(h("p", { class: "muted", text: "Nothing in these months." })); return; }
    const vals = spendMonthValues(B, months, V.scope);
    if (months.length > 1) holder.append(h("div", { class: "card glass chartcard" }, chart([{ label: c.name, unit: "$", form: "bars", cls: spendHue(spendGroupOf(c)), points: vals }],
      { form: "bars", unit: "$", height: 180, axis: true, hover: true, rule: T.average > 0 ? { value: T.average, label: "average" } : null })));
    const avg = T.average || 0;
    const list = h("div", { class: "list glass" }, h("div", { class: "row plain listhead" }, h("span", { text: "Month" }), h("span", { class: "amt", text: months.length > 1 ? "Against its average month" : "" })),
      vals.slice().reverse().map(([k, v]) => h("div", { class: "row plain" }, h("span", { class: "main" }, h("span", { class: "title", text: keyLabel(k, true) }), k === B.in_progress ? h("span", { class: "meta", text: "So far" }) : null),
        h("span", { class: "amtstack" }, h("span", { class: "amt", text: (v < 0 ? "−" : "") + fmtWhole$(Math.round(Math.abs(v))) }), months.length > 1 ? h("span", { class: "meta", text: againstAverage(v, avg) }) : null))));
    holder.append(h("section", { class: "section" }, h("h2", { text: "Each month" }), list));
    holder.append(h("p", { class: "foot", text: `${plainSource(B.source)}. A month below nil is money that came back, such as a refund.` }));
  };
  V.redraw = draw;
  p.append(h("div", { class: "pulls" }), holder);
  const redrawPulls = () => { const old = p.querySelector(":scope > .pulls"); const nw = spendPulls(B, V, () => { redrawPulls(); draw(); }, false); old.replaceWith(nw); };
  redrawPulls();
  draw();
  return p;
}

const NW_VIEWS = [["everything", "Everything"], ["corporation", "Corporation"], ["personal", "TFSA, RRSP, FHSA"], ["cash", "Cash and cards"]];
const NW_PUT = { everything: "put_in_total", corporation: "put_in_corp", personal: "put_in_personal" };
const NW_PART_WORDS = {
  questrade_cash: "The corporation's Questrade cash", questrade_market: "The corporation's investments", chequing: "The corporation's chequing",
  savings: "The corporation's savings", in_transit_to_questrade: "On its way to Questrade", visa_owed: "The corporation's Visa",
  amex_owed: "The corporation's Amex", tfsa: "Your TFSA", rrsp: "Your RRSP", fhsa: "Your FHSA", personal_chequing: "Your chequing",
  joint_savings: "The joint savings", cards_in_credit: "Your cards, in credit", cards_owed: "Your cards" };
const NW_PART_WHY = {
  questrade_cash: "Questrade's statement for the month.", questrade_market: "Questrade's statement for the month, at market.",
  chequing: "The bank's statement: its balance on the last line of the month.", savings: "The bank's statement; nil since the account closed on Oct 24, 2024.",
  in_transit_to_questrade: "Paid out of chequing by the month end and not yet at Questrade, a payment and its arrival paired by a ten-day rule.",
  visa_owed: "What the corporation's Visa owed at the month end, from its statements' lines.", amex_owed: "What the corporation's Amex owed at the month end, from its statements' lines.",
  tfsa: "The TFSA's own statement for the month.", rrsp: "The RRSP's own statement for the month.", fhsa: "The FHSA's own statement for the month.",
  personal_chequing: "Your chequing statement: its balance on the last line on or before the month end.",
  joint_savings: "Worked out from the bank's list of the joint savings and its screenshots; counted whole.",
  cards_in_credit: "A card in credit is an asset that month.",
  cards_owed: "The MBNA from its statements, the other cards from YNAB's own balance at the month end, which begins with a balance typed into YNAB." };
const NW_PART_WHY_EXAMPLE = { savings: "The bank's statement: its balance on the last line of the month.",
  cards_owed: "Each card's statement, or its balance at the month end." };
const partWhy = k => (demoShown() && NW_PART_WHY_EXAMPLE[k]) || NW_PART_WHY[k];
function nwValue(pt, view, parts) {
  if (!pt.complete[view]) return null;
  let v = 0;
  for (const p of parts) if (view === "everything" || p.view === view) v += (p.debt ? -1 : 1) * (pt.parts[p.key] || 0);
  return Math.round(v * 100) / 100;
}
function nwLabel(pt, view, parts) {
  const ls = parts.filter(p => (view === "everything" || p.view === view) && pt.parts[p.key]).map(p => basisOf(pt.labels[p.key]) || "derived");
  return ls.includes("estimate") ? "estimate" : ls.includes("recorded") ? "recorded" : ls.includes("measured") ? "measured" : ls.length && ls.every(l => l === "verified") ? "verified" : "derived";
}
function nwNow(view, lastDate) {
  const nw = (SNAP && SNAP.networth) || {};
  const n = view === "corporation" || view === "personal" ? (nw.estimates || nw.now || null) : (nw.now || null);
  if (!n || !n.date || !(n.date > lastDate)) return null;
  const base = view === "personal" ? n.personal_from : n.corporation_from;
  if (base && base < lastDate) return null;
  const v = view === "everything" ? n.household : view === "corporation" ? n.corporation : view === "personal" ? n.personal : null;
  return v == null || v === "" ? null : { date: n.date, value: money(v), note: view === "everything" ? n.note : view === "corporation" ? n.corporation_note : n.personal_note,
                                         basis: view === "personal" ? (n.personal_label || "estimate") : "estimate" };
}
const NW_SPANS = [["12m", "Last 12 months", "12 months"], ["6m", "Last 6 months", "6 months"], ["this-year", "This year", "This year"], ["last-year", "Last year", "Last year"], ["all", "All months", "All"]];

function renderNetWorth() {
  const H = (SNAP && SNAP.networth_history) || {}, V = VIEW, S = (SNAP && SNAP.series) || {}, p = h("div", { class: "page narrow" });
  p.append(head("Net worth", ""));
  const all = H.points || [], parts = H.parts || [];
  if (!all.length) { p.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "Not available yet." }))); return p; }
  V.span = V.span || "12m"; V.view = V.view || "everything";
  const holder = h("div", { class: "page" });
  let pullsEl = h("div", { class: "pulls" });
  const draw = () => {
    const view = V.view;
    const pts = all.map(pt => ({ pt, v: nwValue(pt, view, parts) }));
    const known = pts.filter(x => x.v != null);
    const yr = String(new Date().getFullYear());
    const years = [...new Set(known.map(x => x.pt.date.slice(0, 4)))].sort().reverse().filter(y => y !== yr);
    const spanShort = (NW_SPANS.find(x => x[0] === V.span) || [V.span, V.span, V.span])[2];
    const np = h("div", { class: "pulls" },
      pullDown(spanShort, [NW_SPANS.map(([v, w]) => [v, w]), years.map(y => [y, y])].filter(g => g.length), V.span, v => { V.span = v; draw(); }, "Months", { active: V.span !== "12m" }),
      pullDown((NW_VIEWS.find(x => x[0] === view) || ["", "Everything"])[1].replace("TFSA, RRSP, FHSA", "Your accounts"), [NW_VIEWS.slice(0, 1), NW_VIEWS.slice(1)], view, v => { V.view = v; draw(); }, "Accounts", { active: view !== "everything" }));
    pullsEl.replaceWith(np); pullsEl = np;
    clear(holder);
    if (!known.length) { holder.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "No month end has every part of this view yet." }))); return; }
    const last = known[known.length - 1], lastIdx = pts.indexOf(last);
    let inSpan;
    if (V.span === "all") inSpan = pts.slice(pts.indexOf(known[0]), lastIdx + 1);
    else if (V.span === "this-year") inSpan = pts.slice(0, lastIdx + 1).filter(x => x.pt.date.slice(0, 4) === yr);
    else if (V.span === "last-year") inSpan = pts.filter(x => x.pt.date.slice(0, 4) === String(Number(yr) - 1));
    else if (/^\d{4}$/.test(V.span)) inSpan = pts.filter(x => x.pt.date.slice(0, 4) === V.span);
    else inSpan = pts.slice(Math.max(0, lastIdx + 1 - Number(V.span.replace("m", ""))), lastIdx + 1);
    const spanKnown = inSpan.filter(x => x.v != null);
    if (!spanKnown.length) { holder.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: V.span === "this-year" ? "No month end of this year yet: January's statements come in February." : "No month end of this view in these months." }))); return; }
    const endPt = spanKnown[spanKnown.length - 1];
    const reachesNow = endPt === last;
    const now = reachesNow ? nwNow(view, last.pt.date) : null;
    const firstIdx = pts.indexOf(inSpan[0]);
    const before = V.span === "all" ? null : (firstIdx > 0 && pts[firstIdx - 1].v != null ? pts[firstIdx - 1] : null);
    const start = before || spanKnown[0];
    const headV = now ? now.value : endPt.v, headDate = now ? now.date : endPt.pt.date;
    const headBasis = now ? now.basis : nwLabel(endPt.pt, view, parts);
    const d = headV - start.v;
    const why = [now ? `About now, ${prettyDates(now.date)}: the statements to ${prettyDates(last.pt.date)}, carried to today. ${sentence(plainWords(now.note || ""))}` : `At ${prettyDates(endPt.pt.date)}, a month end.`,
      "A debt is what a card was owed that day. Everything else, and a card in credit, is an asset. Before the tax paid to take money out of the corporation.",
      view === "everything" ? "It counts the corporation whole, your TFSA, RRSP and FHSA, your chequing, the joint savings, and your personal cards." : "",
      endPt.pt.cards_note && (view === "everything" || view === "cash") ? sentence(endPt.pt.cards_note) : ""];
    const top = h("div", { class: "trend-top" },
      h("div", { class: "ftop" }, h("span", { class: "l", text: (now ? "About now, " : "At ") + prettyDates(headDate) }), basisDot(headBasis, why)),
      h("div", { class: "v rounded" }, now ? h("span", { class: "about", text: "~" }) : null, fmtWhole$(Math.round(headV))));
    if (start !== endPt || now) {
      const pct = start.v > 0 ? Math.round(Math.abs(d) / start.v * 100) : null;
      top.append(h("div", { class: "fmeta fchange" }, changeWords(d, start.pt.date, pct, V.span === "all" ? ", the first month on record" : "")));
    }
    const inView = parts.filter(q => view === "everything" || q.view === view);
    const assets = inView.filter(q => !q.debt).reduce((a, q) => a + (endPt.pt.parts[q.key] || 0), 0);
    const debts = inView.filter(q => q.debt).reduce((a, q) => a + (endPt.pt.parts[q.key] || 0), 0);
    top.append(h("div", { class: "fmeta" }, h("span", { class: "asof", text: `${now ? `At ${monthDay(endPt.pt.date)}: assets` : "Assets"} ${compact(assets, "$")} · debts ${fmtWhole$(Math.round(debts))}` })));
    holder.append(top);
    const worth = { label: "What it is worth", unit: "$", form: "line", cls: MONEY_HUE.worth, basis: headBasis, points: spanKnown.map(x => [x.pt.date, x.v]).concat(now ? [[now.date, now.value]] : []) };
    if (now) worth.est_from = now.date;
    const put = NW_PUT[view] && S[NW_PUT[view]] ? S[NW_PUT[view]] : null;
    const keep = new Set(worth.points.map(q => q[0]));
    const putSer = put ? { ...put, label: "Put in, less taken out", cls: MONEY_HUE.put, points: put.points.filter(q => keep.has(q[0]) || (now && q[0] === now.date)) } : null;
    const sers = [worth].concat(putSer && putSer.points.length ? [putSer] : []);
    holder.append(h("div", { class: "card glass chartcard" }, chart(sers, { form: "line", unit: "$", height: 240, legend: sers.length > 1, axis: true, hover: true })));
    const meterParts = [];
    const sumOf = keys => keys.reduce((a, k) => a + (endPt.pt.parts[k] || 0), 0);
    const corpV = sumOf(["questrade_cash", "questrade_market", "chequing", "savings", "in_transit_to_questrade"]) - sumOf(["visa_owed", "amex_owed"]);
    const cashV = sumOf(["personal_chequing", "joint_savings", "cards_in_credit"]) - sumOf(["cards_owed"]);
    if (view === "everything" || view === "corporation") meterParts.push({ key: "corporation", label: "The corporation", value: corpV, cls: "s0" });
    if (view === "everything" || view === "personal") meterParts.push({ key: "tfsa", label: "Your TFSA", value: endPt.pt.parts.tfsa || 0, cls: "s1" },
      { key: "rrsp", label: "Your RRSP", value: endPt.pt.parts.rrsp || 0, cls: "s2" }, { key: "fhsa", label: "Your FHSA", value: endPt.pt.parts.fhsa || 0, cls: "s3" });
    if (view === "everything" || view === "cash") meterParts.push({ key: "cash", label: "Your cash, less your cards", value: cashV, cls: "grey" });
    if (meterParts.length > 1) {
      const card = h("section", { class: "card glass splitcard" }, h("div", { class: "ftop" }, h("span", { class: "l", text: `What it is made of · ${monthDay(endPt.pt.date)}` })),
        meter(meterParts.filter(x => x.value > 0), null),
        h("div", { class: "list flat" }, meterParts.map(x => h("div", { class: "row legendrow" }, h("span", { class: "sw2 " + x.cls }),
          h("span", { class: "main" }, h("span", { class: "title", text: x.label })), h("span", { class: "amt", text: (x.value < 0 ? "−" : "") + fmtWhole$(Math.round(Math.abs(x.value))) }),
          basisDot(x.key === "corporation" ? nwLabel(endPt.pt, "corporation", parts) : x.key === "cash" ? nwLabel(endPt.pt, "cash", parts) : (endPt.pt.labels[x.key] || "verified"),
            [x.key === "corporation" ? "Its investments, chequing and money on its way to Questrade, less what its Visa and Amex owed." : x.key === "cash" ? "Your chequing and the joint savings, less what your personal cards owed." : partWhy(x.key)])))));
      holder.append(card);
    }
    const rows = [];
    if (now) rows.push(h("div", { class: "row amtrow" }, h("span", { class: "main" }, h("span", { class: "title", text: "About now" }), h("span", { class: "meta", text: `${monthDay(now.date)}, an estimate` })),
      h("span", { class: "amtstack" }, h("span", { class: "amt", text: "~" + fmtWhole$(Math.round(now.value)) }), h("span", { class: "meta", text: againstStep(now.value, endPt.v) })), h("span")));
    const shown = inSpan.slice().reverse();
    shown.forEach(x => {
      const i = pts.indexOf(x), prev = i > 0 ? pts[i - 1] : null;
      const title = keyLabel(x.pt.month, true).replace(/^(\w{3})\w*/, "$1");
      if (x.v == null) {
        rows.push(h("div", { class: "row plain" }, h("span", { class: "main" }, h("span", { class: "title", text: title }), h("span", { class: "meta", text: sentence(x.pt.why_not[view === "everything" ? (x.pt.why_not.corporation ? "corporation" : x.pt.why_not.cash ? "cash" : "personal") : view] || "not every part is known for this month") })), h("span")));
        return;
      }
      const row = h("div", { class: "row amtrow" }, h("span", { class: "main" }, h("span", { class: "title", text: title })),
        h("span", { class: "amtstack" }, h("span", { class: "amt", text: fmtWhole$(Math.round(x.v)) }), h("span", { class: "meta", text: prev && prev.v != null ? againstStep(x.v, prev.v) : "" })), icon("chevR"));
      tapArea(row, `${title}, ${fmtWhole$(Math.round(x.v))}. Show its parts`, () => nwSheet(x.pt, view, parts));
      rows.push(row);
    });
    holder.append(h("section", { class: "section" }, h("h2", { text: "Each month end" }), h("div", { class: "list glass" }, rows)));
    holder.append(h("p", { class: "foot", text: [
      view === "everything" ? "The corporation whole, your TFSA, RRSP and FHSA, your chequing, the joint savings and your personal cards. " + (demoShown() ? "Not the car." : "Not the car or the condo.") : "",
      "The change counts from the month end before the months shown; YNAB counts from the first month in them.",
      endPt.pt.cards_note && (view === "everything" || view === "cash") ? sentence(endPt.pt.cards_note) : ""].filter(Boolean).join(" ") }));
  };
  V.redraw = draw;
  p.append(pullsEl, holder);
  draw();
  return p;
}
function againstStep(v, prev) {
  const d = v - prev;
  if (Math.round(d) === 0) return "the same";
  const pc = prev > 0 ? Math.abs(d) / prev * 100 : null;
  return `${d > 0 ? "+" : "−"}${fmtWhole$(Math.round(Math.abs(d)))}${pc == null ? "" : ` (${pc < 0.5 ? "under 1%" : Math.round(pc) + "%"})`}`;
}
function nwSheet(pt, view, parts) {
  const inView = parts.filter(q => (view === "everything" || q.view === view) && pt.parts[q.key]);
  const row = q => h("div", { class: "row amtrow" }, h("span", { class: "main" }, h("span", { class: "title", text: NW_PART_WORDS[q.key] || q.key })),
    h("span", { class: "est-wrap" }, h("span", { class: "amt", text: (q.debt ? "−" : "") + fmtWhole$(Math.round(pt.parts[q.key])) }), basisDot(pt.labels[q.key] || "derived", [partWhy(q.key) || ""])));
  const box = sheet(`${keyLabel(pt.month, true)} · ${prettyDates(pt.date)}`, "", [], "Done");
  const list = h("div", { class: "list flat nwparts" }, inView.filter(q => !q.debt).map(row),
    inView.some(q => q.debt) ? h("div", { class: "row plain listhead" }, h("span", { text: "Debts" }), h("span")) : null, inView.filter(q => q.debt).map(row));
  box.insertBefore(list, box.querySelector(".acts"));
  if (AMOUNTS !== "real") maskMoney(box);
}

function renderVehicle() {
  const V = (SNAP && SNAP.vehicle) || {}, p = h("div", { class: "page narrow" });
  p.append(head(V.name || "Your car", "The odometer at each year end, and what upkeep has cost."));
  const rd = V.readings || [];
  if (!rd.length) { p.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "Not available yet." }))); return p; }
  const last = rd[rd.length - 1];
  p.append(h("div", { class: "trend-top" },
    h("div", { class: "ftop" }, h("span", { class: "l", text: `At ${prettyDates(last.date)}` }), basisDot(V.basis, [`${plainSource(V.source)}.`, V.note])),
    h("div", { class: "v rounded", text: Math.round(last.km).toLocaleString("en-CA") + " km" }),
    h("div", { class: "fmeta" }, h("span", { class: "asof", text: "What you typed on the Vehicle Mileage tab, or sent from here as a reading." }))));
  if ((V.per_year || []).length) p.append(h("section", { class: "card glass" }, h("h3", { text: "Driven each year" }),
    chart([{ label: "km", unit: "km", form: "bars", basis: V.basis, source: V.source,
             points: V.per_year.map(y => [y.year, y.km]) }], { form: "bars", unit: "km", height: 160, axis: true, hover: true }),
    h("p", { class: "small muted", text: V.note })));
  const bills = V.bills || [];
  if (bills.length) {
    const sec = h("section", { class: "card glass" }, h("div", { class: "ftop" }, h("h3", { text: "Upkeep" }),
      h("span", { class: "num" }, h("b", { text: fmtWhole$(Math.round(money(V.spent))) }))));
    sec.append(h("div", { class: "list flat" }, bills.slice().reverse().map(b =>
      h("div", { class: "row plain" }, h("span", { class: "title", text: prettyDates(b.date) }),
        h("span", { class: "amt num", text: fmtWhole$(Math.round(money(b.amount))) })))));
    sec.append(h("p", { class: "small muted", text: `${plural(bills.length, "bill")} since ${prettyDates(bills[0].date)}. A bill you have not typed on the Vehicle Maintenance tab is not here.` }));
    p.append(sec);
  }
  for (const x of (V.held || [])) p.append(h("section", { class: "card glass readflag" },
    h("div", { class: "ftop" }, h("h3", { text: `Your odometer reading of ${monthDay(x.date)} looks mistyped` }),
      basisDot("recorded", ["What you sent from this page, checked against the reading before it."])),
    h("p", { class: "foot", text: x.km < x.before
      ? `${Math.round(x.km).toLocaleString("en-CA")} km cannot follow ${Math.round(x.before).toLocaleString("en-CA")} km on ${prettyDates(x.before_date)}: an odometer only goes up. Correct it; until then it is left out.`
      : `${Math.round(x.km).toLocaleString("en-CA")} km after ${Math.round(x.before).toLocaleString("en-CA")} km on ${prettyDates(x.before_date)} is ${Math.round(x.km - x.before).toLocaleString("en-CA")} km, far from your usual driving. Mistyped? Correct it. If it is right, tap It is right. Until then it is left out.` }),
    h("div", { class: "acts" }, h("button", { class: "btn tinted", type: "button",
      onclick: () => startCorrect({ kind: "reading", id: x.entry, fields: { what: "odometer", date: x.date, value: String(x.km) }, summary: `Odometer ${x.km}` }, "numbers") }, "Correct it"),
      x.km >= x.before ? h("button", { class: "btn gray", type: "button",
        onclick: () => submit("answer", { question: "reading-" + x.entry, answer: "The reading is right.", resolution: "reading-right" }, "", "Marked right.") }, "It is right") : null)));
  p.append(h("button", { class: "btn tinted wide", type: "button", onclick: () => startForm("reading", { what: "odometer" }) }, "Send an odometer reading"));
  p.append(h("p", { class: "foot", text: `${plainSource(V.source)}.` }));
  return p;
}


function fromFebruary(through, withYear = true) {
  const t = withYear ? keyLabel(through, true) : keyLabel(through, true).replace(/ \d{4}$/, "");
  return through && through.slice(5) === "02" ? t : `February to ${t}`;
}
function renderIncome() {
  const I = (SNAP && SNAP.income) || {}, Y = I.years || {};
  const p = h("div", { class: "page narrow" });
  p.append(head("Income", "Every deposit into the corporation, in the year of the work it pays for."));
  const ys = Object.keys(Y).sort();
  if (!ys.length) { p.append(h("p", { class: "muted", text: "Not arrived yet." })); return p; }
  const now = I.work_year || String(new Date().getFullYear());   // the year of the work (since 2026-10-07): in January, the year before
  const withMonths = ys.filter(y => Y[y].months.length).reverse();
  const choices = withMonths.slice(0, 3).map(y => [y, Y[y].so_far ? `${y} so far` : y]).concat([["all", "All years"]]);
  const sel = VIEW.year && choices.some(c => c[0] === VIEW.year) ? VIEW.year : choices[0][0];
  const holder = h("div", { class: "page" });
  const draw = v => {
    VIEW.year = v;
    clear(holder);
    if (v === "all") {
      const total = ys.reduce((s2, y) => s2 + money(Y[y].total), 0);
      const basis = weakestLabel(ys.map(y => Y[y].basis), "recorded");
      holder.append(h("div", { class: "trend-top" },
        h("div", { class: "ftop" }, h("span", { class: "l", text: `Since ${ys[0]}` }), basisDot(basis, [ys.map(y => `${y}: ${BASIS_NAME[Y[y].basis].toLowerCase()}, ${Y[y].note}.`).join(" "), plainSource(I.source) + "."])),
        h("div", { class: "v rounded", text: fmtWhole$(Math.round(total)) }),
        h("div", { class: "fmeta" }, h("span", { class: "asof", text: `${ys.length} years with a year tab; 2022 has none of its own, and its last days, from December 23, are counted in 2023.` +
          " Each year is its work, as your accountant counts it: February to the next January." + (Y[now] && Y[now].so_far && Y[now].through ? ` ${now} counts ${fromFebruary(Y[now].through)} so far.` : "") }))));
      const ser = { label: "Income", unit: "$", form: "bars", points: ys.map(y => [y, money(Y[y].total)]) };
      holder.append(h("div", { class: "card glass chartcard" }, chart([ser], { form: "bars", unit: "$", height: 220, axis: true, hover: true })));
      holder.append(h("div", { class: "list glass" }, ys.slice().reverse().map(y => {
        const row = h("div", { class: "row plain" },
          h("span", { class: "main" }, h("span", { class: "title", text: Y[y].so_far ? `${y} so far` : y }), h("span", { class: "meta", text: Y[y].note.replace(/^./, c => c.toUpperCase()) })),
          h("span", { class: "est-wrap" }, h("span", { class: "amt", text: fmtWhole$(Math.round(money(Y[y].total))) }), basisDot(Y[y].basis, [`${y}: ${Y[y].note}.`])));
        return Y[y].months.length ? tapArea(row, `${y}, ${fmtWhole$(Math.round(money(Y[y].total)))}. Show by month`, () => pick(y)) : row;
      })));
      return;
    }
    const yr = Y[v];
    const ser = { label: "Income", unit: "$", form: "bars", points: yr.months };
    const top = h("div", { class: "trend-top" },
      h("div", { class: "ftop" }, h("span", { class: "l", text: yr.so_far ? fromFebruary(yr.through) : `February ${v} to January ${Number(v) + 1}` }), basisDot(yr.basis, [`${yr.note.replace(/^./, c => c.toUpperCase())}.`, plainSource(I.source) + "."])),
      h("div", { class: "v rounded", text: fmtWhole$(Math.round(money(yr.total))) }));
    if (yr.so_far && I.same_months_last_year) {
      const now = new Date(), here = `${now.getFullYear()}-${pad(now.getMonth() + 1)}`;
      const done = (I.same_months || []).length ? I.same_months : yr.months.map(x => x[0]).filter(k => k < here), whole = I.same_months_this_year && done.length < yr.months.length;
      const rise = ytdRise(I.same_months_this_year || yr.total, I.same_months_last_year, undefined, (whole && done.length ? done.length : yr.months.length) === 1);
      top.append(h("div", { class: "fmeta rise", text: whole && done.length ? `${fromFebruary(done[done.length - 1])}: ${rise.replace(/^./, c => c.toLowerCase())}` : rise }));
    }
    const S = v === now ? I.seen_in_ynab : null;
    if (S && money(S.total)) top.append(h("div", { class: "fmeta", text: `Plus ${fmtWhole$(Math.round(money(S.total)))} seen in YNAB from ${shortDate(S.first)} to ${shortDate(S.last)}, not yet on a statement.` +
      ((S.not_counted || []).length ? ` ${plural(S.not_counted.length, "deposit")} not counted until named: ${S.not_counted.map(x => `${fmtWhole$(Math.round(money(x.amount)))} on ${shortDate(x.date)}`).join(", ")}.` : "") }));
    holder.append(top);
    const exp = v === now && I.expected && I.expected.year === v ? I.expected : null;
    if (exp) {
      const first = exp.months.find(m => m[2] !== "arrived");
      const ser2 = { label: "Income", unit: "$", form: "bars", points: exp.months.map(m => [m[0], m[1]]), est_from: first ? first[0] : "" };
      holder.append(h("div", { class: "card glass chartcard" }, chart([ser2], { form: "bars", unit: "$", height: 220, axis: true, hover: true })));
      holder.append(expectedCard(exp));
    } else holder.append(h("div", { class: "card glass chartcard" }, chart([ser], { form: "bars", unit: "$", height: 220, axis: true, hover: true })));
    const avg = money(yr.total) / yr.months.length;
    holder.append(h("div", { class: "facts glass card" },
      h("div", {}, h("span", { class: "k", text: "A month, on average" }), h("span", { class: "fv num", text: fmtWhole$(Math.round(avg)) })),
      h("div", {}, h("span", { class: "k", text: "Best month" }), h("span", { class: "fv num", text: (() => { const b = yr.months.reduce((m, x) => x[1] > m[1] ? x : m); return `${keyLabel(b[0], true).replace(/ \d{4}$/, "")}, ${fmtWhole$(Math.round(b[1]))}`; })() }))));
    const list = h("div", { class: "list glass", hidden: true }, yr.months.slice().reverse().map(m => h("div", { class: "row plain" },
      h("span", { class: "title", text: keyLabel(m[0], true) }), h("span", { class: "amt num", text: fmt$(m[1]) }))));
    const toggle = h("button", { class: "btn small gray", type: "button" }, "Show as a list");
    toggle.addEventListener("click", () => { list.hidden = !list.hidden; toggle.textContent = list.hidden ? "Show as a list" : "Hide the list"; });
    holder.append(h("div", { class: "trend-actions" }, toggle), list);
    if (v === now && yr.through === todayISO().slice(0, 7)) holder.append(h("p", { class: "foot", text: `${keyLabel(yr.through, true).replace(/ \d{4}$/, "")} is still going: it counts what has arrived so far.` }));
  };
  const chips = chipRow(choices, sel, v => draw(v), "Which year");
  const pick = y => { for (const x of chips.children) x.setAttribute("aria-checked", String(x.textContent.startsWith(y))); draw(y); };
  p.append(chips, holder);
  draw(sel);
  swipeAlong(chips, holder, BACK, null);
  p.append(h("p", { class: "foot", text: `${plainSource(I.source)}. Your workbook's tab for each year is the record of what came in; the shifts' pay is filled in months later, when the pay details arrive.` }));
  return p;
}

function expectedCard(exp) {
  const total = money(exp.total), arrived = money(exp.arrived), usual = money(exp.usual_month), bonus = money(exp.bonus) || 0;
  const toCome = total - arrived, n = exp.to_come;
  const mon = k => keyLabel(k, true).replace(/ \d{4}$/, "");
  const last = exp.months.filter(m => m[2] === "arrived").pop();
  const why = ["What has arrived, from your year tab, plus each month still to come at your usual month" + (bonus ? ", plus MGH's active staff bonus in December" : "") + ((exp.counted_from_calendar || []).length ? ", plus what your calendar says is coming" : "") + ".",
               `Your usual month is the middle of the ${plural(exp.usual_count || 12, "month")} from ${keyLabel(exp.usual_from, true)} to ${keyLabel(exp.usual_to, true)}: a lump, such as a December's retro pay, or a payment that lands a month early or late, does not move it.`,
               bonus ? `The bonus is taken as one month of MGH pay at ${exp.year}'s average so far (${plural(exp.bonus_months, "month")}), as you expect. December's other lumps, such as retro pay, are not counted until they are known.` : "",
               (exp.assumptions || []).length ? `Written down in the Finance System as ${exp.assumptions.length > 1 ? `${exp.assumptions.length} assumptions` : "an assumption"}, each with the date it is checked again.` : ""];
  const rows = [[last ? `Arrived, ${fromFebruary(last[0], false)}` : "Arrived", arrived, "s0"],
                [n ? `${plural(n, "month")} to come at your usual ${fmtWhole$(Math.round(usual))}` : "", usual * n, "later"],
                [bonus ? "MGH's active staff bonus, in December" : "", bonus, "later"],
                [(exp.counted_from_calendar || []).length ? "From your calendar" : "",
                 (exp.counted_from_calendar || []).reduce((s2, x) => s2 + money(x.amount), 0), "later"]].filter(r => r[0]);
  return h("section", { class: "card glass expectcard" },
    h("div", { class: "ftop" }, h("span", { class: "l", text: `Expected for ${exp.year}` }), basisDot("estimate", why)),
    h("div", { class: "v rounded", text: "~" + fmtWhole$(Math.round(total / 100) * 100) }),
    meter([{ value: arrived, cls: "s0", label: "Arrived" }, { value: toCome, cls: "s0 faint", label: "To come" }]),
    h("div", { class: "list flat" }, rows.map(([t, v, c]) => h("div", { class: "row plain legendrow2" },
      h("span", { class: "main" }, h("span", { class: "title" }, h("span", { class: "sw2 s0" + (c === "later" ? " faint" : "") }), t)), h("span", { class: "amt", text: fmtWhole$(Math.round(v)) })))),
    exp.months.some(m => m[2] === "logged on the page") ? h("p", { class: "small muted", text: "Counted from what you logged on this page, until your year tab has the month: " +
      exp.months.filter(m => m[2] === "logged on the page").map(m => `${mon(m[0])} ${fmtWhole$(Math.round(m[1]))}`).join(", ") + ". The tab then replaces it, so nothing is counted twice." }) : null,
    exp.months.some(m => m[2] === "seen in YNAB") ? h("p", { class: "small muted", text: "Counted from the deposits YNAB has seen in the corporation's chequing, until the statement is read: " +
      exp.months.filter(m => m[2] === "seen in YNAB").map(m => `${mon(m[0])} ${fmtWhole$(Math.round(m[1]))}`).join(", ") + ". The statement then replaces them, so nothing is counted twice." }) : null,
    ((SNAP.income || {}).logged_not_counted || []).length ? h("p", { class: "small muted", text: "Not counted until your year tab has it in dollars: " +
      SNAP.income.logged_not_counted.map(x => `${x.currency} ${Number(x.amount).toLocaleString("en-CA")} on ${shortDate(x.date)}`).join(", ") + "." }) : null,
    (exp.counted_from_calendar || []).length ? h("p", { class: "small muted", text: "Counted from your calendar: " + (() => {
      const groups = [];
      for (const x of exp.counted_from_calendar) {
        const amt = fmtWhole$(Math.round(money(x.amount))), g = groups.find(y => y.what === x.what && y.amt === amt);
        if (g) g.months.push(mon(x.month)); else groups.push({ what: x.what, amt, months: [mon(x.month)] });
      }
      const and = ms => ms.length > 1 ? ms.slice(0, -1).join(", ") + " and " + ms[ms.length - 1] : ms[0];
      return groups.map(g => `${g.what.replace(/^./, c => c.toLowerCase())}, ${g.amt} in ${and(g.months)}`).join("; ");
    })() + "." }) : null,
    (exp.left_out || []).length ? h("p", { class: "small muted", text: "Not counted: " + exp.left_out.map(x => `${x.what.replace(/^./, c => c.toLowerCase())} (${x.why.replace(/ \(Q-[\d-]+\)$/, "")})`).join("; ") + "." }) : null);
}


const WORKVIEW = { type: "work" };
function renderWork(embedded) {
  const W = (SNAP && SNAP.work) || {}, C = Object.assign({}, W.cells || {});
  const V = VIEW && VIEW.type === "work" ? VIEW : WORKVIEW;
  const feeKinds = (W.paid_apart || []).filter(a => a.own_choice);
  for (const a of feeKinds)
    for (const [k, kd] of Object.entries(W.kinds || {}))
      if (k.endsWith("|" + a.type) && money(kd.hours))
        C[`${k.split("|")[0]}|${a.type}|`] = { units: kd.units || "0", hours: kd.hours, travel_hours: "0", assumed_hours: "0",
          basis: kd.basis || "recorded", provisional: kd.provisional || "", feeKind: true, kindType: a.type };
  const p = h("div", { class: "page narrow" });
  if (!W.cells) { p.append(embedded ? h("div", { class: "card glass" }, h("p", { class: "muted", text: "These figures have not arrived yet." })) : head("Not available", "These figures have not arrived yet.")); return p; }
  if (!embedded) p.append(head("Your work"));
  const years = (W.years || []).slice().reverse();
  const yearC = [["all", "All years"]].concat(years.map(y => [y, y]));
  yearC.push(yearC.shift());
  const places = [["all", "Everywhere"]].concat(...(W.places || []).map(x => [[x.value, x.label.replace(" consulting", "")]]
    .concat(feeKinds.filter(a => a.place === x.value).map(a => [a.type, a.name]))));
  V.year = V.year || (years.includes(W.default_year) ? W.default_year : years[0]); V.place = V.place || "all";
  if (!places.some(x => x[0] === V.place)) V.place = "all";      // a place this summary no longer offers
  const holder = h("div", { class: "page" });
  const pulls = () => h("div", { class: "pulls" },
    pullDown((yearC.find(x => x[0] === V.year) || [0, V.year])[1], [yearC], V.year, v => { V.year = v; render(); }, "Which year"),
    pullDown(shortName((places.find(x => x[0] === V.place) || [0, V.place])[1]), [places], V.place, v => { V.place = v; render(); }, "Which place", { active: V.place !== "all" }));
  p.append(pulls(), holder);
  if (!embedded) swipeAlong(h("div"), holder, BACK, null);
  const nameOf = pl => pl === "all" ? "everywhere" : (places.find(x => x[0] === pl) || [pl, pl])[1];
  const cell = (y, pl, site) => C[[y, pl, site || ""].join("|")];
  const caveats = c => c && c.provisional ? h("div", { class: "fmeta" }, h("span", { class: "asof", text: sentence(plainWords(c.provisional)) })) : null;
  const before = c => { const a = (W.paid_apart || []).find(x => x.type === c.kindType), o = a && (W.paid_apart || []).find(x => x.type === a.before_counts_as);
    return a && a.starts_from && o ? ` The share of its hours that falls before ${keyLabel(a.starts_from.slice(0, 7), true)} counts as the ${o.name.toLowerCase()}.` : ""; };
  const HOURS_SAID = c => c && c.feeKind ? "Its hours are the ones you logged for it, typed in your Work tab or sent from this page." + before(c)
    : (V.place === "abp" ? "Hours are the ones you typed for each month." : "Hours are ones you typed, measured by your phone, or the usual length of that kind of shift.")
      + (V.place === "all" || V.place === "mgh" ? " Teaching is left out, and an MGH shift on a day you taught." : "");
  const why = c => [HOURS_SAID(c), plainSource(W.source) + "."];
  const draw = () => {
    clear(holder);
    const y = V.year, pl = V.place, c = cell(y, pl);
    const cur = y === String(new Date().getFullYear()) || (W.default_year === y && y === String(new Date().getFullYear() - 1));
    let lagText = "";
    const base = W.last_typed || W.last;
    const last = base && W.mgh_hours_to ? Object.assign({}, base, { mgh: (() => {
      const [hy, hm] = W.mgh_hours_to.split("-").map(Number), end = `${W.mgh_hours_to}-${pad(new Date(hy, hm, 0).getDate())}`;
      return end > (base.mgh || "") ? end : base.mgh; })() }) : base;
    if ((cur || y === "all") && last) {
      const countedWord = p => ({ abp: "month typed", bochner: "sedation typed", endoscopy: "sedation typed" })[p] || "shift typed";
      const abpMonth = d => new Date(+d.slice(0, 4), +d.slice(5, 7) - 1, 1).toLocaleDateString("en-CA", { month: "short", year: "numeric" });
      if (pl !== "all") lagText = !last[pl] ? "" : pl === "abp" ? `Counted to your last month typed there, ${abpMonth(last.abp)}.`
        : pl === "mgh" && last.mgh !== (base || {}).mgh
        ? `Counted to ${shortDate(last.mgh)}: every shift MGH booked you for to then is logged.`
        : `Counted to your last ${countedWord(pl)} there, ${shortDate(last[pl])}.`;
      else {
        const byBooking = last.mgh && last.mgh !== (base || {}).mgh && cell(y, "mgh");
        const at = (W.places || []).filter(x => last[x.value] && cell(y, x.value) && !(byBooking && x.value === "mgh"))
          .map(x => `${x.label.replace(" consulting", "")} ${x.value === "abp" ? abpMonth(last[x.value]) : monthDay(last[x.value])}`);
        lagText = [at.length ? `Counted to the last one typed at each place: ${at.join(", ")}` : "",
                   byBooking ? `MGH to ${monthDay(last.mgh)}, every shift it booked you for logged` : ""].filter(Boolean).join("; ") + (at.length || byBooking ? "." : "");
      }
    }
    const K = W.kinds || {};
    const kind = t => K[`${y}|${t}`];
    const apartHere = p => (W.paid_apart || []).filter(a => p === "all" || a.place === p).map(a => ({ name: a.name, k: kind(a.type) }))
      .filter(x => x.k && money(x.k.hours));
    const unitWord = (place, n) => plural(n, ({ mgh: "shift or call", edlp: "shift", bochner: "sedation", endoscopy: "sedation", abp: "month" })[place] || "entry",
                                          ({ mgh: "shifts and calls", edlp: "shifts", bochner: "sedations", endoscopy: "sedations", abp: "months" })[place] || "entries");
    const unitsText = () => {
      if ((W.paid_apart || []).some(a => a.type === pl)) return "";
      if (pl === "edlp") { const sh = kind("edlp-shift"); return sh ? plural(Number(sh.units), "shift") : ""; }
      const ppn = apartHere(pl).reduce((a1, x) => a1 + Number(x.k.units || 0), 0);   // their activities are not shifts
      const stk = pl === "all" && kind("edlp-stipend");                          // nor is a month's stipend (since 2026-09-15)
      const abk = pl === "all" && kind("abp-consulting");                        // ABP's months are named apart (since 2026-09-15)
      const n = units - ppn - (stk ? Number(stk.units) : 0) - (abk ? Number(abk.units) : 0);
      if (abk && Number(abk.units)) return plural(n, "shift or sedation", "shifts and sedations") + ` and ${plural(Number(abk.units), "month", "months")} of ABP`;
      return plural(n, ({ mgh: "shift or call", bochner: "sedation", endoscopy: "sedation", abp: "month's entry", all: "shift or sedation" })[pl] || "entry",
                    ({ mgh: "shifts and calls", bochner: "sedations", endoscopy: "sedations", abp: "months' entries", all: "shifts and sedations" })[pl] || "entries");
    };
    if (!c) {
      const ka = (W.paid_apart || []).find(x => x.type === pl), ko = ka && (W.paid_apart || []).find(x => x.type === ka.before_counts_as);
      const went = ka && ka.starts_from && ko && y !== "all" && Number(y) === Number(ka.starts_from.slice(0, 4)) - 1 ? ` Its hours before ${keyLabel(ka.starts_from.slice(0, 7), true)} count as the ${ko.name.toLowerCase()}.` : "";
      holder.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: `${feeKinds.some(a => a.type === pl) ? "No hours for" : "No work at"} ${nameOf(pl)} ${y === "all" ? "yet" : "in " + y}.${went}` }))); return; }
    const hrs = money(c.hours), units = Number(c.units), tr = money(c.travel_hours);
    const est = money(c.assumed_hours !== undefined && c.assumed_hours !== "" ? c.assumed_hours : c.estimated_hours);
    const label = `${y === "all" ? "All years" : cur ? y + " so far" : y}, ${nameOf(pl)}`;
      const wk = y !== "all" ? (W.weekly || {})[`${y}|${pl}`] : null;
      const mon = k => new Date(+k.slice(0, 4), +k.slice(5, 7) - 1, 1).toLocaleDateString("en-CA", { month: "short" });
      const wkSpan = wk ? (wk.from.endsWith("-01") && wk.to.endsWith("-12") ? "" : `, ${mon(wk.from)} to ${mon(wk.to)}`) : "";
      const total = h("div", { class: "v rounded", text: `${Math.round(hrs).toLocaleString("en-CA")} h` });
      holder.append(h("div", { class: "trend-top" },
        h("div", { class: "ftop" }, h("span", { class: "l", text: label }), basisDot(c.basis || "recorded", why(c).concat(wk ? [
          `Hours a week: ${Math.round(money(wk.hours)).toLocaleString("en-CA")} h over ${money(wk.weeks).toFixed(1)} weeks, ${mon(wk.from)} to ${mon(wk.to)} ${y}.` +
          (wk.to < `${y}-12` ? ` Only the months fully counted: a month ${pl === "all" || pl === "mgh" ? "MGH's" : "its"} shifts have not reached yet would read as a quiet one.` : "")] : []))),
        wk ? h("div", { class: "twofig" },
          h("div", {}, total, h("div", { class: "twosub", text: "in all" })),
          h("div", {}, h("div", { class: "v rounded", text: `${money(wk.per_week).toFixed(1)} h` }), h("div", { class: "twosub", text: `a week${wkSpan}` })))
          : total,
        h("div", { class: "fmeta" }, h("span", { class: "asof", text: [unitsText(), tr ? `${Math.round(tr)} h of travel besides` : "",
          est ? `${Math.round(est / hrs * 100)}% of the hours are the usual length of that kind of shift, not typed or measured` : ""].filter(Boolean).join(" · ") })),
        lagText ? h("div", { class: "fmeta" }, h("span", { class: "asof", text: lagText })) : null,
        caveats(c)));
      let ser;
      if (y === "all") ser = { label: "Hours", unit: "h", form: "bars", points: years.slice().reverse().map(k => [k, cell(k, pl) ? money(cell(k, pl).hours) : 0]) };
      else ser = { label: "Hours", unit: "h", form: "bars", points: ((W.monthly || {})[pl] || []).filter(m => m[0].startsWith(y)).map(m => [m[0], m[1]]) };
      if (y !== "all" && (pl === "all" || pl === "mgh") && (W.mgh_hours_to || (W.last || {}).mgh)) {
        const [ly, lm] = (W.mgh_hours_to || W.last.mgh).slice(0, 7).split("-").map(Number);
        ser.est_from = lm === 12 ? `${ly + 1}-01` : `${ly}-${String(lm + 1).padStart(2, "0")}`;
        ser.est_word = "so far: MGH's shifts not yet typed";
      }
      if (ser.points.length >= 2) holder.append(h("div", { class: "card glass chartcard" }, chart([ser], { form: "bars", unit: "h", height: 200, axis: true, hover: true })));
      const onBars = ser.points.reduce((a1, p2) => a1 + money(p2[1]), 0), offBars = money(c.hours) - onBars;
      if (y !== "all" && ser.points.length >= 2 && offBars >= 1)
        holder.append(h("p", { class: "foot", text: `The bars run to ${keyLabel(ser.points[ser.points.length - 1][0], true)}, the last whole month: ${Math.round(offBars).toLocaleString("en-CA")} h of the ${Math.round(money(c.hours)).toLocaleString("en-CA")} h above fall after it.` }));
      const cycles = Object.entries(W.plan_cycles || {}).filter(([k, v]) => money(v.hours)).sort();
      const plan = (W.paid_apart || []).find(a => /practice plan/i.test(a.name));
      const cyc = plan && (pl === "all" || pl === plan.place) && y !== "all"
        ? (cycles.find(([k]) => k.slice(-7, -3) === y) || cycles.find(([k]) => k.slice(0, 4) === y) || null) : null;
      const notShift = apartHere(pl), inAll = notShift.reduce((a1, x) => a1 + money(x.k.hours), 0);
      if (notShift.length || cyc) {
        const mon2 = k => new Date(+k.slice(0, 4), +k.slice(5, 7) - 1, 1).toLocaleDateString("en-CA", { month: "short", year: "numeric" });
        holder.append(h("section", { class: "section" }, h("h2", { text: `Not shift work, ${y === "all" ? "all years" : y}` }),
          h("div", { class: "facts glass card" },
            ...notShift.map(x => h("div", {}, h("span", { class: "k", text: plan && x.name === plan.name && y !== "all" ? `${x.name}, in ${y}` : x.name }), h("span", { class: "fv num", text: `${Math.round(money(x.k.hours)).toLocaleString("en-CA")} h` }))),
            notShift.length > 1 ? h("div", {}, h("span", { class: "k", text: "In all" }), h("span", { class: "fv num", text: `${Math.round(inAll).toLocaleString("en-CA")} h` })) : null,
            cyc ? h("div", {}, h("span", { class: "k" }, `${plan.name}'s cycle`, h("span", { class: "small muted", text: ` · ${mon2(cyc[0].slice(0, 7))} to ${mon2(cyc[0].slice(-7))}` })),
                                h("span", { class: "fv num", text: `${Math.round(money(cyc[1].hours)).toLocaleString("en-CA")} h` })) : null),
          h("p", { class: "foot", text: (cyc ? "The cycle's hours are what its points are paid for. " : "") + "Counted in the hours above: the practice plan is paid in points once a year, the lead role by its contract's fee, a grant by its deposit. Hours typed for a whole cycle are spread evenly over its months." })));
      }
      if (pl === "all") {
        const rows = (W.places || []).map(x => ({ key: x.value, label: x.label.replace(" consulting", ""), value: cell(y, x.value) ? money(cell(y, x.value).hours) : 0,
                                                 sub: cell(y, x.value) ? unitWord(x.value, Number(cell(y, x.value).units)
                                                        - apartHere(x.value).reduce((a1, z) => a1 + Number(z.k.units || 0), 0)
                                                        - (x.value === "edlp" && kind("edlp-stipend") ? Number(kind("edlp-stipend").units) : 0))
                                                      + (apartHere(x.value).length ? " + other work" : "") : "" })).filter(r => r.value > 0).sort((a1, b1) => b1.value - a1.value);
        if (rows.length > 1) holder.append(h("section", { class: "section" }, h("h2", { text: "By place" }),
          h("div", { class: "card glass" }, hbars(rows, v => `${Math.round(v).toLocaleString("en-CA")} h`, k => pickPlace(k)))));
      }
    if (pl !== "all") bySite(k => money(C[k].hours), v => `${Math.round(v).toLocaleString("en-CA")} h`, k => unitWord(pl, Number(C[k].units)), "");
    holder.append(h("p", { class: "foot", text: HOURS_SAID(c) + " Worked out on the MacBook, from your Work tab and what you sent from this page." }));
  };
  const pickPlace = k => { V.place = k; render(); };
  function bySite(valOf, fmtV, subOf, note, estOf) {
    const y = V.year, pl = V.place;
    const keysOf = yy => Object.keys(C).filter(k => { const [a1, b1, s2] = k.split("|"); return a1 === yy && b1 === pl && s2; });
    const here = keysOf(y).map(k => ({ label: k.split("|")[2], value: valOf(k), sub: subOf(k), est: estOf ? estOf(k) : false })).filter(r => r.value > 0).sort((a1, b1) => b1.value - a1.value);
    const others = keysOf("all").map(k => k.split("|")[2]).filter(s2 => !here.some(r => r.label === s2)).sort();
    if (!here.length && !others.length) return;
    const sec = h("section", { class: "section" }, h("h2", { text: `By site, ${y === "all" ? "all years" : y}` }));
    if (here.length) sec.append(h("div", { class: "card glass" }, hbars(here, fmtV)));
    if (note && here.length) sec.append(h("p", { class: "foot", text: note }));
    if (others.length && y !== "all") sec.append(h("p", { class: "foot" }, `Worked in other years only: ${others.join(", ")}. `,
      h("button", { class: "link", type: "button", onclick: () => { V.year = "all"; render(); } }, "Show all years")));
    holder.append(sec);
  }
  draw();
  return p;
}

function sparkOf(ser, o) {
  const y = String(new Date().getFullYear());
  if (ser.form === "bars" && (/so far/.test(o.label || "") || (o.label || "").includes(y))) {
    const pts = ser.points.filter(p2 => String(p2[0]).startsWith(y));
    if (pts.length >= 2) return { ...ser, points: pts };
  }
  return ser;
}
function wholeValue(v) {
  return String(v || "").replace(/^(-?)\$([\d,]+)\.(\d\d)\b/, (m, sg, d, c) => sg + "$" + Math.round(Number(d.replace(/,/g, "")) + Number(c) / 100).toLocaleString("en-CA"));
}
function priceSplit(d0, d1, ch) {
  const S = (SNAP && SNAP.series) || {};
  if (!S.invest_market || !S.invest_cost || !ch) return "";
  const at = (ser2, d) => settled(ser2).points.find(q => String(q[0]).slice(0, 7) === String(d).slice(0, 7));
  const m0 = at(S.invest_market, d0), m1 = at(S.invest_market, d1), b0 = at(S.invest_cost, d0), b1 = at(S.invest_cost, d1);
  if (!(m0 && m1 && b0 && b1)) return "";
  const prices = Math.round(((m1[1] - b1[1]) - (m0[1] - b0[1])) / 1000) * 1000, kept = ch - prices;
  return ` Prices ${prices >= 0 ? "added" : "took away"} ${compact(Math.abs(prices), "$")}; ${kept >= 0 ? "the other " + compact(kept, "$") + " is money it kept from your work and its funds' reinvested distributions" : "money also went out"}.`;
}
function deltaOf(ser, sid) {
  ser = settled(ser);
  if (!ser || ser.form !== "line" || ser.points.length < 6) return null;
  const pts = ser.points, last = pts[pts.length - 1], lastD = dateOf(last[0]);
  let prev = null, bestGap = Infinity;
  for (const q of pts) {
    const d = dateOf(q[0]); if (!d) continue;
    const days = (lastD - d) / 864e5;
    if (days >= 350 && days <= 380 && Math.abs(days - 365) < bestGap) { bestGap = Math.abs(days - 365); prev = q; }
  }
  if (!prev) return null;
  const k1 = v => Math.round(v / 1000) * 1000;
  const ch = k1(last[1] - prev[1]);
  let text = ch === 0 ? `About the same since ${prettyDates(prev[0])}.` : `${ch > 0 ? "Up" : "Down"} ${compact(Math.abs(ch), ser.unit)} since ${prettyDates(prev[0])}.`;
  const S = (SNAP && SNAP.series) || {};
  if (sid === "invest_market" && S.invest_cost) {
    const c = settled(S.invest_cost).points, c0 = c.find(q => q[0] === prev[0]), c1 = c.find(q => q[0] === last[0]);
    if (c0 && c1 && c1[1] - c0[1] > 0) {
      const moved = k1((last[1] - c1[1]) - (prev[1] - c0[1])), put = ch - moved;
      text += ` ${compact(put, "$")} was money put in or distributions reinvested; ` + (moved === 0 ? "prices made little difference." : `prices ${moved > 0 ? "added" : "took away"} ${compact(Math.abs(moved), "$")}.`);
    } else if (c0 && c1 && c1[1] - c0[1] < 0) text += " Money was also taken out, so this is not what prices did.";
  }
  if (sid === "corp_market") text += priceSplit(prev[0], last[0], ch);
  return h("span", { class: "delta", text });
}


function renderTrend() {
  const S = (SNAP && SNAP.series) || {};
  const p = h("div", { class: "page narrow" });
  let keys, title, fig = null;
  if (VIEW.figId !== undefined) { fig = ov(VIEW.figId); keys = fig && fig.series ? [fig.series] : []; title = fig ? fig.label : ""; }
  else { keys = VIEW.keys || []; title = VIEW.title || ""; }
  const house = VIEW.figId === "household" ? householdNow() : null;
  if (house && S.corp_market) keys = keys.concat(["corp_market"]);
  const hues = VIEW.hues || [];
  const sers = keys.map((k, i) => { const s2 = k === "corp_market" && house ? { ...S[k], label: "Corporation alone" } : k === "household" && house ? { ...S[k], label: "Household" } : S[k];
                                    return s2 && hues[i] ? { ...s2, cls: hues[i] } : s2; }).filter(Boolean);
  if (!sers.length) { p.append(head("Not available", "This history has not arrived yet.")); return p; }
  const main = sers[0], last = main.points[main.points.length - 1];
  p.append(head(title, fig ? "" : ""));
  if (house) {
    const nw = SNAP.networth || {};
    const up = house.est && nw.household ? Math.round((house.total - money(nw.household)) / 1000) * 1000 : null;
    const top = h("div", { class: "trend-top" },
      h("div", { class: "ftop" }, h("span", { class: "l", text: "At " + prettyDates(house.date) }), basisDot(house.basis, householdWhy(house))),
      h("div", { class: "v rounded", text: (house.est ? "~" : "") + fmtWhole$(Math.round(house.total)) }));
    if (up !== null) top.append(h("div", { class: "fmeta rise" }, h("span", { class: "delta", text: `${upDown(up)} since ${prettyDates(nw.date)}, when it was ${fmtWhole$(Math.round(money(nw.household)))}.` })));
    top.append(h("div", { class: "fmeta" }, h("span", { class: "asof", text: "Before the tax paid to take money out of the corporation." })));
    p.append(top);
    p.append(h("div", { class: "card glass chartcard" }, chart(sers, { form: "line", unit: "$", height: 240, legend: true, axis: true, hover: true })));
    const pts = main.points.slice().reverse();
    p.append(h("section", { class: "section" }, h("h2", { text: "Each point" }), h("div", { class: "list glass" }, pts.map(pt => {
      const est = main.est_from && String(pt[0]) >= main.est_from;
      return h("div", { class: "row plain" }, h("span", { class: "main" }, h("span", { class: "title", text: prettyDates(pt[0]) }),
        h("span", { class: "meta", text: est ? "Latest, an estimate" : "Year end" })),
        h("span", { class: "est-wrap" }, h("span", { class: "amt", text: (est ? "~" : "") + fmtWhole$(Math.round(pt[1])) }), basisDot(est ? "estimate" : ((main.point_basis || {})[pt[0]] || main.basis || "recorded"), est ? householdWhy(house)
          : ((main.point_basis || {})[pt[0]] || main.basis) === "derived" ? ["The corporation at market plus the TFSA, RRSP and FHSA at their December statements."]
          : ["The corporation at market plus the TFSA, RRSP and FHSA as typed in the workbook's Net Worth tab, before their statements were filed."])));
    }))));
    p.append(h("p", { class: "foot", text: "The household has a point at each year end, from the TFSA, RRSP and FHSA's December statements, and at the latest estimate. " +
      (demoShown() ? "" : "Dec 31, 2023 is missing because the corporation's 2023 bank statements can no longer be obtained. ") + "The corporation alone has a point every month." }));
    return p;
  }
  let lead = fig ? String(fig.value).replace(/\.00$/, "") : compact(last[1], main.unit, true), leadNote = null;
  if (!fig && keys[0] === "invest_market" && S.invest_cost) {
    const lc = S.invest_cost.points[S.invest_cost.points.length - 1];
    if (lc && lc[0] === last[0]) {
      lead = compact(last[1], "$", true);
      const gapV = last[1] - lc[1];
      leadNote = h("div", { class: "fmeta rise" },
        `Worth ${compact(Math.abs(gapV), "$", true)} ${gapV >= 0 ? "more" : "less"} than the ${compact(lc[1], "$", true)} they cost, at ${keyLabel(last[0], true)}. The cost counts the money put in and the distributions reinvested.`);
    }
  }
  const asOf = fig && fig.as_of ? prettyDates(fig.as_of) : keyLabel(last[0], true);
  const anT = main.about_now, estNow = !fig && !!(anT && String(last[0]) >= anT.date);
  const big = h("div", { class: "trend-top" },
    h("div", { class: "ftop" }, h("span", { class: "l", text: estNow ? "About now, " + asOf : "At " + asOf }),
      basisDot(estNow ? (anT.label || "estimate") : fig ? fig.basis : main.basis, estNow ? [`About now: ${anT.note}.`, `The statements stop at ${prettyDates(anT.from)}; the next statement replaces this estimate.`]
                                                         : fig ? whyLines(fig) : [plainSource(main.source) + "."])),
    h("div", { class: "v rounded" }, estNow ? h("span", { class: "about", text: "~" }) : null, lead));
  if (fig && fig.note) big.append(h("div", { class: "fmeta" }, h("span", { class: "asof", text: fig.note + "." })));
  if (leadNote) big.append(leadNote);
  const rise = deltaOf(main, keys[0]);
  if (rise) big.append(h("div", { class: "fmeta rise" }, rise));
  if (/corp_market|household/.test(keys[0])) big.append(h("div", { class: "fmeta" }, h("span", { class: "asof", text: "Before the tax paid to take money out of the corporation." })));
  p.append(big);
  const ranges = main.points.length > 14 ? [...(ytdPoints(main.points) >= 2 ? [["ytd", "This year"]] : []), [12, "1 year"], [36, "3 years"], [0, "All"]] : [];
  const holder = h("div", { class: "card glass chartcard" });
  const draw = n => { clear(holder); holder.append(chart(sers, { form: main.form, unit: main.unit, height: 240, legend: sers.length > 1, axis: true, hover: true, range: n })); };
  if (ranges.length) {
    const rs = VIEW.range !== undefined && ranges.some(r => r[0] === VIEW.range) ? VIEW.range : 36;
    const segs = h("div", { class: "segs range", role: "radiogroup", "aria-label": "How far back" });
    for (const [n, lab] of ranges) {
      const b = h("button", { type: "button", role: "radio", "aria-checked": String(n === rs) }, lab);
      b.addEventListener("click", () => { VIEW.range = n; for (const x of segs.children) x.setAttribute("aria-checked", String(x === b)); draw(n); });
      segs.append(b);
    }
    p.append(segs);
    draw(rs);
    swipeAlong(segs, holder, BACK, null);
  } else draw(0);
  p.append(holder);
  const tbl = h("div", { class: "list glass", hidden: true });
  const rows = [];
  if (sers.length > 1) rows.push(h("div", { class: "row plain listhead" }, h("span", { text: "Month" }), h("span", { class: "amt" }, sers.map((s2, j) => h("span", { class: "tv" + j, text: s2.label })))));
  main.points.slice().reverse().forEach((pt, i) => {
    rows.push(h("div", { class: "row plain" }, h("span", { class: "title", text: keyLabel(pt[0], true) }),
      h("span", { class: "amt num" }, sers.map((s2, j) => { const q = s2.points.find(x => x[0] === pt[0]); return h("span", { class: "tv" + j, text: q ? compact(q[1], s2.unit, true) : "" }); }))));
    void i;
  });
  tbl.append(...rows);
  const toggle = h("button", { class: "btn small gray", type: "button" }, "Show as a list");
  toggle.addEventListener("click", () => { tbl.hidden = !tbl.hidden; toggle.textContent = tbl.hidden ? "Show as a list" : "Hide the list"; });
  p.append(h("div", { class: "trend-actions" }, toggle), tbl);
  const stepsD = main.points.slice(1).map((pt, i) => (dateOf(pt[0]) - dateOf(main.points[i][0])) / 864e5).sort((a1, b1) => a1 - b1);
  const usualD = stepsD.length ? stepsD[Math.floor(stepsD.length / 2)] : 0;
  const gap = main.form === "line" && stepsD.some(d => d > Math.max(40, usualD * 1.6));
  p.append(h("p", { class: "foot", text: [gap ? "A break in the line marks months whose bank statement is not filed yet." : "", plainSource(main.source) + ".",
    main.form === "bars" && /^\d{4}-\d{2}$/.test(last[0]) ? "The month in progress is left out until it is over." : ""].filter(Boolean).join(" ") }));
  return p;
}

function renderCra() {
  const C = (SNAP && SNAP.cra_sent) || {}, o = ov("cra_sent"), p = h("div", { class: "page narrow" });
  if (!C.year || !o) { p.append(head("Not available", "What was sent to CRA has not arrived yet.")); return p; }
  const P = C.payroll || {}, A = C.arrears || {}, T = C.tax || {};
  p.append(head(`Sent to CRA, ${C.year}`, ""));
  p.append(h("div", { class: "trend-top" },
    h("div", { class: "ftop" }, h("span", { class: "l", text: "At " + prettyDates(C.through || o.as_of) }), basisDot(o.basis, whyLines(o))),
    h("div", { class: "v rounded", text: fmtWhole$(Math.round(money(C.total))) }),
    h("div", { class: "fmeta" }, h("span", { class: "asof", text: `Everything CRA's accounts show arriving in ${C.year}: payroll, and payments to the corporation's tax account.` }))));
  const months = C.months || [];
  if (months.length) {
    const ser = (label, i) => ({ label, unit: "$", form: "bars", basis: C.basis, points: months.map(m => [m[0], money(m[i])]) });
    p.append(h("div", { class: "card glass chartcard" },
      chart([ser("Payroll", 1), ser("Corporate tax", 2)], { form: "bars", unit: "$", height: 220, legend: true, axis: true, hover: true, stack: true })));
  }
  const row = (title, meta, amt, basis, why) => {
    const a = h("span", { class: "amt", text: (money(amt) < 0 ? "−" : "") + fmtWhole$(Math.abs(Math.round(money(amt)))) });
    return h("div", { class: "row amtrow" }, h("span", { class: "main" }, h("span", { class: "title", text: title }),
      meta ? h("span", { class: "meta", text: meta }) : null), basis ? h("span", { class: "est-wrap" }, a, basisDot(basis, why || [])) : a);
  };
  const prow = [row("Income tax taken from your pay", "Federal and Ontario", P.income_tax), row("CPP", "Your half and the corporation's", P.cpp)];
  if (money(P.ei)) prow.push(row("EI", "Your share and the corporation's", P.ei));
  if (money(P.adjusted)) prow.push(row(money(P.adjusted) < 0 ? "Sent less on purpose" : "Sent more on purpose", plainWords(P.adjusted_why), P.adjusted,
    P.adjusted_basis || "recorded", ["Written down when it was decided, on the word it rests on; CRA's account shows the payment."]));
  if (money(P.not_split)) prow.push(row("Not matched to a month's calculation", "CRA's check at each close explains any difference", P.not_split));
  const mon = k => new Date(+k.slice(0, 4), +k.slice(5, 7) - 1, 1).toLocaleDateString("en-CA", { month: "long" });
  const runs = [];
  for (const k of P.months || []) {
    const r = runs[runs.length - 1], next = r && (() => { const [yy, mm] = r[1].split("-").map(Number); return mm === 12 ? `${yy + 1}-01` : `${yy}-${pad(mm + 1)}`; })();
    if (r && k === next) r[1] = k; else runs.push([k, k]);
  }
  const span = runs.map(([a, b]) => a === b ? keyLabel(a, true) : a.slice(0, 4) === b.slice(0, 4) ? `${mon(a)} to ${keyLabel(b, true)}` : `${keyLabel(a, true)} to ${keyLabel(b, true)}`)
    .join(", and ");
  p.append(h("section", { class: "section" }, h("h2", { text: "Payroll" }), h("div", { class: "list glass" }, prow),
    h("p", { class: "foot", text: `${fmtWhole$(Math.round(money(P.total)))}${span ? ` for your pay of ${span}` : ""}, split by its calculations.` })));
  if (money(A.total)) p.append(h("section", { class: "section" }, h("h2", { text: "Payroll interest and penalties" }),
    h("div", { class: "list glass" }, row("Paid to CRA's payroll arrears account", "", A.total))));
  const pays = (T.payments || []).slice().reverse();
  if (pays.length) p.append(h("section", { class: "section" }, h("h2", { text: "Corporate tax" }),
    h("div", { class: "list glass" }, pays.map(x => row(monthDay(x.date), x.for_year ? `For ${x.for_year}'s tax` : "Not put to a year's tax", x.amount))),
    h("p", { class: "foot", text: `${fmtWhole$(Math.round(money(T.total)))} into the corporation's tax account. A payment that came back is left out.` })));
  const M = (SNAP && SNAP.moves) || {};
  const due = (M.moves || []).filter(m => m.kind === "remittance" && ["left", "waiting", "late"].includes(m.status));
  const tx = ov("tax_left");
  const later = due.map(m => moveRow(m, `${fmtWhole$(Math.round(money(m.amount)))} for payroll`, true));
  if (tx) later.push(row("Tax instalments left this year", tx.note || "", money(tx.value), tx.basis, whyLines(tx)));
  if (later.length) p.append(h("section", { class: "section" }, h("h2", { text: "Still to come" }), h("div", { class: "list glass" }, later)));
  return p;
}


const SVGNS = "http://www.w3.org/2000/svg";
function sv(tag, attrs, ...kids) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [a, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined && v !== false) e.setAttribute(a, String(v));
  for (const k of kids) if (k) e.append(k);
  return e;
}
function keyLabel(k, long) {
  if (/^\d{4}$/.test(k)) return k;
  if (/^\d{4}-\d{2}$/.test(k)) { const d = new Date(+k.slice(0, 4), +k.slice(5, 7) - 1, 1); return d.toLocaleDateString("en-CA", long ? { month: "long", year: "numeric" } : { month: "short" }); }
  const d = dateOf(k);
  return d ? d.toLocaleDateString("en-CA", long ? { day: "numeric", month: "short", year: "numeric" } : { month: "short", year: "2-digit" }) : k;
}
function compact(v, unit, full) {
  if (v === null || v === undefined) return "";
  if (unit === "h") return `${Math.round(v).toLocaleString("en-CA")} h`;
  if (unit === "km") return `${Math.round(v).toLocaleString("en-CA")} km`;
  const a = Math.abs(v), sg = v < 0 ? "−" : "";
  if (full) return sg + "$" + Math.round(a).toLocaleString("en-CA");
  if (a >= 1e6) return `${sg}$${(a / 1e6).toFixed(a >= 1e7 ? 0 : 1)}M`;
  if (a >= 1e3) return `${sg}$${(a / 1e3).toFixed(a >= 1e4 ? 0 : 1).replace(/\.0$/, "")}K`;
  return `${sg}$${Math.round(a)}`;
}
function changeWords(d, since, pct, tail) {
  const same = compact(Math.abs(d), "$") === compact(0, "$") || Math.abs(d) < 500;
  const pc = pct == null || same ? "" : ` (${pct < 0.5 ? "under 1%" : Math.round(pct) + "%"})`;
  return h("span", {}, same ? null : h("span", { class: "arrow", "aria-hidden": "true", text: d >= 0 ? "▲" : "▼" }),
    h("span", { text: same ? `About the same since ${prettyDates(since)}${tail || ""}` : `${compact(Math.abs(d), "$")} since ${prettyDates(since)}${tail || ""}${pc}` }),
    same ? null : h("span", { class: "sr", text: d >= 0 ? " (up)" : " (down)" }));
}
function ytdKeep(k) { k = String(k); const t = todayISO(); return /^\d{4}-\d{2}/.test(k) && k >= `${Number(t.slice(0, 4)) - 1}-12-31` && k.slice(0, 10) <= t; }
function ytdPoints(points) { return (points || []).filter(p => ytdKeep(p[0])).length; }
function upDown(d) { return compact(Math.abs(d), "$") === compact(0, "$") || Math.abs(d) < 500 ? "About the same" : `${d >= 0 ? "Up" : "Down"} ${compact(Math.abs(d), "$")}`; }
function niceTicks(lo, hi, n) {
  if (!(hi > lo)) [lo, hi] = [Math.min(lo, hi), Math.max(lo, hi) > Math.min(lo, hi) ? Math.max(lo, hi) : Math.min(lo, hi) + 1];
  if (!Number.isFinite(lo) || !Number.isFinite(hi)) return [0, 1];
  const raw = (hi - lo) / n, mag = Math.pow(10, Math.floor(Math.log10(raw))), f = raw / mag;
  const step = (f < 1.5 ? 1 : f < 3 ? 2 : f < 7 ? 5 : 10) * mag;
  const out = [];
  for (let v = Math.floor(lo / step) * step; v <= hi + step * .01; v += step) out.push(v);
  if (out[out.length - 1] < hi) out.push(out[out.length - 1] + step);
  return out;
}
function settled(ser) {
  if (!ser || !ser.about_now) return ser;
  return { ...ser, points: ser.points.filter(p2 => String(p2[0]) < ser.about_now.date) };
}
function estAt(s2, k) { return !!((s2.est_from && String(k) >= s2.est_from) || (s2.estimate_keys && s2.estimate_keys.includes(String(k)))); }
function motionOK() { return !(window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches); }

let RING_N = 0;
function chart(sers, o) {
  sers = (sers || []).filter(s2 => s2 && Array.isArray(s2.points) && s2.points.length);
  const box = h("div", { class: "chart" + (o.spark ? " spark-chart" : "") + (o.hover !== false && !o.spark ? " scrub" : "") });
  const tip = h("div", { class: "tip", hidden: true });
  if (!o.spark) box.append(tip);
  const cOf = (s2, j) => s2.cls || ("s" + j);
  if (o.legend) box.append(h("div", { class: "legend" }, sers.map((s2, j) => h("span", { class: "lk" }, h("span", { class: "sw " + cOf(s2, j) }), s2.label))));
  const tOf = k => /^\d{4}$/.test(k) ? new Date(+k, 6, 1).getTime() : /^\d{4}-\d{2}$/.test(k) ? new Date(+k.slice(0, 4), +k.slice(5, 7) - 1, 15).getTime() : (dateOf(k) || new Date(0)).getTime();
  let lastW = 0, first = true;
  const draw = () => {
    if (!box.isConnected && !first) return;
    const W = Math.round(box.clientWidth), H = o.height || 160;
    if (!W || W === lastW) return;
    lastW = W;
    const old = box.querySelector("svg"); if (old) old.remove();
    const bars = o.form === "bars";
    const lastT = Math.max(...sers.map(s2 => tOf(s2.points[s2.points.length - 1][0])));
    const fromT = o.range === "ytd" ? -Infinity : o.range ? lastT - o.range * 30.44 * 864e5 - 15 * 864e5 : -Infinity;
    const S2 = sers.map(s2 => ({ ...s2, points: s2.points.filter(p2 => (o.range !== "ytd" || ytdKeep(p2[0])) && tOf(p2[0]) >= fromT) })).filter(s2 => s2.points.length);
    if (!S2.length) return;
    const keys = bars || S2.length === 1 ? S2[0].points.map(p2 => p2[0])
      : [...new Set(S2.flatMap(s2 => s2.points.map(p2 => p2[0])))].sort((a1, b1) => tOf(a1) - tOf(b1));
    const vals = S2.flatMap(s2 => s2.points.map(p2 => p2[1]));
    const valAt = (s2, k) => { const q = s2.points.find(p2 => p2[0] === k); return q ? q[1] : 0; };
    const under = (j, k) => o.stack && bars ? S2.slice(0, j).reduce((a, s3) => a + Math.max(0, valAt(s3, k)), 0) : 0;
    const stackHi = o.stack && bars ? Math.max(0, ...keys.map(k => under(S2.length, k))) : -Infinity;
    let lo = bars ? Math.min(0, ...vals) : Math.min(...vals), hi = bars ? Math.max(0, stackHi, ...vals) : Math.max(...vals);
    if (!bars) { const pad2 = (hi - lo) * .08 || Math.abs(hi) * .05 || 1; lo -= pad2; hi += pad2; }
    const ticks = o.axis ? niceTicks(Math.min(lo, bars ? 0 : lo), hi, 3) : [lo, hi];
    if (o.axis) { lo = bars ? Math.min(0, ticks[0]) : ticks[0]; hi = ticks[ticks.length - 1]; }
    const L = o.axis ? 46 : 2, R = o.axis ? 10 : 2, T = o.spark ? 3 : 8, B = o.axis ? 22 : 3;
    const iw = Math.max(10, W - L - R), ih = H - T - B, n = keys.length;
    const band = iw / Math.max(1, n);
    const t0 = Math.min(...S2.map(s2 => tOf(s2.points[0][0]))), t1 = Math.max(...S2.map(s2 => tOf(s2.points[s2.points.length - 1][0])));
    const xt = t => L + (t1 === t0 ? iw / 2 : (t - t0) / (t1 - t0) * iw);
    const x = (i, k) => bars ? L + band * (i + .5) : xt(tOf(k));
    const y = v => T + ih - (v - lo) / (hi - lo || 1) * ih;
    const hatchN = ++RING_N, hatchId = () => `chart-hatch-${hatchN}`;
    const svg = sv("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": S2.map(s2 => s2.label).join(" and ") + ", " + keyLabel(keys[0], true) + " to " + keyLabel(keys[n - 1], true) });
    if (S2.some(s2 => s2.cls === "hatch")) svg.append(sv("defs", {}, sv("pattern", { id: hatchId(), width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
      sv("rect", { class: "hatch-ground", width: 6, height: 6 }), sv("rect", { class: "hatch-line", width: 3, height: 6 }))));
    if (o.axis) {
      for (const t of ticks) {
        svg.append(sv("line", { class: "grid", x1: L, x2: W - R, y1: y(t), y2: y(t) }));
        svg.append(sv("text", { class: "ax", x: L - 6, y: y(t) + 4, "text-anchor": "end" }, document.createTextNode(compact(t, S2[0].unit))));
      }
      const monthly = keys.every(k => /^\d{4}-\d{2}$/.test(k)), yearly = keys.every(k => /^\d{4}$/.test(k));
      const span = (t1 - t0) / (30.44 * 864e5);
      const labs = [];
      if (yearly) keys.forEach((k, i) => labs.push([x(i, k), k]));
      else if (span <= 14) {
        const d = new Date(t0); d.setDate(1);
        for (; d.getTime() <= t1 + 20 * 864e5; d.setMonth(d.getMonth() + 1)) {
          const m = d.getMonth(), k = `${d.getFullYear()}-${pad(m + 1)}`;
          if ((m % 2) && m !== 0) continue;
          const xi = bars ? (keys.indexOf(k) >= 0 ? x(keys.indexOf(k), k) : null) : xt(new Date(d.getFullYear(), m, 15).getTime());
          const oneYear = new Date(t0).getFullYear() === new Date(t1).getFullYear();
          if (xi !== null && xi >= L - 1 && xi <= W - R + 1) labs.push([xi, m === 0 && !oneYear ? String(d.getFullYear()) : d.toLocaleDateString("en-CA", { month: "short" })]);
        }
      } else {
        for (let yr = new Date(t0).getFullYear(); yr <= new Date(t1).getFullYear() + 1; yr++) {
          const k = `${yr}-01`, xi = bars ? (keys.indexOf(k) >= 0 ? x(keys.indexOf(k), k) : null) : xt(new Date(yr, 0, 1).getTime());
          if (xi !== null && xi >= L - 1 && xi <= W - R + 1) labs.push([xi, String(yr)]);
        }
      }
      if (!yearly && span > 14 && !labs.some(([xi]) => xi - L < 44)) {
        const start = new Date(t0).toLocaleDateString("en-CA", { month: "short", year: "numeric" });
        for (let q = labs.length - 1; q >= 0; q--) if (labs[q][0] - L < start.length * 6 + 24) labs.splice(q, 1);
        labs.unshift([L, start]);
      }
      for (const [xi, lab] of labs) svg.append(sv("text", { class: "ax", x: xi, y: H - 6, "text-anchor": xi <= L + 1 ? "start" : "middle" }, document.createTextNode(lab)));
      void monthly;
    }
    const anim = first && motionOK() && !o.spark && !box.closest("main.peek, .peek-part");
    S2.forEach((s2, j) => {
      if (bars) {
        const bw = Math.max(2, Math.min(24, band - Math.max(2, band * .32)));
        s2.points.forEach((p2, i) => {
          const b0 = p2[1] > 0 ? under(j, p2[0]) : 0, yb = y(b0);
          const covered = o.stack && p2[1] > 0 && S2.slice(j + 1).some(s3 => valAt(s3, p2[0]) > 0);
          const x0 = x(i, p2[0]) - bw / 2, y0 = y(b0 + p2[1]), hh = Math.abs(yb - y0), r = covered ? 0 : Math.min(4, bw / 2, hh);
          if (hh <= .5) { if (!b0 && !(o.stack && j)) svg.append(sv("line", { class: "zero", x1: x0 + 1, x2: x0 + bw - 1, y1: y(0) - .5, y2: y(0) - .5 })); return; }
          const d = p2[1] >= 0 ? `M${x0},${yb} V${y0 + r} Q${x0},${y0} ${x0 + r},${y0} H${x0 + bw - r} Q${x0 + bw},${y0} ${x0 + bw},${y0 + r} V${yb} Z`
                               : `M${x0},${y(0)} V${y0 - r} Q${x0},${y0} ${x0 + r},${y0} H${x0 + bw - r} Q${x0 + bw},${y0} ${x0 + bw},${y0 - r} V${y(0)} Z`;
          const bar = sv("path", { class: "col " + cOf(s2, j) + (anim ? " grow" : "") + (estAt(s2, p2[0]) ? " est" : "") + (p2[1] < 0 ? " below" : ""), d });
          if (anim) bar.style.setProperty("--d", `${Math.min(i * 12, 400)}ms`);
          if (cOf(s2, j) === "hatch") bar.setAttribute("fill", `url(#${hatchId()})`);
          svg.append(bar);
        });
      } else {
        const steps = s2.points.slice(1).map((p2, i) => tOf(p2[0]) - tOf(s2.points[i][0])).sort((a1, b1) => a1 - b1);
        const usual = steps.length ? steps[Math.floor(steps.length / 2)] : 0;
        const segs = [[]];
        const ei = s2.est_from ? s2.points.findIndex(p2 => String(p2[0]) >= s2.est_from) : -1;
        const solidN = ei > 0 ? ei : s2.points.length;
        s2.points.slice(0, solidN).forEach((p2, i) => {
          if (i && (!o.spark || W > 400) && tOf(p2[0]) - tOf(s2.points[i - 1][0]) > Math.max(40 * 864e5, usual * 1.6)) segs.push([]);
          segs[segs.length - 1].push([x(i, p2[0]), y(p2[1])]);
        });
        const estSeg = ei > 0 ? s2.points.slice(ei - 1).map(p2 => [x(0, p2[0]), y(p2[1])]) : null;
        const dOf = seg => seg.map((q, i) => (i ? "L" : "M") + q[0].toFixed(1) + "," + q[1].toFixed(1)).join(" ");
        if (S2.length === 1) for (const seg of segs) if (seg.length > 1) svg.append(sv("path", { class: "area " + cOf(s2, j) + (anim ? " fade" : ""), d: dOf(seg) + ` L${seg[seg.length - 1][0].toFixed(1)},${T + ih} L${seg[0][0].toFixed(1)},${T + ih} Z` }));
        for (const seg of segs) {
          if (seg.length === 1) { svg.append(sv("circle", { class: "end " + cOf(s2, j), cx: seg[0][0], cy: seg[0][1], r: S2.length > 1 ? 3 : 2 })); continue; }
          svg.append(sv("path", { class: "line " + cOf(s2, j) + (anim ? " draw" : ""), d: dOf(seg) }));
        }
        if (estSeg) svg.append(sv("path", { class: "line est " + cOf(s2, j), d: dOf(estSeg) }));
        if (s2.points.length <= 6 && !o.spark) for (const q of segs.flat()) svg.append(sv("circle", { class: "end " + cOf(s2, j), cx: q[0], cy: q[1], r: 3.2 }));
        const all = estSeg || segs[segs.length - 1], e = all[all.length - 1];
        if (!o.spark || j === 0) svg.append(sv("circle", { class: "end " + cOf(s2, j) + (estSeg ? " est" : ""), cx: e[0], cy: e[1], r: o.spark ? 2.6 : 4 }));
      }
    });
    if (o.rule && Number.isFinite(o.rule.value) && o.rule.value >= lo && o.rule.value <= hi) {
      const yr = y(o.rule.value);
      svg.append(sv("line", { class: "rule", x1: L, x2: W - R, y1: yr, y2: yr }));
      if (o.rule.label) svg.append(sv("text", { class: "rulelab", x: W - R, y: yr - 4, "text-anchor": "end" }, document.createTextNode(o.rule.label)));
    }
    box.prepend(svg);
    if (anim) for (const pth of svg.querySelectorAll(".line.draw")) pth.style.setProperty("--len", String(Math.ceil(pth.getTotalLength())));
    first = false;
    if (o.hover !== false && !o.spark) {
      const cross = sv("line", { class: "cross", y1: T, y2: T + ih, hidden: true });
      const dots = S2.map((s2, j) => sv("circle", { class: "hdot " + cOf(s2, j), r: 4.5, hidden: true }));
      svg.append(cross, ...dots);
      const hit = sv("rect", { class: "hit", x: L, y: 0, width: iw, height: H });
      svg.append(hit);
      const xs = keys.map((k, i) => x(i, k));
      const show = ev => {
        const r0 = svg.getBoundingClientRect(), px = (ev.clientX - r0.left) * (W / r0.width);
        let i = 0, best = Infinity;
        xs.forEach((xx, j) => { const d = Math.abs(xx - px); if (d < best) { best = d; i = j; } });
        cross.removeAttribute("hidden"); cross.setAttribute("x1", xs[i]); cross.setAttribute("x2", xs[i]);
        S2.forEach((s2, j) => { const pt = s2.points.find(q => q[0] === keys[i]); if (!pt) { dots[j].setAttribute("hidden", ""); return; } dots[j].removeAttribute("hidden"); dots[j].setAttribute("cx", xs[i]); dots[j].setAttribute("cy", y((pt[1] > 0 ? under(j, keys[i]) : 0) + pt[1])); });
        clear(tip);
        tip.append(h("div", { class: "tk", text: keyLabel(keys[i], true) }));
        if (o.tip) {
          tip.classList.add("wide");
          for (const r of o.tip(keys[i], S2))
            tip.append(h("div", { class: "tr " + (r.cls || "") },
              r.swatch == null ? null : h("span", { class: "sw " + (typeof r.swatch === "string" ? r.swatch : "s" + r.swatch) }),
              h("span", { class: "tn", text: r.name }), h("b", { text: r.value })));
        } else
        tip.append(...S2.map((s2, j) => {
          const pt = s2.points.find(q => q[0] === keys[i]);
          if (!pt) return null;             // a history with no point on this date says nothing
          const est = estAt(s2, pt[0]);
          return h("div", { class: "tr" }, S2.length > 1 ? h("span", { class: "sw " + cOf(s2, j) }) : null, h("span", { text: (S2.length > 1 ? s2.label + ": " : "") + (est && !s2.est_word ? "~" : "") + compact(pt[1], s2.unit, true) + (est && s2.est_word ? ", " + s2.est_word : "") }));
        }).filter(Boolean));
        tip.hidden = false;
        const tx = xs[i] / W * box.clientWidth, tw = tip.offsetWidth, cw = box.clientWidth;
        tip.style.left = (tx > cw / 2 ? Math.max(0, tx - tw - 14) : Math.min(cw - tw, tx + 14)) + "px";
      };
      const hide = () => { cross.setAttribute("hidden", ""); dots.forEach(d => d.setAttribute("hidden", "")); tip.hidden = true; };
      hit.addEventListener("pointermove", show); hit.addEventListener("pointerdown", show);
      hit.addEventListener("pointerleave", hide); hit.addEventListener("pointercancel", hide);
    }
  };
  if (window.ResizeObserver) {
    const ro = new ResizeObserver(() => { if (!box.isConnected && !first) { ro.disconnect(); return; } requestAnimationFrame(draw); });
    ro.observe(box);
  }
  setTimeout(draw, 0);
  return box;
}

function dropPaths(t) {
  return String(t || "")
    .replace(/\s*\((?=[^)]*[\w-]+\/)[^)]*\)/g, "")   // a bracket that holds a path, anywhere
    .replace(/\s*\([^)]*\)\s*$/, "")                  // and still the trailing bracket, whatever it holds
    .replace(/\s{2,}/g, " ").replace(/\s+([,;.])/g, "$1").trim();
}
const ID_RE = "[QDA]-20\\d\\d-\\d\\d-\\d\\d(?:-\\d\\d)?";
function dropIds(t) {
  return String(t || "")
    .replace(new RegExp("\\s*\\((?:see\\s+|under\\s+)?" + ID_RE + "\\)", "gi"), "")
    .replace(new RegExp("\\((?:see\\s+|under\\s+)?" + ID_RE + "\\s*[,;]\\s*", "gi"), "(")
    .replace(new RegExp("\\s*(?:Recorded as|Recorded under|Under|See)\\s+" + ID_RE + "\\s*\\.", "gi"), "")
    .replace(new RegExp("\\s*,?\\s*" + ID_RE, "g"), "")
    .replace(/\s{2,}/g, " ").replace(/\s+([,;.])/g, "$1").trim();
}
const SOURCE_WORDS = {
  "work-hours": "your Work tab and what you sent from this page", "work-pay": "the bank's deposits, OHIP's remittances and your Work tab",
  "net-worth": "your statements", "about-now": "your statements, what you logged since, and VEQT's price",
  "spending-now": "your YNAB budget", "registered-room": "your contributions and CRA's limits", "money-moves": "what you logged and the statements",
  "dividend-vs-salary": "your payroll plan", "credit-card-churning": "your cards and the issuers' pages", "bank-vs-ledgers": "the bank statements",
  "payroll": "your payroll calculations", "work": "your Work tab", "web-entries": "what you sent from this page",
  "scotia-chq": "your chequing statements", "corp-expenses": "the corporation's expenses", "scotia-corp-chq": "the corporation's chequing statements", "mgh-billing": "MGH's billing summaries",
};
const FILE_WORDS = { "profile/calendar.csv": "your calendar", "profile/policies.csv": "your insurance record",
  "profile/assumptions.csv": "the assumptions written down", "profile/salary.csv": "your salary plan", "profile/cards.csv": "your cards",
  "questions.md": "your questions", "webpage/config.json": "this page's settings", "TODO.md": "your to-do list",
  "profile/expected-income-left-out.csv": "a list of its own" };
function shortName(n) { const w = String(n || "").split(" "); return n && n.length > 16 && w.length > 2 ? `${w[0]} ${w[w.length - 1]}` : n; }
function monShort(k) { return k ? new Date(+String(k).slice(0, 4), +String(k).slice(5, 7) - 1, 1).toLocaleDateString("en-CA", { month: "short" }) : ""; }
const BASIS_TAG = /\s*\[(?:verified|recorded|derived|estimate|measured)\b[^\]:]*\]/g;   // "[estimate: the day]" is kept, in words
const ID_NOUN = { D: "the decision", Q: "the question", A: "the assumption" };
const FILEISH = String.raw`(?:\b(?:models|ledger|profile|reference|exports|tools|Documents|text|topics|webpage)\/|\.(?:pdf|csv|png|txt|md|json|xlsx)\b|https?:\/\/)`;
const NOT_VERBS = new Set("as plus thus less always perhaps unless yes this its us bus status towards afterwards besides was is has does".split(" "));
const OTHER_PERSON = /\b(?:Karen|Gloria|Manpreet|accountant|broker|advis[eo]r|agent|banker|lawyer|planner|father|mother|parents?|brother|sister|wife|husband|partner|friend|colleague|Dr\.?(?! Alvin)|Mr\.?|patient|she|her)\b/;
function toYou(seg, whole) {
  whole = whole || seg;
  const SHE = /^(?:Karen|Gloria|mother|sister|wife|she|her)$/;
  const others = (whole.match(new RegExp(OTHER_PERSON.source, "g")) || []).some(w => !SHE.test(w));
  if (!/\bAlvin\b/.test(seg) && !(!others && /\b(?:he|him|his|himself)\b/.test(seg))) return seg;
  const verb = w => NOT_VERBS.has(w) || w.length < 4 || !w.endsWith("s") || w.endsWith("ss") ? w
    : w.endsWith("ies") ? w.slice(0, -3) + "y" : /(?:ss|sh|ch|x|zz|o)es$/.test(w) ? w.slice(0, -2) : w.slice(0, -1);
  const ADV = "(?:always|also|usually|still|then|now|often|never|only|already) ";
  let last = others ? "" : "alvin";
  const re = new RegExp(String.raw`\bAlvin's\b|\bAlvin\b(?! Yang)(?: (has|is|was|does)\b| (${ADV})?([a-z]+)\b)?|\b(he|him|himself|his)\b(?: (has|is|was|does)\b| (${ADV})?([a-z]+)\b)?|` + OTHER_PERSON.source, "g");
  const out = seg.replace(re, (x, aux, adv, v, pro, aux2, adv2, v2) => {
    if (x === "Alvin's") { last = "alvin"; return "your"; }
    if (x.startsWith("Alvin")) { last = "alvin"; return "you" + (aux ? " " + ({ has: "have", is: "are", was: "were", does: "do" })[aux] : v ? ` ${adv || ""}${verb(v)}` : ""); }
    if (pro) {
      if (last !== "alvin") return x;
      if (pro === "his") return "your" + x.slice(3);
      if (pro === "himself") return "yourself" + x.slice(7);
      if (pro === "him") return "you" + x.slice(3);
      return "you" + (aux2 ? " " + ({ has: "have", is: "are", was: "were", does: "do" })[aux2] : v2 ? ` ${adv2 || ""}${verb(v2)}` : "");
    }
    if (!SHE.test(x)) last = "other";
    return x;
  });
  return out.replace(/(^|[.!?]\s+)you(r?)\b/g, "$1You$2");
}
const QUOTED = /("[^"]*"|“[^”]*”)/;
const MONTH_AT = String.raw`\b(for|in|from|since|to|until|by|through|of|before|after|between|and)\s+`;
function timesInWords(t) {
  const mon = (yy, mm) => new Date(+yy, +mm - 1, 1).toLocaleDateString("en-CA", { month: "short", year: "numeric" });
  return prettyDates(String(t)
    .replace(/\b(\d{4})-(0[1-9]|1[0-2])(?=\s+to\s+\d{4}-(?:0[1-9]|1[0-2])\b)/g, (x, yy, mm) => mon(yy, mm))
    .replace(new RegExp(MONTH_AT + String.raw`(\d{4})-(0[1-9]|1[0-2])\b(?!-\d)`, "g"), (x, w, yy, mm) => `${w} ${mon(yy, mm)}`));
}
function acctWords(k) { return ((SNAP && SNAP.account_words) || {})[k] || ""; }
const KEY_UPPER = new Set("fhsa rrsp tfsa cpp ei ohip mgh edlp abp veqt cra ifhp wsib ynab hst".split(" "));
function keyWords(k) { return k.split("_").filter(w => w !== "alvin").map(w => KEY_UPPER.has(w) ? w.toUpperCase() : w).join(" "); }
function plainWords(t) {
  const nest = String.raw`(?:[^()]|\([^()]*\))*?`;
  let s = String(t || "")
    .replace(/\btopics\/notes\/[\w.-]+\.md\b/g, "the note written for it").replace(/\b(?:[\w-]+\/)*[\w.-]+\.(?:md|json|csv)\b/g, x => FILE_WORDS[x] || x)
    .split(/(?<=[.!?])\s+(?=[A-Z])/).map(x => !/^(?:Corrected\b|Re-?check(?:ed)? moved\b|Moved (?:on )?\d{4}-\d\d-\d\d|Was (?![^.]*\bnow\b)[^.]*\d{4}-\d\d-\d\d|Recorded (?:as|under|rather than)\b|Until \d{4}-\d\d-\d\d|Before \d{4}-\d\d-\d\d)/.test(x) ? x
      : ((/[;:]\s*(the next (?:is|one)\b.*)$/i.exec(x) || [])[1] || "").replace(/^./, c => c.toUpperCase())).filter(Boolean).join(" ")
    .replace(new RegExp(String.raw`\s*\(` + nest + FILEISH + nest + String.raw`\)`, "g"), x => { const q = /"[^"]{6,}"/.exec(x); return q ? `: ${q[0]}` : ""; })
    .replace(/,?\s*\bentry [a-z0-9]{10,}\b/g, "")
    .replace(/\[(verified|recorded|derived|estimate|measured):\s*(?:models|ledger|profile|reference|exports)\/[^\]]*\]/g, "($1)")
    .replace(/https?:\/\/[^\s)]+/g, "")
    .replace(/\b(?:models|ledger|profile|reference|exports|tools|Documents|text|topics|webpage)\/[\w./'-]+/g, (x, at, all) => {
      const k = x.replace(/'s$/, "").replace(/\/$/, ""), f = /^(?:models|ledger)\/([^/.]+)/.exec(k);
      return FILE_WORDS[k] || (f && SOURCE_WORDS[f[1]]) || (/\b(?:in|from|of|to|by)\s$/.test(all.slice(0, at)) ? "the Finance System's records" : "");
    })
    .replace(/\b[\w-]+\.(?:md|json|xlsx)\b/g, x => FILE_WORDS[x] || "").replace(/[\w-]+\.(?:pdf|csv|png|txt|py|sh|js)\b/g, "").replace(/(^|\s)(?:the\s+)?--([a-z][a-z-]+)(?:\s+option\b)?/g, (x, sp, f) => `${sp}the ${f.replace(/-/g, " ")} option`)
    .replace(new RegExp(String.raw`\b(assumptions?|decisions?|questions?)\s+` + ID_RE + String.raw`(?:\s*(?:,|and)\s*` + ID_RE + ")*", "g"), "$1")
    .replace(new RegExp(String.raw`\s+of\s+` + ID_RE + String.raw`\b`, "g"), "")
    .replace(new RegExp(String.raw`\b(by|from|that|If|if|when|with)\s+(` + ID_RE + ")", "g"), (x, w, id) => `${w} ${ID_NOUN[id[0]]}`)
    .replace(new RegExp(String.raw`\bas\s+(` + ID_RE + ")", "g"), (x, id) => "as " + ID_NOUN[id[0]].replace(/^the /, /^[aeiou]/.test(ID_NOUN[id[0]].slice(4)) ? "an " : "a "))
    .replace(new RegExp(String.raw`\b(` + ID_RE + String.raw`)\b`, "g"), (x, id, at, all) => {
      let d = 0; for (const ch of all.slice(0, at)) d += ch === "(" ? 1 : ch === ")" ? -1 : 0;
      const before = all.slice(0, at), after = all.slice(at + x.length);
      const ref = d > 0 && (/(?:\(|\((?:see|under)\s+|,\s*)$/i.test(before) || /^\s*[,;)]/.test(after));
      return ref ? x : ID_NOUN[x[0]]; })
    .replace(/\bAlvin(?:'s)? (?=\d{4} )/g, "your ").split(QUOTED).map((x, i, all) => i % 2 ? x : toYou(x, all.filter((_, j) => j % 2 === 0).join(" "))).join("")
    .replace(/\bare OCR\b/g, "were read from a scan by machine").replace(/\bOCR\b/g, "a machine's reading of a scan")
    .replace(/\[(verified|recorded|derived|estimate|measured):\s*([^\]]+)\]/g, (x, b, w) => `(${b === "estimate" ? "an estimate" : b}: ${w})`)
    .replace(/\b[rR]\d-[a-z0-9]+(?:-[a-z0-9]+)*-\d+\b/g, "")
    .replace(/(\b(?:as|of|in|with|than|and)\s+)?\b([a-z]+(?:_[a-z0-9]+)+)\b/g, (x, pre, k) => (pre || "") + (pre ? "the " : "") + keyWords(k))
    .replace(/\brule \d+\b/g, "").replace(BASIS_TAG, "")
    .replace(/\s*\(\b(?:[a-z]+-)+to-[a-z-]+\)/g, "")
    .replace(/\b(?:the )?((?:[a-z]+-)+?[a-z]+)-to-([a-z-]+)\b/g, (x, a, b) => `the move from ${acctWords(a) || a} to ${acctWords(b) || capFirst(b)}`)
    .replace(/\b(the |your )?((?:qt|scotia|mbna|amex|rbc|cra|td|cibc|ws)-[a-z-]+)\b(\s?)/g, (x, pre, k, sp) => acctWords(k) ? acctWords(k) + sp : (pre || ""))
    .replace(/,?\s*group [a-z]+-[a-z-]+,?/g, ",");
  s = dropIds(s).split(QUOTED).map((x, i) => i % 2 ? x : timesInWords(x)).join("");
  let depth = 0;
  s = Array.from(s).filter(ch => ch === "(" ? (depth++, true) : ch === ")" ? (depth > 0 ? (depth--, true) : false) : true).join("");
  while (depth-- > 0) s = s.replace(/\((?![^(]*\))/, "");
  return s.replace(/\.{3}/g, "…").replace(/[,;:.]\s*…/g, "…").replace(/\(\s*[,;:\s]*/g, "(").replace(/[,;:\s]*\)/g, ")").replace(/\s*\(\)/g, "")
    .replace(/\b([\w' ]{6,}?)\s*\(\s*\1\s*\)/gi, "$1")
    .replace(/\b(assumptions?) in the assumptions written down/g, "$1 written down").replace(/\.{3}/g, "…").replace(/…\./g, "…").replace(/\.{2,}/g, ".")
    .replace(/\b(\d+) (\w+)\(s\)/g, (x, n, w) => `${n} ${w}${n === "1" ? "" : "s"}`).replace(/([,;:])\s*(?=[,;:.])/g, "")
    .replace(/\s*;\s*(?=[;,.]|$)/g, "").replace(/,\s*(?=[,;.]|$)/g, "").replace(/\s{2,}/g, " ").replace(/\s+([,;.:])/g, "$1")
    .replace(/\s*\(see the note\)/g, "").replace(/^[,;:\s]+/, "").replace(/[,;:\s]+$/, "").trim();
}
function plainSource(src) {
  const m = /^(models|ledger)\/([^/]+?)(?:\/|\.csv)/.exec(src || "");
  if (!m) { const w = plainWords(src); return w ? "From " + w : ""; }
  const colon = /^(?:models|ledger)\/[\w./-]+:\s*(.+)$/.exec(src);
  const rest = String(src).slice(m.index + m[0].length).replace(/^[\w.-]*(?:\s*(?:,|and)\s*(?:models|ledger)\/[\w./-]+)+/, ""), br = /^\s*\(([^()]*)\)/.exec(rest);
  const what = (rest !== String(src).slice(m.index + m[0].length) && br ? plainWords(br[1]) : "") || SOURCE_WORDS[m[2]] || (br ? plainWords(br[1]) : "");
  const more = colon ? null : /[;,]\s*(.+)$/.exec(br ? rest.slice(br[0].length) : rest);
  let add = more ? plainWords(more[1]).replace(/\.$/, "") : "";
  const longWords = x => x.toLowerCase().match(/[a-z']{4,}/g) || [];
  if (add && what) {
    const said = new Set(longWords(what));
    add = add.split(/\s*;\s*/).filter(part => { const w = longWords(part); return w.filter(x => said.has(x)).length < 0.45 * w.length; }).join("; ");
  }
  return (m[1] === "models" ? `Worked out on the MacBook${what ? ` from ${what}` : ""}` : `Read from ${what || "your statements"}`)
    + (colon ? `: ${plainWords(colon[1])}` : add ? `; ${add}` : "");
}


function renderSettings() {
  const p = h("div", { class: "page narrow" });
  p.append(head("Settings"));
  const row = (title, value, onTap, cls) => onTap
    ? h("button", { class: "row plain" + (cls ? " " + cls : ""), type: "button", onclick: onTap }, h("span", { class: "title", text: title }), value !== null ? h("span", { class: "muted", text: value }) : icon("chevR"))
    : h("div", { class: "row plain" }, h("span", { class: "title", text: title }), h("span", { class: "muted", text: value }));
  const outbox = load("outbox", []).length, waiting = load("waiting", 0), m = (SNAP && SNAP.machine) || {};
  p.append(h("section", { class: "section" }, h("h2", { text: "Sync" }), h("div", { class: "list glass" },
    row("Figures last changed", SNAP ? ago(SNAP.written_at) : "not yet"),
    row("MacBook last checked in", SNAP ? ago(SNAP.checked_at) : "not yet"),
    row("Books", ({ ok: "up to date", busy: "catching up", stuck: "not updating" })[m.state] || "unknown"),
    row("On this device, not sent", String(outbox)),
    row("Waiting for the MacBook", String(waiting)),
    h("button", { class: "row plain", type: "button", onclick: async () => { toast("Checking…"); await flush(); await refresh(); toast(NET === "ok" ? "Up to date." : NET_MSG); } }, h("span", { class: "title link", text: "Check now" }), h("span", {})))));
  if (m.state === "busy") p.append(h("p", { class: "foot", text: "Catching up: the MacBook is saving other work first. What you send is received, and added to your books shortly. Nothing is lost." }));
  if (m.state === "stuck" && m.reason) p.append(h("p", { class: "foot", text: `Not updating since ${when(m.since)}. For whoever looks at it: ${m.reason}.` }));

  const mins = load("autolock", 5);
  const segs = h("div", { class: "segs", role: "radiogroup", "aria-label": "Lock after" });
  for (const n of [0, 1, 5, 15]) {
    const b = h("button", { type: "button", role: "radio", "aria-checked": String(n === mins) }, n ? `${n} min` : "At once");
    b.addEventListener("click", () => { save("autolock", n); for (const x of segs.children) x.setAttribute("aria-checked", String(x === b)); });
    segs.append(b);
  }
  p.append(h("section", { class: "section" }, h("h2", { text: "Passcode" }), h("div", { class: "list glass" },
    h("div", { class: "field" }, h("span", { class: "lab", text: "Lock after this long away or idle" }), segs),
    row("Change passcode", null, () => lockScreen("change-old")),
    h("button", { class: "row plain", type: "button", onclick: () => lockNow() }, h("span", { class: "title link", text: "Lock now" }), h("span", {})))));

  const exp = load("expiry", "");
  let expText = "Never expires";
  if (exp) {
    const days = Math.round((Date.parse(exp.replace(" UTC", "Z").replace(" ", "T")) - Date.now()) / 864e5);
    expText = Number.isFinite(days) ? (days < 0 ? "Expired: make a new key and paste it below" : days === 0 ? "Expires today: make a new one now"
      : days < 30 ? `Expires in ${plural(days, "day")}: make a new one soon` : `Expires in ${plural(days, "day")}`) : "Expires " + exp;
  }
  const inp = h("input", { id: "token", type: "text", class: "masked", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: "Paste a new key to replace it" });
  p.append(h("section", { class: "section" }, h("h2", { text: "This device's key" }), h("div", { class: "list glass" },
    row("Key", token() ? "Saved, locked by the passcode" : "None"),
    row("Expiry", expText),
    h("details", { class: "more" }, h("summary", {}, h("span", { text: "Replace the key" }), icon("chevR")),
      h("div", { class: "fields" }, h("div", { class: "field" }, h("label", { for: "token", text: "New key" }), inp),
        h("button", { class: "row plain", type: "button", onclick: () => replaceKey(inp) }, h("span", { class: "title link", text: "Save the new key" }), h("span", {}))))),
    h("p", { class: "foot", text: "The key lets this page read your private mailbox on GitHub and post what you send to it, nothing else. One key per device: if a device is lost, delete its key on GitHub." }),
    h("p", { class: "foot", text: `Only what you send from Add leaves this device. This page refuses to send text holding a number shaped like a SIN, a card, an account or a phone number. What you send waits in your private mailbox until the MacBook collects it, ${roundWords()}, and blacks out anything of that shape it still finds before it is written down. Never type a password here.` }),
  ));

  p.append(h("button", { class: "btn danger wide", type: "button", onclick: () => sheet("Erase this device's copy?",
    "The key, the saved summary and anything not yet sent are removed from this device. You will need the key again to use the page here.",
    [{ label: "Erase", kind: "danger", run: () => { eraseDevice(); lockScreen("setup-key"); } }]) }, "Erase this device's copy"));
  return p;
}

async function replaceKey(inp) {
  const v = inp.value.trim();
  if (!looksLikeKey(v)) { toast("That does not look like a GitHub key. Copy it again from github.com."); return; }
  save("token", v); inp.value = "";
  toast("Key saved. Checking it…");
  await refresh(); await flush();
  toast(NET === "ok" ? "The key works." : NET_MSG);
}
function looksLikeKey(v) {
  const prefix = ["github", "pat", ""].join("_");
  return v.startsWith(prefix) && /^[A-Za-z0-9_]{30,}$/.test(v);
}


let LOCK = { mode: "unlock", pin: "", first: "", msg: "", bad: false, shook: false, busy: false, migrating: false };
let OPENING = false;

function lockScreen(mode, extra) {
  closePullDown();            // a menu sits outside the page, so the lock's veil would not cover it
  LOCK = Object.assign({ mode, pin: "", first: "", msg: "", bad: false, shook: false, busy: false, migrating: LOCK.migrating }, extra || {});
  const el = document.getElementById("lock");
  const overApp = mode === "change-old" || mode === "change-new" || mode === "change-confirm";
  const entering = el.hidden && !el.classList.contains("at-start");
  el.classList.remove("going");
  el.classList.toggle("over-app", overApp);
  el.hidden = false;
  OPENING = false;
  if (!overApp) {
    document.getElementById("app").hidden = true;
    clear(document.getElementById("main"));
  }
  drawLock(entering);
}
function closeLock() {
  const el = document.getElementById("lock");
  clearTimeout(unlockInto.fallback);
  el.classList.remove("going");
  el.classList.remove("over-app");
  el.hidden = true;
  OPENING = false;
}
function unlockInto(draw) {
  const el = document.getElementById("lock");
  if (!motionOK()) { closeLock(); draw(); return; }
  OPENING = true;
  el.classList.add("over-app");
  draw();
  const done = ev => { if (ev && ev.target !== el) return; el.removeEventListener("animationend", done); closeLock(); };
  el.addEventListener("animationend", done);
  clearTimeout(unlockInto.fallback);
  unlockInto.fallback = setTimeout(() => { if (OPENING) done(); }, 600);
  requestAnimationFrame(() => { if (OPENING) el.classList.add("going"); });
}

function drawLock(entering) {
  const el = clear(document.getElementById("lock"));
  const inner = h("div", { class: "lock-inner" + (entering ? " enter" : "") });
  el.append(inner);
  inner.append(h("div", { class: "badge" }, icon("lock")));
  if (LOCK.mode === "setup-key") {
    inner.append(h("h1", { text: "Finance System" }));
    inner.append(h("p", { class: "sub", text: "Paste the key you made for this device on GitHub." }));
    const inp = h("input", { type: "text", class: "masked", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: "Paste the key", "aria-label": "Key" });
    const err = h("p", { class: "sub bad", text: LOCK.msg || "" });
    const go2 = async () => {
      const v = inp.value.trim();
      if (!looksLikeKey(v)) { LOCK.msg = "That does not look like a GitHub key. Copy it again from github.com."; err.textContent = LOCK.msg; return; }
      MEM = { token: v };
      err.textContent = ""; btn.disabled = true; btn.textContent = "Checking the key…";
      await refresh();
      if (NET === "key") { MEM = null; btn.disabled = false; btn.textContent = "Continue"; err.textContent = NET_MSG; return; }
      lockScreen("setup-new");
    };
    const btn = h("button", { class: "btn primary wide", type: "button", onclick: go2 }, "Continue");
    inp.addEventListener("keydown", ev => { if (ev.key === "Enter") go2(); });
    inner.append(h("div", { class: "keybox" }, inp, btn, err, h("p", { class: "help", text: "Step-by-step instructions for making a key are on your MacBook, in the Finance System folder, in the web page's instructions." })));
    setTimeout(() => inp.focus(), 50);
    return;
  }
  const titles = {
    "unlock": ["Enter your passcode", ""],
    "setup-new": ["Choose a passcode", LOCK.migrating ? "Six digits. From now on the page opens with it, and what it keeps on this device is locked with it." : "Six digits. The page opens with it, and what it keeps on this device is locked with it."],
    "setup-confirm": ["Enter it again", ""],
    "change-old": ["Enter your current passcode", ""],
    "change-new": ["Choose a new passcode", "Six digits."],
    "change-confirm": ["Enter it again", ""],
  };
  const [t, s] = titles[LOCK.mode] || ["", ""];
  inner.append(h("h1", { text: t }));
  const sub = h("p", { class: "sub" });
  const dots = h("div", { class: "dots", "aria-hidden": "true" });
  for (let i = 0; i < PIN_LEN; i++) dots.append(h("span", {}));
  const sr = h("p", { class: "sr", "aria-live": "polite" });
  inner.append(sub, dots, sr);
  const pad = h("div", { class: "pad" });
  const letters = ["", "ABC", "DEF", "GHI", "JKL", "MNO", "PQRS", "TUV", "WXYZ"];
  const digits = [];
  for (let d = 1; d <= 9; d++) {
    const b = h("button", { type: "button", "aria-label": String(d) }, h("span", {}, String(d), h("span", { class: "sub2", text: letters[d - 1] || "\u00a0" })));
    tapKey(b, () => press(String(d))); digits.push(b); pad.append(b);
  }
  const cancelable = LOCK.mode.startsWith("change");
  pad.append(cancelable ? h("button", { class: "txt", type: "button", onclick: () => { if (LOCK.busy) return; LOCK.mode = "cancelled"; closeLock(); render(); } }, "Cancel") : h("span", { class: "blank" }));
  const zero = h("button", { type: "button", "aria-label": "0" }, "0");
  tapKey(zero, () => press("0")); digits.push(zero); pad.append(zero);
  const del = h("button", { class: "txt", type: "button", "aria-label": "Delete the last digit" }, icon("del"));
  tapKey(del, () => press("del")); pad.append(del);
  el.append(pad);
  if (window.matchMedia && matchMedia("(pointer: fine)").matches) inner.append(h("p", { class: "hint2", text: "You can also type the digits." }));
  if (LOCK.mode === "unlock") inner.append(h("button", { class: "link", type: "button", onclick: () => { if (!LOCK.busy) forgot(); } }, "Forgot your passcode?"));
  if (LOCK.mode === "unlock") el.append(hideButton("lock-amounts", true));
  LOCK.ui ={ sub, dots, sr, digits, del, fallback: s };
  updateLock();
}

function tapKey(b, fn) {
  let viaPointer = false;
  const up = () => b.classList.remove("down");
  b.addEventListener("pointerdown", ev => {
    if (ev.button > 0 || b.disabled) return;
    viaPointer = true; ev.preventDefault();
    b.classList.add("down");
    if (fn() === false) b.classList.remove("down");    // a key it is ignoring must not light
  });
  for (const ev of ["pointerup", "pointercancel", "pointerleave"]) b.addEventListener(ev, up);
  b.addEventListener("click", () => { if (viaPointer) { viaPointer = false; return; } fn(); });   // the keyboard's Enter and Space
}

function updateLock() {
  const u = LOCK.ui;
  if (!u || !u.dots.isConnected) return;
  const lo = lockout();
  const waitMs = LOCK.mode === "unlock" || LOCK.mode === "change-old" ? lo.until - Date.now() : 0;
  u.sub.className = "sub" + (LOCK.bad ? " bad" : "");
  u.sub.textContent = waitMs > 0 ? `Too many tries. Try again in ${Math.ceil(waitMs / 1000)} seconds.` : (LOCK.msg || u.fallback);
  Array.from(u.dots.children).forEach((d, i) => d.classList.toggle("on", i < LOCK.pin.length));
  u.sr.textContent = `${LOCK.pin.length} of ${PIN_LEN} digits`;
  for (const b of u.digits) b.disabled = waitMs > 0;
  u.del.style.visibility = LOCK.pin.length ? "visible" : "hidden";
  clearTimeout(updateLock.shake);          // never let a shake from a past try clear digits typed since
  if (LOCK.bad && !LOCK.shook) {
    LOCK.shook = true;
    u.dots.classList.remove("shake"); void u.dots.offsetWidth; u.dots.classList.add("shake");
    updateLock.shake = setTimeout(() => {
      u.dots.classList.remove("shake");
      if (LOCK.clearAfterShake) { LOCK.clearAfterShake = false; LOCK.pin = ""; updateLock(); }
    }, 460);
  }
  clearTimeout(updateLock.t);
  if (waitMs > 0) updateLock.t = setTimeout(updateLock, 1000);
}

function forgot() {
  sheet("Forgot your passcode?", "The only way back is to erase this device's copy and paste the key again. If you no longer have the key, make a new one on GitHub, as the instructions on your MacBook describe. Nothing in your records is lost: they live on the MacBook.",
    [{ label: "Erase and start again", kind: "danger", run: () => { eraseDevice(); lockScreen("setup-key"); } }]);
}

function press(k) {
  if (LOCK.busy) return false;
  if (k === "del") {
    if (!LOCK.pin.length) return false;
    LOCK.pin = LOCK.pin.slice(0, -1);
    LOCK.bad = false;                      // pressing Delete during a shake used to restart the shake
    updateLock();
    return true;
  }
  if (LOCK.pin.length >= PIN_LEN) return false;
  if (lockout().until > Date.now() && (LOCK.mode === "unlock" || LOCK.mode === "change-old")) return false;
  LOCK.pin += k;
  LOCK.bad = false;
  updateLock();
  if (LOCK.pin.length === PIN_LEN) { LOCK.busy = true; setTimeout(() => { LOCK.busy = false; complete(); }, 120); }
  return true;
}

async function complete() {
  if (LOCK.mode === "cancelled") return;          // Cancel was tapped while the passcode was being checked
  const pin = LOCK.pin, first = LOCK.first;
  LOCK.pin = ""; LOCK.first = "";
  const m = LOCK.mode;
  if (m === "setup-new" || m === "change-new") { lockScreen(m === "setup-new" ? "setup-confirm" : "change-confirm", { first: pin }); return; }
  if (m === "setup-confirm" || m === "change-confirm") {
    if (pin !== first) { lockScreen(m === "setup-confirm" ? "setup-new" : "change-new", { msg: "The passcodes did not match. Choose one again.", bad: true }); return; }
    LOCK.busy = true; LOCK.msg = "Locking your data…"; updateLock();
    if (!MEM) MEM = {};                               // a first passcode on a device with nothing in it yet
    if (!await setPasscode(pin) || !MEM) {                 // the page locked while the key was being made
      LOCK.busy = false;
      if (!lockShowing()) lockScreen(hasVault() ? "unlock" : "setup-key",
                                     { msg: "The page locked itself before that was saved. Your passcode has not changed." });
      return;
    }
    save("lockout", { fails: 0, until: 0 });
    LOCK.migrating = false;
    const setUp = m === "setup-confirm";
    unlockInto(() => afterUnlock(setUp));
    toast(setUp ? "Passcode set." : "Passcode changed.");
    return;
  }
  const lo = lockout();
  if (lo.until > Date.now()) { LOCK.pin = ""; updateLock(); return; }
  LOCK.busy = true; LOCK.pin = pin; updateLock();
  const ok = await unlockWith(pin).catch(() => false);
  LOCK.busy = false;
  if (LOCK.mode === "cancelled") return;          // cancelled while the six digits were being checked
  if (!ok) {
    const fails = lo.fails + 1;
    save("lockout", { fails, until: Date.now() + failWait(fails) });
    LOCK.bad = true; LOCK.shook = false; LOCK.clearAfterShake = true;
    LOCK.msg = fails >= 4 ? `Wrong passcode. ${fails >= 5 ? "Wait, then try again." : "One more try before a wait."}` : "Wrong passcode. Try again.";
    updateLock();
    return;
  }
  save("lockout", { fails: 0, until: 0 });
  if (m === "change-old") { lockScreen("change-new"); return; }
  unlockInto(() => afterUnlock(false));
}

function afterUnlock(fresh) {
  if (PENDING_OLD.length) {
    const have = new Set((MEM.outbox || []).map(e => e.id));
    MEM.outbox = (MEM.outbox || []).concat(PENDING_OLD.filter(e => e && e.id && !have.has(e.id)));
    PENDING_OLD = []; persist();
  }
  sweepOld();
  MY_SNAP = load("snap", MY_SNAP);
  SNAP = shownSnap();
  SCHEMA = load("schema", SCHEMA);
  TAB = load("tab", "today");
  historyBack(STACK.length + (VIEW ? 1 : 0));    // after a passcode change from Settings, its pages' history steps go too
  VIEW = null; STACK = [];
  touch();
  render();
  if (!fresh || NET !== "ok") refresh().then(flush); else flush();
}

function dropNeighbours() {
  NB = { ver: -1 }; clearTimeout(NB_TIMER);
  for (const x of document.querySelectorAll("main.peek, .peek-part")) x.remove();
}
function lockNow() {
  dropNeighbours();
  saveDraftNow();                               // what was typed in the last 400 ms, before the vault is sealed
  const saved = persist();
  if (NEW_PAGE) saved.then(() => location.reload());
  historyBack(STACK.length + (VIEW ? 1 : 0));    // the pages' history steps go with the pages
  GEN++;
  MEM = null; VKEY = null; VMETA = null; SNAP = null; MY_SNAP = null; SCHEMA = null; VIEW = null; STACK = [];
  ENTER = "";                                   // no slide is left waiting for the page after the lock
  closePop(); closePullDown();
  for (const s of document.querySelectorAll(".scrim, .pop")) s.remove();
  lockScreen(hasVault() ? "unlock" : "setup-key");
}

let LAST = Date.now(), HIDDEN_AT = 0, NEW_PAGE = false;
function touch() { LAST = Date.now(); }
function autolockMs() { return load("autolock", 5) * 60000; }
function lockShowing() { return !document.getElementById("lock").hidden && !OPENING; }
function openBehind() { return !!MEM && (!lockShowing() || LOCK.mode.startsWith("change")); }
function checkIdle() { if (openBehind() && Date.now() - LAST > Math.max(autolockMs(), 60000)) lockNow(); }
function awayCheck() {
  document.body.classList.remove("veiled");
  if (openBehind() && HIDDEN_AT && Date.now() - HIDDEN_AT >= autolockMs()) { lockNow(); return true; }
  return false;
}


let PENDING_OLD = [];
function sweepOldAtStart() {
  try { const o = JSON.parse(rawGet(OLD.outbox) || "null"); if (Array.isArray(o)) PENDING_OLD = o; } catch (e) { /* ignore */ }
  sweepOld();
}

const WORKPAY_RES = new Set(["paid-by", "partly-paid", "write-off", "resubmitted", "not-owed", "paid-amount"]);
const CHQ_RES = new Set(["label", "payer"]);
const PART_ORDER = ["base", "shadow", "travel", "expense", "stipend", "ohip", "private", "invoice"];
const STATUS_WORDS = { "paid": "Paid", "settled": "Settled", "waiting": "Waiting", "waiting (amount not yet known)": "Waiting, amount not known yet",
  "waiting (bank statement not filed)": "Waiting for the bank statement", "overdue": "Overdue", "short": "Paid short", "rejected": "Rejected by OHIP",
  "in question": "In question", "over": "Paid more than submitted", "partly paid": "Partly paid, rest to come", "details to come": "Paid; details to come", "paid (bank statement not filed)": "Paid in the month's deposit; the bank statement will show it",
  "not owed": "Not owed", "written off": "Written off", "extra": "Extra" };
const STATUS_KIND = st => /^(paid|settled|not owed|written off|details to come)/.test(st) ? "paid" : /^(overdue|short|rejected|in question|over)/.test(st) ? "problem" : /waiting|partly/.test(st) ? "waiting" : "none";
function workPay() { return (SNAP && SNAP.work_pay) || {}; }
function workPart() { const v = load("workpart", "shifts"); return v === "pay" ? "earnings" : ["shifts", "earnings"].includes(v) ? v : "shifts"; }
let SHIFTS_FILTER = "all";
function unitTitle(u) {
  return `${unitPlace(u)} · ${unitWhat(u)}`.replace(/ · $/, "");
}
function unitPlace(u) {
  if (u.payer === "endoscopy" && u.site) return u.site;
  const place = PLACE_NAMES_PAGE[u.payer] || u.payer;
  const site = u.site && !["MGH", "Bochner Eye Institute", "ABP"].includes(u.site) ? ` ${u.site}` : "";
  return `${place}${site}`;
}
function unitWhat(u) {
  const place = PLACE_NAMES_PAGE[u.payer] || u.payer;
  const esc = t => String(t || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  if (u.payer === "endoscopy" || u.payer === "bochner") return "";
  const what = unitWhatAll(u, place, esc);
  return u.payer === "edlp" ? what.replace(/^(\d{4})-\d{4}$/, "$1") : what;
}
function unitWhatAll(u, place, esc) {
  return String(u.description || "").replace(new RegExp("^" + esc(u.site) + "\\s+", "i"), "").replace(new RegExp("^" + esc(place) + "\\s+", "i"), "")
    .replace(u.site ? new RegExp(",?\\s*" + esc(u.site) + "$", "i") : /$^/, "").replace(new RegExp("^" + esc(u.site) + "$", "i"), "").trim();
}
const PLACE_NAMES_PAGE = { mgh: "MGH", edlp: "EDLP", bochner: "Bochner", endoscopy: "Endoscopy", abp: "ABP" };
function issueOf(key) { return (workPay().issues || []).find(i => i.key === key) || null; }
function issuesAnsweredHere() { return answeredHere(); }

const PART_STATE_WORDS = { overdue: "Overdue", rejected: "Rejected", "in question": "In question" };
let ANSWERED_KEYS = null;
function answeredKeys() {
  if (!ANSWERED_KEYS) {
    const mine = issuesAnsweredHere();
    ANSWERED_KEYS = new Set((workPay().issues || []).filter(i => mine.has(i.id)).map(i => i.key));
    setTimeout(() => { ANSWERED_KEYS = null; }, 0);         // worked out once per drawing
  }
  return ANSWERED_KEYS;
}
function acceptedHere() {
  const mine = issuesAnsweredHere(), out = new Set();
  for (const i of workPay().issues || []) { const e = mine.get(i.id); if (e && /^That's right/.test(String((e.fields || {}).answer || ""))) out.add(i.key); }
  return out;
}
function partState(x) {
  const k = STATUS_KIND(x.status);
  if (k === "problem") return answeredKeys().has(x.key) ? "wait" : "prob";
  if (k === "paid") return /^(not owed|written off)/.test(x.status) ? "none" : "paid";
  return money(x.expected) ? "wait" : "tbc";
}
function unitMoney(u) {
  const o = { paid: 0, wait: 0, short: 0, over: 0, known: 0, tbc: 0, lump: 0 };
  for (const x of u.parts) {
    const s = partState(x), e = money(x.expected) || 0, p = money(x.paid) || 0;
    if (s === "none") continue;
    if (s === "tbc") { o.tbc++; continue; }
    if (s === "paid" && !e && !p) { o.lump++; continue; }
    o.known += e || p;
    if (s === "paid") { o.paid += p || e; continue; }
    o.paid += p;
    if (s === "wait") o.wait += Math.max(e - p, 0);
    else if (e > p) o.short += e - p; else o.over += p - e;
  }
  return o;
}
function isSession(u) { return (((placeInfo(u.payer) || {}).activities) || []).some(a => a.type === u.type && a.teaching); }
function unitsWithoutPatients(units) {
  return (units || []).filter(u => {
    if (isSession(u)) return false;
    const pl = placeInfo(u.payer);
    if (!pl || !(pl.asks || []).includes("patients") || (pl.optional || []).includes("patients")) return false;
    if (/call|stipend/.test(u.type || "") || u.local) return false;
    return !money((u.done || {}).patients);
  });
}
function unitDid(u) {
  const d = u.done || {}, b = [];
  if (/stipend/.test(u.type)) return dayName(u.date, { month: "long" });
  if (money(d.patients)) b.push(plural(Number(d.patients), "patient"));
  return b.join(" · ") || (/call/.test(u.type) ? "On call" : "");
}
function workedWords(us) {
  const lists = us.filter(u => u.payer === "bochner" || u.payer === "endoscopy").length, calls = us.filter(u => /call/.test(u.type || "")).length;
  const extra = us.reduce((a, u) => a + Math.max(0, (u.nights && u.nights.length > 1 ? u.nights.length : Number((u.done || {}).shifts) || 1) - 1), 0);
  const sessions = us.filter(isSession).length;
  const shifts = us.length - lists - calls - sessions + extra;
  return [shifts ? plural(shifts, "shift") : "", calls ? plural(calls, "call") : "", lists ? plural(lists, "sedation") : "",
          sessions ? plural(sessions, "teaching session") : ""].filter(Boolean).join(" · ") || plural(0, "shift");
}
function unitHead(u) {
  if (/stipend/.test(u.type)) return `${PLACE_NAMES_PAGE[u.payer] || u.payer} stipend`;
  if (u.payer === "bochner") return "Bochner";
  return unitPlace(u);
}
function unitShort(u) {
  if (/stipend/.test(u.type)) return `${PLACE_NAMES_PAGE[u.payer] || u.payer} · stipend`;
  if (u.payer === "endoscopy" && u.site) return u.site;
  if (u.payer === "bochner") return "Bochner";
  return unitTitle(u);
}
function payBar(m, cls) {
  const tot = m.paid + m.short + m.over + m.wait;
  const bar = h("div", { class: cls, "aria-hidden": "true" });
  if (!tot && !m.tbc) return bar;
  for (const [k, c] of [["paid", "g"], ["over", "g"], ["short", "r"], ["wait", "o"]]) if (m[k] > 0) bar.append(h("i", { class: c, style: `flex:${m[k] / (tot || 1)}` }));
  if (m.tbc) bar.append(h("i", { class: "t", style: `flex:${tot ? .5 : 1}` }));
  return bar;
}

function renderWorkTab() {
  const p = h("div", { class: "page" });
  p.append(head("Work", "", true));
  const wp = workPay();
  if (!SNAP || !wp.items) {
    p.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: SNAP ? "The work tracker has not run on the MacBook yet. It runs at the next round." : "Waiting for the first summary." })));
    if (SNAP && SNAP.work && SNAP.work.cells) p.append(renderWork(true));
    return p;
  }
  const part = workPart();
  const holder = h("div", { class: "page" });
  const tools = h("span", { class: "paytools" });
  const toShifts = open => { seg.querySelector('[role="radio"]').click(); open(); draw("shifts"); };
  const draw = v => {
    clear(holder); clear(tools);
    if (v === "earnings") tools.append(...payToolButtons(false, false, () => toShifts(() => { PAY_FILTERS_OPEN = true; }),
                                                          () => toShifts(() => { PAY_CAL = true; })));
    const body = v === "earnings" ? workEarnings() : workShifts(tools);
    if (motionOK()) body.classList.add("fadein");
    holder.append(body);
  };
  const seg = segControl([["shifts", "Shifts"], ["earnings", "Earnings"]], part, v => { save("workpart", v); if (!ASIDE) payListReset(); closePop(); draw(v); }, "Which part of Work", "partseg");
  p.append(h("div", { class: "partbar" }, seg, tools), holder);
  draw(part);
  swipeAlong(seg, holder, () => tabStep(-1), () => tabStep(1));
  return p;
}

function workEarnings() {
  const wp = workPay(), out = h("div", { class: "page" });
  const I = (SNAP && SNAP.income) || {}, wy = I.work_year, yr = wy && (I.years || {})[wy], bp = I.by_payer || [];
  const waiting = money((wp.totals || {}).waiting) || 0;
  const track = {};                                  // the shift tracking's overdue and questions, by payer's name
  for (const x of wp.by_payer || []) track[x.label] = x;
  if (yr && bp.length) {
    const hero = h("div", { class: "fig hero glass" },
      h("div", { class: "ftop" }, h("span", { class: "l", text: yr.so_far ? `Paid for ${wy}'s work so far` : `Paid for ${wy}'s work` }),
        basisDot(yr.basis, ["Every deposit into the corporation's chequing account, from your year tabs, checked line by line against the bank's statements.",
          `The year is counted as your accountant counts it: February ${wy} to January ${Number(wy) + 1}, since January's deposits pay for December's work. Her 2025 statements count January 2026's deposits, to the cent, as money owed to 2025.`,
          "Summary › Corporation's Income is this same figure."])),
      h("span", { class: "v rounded", text: fmtWhole$(Math.round(money(yr.total))) }),
      waiting ? h("span", { class: "fmeta" }, h("span", { class: "asof" }, `and ${fmtWhole$(Math.round(waiting))} on its way for shifts · `,
        h("button", { class: "link", type: "button", onclick: () => { save("workpart", "shifts"); payListReset(); ENTER = ""; render(true); window.scrollTo(0, 0); } }, "see the shifts"))) : null);
    const ul = h("div", { class: "list glass" });
    for (const x of bp) {
      const t = track[x.payer] || {}, rest = [plural(x.lines.length, "deposit")];
      if (money(t.overdue) > 0) rest.push(`${fmtWhole$(Math.round(money(t.overdue)))} overdue`);
      if (Number(t.problems)) rest.push(`${t.problems} to explain`);
      if (x.payer === "Not named in the tab") rest.splice(0, 1, "a line your tab marks “?”");
      const mine_ = answeredHere();
      const act = (money(t.overdue) > 0 || Number(t.problems) > 0) && !!t.payer
        && ((wp.units || []).some(u => u.payer === t.payer && PAY_NEEDS.has(unitPay(u)))
            || (wp.issues || []).some(i => i.kind !== "receivable" && i.payer === t.payer && !mine_.has(i.id)));
      const kids = [h("span", { class: "main" }, h("span", { class: "title", text: x.payer }),
        h("span", { class: "meta" + (money(t.overdue) > 0 ? " overdue" : ""), text: rest.join(" · ") })),
        h("span", { class: "amt", text: fmtWhole$(Math.round(money(x.amount))) })];
      ul.append(act ? h("button", { class: "row amtrow", type: "button", "aria-label": `${x.payer}: ${rest.join(", ")}. Open the shifts that need you`,
                                    onclick: () => { save("workpart", "shifts"); payListReset(); SHIFTS_FILTER = "needs"; ENTER = ""; render(true); window.scrollTo(0, 0); } },
                        ...kids, icon("chevR"))
                    : h("div", { class: "row amtrow" }, ...kids));
    }
    out.append(hero, h("section", { class: "section" }, h("h2", { text: "By who paid" }), ul,
      h("p", { class: "foot", text: `Every deposit from February ${wy}${yr.so_far ? ` to ${keyLabel(yr.through, true)}` : ` to January ${Number(wy) + 1}`}, by the first payer its line in your tab names.` })));
  }
  if (!(yr && bp.length)) out.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: "These figures have not arrived yet." })));
  return out;
}

const PAY_WORDS = { wait: "Waiting to be paid", late: "Late", part: "Partly paid", partlate: "Partly paid, the rest late", paid: "Paid",
  less: "Paid less than billed", more: "Paid more than billed", ask: "To check", closed: "Nothing owed", local: "Sent from here",
  unsent: "Not sent yet" };
const PAY_NEEDS = new Set(["late", "partlate", "less", "more", "ask"]);
function payMark(k, label) {
  const NS = "http://www.w3.org/2000/svg", s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", "0 0 22 22"); s.setAttribute("class", "pmark " + k);
  if (label === "") s.setAttribute("aria-hidden", "true");
  else { s.setAttribute("role", "img"); s.setAttribute("aria-label", label || PAY_WORDS[k] || ""); }
  const add = (tag, a) => { const e = document.createElementNS(NS, tag); for (const [x, v] of Object.entries(a)) e.setAttribute(x, String(v)); s.append(e); };
  const ring = w => add("circle", { cx: 11, cy: 11, r: 9, fill: "none", stroke: "currentColor", "stroke-width": w });
  if (k === "wait" || k === "late" || k === "local" || k === "unsent") ring(k === "late" ? 2.4 : 2);
  else if (k === "part" || k === "partlate") { ring(2); add("path", { d: "M11 2a9 9 0 0 1 0 18z", fill: "currentColor" }); }
  else {
    add("circle", { cx: 11, cy: 11, r: 10, fill: "currentColor" });
    add("path", { d: k === "less" ? "M11 6v9.4M7 11.6l4 4 4-4" : k === "more" ? "M11 16V6.6M7 10.4l4-4 4 4"
                    : k === "ask" ? "M8.4 8.7a2.6 2.6 0 1 1 3.9 2.2c-.8.5-1.3 1-1.3 1.9v.5" : "M6.5 11.3l3 3 6-6.3",
                  fill: "none", stroke: "#fff", "stroke-width": 2.1, "stroke-linecap": "round", "stroke-linejoin": "round" });
    if (k === "ask") add("circle", { cx: 11, cy: 16.2, r: 1.25, fill: "#fff" });
  }
  return s;
}
function partPay(x, u) {
  const st = String(x.status || ""), asked = STATUS_KIND(st) === "problem";
  if (/^not owed/.test(st)) return "none";
  if (/^written off/.test(st)) return (money(x.paid) || 0) > 0 || (u && u.payer === "mgh") ? "paid" : "none";
  if (asked && answeredKeys().has(x.key)) return acceptedHere().has(x.key) ? "paid" : "wait";
  if (st === "overdue") return "late";
  if (x.differs === "within") return "paid";
  if (x.differs === "less" || x.differs === "more" || x.differs === "ask") return x.differs;
  if (st === "in question") return "ask";
  if (asked && "differs" in x) return "paid";           // the publisher compared it and found it settled
  if (asked) {                                          // a summary from before the margin (the example's): every difference shown
    if (st === "rejected") return "less";
    const e = money(x.expected) || 0, p = money(x.paid) || 0;
    return p > e || (p === e && st === "over") ? "more" : "less";
  }
  if (STATUS_KIND(st) === "paid") return "paid";
  return /^partly paid/.test(st) ? "some" : "wait";
}
function unitPay(u) {
  if (u.local) return u.local === "unsent" ? "unsent" : "local";
  const ks = (u.parts || []).map(x => partPay(x, u)).filter(k => k !== "none");
  if (!ks.length) return (u.parts || []).length ? "closed" : "wait";
  if (ks.includes("less")) return "less";
  if (ks.includes("ask")) return "ask";
  if (ks.includes("more")) return "more";
  const some = ks.some(k => k === "paid" || k === "some"), rest = ks.some(k => k === "wait" || k === "late" || k === "some");
  if (ks.includes("late")) return some ? "partlate" : "late";
  return rest ? (some ? "part" : "wait") : "paid";
}
function partsNamed(xs) {
  const ns = [...new Set(xs.map(x => String(x.part_name || PART_WORDS[x.part] || x.part || "").replace(/^[A-Z](?![A-Z])/, c => c.toLowerCase())).filter(Boolean))];
  return capFirst(ns.length > 1 ? `${ns.slice(0, -1).join(", ")} and ${ns[ns.length - 1]}` : ns[0] || "");
}
function unitPayWords(u, k, inRow) {
  const ps = (u.parts || []).filter(x => partPay(x, u) !== "none"), mgh = u.payer === "mgh";
  const late = ps.filter(x => partPay(x, u) === "late");
  const lateW = () => {
    if (!late.length) return "";
    const due = late.map(x => x.expected_by).filter(Boolean).sort()[0], amt = late.reduce((a, x) => a + (money(x.expected) || 0), 0);
    return `${partsNamed(late)}${!mgh && amt ? ` ${fmtWhole$(amt)}` : ""} late${due && !inRow ? ` since ${monthDay(due)}` : ""}`;
  };
  if (k === "less" || k === "more") {
    const d = ps.filter(x => partPay(x, u) === k).reduce((a, x) => a + Math.abs((money(x.paid) || 0) - (money(x.expected) || 0)), 0);
    const w = mgh ? `Paid ${k} than you typed` : `Paid ${d ? fmtWhole$(d) + " " : ""}${k} than billed`;
    return late.length ? `${w} · ${lateW()}` : w;
  }
  if (k === "ask") { const w = `${partsNamed(ps.filter(x => partPay(x, u) === "ask"))} to check`; return late.length ? `${w} · ${lateW()}` : w; }
  if (k === "late" || k === "partlate") return lateW();
  if (k === "part") return `${partsNamed(ps.filter(x => ["wait", "some"].includes(partPay(x, u))))} to come`;
  return "";
}
function unitPayLine(u, k) {
  const wp = workPay(), mgh = u.payer === "mgh", m = unitMoney(u), ps = (u.parts || []).filter(x => partPay(x, u) !== "none");
  if (k === "closed") return [u.parts.some(x => /^written off/.test(x.status)) ? "Written off" : "Nothing owed", "It counts in no total."];
  if (k === "ask") return [PAY_WORDS.ask, `${unitPayWords(u, k)} · what you typed or the fee's code does not agree with the payment; below, what was paid`];
  if (k === "local" || k === "unsent") return [PAY_WORDS[k], "The MacBook files it at its next round."];
  if (k === "paid") {
    const within = ps.filter(x => x.differs === "within");
    const d = within.reduce((a, x) => a + (money(x.paid) || 0) - (money(x.expected) || 0), 0);
    return ["Paid", within.length && !mgh && Math.abs(d) >= 0.005 ? `${fmt$(Math.abs(d))} ${d < 0 ? "less" : "more"} than billed, within the margin for small differences` : ""];
  }
  if (k === "part") return [!mgh && m.known ? `Partly paid · ${fmt$(m.paid)} of ${fmt$(m.known)}` : "Partly paid", unitPayWords(u, k) + (nextDue(u) ? ` · next due ${monthDay(nextDue(u))}` : "")];
  if (k === "wait") {
    const due = nextDue(u);
    const unfiled = ps.some(x => x.status === "waiting (bank statement not filed)");
    return [PAY_WORDS.wait, due ? `Due ${monthDay(due)}${unfiled && wp.reach ? ` · the bank shows only to ${monthDay(wp.reach)}` : ""}` : ""];
  }
  const past = wp.margin_set === false ? "every difference is shown: the margin for small differences is not set on the MacBook"
    : mgh ? "MGH's figures are kept on the MacBook, so every difference is shown" : "past the margin for small differences";
  return [PAY_WORDS[k], unitPayWords(u, k) + (k === "less" || k === "more" ? ` · ${past}` : "")];
}
function nextDue(u) {
  return (u.parts || []).filter(x => ["wait", "late", "some"].includes(partPay(x, u)) && x.expected_by).map(x => x.expected_by).sort()[0] || "";
}
function dueWords(iso) { const n = daysFrom(iso); if (n === 0) return "Today"; if (n === 1) return "Tomorrow"; if (n === -1) return "Yesterday";
  return dayName(iso, Math.abs(n) <= 183 ? { month: "short", day: "numeric" } : { month: "short", day: "numeric", year: "numeric" }); }
function pastWords(u) { const wp = workPay(), today = todayISO();
  const past = (u.parts || []).filter(x => ["wait", "some"].includes(partPay(x, u)) && x.expected_by && x.expected_by < today);
  if ((u.parts || []).some(x => String(x.status || "") === "overdue" && answeredKeys().has(x.key))) return "your answer is on its way to the MacBook";
  if (past.length && past.every(x => partPay(x, u) === "some")) return "partly paid, by your answer";
  if (bankNotYet(u)) return wp.reach ? `bank shows only to ${monthDay(wp.reach)}` : "bank statement not filed yet";
  return `not checked since ${monthDay(wp.as_of || "")}`; }
function dueCell(us) {
  const lateDays = us.flatMap(u => (u.parts || []).filter(x => partPay(x, u) === "late" && x.expected_by).map(x => x.expected_by)).sort();
  const d = lateDays[0] || us.map(nextDue).filter(Boolean).sort()[0]; if (!d) return null;
  const late = lateDays.length > 0;
  return h("span", { class: "due" + (late ? " rd" : "") }, h("span", { class: "sr", text: late ? "Late since " : d < todayISO() ? "Was due " : "Next payment due " }), dueWords(d)); }

function payTitle(u) {
  if (u.nights && u.nights.length > 1) return `${unitHead(u)} · ${u.nights.length} nights`;
  let what = /stipend|bochner/.test(u.type + u.payer) ? "" : unitWhat(u).replace(/^(\d\d)(\d\d)$/, "$1:$2");
  if (!what || /…|\.\.\./.test(what)) what = /stipend|bochner/.test(u.type + u.payer) ? "" : ((u.done || {}).shift_start || "");
  return what ? `${unitHead(u)} · ${what}` : unitHead(u);
}
function payRow(u, k) {
  const words = u.local ? (u.local === "unsent" ? "Not sent yet" : "Sent; the MacBook files it next")
    : k === "part" && nextDue(u) && nextDue(u) < todayISO() ? `${unitPayWords(u, k, true)} · ${pastWords(u)}`
    : PAY_NEEDS.has(k) || k === "part" ? unitPayWords(u, k, true) : k === "wait" && !quietWait(u) ? capFirst(pastWords(u)) : "";
  const tone = u.local ? "" : k === "more" ? "gn" : PAY_NEEDS.has(k) ? "rd" : "";
  const when = /stipend/.test(u.type) ? dayName(u.date, { month: "long" }) : dayName(u.date, words ? { month: "short", day: "numeric" } : { weekday: "short", month: "short", day: "numeric" });
  return h("button", { class: "row payrow", type: "button", onclick: () => u.local
      ? openView({ type: "form", kind: "shift", corrects: u.id, prefill: (allShifts().find(x => x.id === u.id) || {}).fields || {}, details: true, label: unitTitle(u) })
      : openView({ type: "workunit", id: u.id, title: unitTitle(u) }) },
    payMark(k, words ? `${PAY_WORDS[k]}: ${words}` : PAY_WORDS[k]),
    h("span", { class: "main" }, h("span", { class: "tline" }, h("span", { class: "title clamp", text: payTitle(u) }), u.local ? null : dueCell([u])),
      h("span", { class: "meta" }, when, words ? " · " : "", words ? h("span", { class: tone, text: words }) : null,
        (u.done || {}).note ? h("span", { class: "shnote", "aria-label": "has a note" }, icon("bubble")) : null)));
}
const PAY_FILTERS = [["late", "Late", k => k === "late" || k === "partlate"], ["differs", "Differs", k => k === "less" || k === "more" || k === "ask"],
  ["notpaid", "Not paid", k => k === "wait" || k === "late"], ["part", "Partly paid", k => k === "part" || k === "partlate"],
  ["paid", "Paid", k => k === "paid" || k === "closed"]];
const PAY_NONE = { late: "Nothing is late.", differs: "Nothing was paid otherwise than billed.", notpaid: "Every shift has some of its pay in.",
  part: "No shift is partly paid.", paid: "No shift is paid yet.", needs: "Nothing needs you.", nopatients: "Every shift has its patients." };
let PAY_FILTERS_OPEN = false, PAY_CAL = false, PAY_CAL_MONTH = "", PAY_CAL_DAY = "";
const PAY_OPEN_MONTHS = new Set();
const PAY_OPEN_WAITS = new Set(), PAY_OPEN_PAID = new Set();
function bankNotYet(u) {
  const today = todayISO();
  const past = (u.parts || []).filter(x => partPay(x, u) !== "none" && x.expected_by && x.expected_by < today);
  return past.length > 0 && past.every(x => String(x.status || "") === "waiting (bank statement not filed)");
}
function quietWait(u) {
  const today = todayISO();
  return (u.parts || []).every(x => partPay(x, u) === "none" || (String(x.status || "") !== "overdue" && !(x.expected_by && x.expected_by < today)));
}
function payListReset() { if (ASIDE) return; SHIFTS_FILTER = "all"; PAY_FILTERS_OPEN = false; PAY_CAL = false; PAY_CAL_MONTH = ""; PAY_CAL_DAY = ""; PAY_OPEN_MONTHS.clear(); PAY_OPEN_WAITS.clear(); PAY_OPEN_PAID.clear(); RECENT_ALL = false; }
function pullRevealsFilters() {
  if (TAB !== "work" || VIEW || workPart() !== "shifts" || PAY_FILTERS_OPEN) return false;
  const row = document.querySelector("#main .payfilters");
  if (!row || !row.classList.contains("shut")) return false;
  PAY_FILTERS_OPEN = true;
  row.classList.remove("shut");
  if (row.edge) row.edge();
  const b = document.querySelector("#main .paytools .payfilt");
  if (b) b.setAttribute("aria-expanded", "true");
  return true;
}
function payToolButtons(open, cal, onFilter, onCal) {
  return [h("button", { class: "icon-btn payfilt", type: "button", "aria-label": "Filter the shifts", "aria-expanded": String(open), onclick: onFilter }, icon("filter")),
          h("button", { class: "icon-btn paycalb", type: "button", "aria-label": cal ? "Show the list" : "Show the calendar", onclick: onCal }, icon(cal ? "listv" : "today"))];
}
function workShifts(tools) {
  const wp = workPay(), out = h("div", { class: "page payshifts" });
  const units = (wp.units || []).slice();
  const known = new Set(units.map(u => u.entry_id).filter(Boolean));
  for (const x of allShifts()) {
    if (x.state === "filed" || known.has(x.id)) continue;
    const f = x.fields || {};
    units.push({ id: x.id, entry_id: x.id, payer: placeOfShift(f), site: f.site || "", date: f.date || "", description: f.description || "", parts: [],
                 done: { patients: f.patients || "", note: f.note || "" }, local: x.state });
  }
  units.sort((a, b) => String(b.date).localeCompare(String(a.date)));
  const st = new Map(units.map(u => [u, unitPay(u)]));
  const mine = issuesAnsweredHere();
  const loose = (wp.issues || []).filter(i => i.kind !== "receivable" && !mine.has(i.id));
  const needU = units.filter(u => PAY_NEEDS.has(st.get(u)));
  const nopat = unitsWithoutPatients(units);
  const filters = PAY_FILTERS.filter(([k, , f]) => (k !== "late" && k !== "differs") || SHIFTS_FILTER === k || units.some(u => f(st.get(u))));
  if (nopat.length) filters.push(["nopatients", "No patients yet", u => false]);
  let v = SHIFTS_FILTER;
  if (v !== "needs" && !filters.some(f => f[0] === v)) v = "all";
  const match = u => v === "all" ? true : v === "needs" ? PAY_NEEDS.has(st.get(u)) : v === "nopatients" ? nopat.includes(u)
    : filters.find(f => f[0] === v)[2](st.get(u));
  const redraw = () => { const n = workShifts(tools); out.replaceWith(n); };
  const pick = k => { SHIFTS_FILTER = k; PAY_CAL_DAY = ""; redraw(); };

  const deps = loose.filter(i => i.kind === "payment").length, other = loose.length - deps;
  const said = [needU.length ? plural(needU.length, "shift") : "", deps ? (deps === 1 ? "a deposit" : plural(deps, "deposit")) : "",
                other ? (other === 1 ? "an OHIP payment" : plural(other, "OHIP payment")) : ""].filter(Boolean);
  const total = needU.length + loose.length;
  const need = total || v === "needs" ? h("button", { class: "payneed" + (v === "needs" ? " on" : ""), type: "button", onclick: () => pick(v === "needs" ? "all" : "needs") },
    v === "needs" ? "Done" : `${said.length > 1 ? said.slice(0, -1).join(", ") + " and " + said[said.length - 1] : said[0]} ${total === 1 ? "needs" : "need"} you`) : null;
  const open = PAY_FILTERS_OPEN || !["all", "needs"].includes(v);
  const buttons = payToolButtons(open, PAY_CAL,
    () => { PAY_FILTERS_OPEN = !open; if (open && !["all", "needs"].includes(v)) SHIFTS_FILTER = "all"; redraw(); },
    () => { PAY_CAL = !PAY_CAL; redraw(); });
  if (tools) { clear(tools); tools.append(...buttons); }
  if (need || !tools) out.append(h("div", { class: "paybar" }, need || h("span", {}), tools ? null : h("span", { class: "paytools" }, ...buttons)));
  const row = h("div", { class: "chips payfilters" + (open ? "" : " shut"), role: "radiogroup", "aria-label": "Which shifts" });
  for (const [k, label, f] of filters) {
    const mk = k === "differs" ? (units.some(u => st.get(u) === "less") ? "less" : units.some(u => st.get(u) === "ask") ? "ask" : "more") : k === "late" ? "late" : k === "notpaid" ? "wait" : k === "part" ? "part" : k === "paid" ? "paid" : null;
    row.append(h("button", { class: "chip-b", type: "button", role: "radio", "aria-checked": String(v === k), onclick: () => pick(v === k ? "all" : k) },
      mk ? payMark(mk, "") : null, label, v === k ? h("span", { class: "x", "aria-hidden": "true", text: "✕" }) : null));
  }
  out.append(row);
  const edge = () => { row.classList.toggle("more-r", row.scrollLeft + row.clientWidth < row.scrollWidth - 4); row.classList.toggle("more-l", row.scrollLeft > 4); };
  row.addEventListener("scroll", edge, { passive: true });
  row.edge = edge;
  if (open) setTimeout(edge, 0);
  if (loose.length && (v === "all" || v === "needs")) {
    const ul = h("div", { class: "list paydeps" });
    for (const i of loose) {
      const [head_, why] = issueWords(i, wp);
      ul.append(h("button", { class: "row", type: "button", onclick: () => workpayAnswer(i) },
        h("span", { class: "main" }, h("span", { class: "title", text: head_ }), why ? h("span", { class: "meta clamp", text: why }) : null), icon("chevR")));
    }
    out.append(ul);
  }
  const show = units.filter(match);
  if (PAY_CAL) out.append(payCalendar(units, st, match, redraw));
  else {
    const months = [];
    for (const u of show) {
      const m = String(u.date || "").slice(0, 7);
      if (!months.length || months[months.length - 1].m !== m) months.push({ m, us: [] });
      months[months.length - 1].us.push(u);
    }
    for (const { m, us } of months) {
      const ul = h("div", { class: "list glass" });
      out.append(h("section", { class: "section shmonth" }, h("div", { class: "shmonth-h" }, h("h2", { text: m ? keyLabel(m, true) : "No date" })), ul));
      const shut = v === "all" && !PAY_OPEN_MONTHS.has(m);
      const done = shut && !PAY_OPEN_PAID.has(m) ? us.filter(u => ["paid", "closed"].includes(st.get(u))) : [];
      const nopatM = shut ? new Set(unitsWithoutPatients(us)) : new Set();
      const place = u => unitHead(u) + (isSession(u) ? " teaching" : "");
      const byPlace = list => { const g = new Map(); for (const u of list) g.set(place(u), [...(g.get(place(u)) || []), u]); return [...g.values()].filter(x => x.length > 1); };
      const waitGroups = shut ? byPlace(us.filter(u => st.get(u) === "wait" && !nopatM.has(u) && quietWait(u) && !PAY_OPEN_WAITS.has(m + "w" + place(u)))) : [];
      const waits = waitGroups.flat();
      const pastKey = u => place(u) + "|" + pastWords(u);
      const byPast = list => { const g = new Map(); for (const u of list) g.set(pastKey(u), [...(g.get(pastKey(u)) || []), u]); return [...g.values()].filter(x => x.length > 1); };
      const unseenGroups = shut ? byPast(us.filter(u => st.get(u) === "wait" && !nopatM.has(u) && !quietWait(u) && !PAY_OPEN_WAITS.has(m + "b" + pastKey(u)))) : [];
      const unseen = unseenGroups.flat();
      const waitFold = (list, words, kind) => h("button", { class: "row payrow payfold", type: "button", "aria-expanded": "false", onclick: () => { PAY_OPEN_WAITS.add(m + kind + (kind === "b" ? pastKey(list[0]) : place(list[0]))); redraw(); } },
        payMark("wait"), h("span", { class: "main" }, h("span", { class: "tline" }, h("span", { class: "title", text: `${unitHead(list[0])} · ${foldWhat(list)}` }), dueCell(list)),
          h("span", { class: "mline" }, h("span", { class: "meta", text: words }), icon("chevD"))));
      const span = list => { const ds = list.flatMap(u => u.nights && u.nights.length ? u.nights : [u.date]).sort(), a = ds[0], b = ds[ds.length - 1];
        return a === b ? dayName(a, { weekday: "short", month: "short", day: "numeric" }) : a.slice(0, 7) === b.slice(0, 7) ? `${dayName(a, { month: "short", day: "numeric" })} – ${dateOf(b).getDate()}` : `${dayName(a, { month: "short", day: "numeric" })} – ${dayName(b, { month: "short", day: "numeric" })}`; };
      for (const u of us) {
        if (done.includes(u)) continue;
        const g = waitGroups.find(x => x[0] === u), b = unseenGroups.find(x => x[0] === u);
        if (g) ul.append(waitFold(g, span(g), "w"));
        else if (b) ul.append(waitFold(b, capFirst(pastWords(b[0])), "b"));
        else if (!waits.includes(u) && !unseen.includes(u)) ul.append(payRow(u, st.get(u)));
      }
      if (done.length) {
        const what = foldWhat(done);
        ul.append(h("button", { class: "row payrow payfold", type: "button", "aria-expanded": "false", onclick: () => { PAY_OPEN_PAID.add(m); redraw(); } },
          payMark("paid", ""), h("span", { class: "main" }, h("span", { class: "title", text: done.length === us.length ? `All paid · ${what}` : `${capFirst(what)}, all paid` })),
          icon("chevD")));
      }
    }
    if (!show.length && !(v === "needs" && loose.length)) out.append(h("div", { class: "card glass" }, h("p", { class: "muted", text: PAY_NONE[v] || "None." })));
  }
  const differs = units.some(u => ["less", "more"].includes(st.get(u)));
  out.append(h("p", { class: "foot", text: `The date at the right is when a shift's next payment is due, red once it is late. Matched to the bank's deposits to ${prettyDates(wp.reach)} and the Ministry's remittance advices. `
    + (differs && wp.margin_set === false ? "The margin for small differences is not set on the MacBook (or cannot be read), so every difference is shown. " : "")
    + `Shifts from ${prettyDates(wp.since)}; earlier ones were settled by hand. Pull down for the filters.` }));
  return out;
}
function foldWhat(us) {
  const stip = us.filter(u => /stipend/.test(u.type || "")), work = us.filter(u => !/stipend/.test(u.type || ""));
  return [work.length ? workedWords(work).replace(/ · /g, ", ") : "", stip.length ? (stip.length === 1 ? "the stipend" : plural(stip.length, "stipend")) : ""].filter(Boolean).join(" and ");
}
function payCalendar(units, st, match, redraw) {
  const days = {};
  for (const u of units) {
    if (/stipend/.test(u.type || "")) continue;                 // a stipend pays for a month, not a day worked
    for (const d of u.nights && u.nights.length ? u.nights : [u.date]) if (d) (days[d] = days[d] || []).push(u);
  }
  const ds = Object.keys(days).sort(), now = todayISO().slice(0, 7);
  const first = (ds[0] || now).slice(0, 7), last = [now, (ds[ds.length - 1] || now).slice(0, 7)].sort().pop();
  let m = PAY_CAL_MONTH || (ds.length && ds[ds.length - 1].slice(0, 7) < now ? ds[ds.length - 1].slice(0, 7) : now);
  if (m < first) m = first; if (m > last) m = last;
  const step = d => { const [y, mo] = m.split("-").map(Number), t = new Date(y, mo - 1 + d, 1); return `${t.getFullYear()}-${pad(t.getMonth() + 1)}`; };
  const go_ = d => { PAY_CAL_MONTH = step(d); PAY_CAL_DAY = ""; redraw(); };
  const card = h("div", { class: "card glass paycal" });
  card.append(h("div", { class: "paycal-h" },
    h("button", { class: "icon-btn", type: "button", "aria-label": "The month before", disabled: m <= first, onclick: () => go_(-1) }, icon("chevL")),
    h("h2", { text: keyLabel(m, true) }),
    h("button", { class: "icon-btn", type: "button", "aria-label": "The month after", disabled: m >= last, onclick: () => go_(1) }, icon("chevR"))));
  const g = h("div", { class: "paycal-g" });
  for (const w of ["S", "M", "T", "W", "T", "F", "S"]) g.append(h("span", { class: "wd", "aria-hidden": "true", text: w }));
  const [y, mo] = m.split("-").map(Number), lead = new Date(y, mo - 1, 1).getDay(), n = new Date(y, mo, 0).getDate();
  for (let i = 0; i < lead; i++) g.append(h("span", {}));
  for (let d = 1; d <= n; d++) {
    const iso = `${m}-${pad(d)}`, us = days[iso] || [];
    const marks = h("span", { class: "mk" }, us.map(u => match(u) ? payMark(st.get(u), "") : h("i", { class: "faint" })));
    const label = `${dayName(iso, { weekday: "long", month: "long", day: "numeric" })}${us.length ? ": " + us.map(u => `${payTitle(u)}, ${PAY_WORDS[st.get(u)]}`).join("; ") : ""}`;
    g.append(us.length ? h("button", { class: "calday" + (iso === todayISO() ? " today" : ""), type: "button", "aria-pressed": String(PAY_CAL_DAY === iso), "aria-label": label,
                                       onclick: () => { PAY_CAL_DAY = PAY_CAL_DAY === iso ? "" : iso; redraw(); } }, h("span", { class: "n", text: String(d) }), marks)
                       : h("span", { class: "calday" + (iso === todayISO() ? " today" : ""), "aria-label": label }, h("span", { class: "n", text: String(d) }), marks));
  }
  card.append(g);
  const wrap = h("div", { class: "page" }, card);
  if (PAY_CAL_DAY && days[PAY_CAL_DAY]) {
    const ul = h("div", { class: "list glass" });
    for (const u of days[PAY_CAL_DAY]) ul.append(payRow(u, st.get(u)));
    wrap.append(h("section", { class: "section" }, h("h2", { text: dayName(PAY_CAL_DAY, { weekday: "long", month: "long", day: "numeric" }) }), ul));
  }
  return wrap;
}

function renderWorkUnit() {
  const wp = workPay();
  const u = (wp.units || []).find(x => x.id === VIEW.id);
  const p = h("div", { class: "page narrow" });
  if (!u) { p.append(head("Not available", "This shift's figures have not arrived yet.")); return p; }
  p.append(head(unitShort(u), dayName(u.date, { weekday: "long", month: "long", day: "numeric", year: "numeric" })));
  const d = u.done || {}, m = unitMoney(u);
  const mine = issuesAnsweredHere();
  const pk = unitPay(u), [pw1, pw2] = unitPayLine(u, pk);
  p.append(h("div", { class: "card glass paystate" }, payMark(pk, ""), h("span", { class: "main" }, h("span", { class: "title", text: pw1 }),
    pw2 ? h("span", { class: "meta" + (pk === "more" ? " gn" : PAY_NEEDS.has(pk) ? " rd" : ""), text: pw2 }) : null)));

  const parts = u.parts.filter(x => partState(x) !== "none");
  const verified = parts.length && parts.every(x => x.used_label === "verified");
  const hero = h("div", { class: "fig hero glass shhero" }, h("div", { class: "ftop" }, h("span", { class: "l", text: "Pay" }),
    m.known ? basisDot(verified ? "verified" : "recorded", [verified ? "Every part is on a statement or a remittance advice." : "What you logged, until a statement or remittance advice shows it."]) : null));
  const isMgh = u.payer === "mgh";
  const mghBy = nextDue(u);
  if (!parts.length) {
    const off = u.parts.some(x => /^written off/.test(x.status));
    hero.append(h("div", { class: "v shnone", text: off ? "Written off" : "Not owed" }),
      h("p", { class: "fmeta", text: off ? "Its pay was written off, so it counts in no total." : "Nothing is owed for it, so it counts in no total." }));
  } else if (!m.known) {
    hero.append(h("div", { class: "v shnone", text: m.lump ? "Paid" : "Not priced yet" }), payBar(m.lump && !m.tbc ? { paid: 1, wait: 0, short: 0, over: 0, tbc: 0 } : m, "shbar big"),
      h("p", { class: "fmeta", text: m.lump ? (isMgh ? "Paid in the month's deposit. This shift's own figure is in MGH's pay workbook on your MacBook: MGH's pay is never on this page." : "Paid in a deposit that covers more than this shift; its own figure is to come.")
                                   : isMgh ? `MGH prices a shift in its monthly billing summary, and pays it${mghBy ? ` by about ${shortDate(mghBy)}` : " in a later month's deposit"}.` : "Its amount is not known yet; it is filled in when the payment or its statement shows it." }));
  } else {
    const leg = h("div", { class: "shlegend" });
    const item = (c, v, w) => leg.append(h("span", {}, h("i", { class: c }), h("b", { class: "num", text: fmt$(v) }), " " + w));
    if (m.paid || !m.wait) item("g", m.paid, "paid");
    if (m.short) item("r", m.short, "short");
    if (m.over) item("g", m.over, "more than billed");
    if (m.wait) item("o", m.wait, "on its way");
    hero.append(h("div", { class: "v num" }, fmt$(m.known), m.tbc ? h("span", { class: "shsofar", text: " so far" }) : null), payBar(m, "shbar big"), leg);
    if (m.tbc) hero.append(h("p", { class: "fmeta", text: isMgh ? "Plus the parts MGH has not priced yet: its monthly billing summary prices them." : "Plus the parts with no amount yet." }));
  }
  p.append(hero);

  if (!/stipend/.test(u.type)) {
    const hrs = money(d.hours) || 0, trv = money(d.travel_hours) || 0, pts = Number(d.patients) || 0;
    const commute = withCommute();
    const perh = !m.tbc && !m.lump && m.known && hrs ? Math.round(m.known / (hrs + (commute ? trv : 0))) : 0;
    const stat = (k, v, sub, dot) => h("div", { class: "shstat" }, h("div", { class: "k", text: k }),
      h("div", { class: "v num" + (v ? "" : " none") }, v || "\u2013", dot || null), h("div", { class: "s", text: sub || "\u00a0" }));
    p.append(h("div", { class: "shstats glass" },
      stat("Hours", hrs ? String(Math.round(hrs * 10) / 10) : "", trv ? `+ ${Math.round(trv * 60)} min travel` : "", hrs ? basisDot(d.hours_label, d.hours_from === "usual" ? [`Here, your usual ${String(Math.round(hrs * 10) / 10)} hours for this kind of shift, since none were typed for it. Type its hours on the shift if they were different.`]
        : d.hours_usual_nights ? [`${d.hours_usual_nights} of its ${(u.nights || []).length || "several"} nights are your usual hours for this kind of shift, since none were typed for them. Type their hours on each night if they were different.`] : undefined) : null),
      stat("Patients", pts ? String(pts) : "", pts && hrs ? `${(pts / hrs).toFixed(1)} an hour` : pts ? "" : u.entry_id && allShifts().some(z => z.id === u.entry_id) ? "Add on the shift" : ""),
      isMgh ? null : stat("Per hour", perh ? fmtWhole$(perh) : "", perh ? (commute && trv ? "with travel time" : "") : m.tbc || m.lump ? "once it is priced" : "")));
  }

  const PTS = { ohip: d.patients_ohip, ifhp: d.patients_ifhp, "wsib-direct": d.patients_wsib, private: d.patients_private };
  const list = h("div", { class: "list glass" });
  for (const x of parts.slice().sort((a, b) => PART_ORDER.indexOf(a.part) - PART_ORDER.indexOf(b.part))) {
    const it = (wp.items || []).find(i => i.key === x.key) || {};
    const issue = issueOf(x.key), ps = partState(x), e = money(x.expected) || 0, pd = money(x.paid) || 0;
    const value = ps === "tbc" || (ps === "paid" && !e && !pd) ? "" : fmt$(ps === "wait" ? e : pd || e);
    const words = x.status === "settled" ? "Settled, not chased"
      : x.status === "paid (bank statement not filed)" ? STATUS_WORDS[x.status]
      : ps === "paid" ? (e || pd ? `Paid${x.paid_date ? " " + shortDate(x.paid_date) : ""}` : isMgh ? "Paid in the month's deposit" : "Paid in the month's deposit; its own figure to come")
      : ps === "prob" ? (PART_STATE_WORDS[x.status] ? `${PART_STATE_WORDS[x.status]}: ${fmt$(e)} billed` + (x.expected_by ? `, expected by ${shortDate(x.expected_by)}` : "")
                        : `Paid${x.paid_date ? " " + shortDate(x.paid_date) : ""}: ${fmt$(Math.abs(e - pd))} ${pd < e ? "less" : "more"} than the ${fmt$(e)} billed`)
      : ps === "tbc" ? (u.payer === "mgh" ? "Not priced yet: MGH's billing summary sets it" : STATUS_WORDS[x.status] || "Not priced yet") + (x.expected_by ? `; expected by ${shortDate(x.expected_by)}` : "")
      : (pd ? `${fmt$(pd)} paid, the rest expected` : "Expected") + (x.expected_by ? ` by ${shortDate(x.expected_by)}` : "")
        + (x.status === "waiting (bank statement not filed)" ? "; the bank statement is not filed yet" : "");
    const note = String(it.note || "").split("; ").filter(t => t && !/^((\d+|…|\.\.\.) WSIB patient|submitted \$?[\d,.…]+,? paid)/i.test(t)).join("; ");
    const said = plainWords(note).split(/;\s*/).map(t => x.expected_by ? t.replace(new RegExp(String.raw`,?\s*expected by ${x.expected_by}`), "") : t).filter(t => t.trim());
    const extra = [it.ohip_claims ? plural(Number(it.ohip_claims), "claim") + " on the remittance" : "", ...said,
                   it.answer && !/your answer/i.test(note) ? plainWords(it.answer) : ""].filter(Boolean).map(t => capFirst(prettyDates(t.trim()))).join(". ");
    const n = Number(PTS[x.part]) || 0;
    const row = h("div", { class: "shpart" },
      h("span", { class: "pn" }, h("span", { class: "shdot " + ps, "aria-hidden": "true" }), x.part_name, n ? h("span", { class: "pc", text: `· ${plural(n, "patient")}` }) : null),
      h("span", { class: "pv num", text: value }),
      h("span", { class: "pm", text: words + (extra ? `. ${extra}` : "") }));
    if (issue && !mine.has(issue.id)) row.append(h("span", { class: "pm" }, h("button", { class: "btn small tinted", type: "button", onclick: () => workpayAnswer(issue) }, "Say what happened")));
    list.append(row);
  }
  if (parts.length) p.append(h("section", { class: "section" }, h("h2", { text: "Where the money is" }), list));

  if (d.note) p.append(h("section", { class: "section" }, h("h2", { text: "Note" }), h("div", { class: "card glass shnotecard" }, icon("bubble"), h("span", { text: d.note }))));

  const sentAs = u.entry_id ? allShifts().find(z => z.id === u.entry_id) : null;
  if (sentAs) {
    const x = sentAs;
    p.append(h("div", { class: "list glass" }, h("button", { class: "row", type: "button", onclick: () => openView({ type: "form", kind: "shift", corrects: u.entry_id, prefill: x.fields, details: true, label: unitTitle(u) }) },
      h("span", { class: "ico blue" }, icon("pencil")), h("span", { class: "main" }, h("span", { class: "title", text: "Edit this shift" }), h("span", { class: "meta", text: "Hours, patients, billing or the note" })), icon("chevR"))));
  } else if (u.entry_id) {
    p.append(h("p", { class: "foot", text: "Sent from this page, and changed by the MacBook since: it can be edited here again once the MacBook's next summary arrives." }));
  } else {
    p.append(h("p", { class: "foot", text: "Typed in the workbook: change its hours, patients or note on its Work tab. What is paid comes from the bank and the Ministry's remittance advice." }));
  }
  return p;
}

const PART_WORDS = { ohip: "OHIP", private: "the clinic's fee", base: "base pay", shadow: "shadow billing", travel: "travel", expense: "expenses", stipend: "the stipend", invoice: "the invoice" };
function issueWords(i, wp) {
  const text = prettyDates(i.text), [uid, part] = String(i.key || "").split("|");
  const u = (wp.units || []).find(x => x.id === uid) || (wp.units || []).find(x => (x.parts || []).some(y => y.key === i.key));
  const cap = t => t ? t[0].toUpperCase() + t.slice(1) : "";
  if (i.kind === "receivable" && u) {
    const late = /was expected by (\d{4}-\d\d-\d\d) and has not arrived/.exec(i.text);
    const why = late ? `${cap(PART_WORDS[part] || part || "")}, expected by ${shortDate(late[1])}, has not arrived` : cap(text.split(/: /).slice(1).join(": ") || text);
    return [unitTitle(u), why];
  }
  if (i.kind === "ohip-no-work") return ["OHIP paid, no work logged", text];
  if (i.kind === "ohip-which") return ["OHIP paid: which shift?", text];
  if (i.kind === "payment") return [`A deposit from ${PLACE_NAMES_PAGE[i.payer] || String(i.payer || "").toUpperCase()} to match`, text];
  return [cap(text.split(/: /)[0]).slice(0, 60), text.includes(": ") ? cap(text.split(/: /).slice(1).join(": ")) : ""];
}
function depositLabel(x) {
  const amt = money(x.amount), left = x.left === undefined || x.left === "" ? null : money(x.left);
  const what = left !== null && amt !== null && left < amt - 0.005 ? `${fmt$(left)} left of ${fmt$(amt)}` : fmt$(x.amount);
  return `${shortDate(x.date)} · ${what}${x.label ? ` · ${x.label}` : x.source === "page" ? " · logged here" : x.source === "ynab" ? " · seen in YNAB" : ""}`;
}
function workpayMoneyAsked(i) { return !((placeInfo(i.payer) || {}).no_money); }
function workpayAnswer(i) {
  const wp = workPay();
  const money_ = workpayMoneyAsked(i);
  const words = i.kind === "payment" ? "This deposit" : "This payment";
  const send = (resolution, extra, said) => submit("answer", Object.assign({ question: i.id, answer: said, resolution }, extra || {}), "", said);
  const NO_SHIFTS = "No set of shifts still waiting fits this deposit; type what you know.";
  const pickThen = (title, choices, then, none) => {
    const acts = choices.slice(0, 8).map(c => ({ label: c.label, kind: "tinted", run: () => then(c.key) }));
    acts.push({ label: "Something else: type it", run: () => startForm("answer", { question: i.id }, "work") });
    sheet(title, choices.length ? "" : none || "No deposit still to place fits; type what you know.", acts);
  };
  const deposits = (wp.payments_open || []).map(x => ({ key: x.key, label: depositLabel(x) }));
  const acts = [];
  if (i.kind === "payment") {
    acts.push({ label: "It paid these shifts", kind: "tinted", run: () => pickThen("Which shifts did it pay?", i.candidates, key => send("paid-by", { deposit: key }, "Paid by this deposit."), NO_SHIFTS) });
    if (money_) acts.push({ label: "It paid part of them; the rest is to come", run: () => pickThen("Which shifts, in part?", i.candidates, key => startForm("answer", { question: i.id, resolution: "partly-paid", deposit: key, answer: "Partly paid; the rest is to come." }, "work"), NO_SHIFTS) });
    if (i.not_for_a_shift !== false) acts.push({ label: "It is not for any shift", run: () => send("not-owed", {}, "Not for any shift.") });
  } else if (i.kind === "ohip-no-work" || i.kind === "ohip-which") {
    acts.push({ label: "Add that day's shift or list", kind: "tinted", run: () => startForm("shift", { date: i.date }, "work") });
  } else {
    const unit = (wp.units || []).find(u => (u.parts || []).some(x => x.key === i.key));
    const part = unit ? unit.parts.find(x => x.key === i.key) : null;
    const dk = part ? partPay(part, unit) : "";
    if (dk === "less" || dk === "more") acts.push({ label: unit.payer === "mgh" ? "Accept it (I checked on the MacBook)" : "That's right, accept it", kind: "tinted",
      run: () => dk === "less" ? send("write-off", {}, "That's right: accepted as paid.") : submit("answer", { question: i.id, answer: "That's right: what was paid is accepted." }, "", "Accepted.") });
    acts.push({ label: "It was paid", kind: dk === "less" || dk === "more" ? "" : "tinted", run: () => pickThen("By which deposit?", deposits, key => send("paid-by", { deposit: key }, "Paid by this deposit.")) });
    if (money_) acts.push({ label: "Partly paid; the rest is to come", run: () => pickThen("By which deposit, in part?", deposits, key => startForm("answer", { question: i.id, resolution: "partly-paid", deposit: key, answer: "Partly paid; the rest is to come." }, "work")) });
    acts.push({ label: "Rejected: write it off", run: () => send("write-off", {}, "Rejected; written off.") });
    acts.push({ label: "I resubmitted it", run: () => startForm("answer", { question: i.id, resolution: "resubmitted", answer: "Resubmitted." }, "work") });
    acts.push({ label: "Not owed", run: () => send("not-owed", {}, "Not owed.") });
    if (money_) acts.push({ label: "It was paid \u2014 let me type the amount", run: () => startForm("answer", { question: i.id, resolution: "paid-amount", answer: "Paid; the amount is typed." }, "work") });
  }
  acts.push({ label: "Something else: type it", run: () => startForm("answer", { question: i.id }, "work") });
  sheet(prettyDates(i.text), "", acts, "Not now");
}

function chqAnswer(q, from) {
  const res = q.chq.resolution || "label";
  const send = label => submit("answer", { question: q.id, answer: label, resolution: res }, "", res === "payer" ? `Paid by: ${label}` : `Labelled: ${label}`);
  const acts = (q.chq.choices || []).slice(0, 8).map((c, i) => ({ label: c, kind: i === 0 ? "tinted" : "", run: () => send(c) }));
  acts.push({ label: "Something else: type it", run: () => startForm("answer", { question: q.id, resolution: res }, from) });
  sheet(prettyDates(q.text), "", acts, "Not now");
}

async function boot() {
  const wire = sel => { for (const b of document.querySelectorAll(sel)) b.addEventListener("click", () => go(b.dataset.tab)); };
  wire("#seg button"); wire("#tabbar button");
  const TAB_ICON = { today: "today", add: "plusc", work: "work", numbers: "numbers" };
  for (const b of document.querySelectorAll("#tabbar button")) {
    b.append(icon(TAB_ICON[b.dataset.tab]), h("span", { text: TAB_NAME[b.dataset.tab] }));
  }
  document.getElementById("gear").append(icon("gear"));
  document.getElementById("gear").addEventListener("click", () => openView({ type: "settings" }));
  document.getElementById("gear").before(hideButton("bar-hide"));
  document.getElementById("bar-done").addEventListener("click", () => closeView());
  document.getElementById("sync").addEventListener("click", () => openView({ type: "settings" }));
  window.addEventListener("scroll", onScroll, { passive: true });
  document.addEventListener("touchstart", gStart, { passive: true });
  document.addEventListener("touchmove", gMove, { passive: false });
  document.addEventListener("touchend", gEnd, { passive: true });
  document.addEventListener("touchcancel", gEnd, { passive: true });
  document.addEventListener("click", ev => {
    if (Date.now() < NO_CLICK_UNTIL) { ev.stopPropagation(); ev.preventDefault(); return; }
    if (!(ev.target && ev.target.closest && ev.target.closest(".bdot, .pop"))) neighboursStale();
  }, true);
  if (window.ResizeObserver) new ResizeObserver(measureBar).observe(document.getElementById("bar"));
  window.addEventListener("resize", measureBar);
  try { history.replaceState({ depth: 0 }, ""); } catch (e) { /* ignore */ }
  try { history.scrollRestoration = "manual"; } catch (e) { /* ignore */ }
  window.addEventListener("popstate", ev => {
    if (OWN_BACKS) { OWN_BACKS -= 1; return; }     // a step back the page took itself has already been drawn
    const want = (ev.state && Number(ev.state.depth)) || 0, have = STACK.length + (VIEW ? 1 : 0);
    if (want > have) { historyBack(want - have); return; }
    if (have > want) {
      for (const b of document.querySelectorAll(".scrim .sheet")) if (b.close) b.close();
      closePullDown(); closePop();
    }
    for (let n = have - want; n > 0 && VIEW; n -= 1) { ENTER = "none"; closeView(true); }
  });
  for (const ev of ["pointerdown", "keydown", "scroll", "touchstart"]) window.addEventListener(ev, touch, { passive: true });
  setInterval(checkIdle, 20000);
  let wasStale = null;
  setInterval(() => {
    if (!MEM || lockShowing()) return;
    const stale = !!(SNAP && hoursSince(SNAP.checked_at) > STALE_HOURS);
    if (wasStale !== null && stale !== wasStale) quietRender(); else renderChrome();
    wasStale = stale;
  }, 60000);
  document.addEventListener("keydown", ev => {
    if (document.getElementById("lock").hidden || OPENING || document.querySelector(".scrim") || LOCK.mode === "setup-key") return;
    if (ev.target && /^(INPUT|TEXTAREA|SELECT)$/.test(ev.target.tagName)) return;
    if (/^[0-9]$/.test(ev.key)) press(ev.key);
    else if (ev.key === "Backspace") press("del");
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) { saveDraftNow(); HIDDEN_AT = Date.now(); document.body.classList.add("veiled"); if (MEM) persist(); return; }
    if (awayCheck()) return;
    touch();
    if (MEM) { flush(); refresh(); }
  });
  window.addEventListener("pagehide", () => { saveDraftNow(); HIDDEN_AT = Date.now(); document.body.classList.add("veiled"); if (MEM) persist(); });
  window.addEventListener("pageshow", () => { awayCheck(); });
  window.addEventListener("online", () => { if (MEM) { flush(); refresh(); } });

  const fresh = fetch("config.json", { cache: "no-store" }).then(r => r.json()).then(c => { CFG = c; save("cfg", c); }).catch(() => {});
  CFG = load("cfg", null);
  if (!CFG) await fresh;
  if ("serviceWorker" in navigator) {
    const had = !!navigator.serviceWorker.controller;
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (!had) return;
      if (!MEM && LOCK.mode === "unlock" && !LOCK.pin && !LOCK.busy && !PENDING_OLD.length) location.reload(); else NEW_PAGE = true;
    });
    navigator.serviceWorker.register("sw.js").then(reg => {
      document.addEventListener("visibilitychange", () => { if (!document.hidden) reg.update().catch(() => {}); });
    }).catch(() => { /* the page works without it, only not offline */ });
  }

  document.getElementById("lock").classList.add("at-start");
  setTimeout(() => document.getElementById("lock").classList.remove("at-start"), 1000);
  if (AMOUNTS === "fake") loadDemo();            // the example household, ready by the time the passcode is in
  if (hasVault()) { sweepOldAtStart(); lockScreen("unlock"); return; }
  const oldToken = (() => { try { return JSON.parse(rawGet(OLD.token) || "null"); } catch (e) { return null; } })();
  if (oldToken) {
    MEM = {};
    for (const [k, old] of Object.entries(OLD)) { const v = rawGet(old); if (v !== null) { try { MEM[k] = JSON.parse(v); } catch (e) { /* skip */ } } }
    LOCK.migrating = true;
    lockScreen("setup-new");
    return;
  }
  lockScreen("setup-key");
}

boot();
