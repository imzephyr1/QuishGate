"use strict";
/* QuishGate dashboard — all server data written via textContent, never innerHTML */

/* ══════════════════════════════════════════
   CONSTANTS & HELPERS
══════════════════════════════════════════ */
const $ = (id) => document.getElementById(id);
const CIRC = 2 * Math.PI * 54;

// Risk thresholds — keep in sync with risk_engine.py SCORE_THRESHOLDS
const RISK_THRESHOLDS = { CRITICAL: 75, HIGH: 50, MEDIUM: 25, LOW: 1, SAFE: 0 };

const LEVEL_CLASS  = { SAFE: "ok", LOW: "ok", MEDIUM: "warn", HIGH: "bad", CRITICAL: "bad" };
const ACTION_CLASS = { SAFE: "ok", REVIEW: "warn", BLOCKED: "bad" };

const SAMPLES = {
  safe:    "https://www.onlinesbi.sbi/",
  phish:   "http://sbi-secure-login.xyz/verify?user=account&kyc=update",
  ip:      "http://192.168.1.10/login",
  collect: "upi://pay?pa=attacker@ybl&pn=Ravi%20Stores&am=500&mode=01",
  js:      "javascript:alert(document.cookie)",
};

// KPI tooltip content — matches Phase 2 requirement
const TIPS = {
  total:   "Total number of QR codes and security events analyzed by this application.",
  blocked: "Number of QR payloads identified as suspicious or malicious and flagged by the security engine.",
  tamper:  "Number of QR codes or payment records that failed trusted authenticity or integrity verification. Note: a suspicious payload alone is not confirmed tampering — verification requires a trusted reference.",
  scam:    "Number of suspicious SMS messages analyzed and identified as potential QR-related or payment scams.",
  history: "Displays previous scans, their risk classifications, scores, and security findings. Click any row to re-analyze that payload.",
};

const RECOMMEND = {
  SAFE:     "This payload appears safe. Verify the destination before proceeding.",
  LOW:      "Low risk detected. Exercise normal caution before opening or paying.",
  MEDIUM:   "Medium risk. Review all findings carefully. Do not proceed until you independently verify the destination or recipient.",
  HIGH:     "High risk. QuishGate recommends blocking this payload. Do not open the link or proceed with the payment.",
  CRITICAL: "Critical risk. This payload contains serious threat indicators. Do not interact with it.",
};

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

function verdictClass(v) {
  if (["SAFE","LOW","OK","MATCH"].includes(v))                                                return "ok";
  if (["MEDIUM","WARN","REVIEW","NOT_DEBIT","NO_AMOUNT","NOTHING_TO_COMPARE","NOT_FIXED"].includes(v)) return "warn";
  if (v === "INFO") return "info";
  return "bad";
}

function showAlert(msg) { const b = $("alert"); b.textContent = msg; b.hidden = false; }
function clearAlert()   { $("alert").hidden = true; }

async function api(path, opts = {}) {
  const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  let body = null;
  try { body = await res.json(); } catch (_) {}
  if (!res.ok) throw new Error((body && body.error) || `Request failed (${res.status})`);
  return body;
}

/* ══════════════════════════════════════════
   TOAST NOTIFICATIONS
══════════════════════════════════════════ */
function toast(msg, type = "info", duration = 3500) {
  const c = $("toastContainer");
  const t = el("div", `toast ${type}`);
  t.textContent = msg;
  c.appendChild(t);
  setTimeout(() => {
    t.style.animation = "toastOut .25s ease forwards";
    setTimeout(() => t.remove(), 280);
  }, duration);
}

/* ══════════════════════════════════════════
   TOOLTIP SYSTEM
══════════════════════════════════════════ */
function initTooltips() {
  const box = $("tooltipBox");
  document.addEventListener("click", (e) => {
    const btn = e.target.closest(".info-btn[data-tip]");
    if (!btn) { box.hidden = true; return; }
    e.stopPropagation();
    const key = btn.dataset.tip;
    box.textContent = TIPS[key] || "";
    box.hidden = false;
    const r = btn.getBoundingClientRect();
    box.style.top  = (r.bottom + 8 + window.scrollY) + "px";
    box.style.left = Math.min(r.left, window.innerWidth - 280) + "px";
  });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") box.hidden = true; });
}

/* ══════════════════════════════════════════
   ANIMATE-IN (Intersection Observer)
══════════════════════════════════════════ */
function initAnimateIn() {
  if (!window.IntersectionObserver) return;
  const obs = new IntersectionObserver((entries) => {
    entries.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("visible"); obs.unobserve(e.target); } });
  }, { threshold: 0.1 });
  document.querySelectorAll(".animate-in").forEach((el) => obs.observe(el));
}

/* ══════════════════════════════════════════
   COUNT-UP ANIMATION
══════════════════════════════════════════ */
function countUp(el, target, duration = 600) {
  const start = parseInt(el.textContent) || 0;
  if (start === target) return;
  const step = (target - start) / (duration / 16);
  let cur = start;
  const tick = () => {
    cur += step;
    const done = step > 0 ? cur >= target : cur <= target;
    el.textContent = done ? target : Math.round(cur);
    if (!done) requestAnimationFrame(tick);
  };
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) { el.textContent = target; return; }
  requestAnimationFrame(tick);
}

/* ══════════════════════════════════════════
   NAVIGATION
══════════════════════════════════════════ */
let _currentPage = "dashboard";

function navigate(page) {
  // Stop any open camera stream when leaving diff (or any page)
  if (_currentPage === "diff" && page !== "diff") closeScanner();
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === "page-" + page));
  document.querySelectorAll(".nav-item").forEach((a) => a.classList.toggle("active", a.dataset.page === page));
  _currentPage = page;
  clearAlert();
  closeSidebar();
  if (page === "analytics") loadAnalytics().catch((e) => showAlert(e.message));
  if (page === "history")   loadLogs().catch((e) => showAlert(e.message));
  if (page === "threat")    loadThreatIntel().catch((e) => showAlert(e.message));
  window.location.hash = page;
}

function openSidebar() {
  $("sidebar").classList.add("open");
  $("sidebarBackdrop").classList.add("open");
  $("navToggle").setAttribute("aria-expanded", "true");
}
function closeSidebar() {
  $("sidebar").classList.remove("open");
  $("sidebarBackdrop").classList.remove("open");
  $("navToggle").setAttribute("aria-expanded", "false");
}

/* ══════════════════════════════════════════
   DARK / LIGHT MODE
══════════════════════════════════════════ */
function initTheme() {
  const saved = localStorage.getItem("qg-theme");
  const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  const theme = saved || (prefersDark ? "dark" : "light");
  document.documentElement.setAttribute("data-theme", theme);
}
function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme");
  const next = current === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("qg-theme", next);
  toast(`Switched to ${next} mode`, "info", 2000);
}

/* ══════════════════════════════════════════
   STATS
══════════════════════════════════════════ */
async function loadStats() {
  const s = await api("/api/stats");
  countUp($("kpiTotal"),   s.total);
  countUp($("kpiBlocked"), s.blocked);
  countUp($("kpiTamper"),  s.tamper);
  countUp($("kpiScam"),    s.scam);
}

/* ══════════════════════════════════════════
   QR ANALYZER
══════════════════════════════════════════ */
function renderGauge(score, level) {
  const arc = $("gaugeArc");
  arc.style.strokeDasharray  = String(CIRC);
  arc.style.strokeDashoffset = String(CIRC * (1 - score / 100));
  arc.setAttribute("class", "gauge-arc " + (LEVEL_CLASS[level] || "ok"));
  $("gaugeScore").textContent = String(score);
  $("gaugeLevel").textContent = level;
}

function renderAnalysis(r) {
  renderGauge(r.score, r.level);
  const badge = $("actionBadge");
  badge.textContent = r.action;
  badge.className   = "badge " + (ACTION_CLASS[r.action] || "ok");
  $("typeLabel").textContent = "Type: " + r.payload_type;

  const list = $("findings");
  list.replaceChildren();
  if (!r.findings.length) {
    list.append(el("li", "finding-empty", "No risk indicators detected."));
  } else {
    r.findings.forEach((f, i) => {
      const li = el("li", "finding " + f.severity);
      li.style.animationDelay = (i * 0.05) + "s";
      li.append(el("span", "pts", "+" + f.points), el("span", "", f.message));
      list.append(li);
    });
  }

  // Recommendation box
  const rbox = $("recommendBox");
  const rec = RECOMMEND[r.level] || "";
  rbox.textContent = "Recommendation: " + rec;
  rbox.hidden = !rec;
  rbox.className = "recommend-box " + (LEVEL_CLASS[r.level] || "ok");

  renderActionPanel(r);
}

async function analyzeQr(payloadOverride) {
  clearAlert();
  const payload = (payloadOverride ?? $("qrInput").value).trim();
  if (!payload) return showAlert("Paste a QR payload or choose a sample first.");
  $("qrInput").value = payload;
  try {
    const result = await api("/api/analyze", { method: "POST", body: JSON.stringify({ payload }) });
    renderAnalysis(result);
    await Promise.all([loadHistory(), loadStats()]);
    const level = result.level;
    if (level === "SAFE" || level === "LOW") toast("Analysis complete — no high-risk indicators found.", "ok");
    else if (level === "MEDIUM") toast("Medium risk detected — review findings.", "warn");
    else toast("High risk detected — this payload is flagged.", "bad");
  } catch (e) { showAlert(e.message); toast(e.message, "bad"); }
}

/* ══════════════════════════════════════════
   ACTION PANEL
══════════════════════════════════════════ */
const _ICON_OK    = `<svg class="action-risk-icon" viewBox="0 0 16 16" fill="none"><path d="M8 2l5.5 2.5V8c0 3-2.5 5.5-5.5 6C5 13.5 2.5 11 2.5 8V4.5L8 2z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M5.5 8l2 2 3-3" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
const _ICON_WARN  = `<svg class="action-risk-icon" viewBox="0 0 16 16" fill="none"><path d="M8 2.5L1.5 13.5h13L8 2.5z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M8 7v3M8 11.5h.01" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>`;
const _ICON_BLOCK = `<svg class="action-risk-icon" viewBox="0 0 16 16" fill="none"><circle cx="8" cy="8" r="5.5" stroke="currentColor" stroke-width="1.4"/><path d="M4.5 11.5l7-7" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>`;
const _ICON_LINK  = `<svg class="btn-icon" viewBox="0 0 16 16" fill="none"><path d="M6.5 9.5l3-3M9 4.5h2.5V7M11.5 4.5l-5 5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/><rect x="2" y="2" width="12" height="12" rx="2" stroke="currentColor" stroke-width="1.3"/></svg>`;
const _ICON_PAY   = `<svg class="btn-icon" viewBox="0 0 16 16" fill="none"><rect x="1.5" y="4" width="13" height="9" rx="1.5" stroke="currentColor" stroke-width="1.3"/><path d="M1.5 7h13" stroke="currentColor" stroke-width="1.3"/><rect x="4" y="9.5" width="3" height="1.5" rx=".5" fill="currentColor"/></svg>`;
const _ICON_COPY  = `<svg class="btn-icon" viewBox="0 0 16 16" fill="none"><rect x="5" y="5" width="8" height="9" rx="1.5" stroke="currentColor" stroke-width="1.3"/><path d="M3 11V3h8" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
const _ICON_PDF   = `<svg class="btn-icon" viewBox="0 0 16 16" fill="none"><rect x="2" y="1" width="10" height="13" rx="1.5" stroke="currentColor" stroke-width="1.3"/><path d="M5 1v4h5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/><path d="M5 7h5M5 10h3" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/></svg>`;

let _lastResult = null;

function renderActionPanel(r) {
  _lastResult = r;
  const panel   = $("actionPanel");
  const riskBar = $("actionRiskBar");
  const btns    = $("actionBtns");
  const payload = $("qrInput").value.trim();

  panel.hidden = false;
  riskBar.replaceChildren();
  btns.replaceChildren();

  const ptype     = (r.payload_type || "").toLowerCase();
  const level     = (r.level || "").toUpperCase();
  const action    = (r.action || "").toUpperCase();
  const isBlocked = action === "BLOCKED" || level === "CRITICAL" || level === "HIGH";
  const isReview  = action === "REVIEW"  || level === "MEDIUM";

  if (ptype === "url") {
    if (isBlocked) {
      riskBar.className = "action-risk-bar bad";
      riskBar.innerHTML = _ICON_BLOCK + "<span>This link is <strong>blocked</strong>. High-risk indicators were found. Do not open it.</span>";
      _addCopyBtn(btns, payload); _addPdfBtn(btns, r, payload);
    } else if (isReview) {
      riskBar.className = "action-risk-bar warn";
      riskBar.innerHTML = _ICON_WARN + "<span><strong>Medium risk detected.</strong> Review findings before opening. Only proceed if you independently trust this source.</span>";
      const ob = document.createElement("button");
      ob.className = "btn go-warn"; ob.innerHTML = _ICON_LINK + "Open anyway";
      ob.addEventListener("click", () => _openUrl(payload));
      btns.append(ob); _addCopyBtn(btns, payload); _addPdfBtn(btns, r, payload);
    } else {
      riskBar.className = "action-risk-bar ok";
      riskBar.innerHTML = _ICON_OK + "<span>No high-risk indicators found. This link appears safe to open.</span>";
      const ob = document.createElement("button");
      ob.className = "btn go-safe"; ob.innerHTML = _ICON_LINK + "Open link";
      ob.addEventListener("click", () => _openUrl(payload));
      btns.append(ob); _addCopyBtn(btns, payload); _addPdfBtn(btns, r, payload);
    }
    return;
  }

  if (ptype === "upi") {
    if (isBlocked) {
      riskBar.className = "action-risk-bar bad";
      riskBar.innerHTML = _ICON_BLOCK + "<span>This UPI QR is <strong>blocked</strong>. High-risk indicators found — do not pay.</span>";
      _addCopyBtn(btns, payload); _addPdfBtn(btns, r, payload);
    } else if (isReview) {
      riskBar.className = "action-risk-bar warn";
      riskBar.innerHTML = _ICON_WARN + "<span><strong>Review before paying.</strong> Use Payment Shield to compare against the poster before proceeding.</span>";
      const pb = document.createElement("button"); pb.className = "btn go-warn"; pb.innerHTML = _ICON_PAY + "Review & pay";
      pb.addEventListener("click", () => _openUpi(payload));
      const sb = document.createElement("button"); sb.className = "btn ghost btn-sm"; sb.textContent = "Open in Payment Shield";
      sb.addEventListener("click", () => _sendToPaymentShield(payload));
      btns.append(pb, sb); _addCopyBtn(btns, payload); _addPdfBtn(btns, r, payload);
    } else {
      riskBar.className = "action-risk-bar ok";
      riskBar.innerHTML = _ICON_OK + "<span>UPI QR looks safe. Tap <strong>Pay now</strong> to open your UPI app.</span>";
      const pb = document.createElement("button"); pb.className = "btn go-pay"; pb.innerHTML = _ICON_PAY + "Pay now";
      pb.addEventListener("click", () => _openUpi(payload));
      const sb = document.createElement("button"); sb.className = "btn ghost btn-sm"; sb.textContent = "Verify in Payment Shield";
      sb.addEventListener("click", () => _sendToPaymentShield(payload));
      btns.append(pb, sb); _addCopyBtn(btns, payload); _addPdfBtn(btns, r, payload);
    }
    return;
  }

  if (ptype === "dangerous") {
    riskBar.className = "action-risk-bar bad";
    riskBar.innerHTML = _ICON_BLOCK + "<span><strong>Dangerous scheme detected.</strong> This payload cannot be safely opened. Copy it only for forensic analysis.</span>";
    _addCopyBtn(btns, payload); _addPdfBtn(btns, r, payload);
    return;
  }

  // All other types
  riskBar.className = "action-risk-bar info";
  const infoSpan = document.createElement("span");
  const strong = document.createElement("strong");
  strong.textContent = r.payload_type;
  infoSpan.append("Payload type: ", strong, ". Copy the text to use it.");
  riskBar.innerHTML = `<svg class="action-risk-icon" viewBox="0 0 16 16" fill="none"><circle cx="8" cy="8" r="5.5" stroke="currentColor" stroke-width="1.4"/><path d="M8 7v4M8 5.5h.01" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>`;
  riskBar.append(infoSpan);
  _addCopyBtn(btns, payload); _addPdfBtn(btns, r, payload);
}

function _addCopyBtn(container, text) {
  const btn = document.createElement("button");
  btn.className = "btn go-copy"; btn.innerHTML = _ICON_COPY + "Copy payload";
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "Copied!";
      setTimeout(() => { btn.innerHTML = _ICON_COPY + "Copy payload"; }, 1800);
    } catch (_) { const ta = $("qrInput"); ta.focus(); ta.select(); }
  });
  container.append(btn);
}

function _addPdfBtn(container, r, payload) {
  const btn = document.createElement("button");
  btn.className = "btn ghost btn-sm"; btn.innerHTML = _ICON_PDF + "Download report";
  btn.addEventListener("click", () => generatePdf(r, payload));
  container.append(btn);
}

function _openUrl(url) {
  let p; try { p = new URL(url); } catch (_) { return; }
  if (p.protocol !== "http:" && p.protocol !== "https:") return;
  window.open(url, "_blank", "noopener,noreferrer");
}

function _openUpi(payload) {
  const m = payload.match(/upi:\/\/[^\s]+/i);
  if (!m) return;
  let p; try { p = new URL(m[0].trim()); } catch (_) { return; }
  if (p.protocol !== "upi:") return;
  window.location.href = m[0].trim();
}

function _sendToPaymentShield(payload) {
  $("upiPayload").value = payload;
  navigate("payment");
}

/* ══════════════════════════════════════════
   HISTORY
══════════════════════════════════════════ */
async function loadHistory() {
  const list = $("historyList");
  const data = await api("/api/history");
  list.replaceChildren();
  if (!data.items.length) { list.append(el("li", "history-empty", "No scans yet. Run one to see history.")); return; }
  data.items.forEach((item) => {
    const li = document.createElement("li");
    li.tabIndex = 0;
    const top = el("div", "hist-top");
    top.append(
      el("span", `hist-kind-badge ${item.kind || "qr"}`, (item.kind || "qr").toUpperCase()),
      el("span", "badge " + verdictClass(item.verdict), item.verdict),
      el("span", "hist-score", item.score != null ? "score " + item.score : ""),
    );
    li.append(top, el("span", "hist-payload", item.content));
    const open = () => { $("qrInput").value = item.content; navigate("analyzer"); analyzeQr(item.content); };
    li.addEventListener("click", open);
    li.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
    list.append(li);
  });
}

async function clearHistory() {
  if (!confirm("Clear all local scan and check logs? This cannot be undone.")) return;
  await api("/api/history", { method: "DELETE" });
  await Promise.all([loadHistory(), loadStats()]);
  toast("History cleared.", "ok", 2000);
}

/* ══════════════════════════════════════════
   UPI PAYMENT SHIELD
══════════════════════════════════════════ */
async function runUpiCheck() {
  clearAlert();
  const body = { payload: $("upiPayload").value.trim() };
  const extras = { expected_amount: $("expAmount").value, expected_vpa: $("expVpa").value, expected_name: $("expName").value };
  Object.entries(extras).forEach(([k, v]) => { if (v.trim()) body[k] = v.trim(); });
  try {
    renderUpi(await api("/api/upi/compare", { method: "POST", body: JSON.stringify(body) }));
    loadStats();
  } catch (e) { showAlert(e.message); }
}

function renderUpi(r) {
  const configs = {
    BLOCKED:          ["bad",  "TAMPER DETECTED — do not pay"],
    WARN:             ["warn", "Review before paying"],
    MATCH:            ["ok",   "All values match the poster"],
    NOTHING_TO_COMPARE: ["info", "Nothing to compare yet"],
  };
  const [cls, title] = configs[r.verdict] || ["info", r.verdict];
  $("upiBanner").className = "verdict-banner " + cls;
  $("upiVerdictTitle").textContent = title;
  $("upiVerdictMsg").textContent   = r.message;
  const tbody = $("upiChecks");
  tbody.replaceChildren();
  if (!r.checks.length) {
    const tr = el("tr"); const td = el("td", "empty-cell", "No fields were compared."); td.colSpan = 4; tr.append(td); tbody.append(tr);
  } else {
    r.checks.forEach((c) => {
      const vcls = verdictClass(c.status);
      const tr = el("tr");
      tr.append(el("td", "", c.field), el("td", "mono", c.expected ?? "–"), el("td", "mono", c.actual || "–"), el("td", vcls === "ok" ? "ok" : "bad", c.status));
      tbody.append(tr);
    });
  }
  // Show Pay now button if safe
  const payDiv = $("upiPayBtn");
  payDiv.replaceChildren();
  payDiv.hidden = true;
  if (cls === "ok") {
    const pb = document.createElement("button"); pb.className = "btn go-pay"; pb.innerHTML = _ICON_PAY + "Pay now";
    pb.addEventListener("click", () => _openUpi($("upiPayload").value.trim()));
    payDiv.append(pb); payDiv.hidden = false;
  }
  if (cls === "bad") toast("Tamper detected! Do not proceed with this payment.", "bad");
  if (cls === "ok")  toast("Payment QR verified — fields match.", "ok");
}

/* ══════════════════════════════════════════
   BANK SMS
══════════════════════════════════════════ */
async function runSmsCheck() {
  clearAlert();
  const body = { sms: $("smsInput").value.trim() };
  const exp  = $("smsExpected").value.trim();
  if (exp) body.expected_amount = exp;
  try {
    renderSms(await api("/api/sms/check", { method: "POST", body: JSON.stringify(body) }));
    loadStats();
  } catch (e) { showAlert(e.message); }
}

function renderSms(r) {
  const vcls = verdictClass(r.verdict);
  $("smsBanner").className = "verdict-banner " + vcls;
  $("smsVerdictTitle").textContent = r.verdict.replace(/_/g, " ");
  $("smsVerdictMsg").textContent   = r.message;
  const dl = $("smsDetails");
  dl.replaceChildren();
  [["Debit detected",r.debited?"yes":"no"],["Amount found",r.amount_found?"₹"+r.amount_found:"none"],["Expected",r.expected?"₹"+r.expected:"not given"],["Scam indicators",r.scam_indicators.length?r.scam_indicators.join(", "):"none"]].forEach(([k,v])=>{dl.append(el("dt","",k),el("dd","",v));});
  if (vcls === "bad") toast("Scam wording detected in this SMS.", "bad");
}

/* ══════════════════════════════════════════
   HISTORY / LOGS PAGE
══════════════════════════════════════════ */
async function loadLogs() {
  const params = new URLSearchParams({ limit: "200" });
  const q = $("logQuery").value.trim(), kind = $("logKind").value;
  if (q)    params.set("q",    q);
  if (kind) params.set("kind", kind);
  const data  = await api("/api/logs?" + params.toString());
  const tbody = $("logRows");
  tbody.replaceChildren();
  if (!data.items.length) {
    const tr = el("tr"); const td = el("td", "empty-cell", "No matching events."); td.colSpan = 6; tr.append(td); tbody.append(tr); return;
  }
  data.items.forEach((e) => {
    const tr = el("tr");
    const vcls = verdictClass(e.verdict);
    // PDF report button for each row
    const pdfBtn = document.createElement("button");
    pdfBtn.className = "btn btn-sm ghost"; pdfBtn.textContent = "PDF";
    pdfBtn.addEventListener("click", () => generatePdfFromLog(e));
    const pdfTd = el("td", "");
    pdfTd.append(pdfBtn);
    tr.append(el("td","mono",e.created_at), el("td","",e.kind+" · "+e.payload_type), el("td",vcls,e.verdict), el("td","mono",e.score??"–"), el("td","mono",e.summary), pdfTd);
    tbody.append(tr);
  });
}

/* ══════════════════════════════════════════
   PDF REPORT GENERATOR
══════════════════════════════════════════ */
function generatePdf(r, payload) {
  if (typeof window.jspdf === "undefined") { toast("PDF library not loaded. Check internet connection.", "warn"); return; }
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF();
  const now = new Date().toISOString();

  doc.setFontSize(18); doc.setFont("helvetica","bold");
  doc.text("QuishGate Security Report", 20, 20);
  doc.setFontSize(10); doc.setFont("helvetica","normal");
  doc.text("Generated: " + now, 20, 28);
  doc.line(20, 32, 190, 32);

  doc.setFontSize(12); doc.setFont("helvetica","bold");
  doc.text("Scan Summary", 20, 42);
  doc.setFont("helvetica","normal"); doc.setFontSize(10);
  doc.text("Payload type: " + r.payload_type,  20, 52);
  doc.text("Risk score:   " + r.score + " / 100", 20, 60);
  doc.text("Risk level:   " + r.level,           20, 68);
  doc.text("Action:       " + r.action,          20, 76);

  doc.setFontSize(12); doc.setFont("helvetica","bold");
  doc.text("Findings", 20, 90);
  doc.setFont("helvetica","normal"); doc.setFontSize(10);
  let y = 100;
  if (!r.findings.length) { doc.text("No risk indicators detected.", 20, y); }
  else {
    r.findings.forEach((f) => {
      const lines = doc.splitTextToSize(`[+${f.points}] [${f.severity.toUpperCase()}] ${f.message}`, 170);
      doc.text(lines, 20, y);
      y += lines.length * 7;
      if (y > 270) { doc.addPage(); y = 20; }
    });
  }

  doc.setFontSize(12); doc.setFont("helvetica","bold");
  doc.text("Recommendation", 20, y + 10);
  doc.setFont("helvetica","normal"); doc.setFontSize(10);
  const recLines = doc.splitTextToSize(RECOMMEND[r.level] || "", 170);
  doc.text(recLines, 20, y + 20);

  doc.setFontSize(8); doc.setTextColor(150);
  doc.text("QuishGate — analysis runs locally. Never includes payment or personal data.", 20, 285);

  doc.save("quishgate-report-" + Date.now() + ".pdf");
  toast("PDF report downloaded.", "ok", 2500);
}

function generatePdfFromLog(e) {
  if (typeof window.jspdf === "undefined") { toast("PDF library not loaded.", "warn"); return; }
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF();
  doc.setFontSize(18); doc.setFont("helvetica","bold");
  doc.text("QuishGate Event Report", 20, 20);
  doc.setFontSize(10); doc.setFont("helvetica","normal");
  doc.text("Generated: " + new Date().toISOString(), 20, 28);
  doc.line(20, 32, 190, 32);
  doc.setFontSize(12); doc.setFont("helvetica","bold"); doc.text("Event Details", 20, 42);
  doc.setFont("helvetica","normal"); doc.setFontSize(10);
  doc.text("Time:    " + e.created_at,  20, 52);
  doc.text("Kind:    " + e.kind,        20, 60);
  doc.text("Type:    " + e.payload_type, 20, 68);
  doc.text("Verdict: " + e.verdict,     20, 76);
  doc.text("Score:   " + (e.score ?? "—"), 20, 84);
  doc.text("Summary: " + e.summary,    20, 92);
  const payLines = doc.splitTextToSize("Payload: " + e.content, 170);
  doc.text(payLines, 20, 100);
  doc.setFontSize(8); doc.setTextColor(150);
  doc.text("QuishGate — analysis runs locally.", 20, 285);
  doc.save("quishgate-event-" + Date.now() + ".pdf");
  toast("Event report downloaded.", "ok", 2500);
}

/* ══════════════════════════════════════════
   ANALYTICS CHARTS (pure canvas, no library)
══════════════════════════════════════════ */
async function loadAnalytics() {
  const data = await api("/api/analytics");

  drawBarChart("chartRisk",
    data.risk_distribution.map((r) => r.label),
    data.risk_distribution.map((r) => r.count),
    ["#dc2626","#f59e0b","#2563eb","#16a34a","#8a9bab"],
  );

  drawLineChart("chartDaily",
    data.daily_scans.map((d) => d.date.slice(5)),   // MM-DD
    data.daily_scans.map((d) => d.count),
  );

  const s = data.stats;
  drawPieChart("chartKind", ["QR","UPI","SMS"], [s.by_kind.qr, s.by_kind.upi, s.by_kind.sms], ["#2563eb","#f59e0b","#16a34a"]);
}

function _ctxText(ctx, text, x, y, size = 11, color = "#8a9bab", align = "center") {
  ctx.font = `${size}px system-ui,sans-serif`; ctx.fillStyle = color; ctx.textAlign = align;
  ctx.fillText(text, x, y);
}

function drawBarChart(id, labels, values, colors) {
  const canvas = $(id);
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const W = canvas.offsetWidth || 300, H = canvas.height || 220;
  canvas.width = W;
  ctx.clearRect(0, 0, W, H);
  if (!values.length || values.every((v) => !v)) {
    _ctxText(ctx, "No data yet — run some scans first.", W/2, H/2, 12, "#8a9bab");
    return;
  }
  const PAD = { top: 20, right: 20, bottom: 36, left: 36 };
  const max = Math.max(...values, 1);
  const bW = (W - PAD.left - PAD.right) / values.length;
  values.forEach((v, i) => {
    const bH = ((v / max) * (H - PAD.top - PAD.bottom));
    const x = PAD.left + i * bW + bW * 0.15;
    const y = H - PAD.bottom - bH;
    ctx.fillStyle = colors[i % colors.length];
    ctx.beginPath(); ctx.roundRect(x, y, bW * 0.7, bH, 4); ctx.fill();
    _ctxText(ctx, String(v), x + bW * 0.35, y - 4, 10, "#4a5b6e");
    const lbl = (labels[i] || "").substring(0, 8);
    _ctxText(ctx, lbl, x + bW * 0.35, H - PAD.bottom + 14, 10, "#8a9bab");
  });
}

/* ── Dedicated animated bar chart for the Threat Monitor ── */

// Stores last render args so the ResizeObserver can redraw without animation
let _threatChartArgs = null;
let _threatChartRO   = null;    // ResizeObserver handle

function drawThreatBarChart(id, labels, values, colors, total) {
  const canvas = $(id);
  if (!canvas) return;

  // Persist args for resize redraws (no re-animation on resize)
  _threatChartArgs = { id, labels, values, colors, total };

  // Attach a ResizeObserver once so the chart redraws when the card resizes
  if (!_threatChartRO) {
    _threatChartRO = new ResizeObserver(() => {
      if (_threatChartArgs) _drawThreatBarChartInner(_threatChartArgs, true);
    });
    _threatChartRO.observe(canvas.parentElement || canvas);
  }

  _drawThreatBarChartInner({ id, labels, values, colors, total }, false);
}

function _drawThreatBarChartInner({ id, labels, values, colors, total }, skipAnim) {
  const canvas = $(id);
  if (!canvas) return;

  const noMotion = skipAnim || window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Read live CSS tokens so the chart respects dark/light mode switches
  const st = getComputedStyle(document.documentElement);
  const text2Col  = st.getPropertyValue("--text2").trim()   || "#4a5b6e";
  const text3Col  = st.getPropertyValue("--text3").trim()   || "#8a9bab";
  const borderCol = st.getPropertyValue("--border").trim()  || "#dce3ec";

  const DPR = window.devicePixelRatio || 1;

  // Fill the card: use the parent's inner width and a fixed 240 px CSS height.
  // Using a fixed height (not parent.clientHeight) avoids infinite resize loops
  // that occur when the canvas itself contributes to the parent's height.
  const CSS_W = (canvas.parentElement ? canvas.parentElement.clientWidth  : 0) - 36 || 400;
  const CSS_H = 240;

  canvas.width        = Math.round(CSS_W * DPR);
  canvas.height       = Math.round(CSS_H * DPR);
  canvas.style.width  = CSS_W + "px";
  canvas.style.height = CSS_H + "px";

  const ctx = canvas.getContext("2d");
  ctx.scale(DPR, DPR);

  const W = CSS_W, H = CSS_H;

  if (!values.length || values.every((v) => !v)) {
    ctx.font = "12px system-ui,sans-serif";
    ctx.fillStyle = text3Col;
    ctx.textAlign = "center";
    ctx.fillText("No data — load the threat feed first.", W / 2, H / 2);
    return;
  }

  // Generous padding so labels never clip
  const PAD = { top: 40, right: 20, bottom: 58, left: 44 };
  const chartW = W - PAD.left - PAD.right;
  const chartH = H - PAD.top  - PAD.bottom;
  const max    = Math.max(...values, 1);
  const GRID   = 4;

  // Wide bars: 70% of slot width (3 bars benefit from a wider face)
  const bSlot  = chartW / values.length;
  const bW     = Math.min(bSlot * 0.70, 90);   // cap at 90 px so they don't bloat on wide screens
  const bOff   = (bSlot - bW) / 2;

  function _drawFrame(progress) {
    ctx.clearRect(0, 0, W, H);

    // ── Horizontal grid ───────────────────────────────────────────────────────
    ctx.lineWidth = 0.5;
    for (let g = 0; g <= GRID; g++) {
      const gy   = PAD.top + chartH - (g / GRID) * chartH;
      const yVal = Math.round((g / GRID) * max);
      ctx.strokeStyle = borderCol;
      ctx.beginPath(); ctx.moveTo(PAD.left, gy); ctx.lineTo(W - PAD.right, gy); ctx.stroke();
      ctx.font = "10px system-ui,sans-serif"; ctx.fillStyle = text3Col; ctx.textAlign = "right";
      ctx.fillText(yVal > 999 ? (yVal / 1000).toFixed(1) + "k" : String(yVal), PAD.left - 6, gy + 3.5);
    }

    // ── Baseline ──────────────────────────────────────────────────────────────
    ctx.strokeStyle = borderCol; ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(PAD.left, PAD.top + chartH); ctx.lineTo(W - PAD.right, PAD.top + chartH); ctx.stroke();

    // ── Bars ──────────────────────────────────────────────────────────────────
    values.forEach((v, i) => {
      const targetH = (v / max) * chartH;
      const animH   = targetH * Math.min(progress, 1);
      const x       = PAD.left + i * bSlot + bOff;
      const y       = PAD.top + chartH - animH;
      const rawClr  = colors[i % colors.length];

      if (animH > 1) {
        const rr = parseInt(rawClr.slice(1, 3), 16);
        const gg = parseInt(rawClr.slice(3, 5), 16);
        const bb = parseInt(rawClr.slice(5, 7), 16);
        const rgba = (a) => `rgba(${rr},${gg},${bb},${a})`;

        const grad = ctx.createLinearGradient(x, y, x, PAD.top + chartH);
        grad.addColorStop(0,   rgba(0.92));
        grad.addColorStop(0.65, rgba(0.70));
        grad.addColorStop(1,   rgba(0.18));
        ctx.fillStyle = grad;
        ctx.beginPath(); ctx.roundRect(x, y, bW, animH, [5, 5, 0, 0]); ctx.fill();

        // Top cap highlight
        ctx.strokeStyle = rawClr; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.moveTo(x + 3, y); ctx.lineTo(x + bW - 3, y); ctx.stroke();
      }

      // Value + % labels (fade in after 80% animation)
      if (progress >= 0.80 || noMotion) {
        const pct = total > 0 ? Math.round((v / total) * 100) : 0;
        // Count — bold, above bar
        ctx.font = "bold 13px system-ui,sans-serif"; ctx.fillStyle = text2Col; ctx.textAlign = "center";
        ctx.fillText(String(v), x + bW / 2, y - 20);
        // Percentage — smaller, just above bar
        ctx.font = "10px system-ui,sans-serif"; ctx.fillStyle = text3Col;
        ctx.fillText(pct + "%", x + bW / 2, y - 7);
      }

      // Category label
      ctx.font = "12px system-ui,sans-serif"; ctx.fillStyle = text2Col; ctx.textAlign = "center";
      ctx.fillText(labels[i] || "", x + bW / 2, PAD.top + chartH + 17);

      // Score-range sub-label
      const subs = { "High-Risk": "Score ≥ 7", "Med-Risk": "Score 4–6", "Other": "Score 1–3" };
      const sub  = subs[labels[i]] || "";
      if (sub) {
        ctx.font = "9px system-ui,sans-serif"; ctx.fillStyle = text3Col;
        ctx.fillText(sub, x + bW / 2, PAD.top + chartH + 30);
      }
    });

    // ── Caption ───────────────────────────────────────────────────────────────
    if (progress >= 0.92 || noMotion) {
      ctx.font = "10px system-ui,sans-serif"; ctx.fillStyle = text3Col; ctx.textAlign = "right";
      ctx.fillText("Source: PhishStats · " + total + " URLs in batch", W - PAD.right, PAD.top - 14);
    }
  }

  if (noMotion) { _drawFrame(1); return; }

  const DURATION = 600;
  const t0 = performance.now();
  (function _tick(now) {
    const t = Math.min((now - t0) / DURATION, 1);
    _drawFrame(1 - Math.pow(1 - t, 3));
    if (t < 1) requestAnimationFrame(_tick);
  })(t0);
}

function drawLineChart(id, labels, values) {
  const canvas = $(id);
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const W = canvas.offsetWidth || 300, H = canvas.height || 220;
  canvas.width = W;
  ctx.clearRect(0, 0, W, H);
  if (!values.length) return;
  const PAD = { top: 20, right: 20, bottom: 36, left: 36 };
  const max = Math.max(...values, 1);
  const pts = values.map((v, i) => ({
    x: PAD.left + (i / (values.length - 1 || 1)) * (W - PAD.left - PAD.right),
    y: H - PAD.bottom - (v / max) * (H - PAD.top - PAD.bottom),
  }));
  // fill
  ctx.beginPath();
  ctx.moveTo(pts[0].x, H - PAD.bottom);
  pts.forEach((p) => ctx.lineTo(p.x, p.y));
  ctx.lineTo(pts[pts.length-1].x, H - PAD.bottom);
  ctx.closePath();
  ctx.fillStyle = "rgba(37,99,235,.12)"; ctx.fill();
  // line
  ctx.beginPath(); pts.forEach((p, i) => i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y));
  ctx.strokeStyle = "#2563eb"; ctx.lineWidth = 2; ctx.stroke();
  // dots
  pts.forEach((p, i) => {
    ctx.beginPath(); ctx.arc(p.x, p.y, 3.5, 0, Math.PI*2);
    ctx.fillStyle = "#2563eb"; ctx.fill();
    _ctxText(ctx, String(values[i]), p.x, p.y - 8, 10, "#4a5b6e");
    _ctxText(ctx, labels[i], p.x, H - PAD.bottom + 14, 10, "#8a9bab");
  });
}

function drawPieChart(id, labels, values, colors) {
  const canvas = $(id);
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const W = canvas.offsetWidth || 300, H = canvas.height || 220;
  canvas.width = W;
  ctx.clearRect(0, 0, W, H);
  const total = values.reduce((a, b) => a + b, 0);
  if (!total) { _ctxText(ctx, "No data yet.", W/2, H/2, 12, "#8a9bab"); return; }
  const cx = W * 0.4, cy = H / 2, r = Math.min(W * 0.35, H * 0.42);
  let angle = -Math.PI / 2;
  values.forEach((v, i) => {
    if (!v) return;
    const slice = (v / total) * Math.PI * 2;
    ctx.beginPath(); ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, r, angle, angle + slice);
    ctx.closePath(); ctx.fillStyle = colors[i % colors.length]; ctx.fill();
    angle += slice;
  });
  // Legend
  labels.forEach((lbl, i) => {
    const ly = H / 2 - ((labels.length - 1) / 2 * 22) + i * 22;
    ctx.fillStyle = colors[i % colors.length];
    ctx.fillRect(W * 0.76, ly - 7, 12, 12);
    _ctxText(ctx, lbl + " (" + (values[i] || 0) + ")", W * 0.78 + 14, ly + 2, 11, "#4a5b6e", "left");
  });
}

/* ══════════════════════════════════════════
   QR DIFF DETECTOR
══════════════════════════════════════════ */
let _diffPayloads = [null, null];

// Update the Compare button state and hint text whenever a payload changes
function _updateDiffState() {
  const [p1, p2] = _diffPayloads;
  const btn  = $("diffCompareBtn");
  const hint = $("diffCompareHint");
  const ready = p1 !== null && p2 !== null;
  if (btn) btn.disabled = !ready;
  if (hint) {
    if (ready)       hint.textContent = "Both QR codes loaded — ready to compare.";
    else if (p1)     hint.textContent = "Load or scan QR 2 to continue.";
    else if (p2)     hint.textContent = "Load or scan QR 1 to continue.";
    else             hint.textContent = "Load or scan both QR codes to compare.";
  }
  // Update status badges
  const s1 = $("diffStatus1");
  const s2 = $("diffStatus2");
  if (s1) { s1.textContent = p1 ? "✓ Loaded" : ""; s1.className = "diff-status" + (p1 ? " ok" : ""); }
  if (s2) { s2.textContent = p2 ? "✓ Loaded" : ""; s2.className = "diff-status" + (p2 ? " ok" : ""); }
}

function _setDiffPayload(index, data) {
  _diffPayloads[index] = data;
  const box = $("diffPayload" + (index + 1));
  if (box) box.textContent = data;
  _updateDiffState();
}

function decodeQrFromFile(file, index) {
  if (!file) return;
  if (typeof jsQR === "undefined") { toast("QR decoder not loaded.", "warn"); return; }
  const reader = new FileReader();
  reader.onload = (ev) => {
    const img = new Image();
    img.onload = () => {
      const c = document.createElement("canvas");
      c.width = img.width; c.height = img.height;
      c.getContext("2d").drawImage(img, 0, 0);
      const d = c.getContext("2d").getImageData(0, 0, c.width, c.height);
      const code = jsQR(d.data, d.width, d.height);
      if (code && code.data) {
        _setDiffPayload(index, code.data);
        toast("QR " + (index + 1) + " decoded.", "ok", 2000);
      } else {
        const box = $("diffPayload" + (index + 1));
        if (box) box.textContent = "No QR code found in this image.";
        toast("Could not decode QR " + (index + 1) + ".", "warn");
      }
    };
    img.onerror = () => toast("Could not read image file.", "bad");
    img.src = ev.target.result;
  };
  reader.readAsDataURL(file);
}

// Open the existing camera scanner modal for a specific diff slot.
// When a code is decoded, populate that slot and close the scanner.
function openDiffScanner(index) {
  openScanner(null, (decoded) => {
    _setDiffPayload(index, decoded);
    toast("QR " + (index + 1) + " scanned from camera.", "ok", 2500);
  });
}

function resetDiff() {
  _diffPayloads = [null, null];
  ["diffPayload1", "diffPayload2"].forEach((id) => { const b = $(id); if (b) b.textContent = ""; });
  const r = $("diffReport"); if (r) { r.hidden = true; r.replaceChildren(); }
  _updateDiffState();
  toast("Diff reset.", "info", 1800);
}

function runDiff() {
  const [p1, p2] = _diffPayloads;
  if (!p1 || !p2) return;

  const report = $("diffReport");
  report.replaceChildren();
  report.hidden = false;

  // ── Header ────────────────────────────────────────────────────────────────
  const hdr = el("h3", "", "Comparison Report");
  report.append(hdr);

  // ── Identical payloads ────────────────────────────────────────────────────
  if (p1 === p2) {
    report.append(el("div", "diff-change same", "✓ Payloads are IDENTICAL — no content differences detected."));
    toast("Payloads are identical.", "ok");
    return;
  }

  // ── Structured UPI diff ───────────────────────────────────────────────────
  const tryUpi = (s) => { try { const u = new URL(s); return u.protocol === "upi:" ? Object.fromEntries(u.searchParams) : null; } catch { return null; } };
  const u1 = tryUpi(p1), u2 = tryUpi(p2);

  if (u1 && u2) {
    // UPI vs UPI: show each field side-by-side
    const suspicious = new Set(["pa", "am", "pn"]);   // payee, amount, name — high impact changes
    const keys = [...new Set([...Object.keys(u1), ...Object.keys(u2)])];
    let changedCount = 0;
    keys.forEach((k) => {
      const v1   = u1[k] ?? "(absent)";
      const v2   = u2[k] ?? "(absent)";
      const same = v1 === v2;
      if (!same) changedCount++;
      const cls  = same ? "same" : (suspicious.has(k) ? "different" : "different");
      const row  = el("div", "diff-change " + cls);
      const icon = same ? "✓" : "✗";
      const warn = !same && suspicious.has(k) ? " ⚠ HIGH IMPACT" : "";
      row.textContent = icon + " " + k.toUpperCase() + warn + ":  [Original] " + v1 + "   →   [Modified] " + v2;
      report.append(row);
    });
    if (changedCount > 0) {
      report.append(el("div", "diff-change different",
        "⚠ " + changedCount + " field(s) changed. Verify the payee and amount before making any payment."));
      toast("UPI diff — " + changedCount + " field(s) changed.", "warn");
    } else {
      toast("UPI diff — no field changes.", "ok");
    }

  } else if (u1 || u2) {
    // One is UPI, other is not — different types
    report.append(el("div", "diff-change different", "✗ QR types differ: one is a UPI payment link, the other is not."));
    report.append(el("div", "diff-change note", "Original:  " + p1));
    report.append(el("div", "diff-change note", "Modified:  " + p2));
    toast("QR types are different.", "warn");

  } else {
    // Both plain / URL: show original vs modified and highlight diffs character-by-character (simple prefix/suffix)
    report.append(el("div", "diff-change different", "✗ Payloads differ."));
    const origRow = el("div", "diff-change note");
    origRow.textContent = "Original:  " + p1;
    const modRow  = el("div", "diff-change note");
    modRow.textContent  = "Modified:  " + p2;
    report.append(origRow, modRow);

    // Check if both look like URLs and flag hostname changes
    try {
      const url1 = new URL(p1.startsWith("http") ? p1 : "https://" + p1);
      const url2 = new URL(p2.startsWith("http") ? p2 : "https://" + p2);
      if (url1.hostname !== url2.hostname) {
        report.append(el("div", "diff-change different",
          "⚠ Domain changed: [Original] " + url1.hostname + " → [Modified] " + url2.hostname + ". Verify the destination."));
      }
      if (url1.pathname !== url2.pathname) {
        report.append(el("div", "diff-change different",
          "✗ Path changed: " + url1.pathname + " → " + url2.pathname));
      }
    } catch { /* not parseable as URLs — that's fine */ }

    toast("Diff complete — payloads differ.", "warn");
  }

  // ── Disclaimer ────────────────────────────────────────────────────────────
  report.append(el("div", "diff-change note",
    "ⓘ A content difference shows the payloads are not identical. This does not automatically confirm malicious tampering."));
}

function setupDiffDrop(dropId, fileId, index) {
  const drop = $(dropId), input = $(fileId);
  if (!drop || !input) return;
  // Clicking the drop zone triggers the file picker
  drop.addEventListener("click", (e) => {
    // Don't trigger if the click was on the scan/clear buttons inside the col
    if (e.target.closest(".diff-actions-row")) return;
    input.click();
  });
  drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } });
  input.addEventListener("change", (e) => { decodeQrFromFile(e.target.files[0], index); e.target.value = ""; });
  drop.addEventListener("dragover",  (e) => { e.preventDefault(); drop.classList.add("drag-over"); });
  drop.addEventListener("dragleave", ()  => drop.classList.remove("drag-over"));
  drop.addEventListener("drop",      (e) => { e.preventDefault(); drop.classList.remove("drag-over"); decodeQrFromFile(e.dataTransfer.files[0], index); });
}

/* ══════════════════════════════════════════
   CAMERA SCANNER
══════════════════════════════════════════ */
let _scanStream = null, _scanRafId = null, _scanTarget = null, _scanCallback = null, _scanFacingMode = "environment";

function setScanStatus(msg, cls = "") { const s = $("scanStatus"); s.textContent = msg; s.className = "scan-status" + (cls ? " " + cls : ""); }
function stopScan() {
  if (_scanRafId) { cancelAnimationFrame(_scanRafId); _scanRafId = null; }
  if (_scanStream) { _scanStream.getTracks().forEach((t) => t.stop()); _scanStream = null; }
  $("scanVideo").srcObject = null;
}
function closeScanner() { stopScan(); $("scanModal").hidden = true; }

function tickScan() {
  const video = $("scanVideo"), canvas = $("scanCanvas");
  if (video.readyState < video.HAVE_ENOUGH_DATA) { _scanRafId = requestAnimationFrame(tickScan); return; }
  canvas.width = video.videoWidth; canvas.height = video.videoHeight;
  const ctx = canvas.getContext("2d"); ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
  const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const code = jsQR(img.data, img.width, img.height, { inversionAttempts: "dontInvert" });
  if (code && code.data) { setScanStatus("QR detected!", "ok"); closeScanner(); if (_scanTarget) _scanTarget.value = code.data; if (_scanCallback) _scanCallback(code.data); return; }
  _scanRafId = requestAnimationFrame(tickScan);
}

async function startCameraStream() {
  stopScan(); setScanStatus("Requesting camera permission…");
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    setScanStatus("Camera requires HTTPS or localhost. Use \"Upload image\" instead.", "bad"); return;
  }
  try {
    _scanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: _scanFacingMode, width: { ideal: 1280 }, height: { ideal: 1280 } }, audio: false });
    $("scanVideo").srcObject = _scanStream;
    setScanStatus("Camera active — point at a QR code");
    _scanRafId = requestAnimationFrame(tickScan);
  } catch (err) {
    const msgs = { NotAllowedError:"Camera permission denied. Click the camera icon in your browser's address bar, allow access, and try again.", NotFoundError:"No camera found. Use \"Upload image\" instead.", NotReadableError:"Camera in use by another app. Close it and try again.", OverconstrainedError:"Resolution not supported. Try flipping camera.", SecurityError:"Camera blocked (requires HTTPS or localhost)." };
    setScanStatus(msgs[err.name] || "Camera error: " + (err.message || err.name), "bad");
  }
}

async function openScanner(targetTextarea, onDecode) {
  _scanTarget = targetTextarea; _scanCallback = onDecode;
  $("scanModal").hidden = false;
  if (typeof jsQR === "undefined") { setScanStatus("QR decoder not loaded — check internet. Use \"Upload image\".", "bad"); return; }
  await startCameraStream();
}

function decodeImageFile(file) {
  if (!file) return;
  if (typeof jsQR === "undefined") { showAlert("QR decoder not loaded."); return; }
  const reader = new FileReader();
  reader.onload = (ev) => {
    const img = new Image();
    img.onload = () => {
      const c = document.createElement("canvas"); c.width = img.width; c.height = img.height;
      const ctx = c.getContext("2d"); ctx.drawImage(img, 0, 0);
      const d = ctx.getImageData(0, 0, c.width, c.height);
      const code = jsQR(d.data, d.width, d.height);
      if (code && code.data) { closeScanner(); if (_scanTarget) _scanTarget.value = code.data; if (_scanCallback) _scanCallback(code.data); }
      else setScanStatus("No QR found in this image. Try a clearer photo.", "warn");
    };
    img.onerror = () => setScanStatus("Could not read image.", "bad");
    img.src = ev.target.result;
  };
  reader.readAsDataURL(file);
}

/* ══════════════════════════════════════════
   LEARNING CENTER
══════════════════════════════════════════ */
const LEARN_EXAMPLES = [
  { title: "Legitimate bank URL", payload: "https://www.onlinesbi.sbi/", badge: "ok", label: "SAFE",
    why: "Official SBI domain (onlinesbi.sbi). Uses HTTPS. No suspicious indicators." },
  { title: "Phishing link (fake bank)", payload: "http://sbi-secure-login.xyz/verify?user=1&kyc=update", badge: "bad", label: "HIGH RISK",
    why: "Suspicious TLD (.xyz), HTTP not HTTPS, brand impersonation, phishing keywords (verify, kyc)." },
  { title: "Raw IP address link", payload: "http://192.168.1.10/login", badge: "bad", label: "HIGH RISK",
    why: "Legitimate services don't use raw IP addresses. Commonly used to hide the true server identity." },
  { title: "URL shortener", payload: "https://bit.ly/abc123def", badge: "warn", label: "MEDIUM RISK",
    why: "Link shorteners hide the real destination. The actual target is unknown until clicked." },
  { title: "Safe UPI payment", payload: "upi://pay?pa=shopkeeper@okaxis&pn=Ravi%20Store&am=250&cu=INR", badge: "ok", label: "LOW RISK",
    why: "Valid UPI ID format, payee name present, standard amount. No collect mode or unknown params." },
  { title: "UPI collect scam", payload: "upi://pay?pa=attacker@ybl&pn=Prize%20Claim&am=1000&mode=01", badge: "bad", label: "HIGH RISK",
    why: "mode=01 is a collect request — it asks YOU to approve money going OUT. Common fraud pattern." },
  { title: "JavaScript injection", payload: "javascript:alert(document.cookie)", badge: "bad", label: "CRITICAL",
    why: "Dangerous URI scheme. If opened in a browser it executes arbitrary code. Always blocked." },
  { title: "Data URI", payload: "data:text/html,<script>alert(1)</script>", badge: "bad", label: "CRITICAL",
    why: "data: URIs can embed and execute HTML/JS. Always treated as critical risk and blocked." },
  { title: "Open WiFi QR", payload: "WIFI:T:nopass;S:FreeWifi;P:;;", badge: "warn", label: "LOW RISK",
    why: "Joins an open network with no password. Traffic on open networks is not encrypted." },
  { title: "SMS pre-fill QR", payload: "smsto:+919876543210:KYC urgent - click link to avoid block", badge: "bad", label: "HIGH RISK",
    why: "Pre-fills a text message with scam keywords (KYC, block). Common social-engineering vector." },
];

function buildLearnCenter() {
  const grid = $("learnGrid");
  if (!grid) return;
  grid.replaceChildren();
  LEARN_EXAMPLES.forEach((ex) => {
    const card = el("div", "learn-card");
    const hdr = el("div", "learn-card-header");
    hdr.append(el("span", "badge " + ex.badge, ex.label));
    card.append(hdr);
    card.append(el("div", "learn-card-title", ex.title));
    card.append(el("div", "learn-card-payload", ex.payload));
    const why = el("div", "learn-card-why");
    why.append(el("strong", "", "Why this score?"), document.createTextNode(ex.why));
    card.append(why);
    const acts = el("div", "learn-card-actions");
    const analyzeBtn = el("button", "btn primary btn-sm", "Analyze this");
    analyzeBtn.addEventListener("click", () => { navigate("analyzer"); analyzeQr(ex.payload); });
    acts.append(analyzeBtn);
    card.append(acts);
    grid.append(card);
  });
}

/* ══════════════════════════════════════════
   ONBOARDING
══════════════════════════════════════════ */
function checkOnboarding() {
  if (!localStorage.getItem("qg-onboarded")) {
    $("onboarding").hidden = false;
  }
}
function completeOnboarding() {
  localStorage.setItem("qg-onboarded", "1");
  $("onboarding").hidden = true;
}

/* ══════════════════════════════════════════
   THREAT MONITOR
══════════════════════════════════════════ */

// Auto-refresh interval handle (cleared when page is hidden)
let _threatPollTimer = null;
// Cache the last good data so the page renders immediately on second visit
let _threatLastData = null;

/**
 * Fetch /api/threat-intel, update all UI components, and schedule the
 * next refresh.  Safe to call multiple times — clears the previous timer.
 */
async function loadThreatIntel(force = false) {
  // Cancel any pending scheduled refresh
  if (_threatPollTimer) { clearTimeout(_threatPollTimer); _threatPollTimer = null; }

  const dot   = $("threatLiveDot");
  const label = $("threatLiveLabel");
  const upd   = $("threatUpdated");

  dot.className   = "threat-live-dot";
  label.textContent = "Fetching…";

  let data;
  try {
    data = await api("/api/threat-intel");
    _threatLastData = data;
  } catch (err) {
    dot.className   = "threat-live-dot error";
    label.textContent = "Feed unavailable — " + err.message;
    // If we have stale data, still render it rather than leaving page empty
    if (_threatLastData) _renderThreatData(_threatLastData, true);
    _threatPollTimer = setTimeout(() => loadThreatIntel(), 60_000);
    return;
  }

  _renderThreatData(data, false);

  // Schedule next auto-refresh one second after the cache expires
  const nextMs = Math.max(5_000, (300 - (data.cache_age_seconds || 0) + 1) * 1000);
  _threatPollTimer = setTimeout(() => loadThreatIntel(), nextMs);
}

function _renderThreatData(data, stale) {
  const dot   = $("threatLiveDot");
  const label = $("threatLiveLabel");
  const upd   = $("threatUpdated");
  const sources = data.sources || {};
  const errors  = data.errors  || [];

  // ── Live dot / label ───────────────────────────────────────────────────────
  dot.className = "threat-live-dot " + (stale ? "error" : "live");
  const sourceCount = Object.keys(sources).length;
  const errCount    = errors.length;
  if (stale) {
    label.textContent = "Showing cached data · " + errCount + " source(s) unavailable";
  } else if (errCount > 0 && sourceCount === 0) {
    label.textContent = "All sources unavailable";
    dot.className = "threat-live-dot error";
  } else if (errCount > 0) {
    label.textContent = "Live — " + errCount + " source(s) unavailable";
  } else {
    label.textContent = "Live · " + sourceCount + " source(s) active";
  }

  if (data.fetched_at) {
    // Format "HH:MM:SS UTC"
    const ts = data.fetched_at.replace("T", " ").replace("Z", " UTC");
    upd.textContent = "Updated: " + ts;
  }

  // ── PhishStats counters ────────────────────────────────────────────────────
  const uh = sources.phishstats;
  if (uh) {
    _setThreatKpi("tkpiReportedVal", "tkpiReportedSrc", uh.total_reported, uh.source);
    _setThreatKpi("tkpiPhishVal",    "tkpiPhishSrc",    uh.phishing,       uh.source);
    _setThreatKpi("tkpiMalwareVal",  "tkpiMalwareSrc",  uh.malware,        uh.source);
  } else {
    _setThreatKpiUnavail("tkpiReportedVal", "tkpiReportedSrc", errors, "phishstats");
    _setThreatKpiUnavail("tkpiPhishVal",    "tkpiPhishSrc",    errors, "phishstats");
    _setThreatKpiUnavail("tkpiMalwareVal",  "tkpiMalwareSrc",  errors, "phishstats");
  }

  // ── OpenPhish counter ──────────────────────────────────────────────────────
  const op = sources.openphish;
  if (op) {
    _setThreatKpi("tkpiOpenPhishVal", "tkpiOpenPhishSrc", op.active_phishing_urls, op.source);
  } else {
    _setThreatKpiUnavail("tkpiOpenPhishVal", "tkpiOpenPhishSrc", errors, "openphish");
  }

  // ── PhishStats bar chart ───────────────────────────────────────────────────
  if (uh) {
    const other = Math.max(0, uh.total_reported - uh.phishing - uh.malware);
    const style   = getComputedStyle(document.documentElement);
    const badClr  = style.getPropertyValue("--bad").trim()  || "#dc2626";
    const warnClr = style.getPropertyValue("--warn").trim() || "#d97706";
    const okClr   = style.getPropertyValue("--ok").trim()   || "#16a34a";
    drawThreatBarChart(
      "threatBarCanvas",
      ["High-Risk", "Med-Risk", "Other"],
      [uh.phishing, uh.malware, other],
      [badClr, warnClr, okClr],
      uh.total_reported
    );
  }

  // ── Sources panel ─────────────────────────────────────────────────────────
  const srcList = $("threatSourcesList");
  srcList.innerHTML = "";

  const knownSources = [
    { key: "phishstats", name: "PhishStats",          desc: "Recent high-confidence phishing URLs with risk scores — public, no key required.", link: "https://phishstats.info" },
    { key: "openphish",  name: "OpenPhish Community", desc: "Active phishing URLs — public feed, no key required.",                             link: "https://openphish.com" },
    { key: "otx",        name: "AlienVault OTX",      desc: "Intelligence pulses — requires QUISHGATE_OTX_KEY env var.",                       link: "https://otx.alienvault.com" },
  ];
  for (const s of knownSources) {
    const active  = !!sources[s.key];
    const errored = errors.some((e) => e.source === s.key);
    const dotCls  = active ? "ok" : errored ? "bad" : "warn";
    const statusTxt = active ? "Connected" : errored ? "Unavailable" : "Not configured";
    const item = el("div", "threat-source-item");
    const dotDiv = el("div", "threat-source-dot " + dotCls);
    const textDiv = el("div", "");
    const nameEl = el("span", "threat-source-name", s.name + " — " + statusTxt);
    const descEl = el("span", "threat-source-desc", s.desc + " ");
    const linkEl = document.createElement("a");
    linkEl.href = s.link;
    linkEl.target = "_blank";
    linkEl.rel = "noopener noreferrer";
    linkEl.className = "threat-source-link";
    linkEl.textContent = "→ " + s.link;
    textDiv.appendChild(nameEl);
    descEl.appendChild(linkEl);
    textDiv.appendChild(descEl);
    item.appendChild(dotDiv);
    item.appendChild(textDiv);
    srcList.appendChild(item);
  }

  // ── Threat ticker ─────────────────────────────────────────────────────────
  const ticker = $("threatTicker");
  ticker.innerHTML = "";
  const tickerItems = uh && uh.ticker ? uh.ticker : [];
  if (tickerItems.length === 0) {
    const noData = el("div", "threat-ticker-loading",
      errors.some((e) => e.source === "phishstats")
        ? "PhishStats feed unavailable — check server logs for details."
        : "No recent entries available."
    );
    ticker.appendChild(noData);
  } else {
    for (const item of tickerItems) {
      const row = el("div", "threat-ticker-row");
      const threatKey = (item.threat || "unknown").toLowerCase().replace(/\s+/g, "_");
      const badge = el("span", "threat-threat-badge " + threatKey, item.threat || "unknown");
      const urlEl = el("span", "threat-ticker-url", item.url || "");
      const dateEl = el("span", "threat-ticker-date", item.date || "");
      row.appendChild(badge);
      row.appendChild(urlEl);
      row.appendChild(dateEl);
      ticker.appendChild(row);
    }
  }

  // ── QuishGate local stats ──────────────────────────────────────────────────
  const qg = data.quishgate;
  if (qg) {
    countUp($("tlTotal"),    qg.total_scans);
    countUp($("tlMalicious"), qg.malicious_detected);
    countUp($("tlTamper"),   qg.upi_tamper_alerts);
    countUp($("tlScam"),     qg.scam_sms_detected);
  }

  // ── OTX panel ─────────────────────────────────────────────────────────────
  const otx = sources.otx;
  const otxCard = $("threatOtxCard");
  if (otx) {
    otxCard.hidden = false;
    const body = $("threatOtxBody");
    body.innerHTML = "";
    const summary = el("span", "", `${otx.recent_pulses} pulse(s) updated in the last 24 h · Source: `);
    const link = document.createElement("a");
    link.href = otx.source_url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = "AlienVault OTX";
    summary.appendChild(link);
    body.appendChild(summary);
    for (const tag of (otx.sample_tags || [])) {
      body.appendChild(el("span", "otx-tag", tag));
    }
  } else {
    otxCard.hidden = true;
  }
}

function _setThreatKpi(valId, srcId, value, source) {
  const el  = $(valId);
  const src = $(srcId);
  if (el) {
    const prev = parseInt(el.textContent, 10) || 0;
    if (!isNaN(value)) countUp(el, value);
    else el.textContent = String(value);
  }
  if (src) src.textContent = source || "";
}

function _setThreatKpiUnavail(valId, srcId, errors, sourceKey) {
  const valEl = $(valId);
  const srcEl = $(srcId);
  if (!valEl) return;
  const err = errors.find((e) => e.source === sourceKey);
  valEl.textContent = "N/A";
  if (srcEl) srcEl.textContent = err ? "Unavailable: " + err.detail : "Not configured";
}

/* ══════════════════════════════════════════
   CONTACT FORM
══════════════════════════════════════════ */

// Email regex matching the same pattern as the backend
const _CONTACT_EMAIL_RE = /^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$/;

// Prevent double-submission while in flight
let _contactSubmitting = false;

function _contactShowAlert(msg) {
  const el = $("contactAlert");
  if (!el) return;
  el.textContent = msg;
  el.hidden = false;
}

function _contactHideAlert() {
  const el = $("contactAlert"); if (el) el.hidden = true;
}

function _contactSetLoading(on) {
  const btn = $("contactSubmitBtn");
  const lbl = $("contactBtnLabel");
  if (!btn || !lbl) return;
  if (on) {
    btn.classList.add("loading");
    lbl.textContent = "Sending…";
  } else {
    btn.classList.remove("loading");
    lbl.textContent = "Send Message";
  }
}

function _contactShowSuccess(title, msg) {
  const s = $("contactSuccess");
  const form = $("contactForm");
  if (s) {
    $("contactSuccessTitle").textContent = title;
    $("contactSuccessMsg").textContent   = msg;
    s.hidden = false;
  }
  if (form) form.hidden = true;
}

function _contactValidate(name, email, subject, message) {
  if (!name.trim())            return "'Full Name' is required.";
  if (!email.trim())           return "'Email Address' is required.";
  if (!_CONTACT_EMAIL_RE.test(email.trim())) return "Please enter a valid email address.";
  if (!subject.trim())         return "'Subject' is required.";
  if (!message.trim())         return "'Message' is required.";
  if (message.length > 2000)   return "Message must be 2000 characters or fewer.";
  return null;   // valid
}

async function submitContactForm(e) {
  e.preventDefault();
  if (_contactSubmitting) return;

  _contactHideAlert();
  $("contactSuccess")?.setAttribute("hidden", "");

  const name    = ($("contactName")?.value    || "").trim();
  const email   = ($("contactEmail")?.value   || "").trim();
  const subject = ($("contactSubject")?.value || "").trim();
  const message = ($("contactMessage")?.value || "").trim();
  const honeypot = ($("contactHoneypot")?.value || "");

  const err = _contactValidate(name, email, subject, message);
  if (err) { _contactShowAlert(err); return; }

  _contactSubmitting = true;
  _contactSetLoading(true);

  try {
    const res = await fetch("/api/contact", {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ name, email, subject, message, website: honeypot }),
    });
    const data = await res.json().catch(() => ({}));

    if (!res.ok) {
      // Server returned a 4xx/5xx error — show the backend message
      _contactShowAlert(data.error || "Submission failed. Please try again.");
      _contactSetLoading(false);
      _contactSubmitting = false;
      return;
    }

    if (data.sent === true) {
      _contactShowSuccess(
        "Message sent!",
        "Your message has been delivered. I'll reply to your email soon."
      );
      toast("Message sent successfully!", "ok", 4000);
    } else {
      // sent=false: SMTP not configured — be honest with the user
      _contactShowSuccess(
        "Message received",
        data.note || "Email delivery is not configured. Please reach out directly at bhartirishikesh16@gmail.com."
      );
      toast("Message logged — please follow up by email.", "warn", 5000);
    }
      $("contactForm")?.reset();
      _contactSetLoading(false);
      _contactSubmitting = false;
  } catch (netErr) {
    _contactShowAlert("Network error — could not reach the server. Please try again.");
    _contactSetLoading(false);
    _contactSubmitting = false;
  }
}

function initContactPage() {
  const form    = $("contactForm");
  const textarea = $("contactMessage");
  const counter  = $("contactCharCount");

  if (!form) return;

  form.addEventListener("submit", submitContactForm);

  // Live character counter
  if (textarea && counter) {
    textarea.addEventListener("input", () => {
      const len = textarea.value.length;
      counter.textContent = len + " / 2000";
      counter.style.color = len > 1800 ? "var(--warn)" : "";
    });
  }

  // Clear validation error on input
  ["contactName","contactEmail","contactSubject","contactMessage"].forEach((id) => {
    const inp = $(id);
    if (inp) inp.addEventListener("input", _contactHideAlert);
  });
}

/* ══════════════════════════════════════════
   WIRING
══════════════════════════════════════════ */
document.addEventListener("DOMContentLoaded", async () => {

  initTheme();
  initTooltips();
  initAnimateIn();
  buildLearnCenter();
  checkOnboarding();
  initContactPage();

  // Navigation
  document.querySelectorAll(".nav-item[data-page]").forEach((a) => {
    a.addEventListener("click", (e) => { e.preventDefault(); navigate(a.dataset.page); });
  });
  $("navToggle").addEventListener("click", () => {
    const open = $("sidebar").classList.contains("open");
    open ? closeSidebar() : openSidebar();
  });
  $("sidebarBackdrop").addEventListener("click", closeSidebar);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") { closeSidebar(); closeScanner(); $("tooltipBox").hidden = true; } });

  // Theme toggle
  $("themeToggle").addEventListener("click", toggleTheme);

  // Hero buttons
  $("heroAnalyzeBtn").addEventListener("click", () => navigate("analyzer"));
  $("heroLearnBtn").addEventListener("click",   () => navigate("learn"));

  // QR Analyzer
  $("analyzeBtn").addEventListener("click", () => analyzeQr());
  $("clearBtn").addEventListener("click", clearHistory);
  document.querySelectorAll("[data-sample]").forEach((b) =>
    b.addEventListener("click", () => { navigate("analyzer"); analyzeQr(SAMPLES[b.dataset.sample]); })
  );

  // UPI Payment Shield
  $("upiBtn").addEventListener("click", runUpiCheck);
  $("upiSampleTamper").addEventListener("click", () => {
    $("upiPayload").value = "upi://pay?pa=attacker@ybl&pn=Ravi%20Stores&am=1000&cu=INR";
    $("expAmount").value  = "500"; $("expVpa").value = "ravistores@okaxis"; $("expName").value = "Ravi Stores";
    runUpiCheck();
  });

  // Bank SMS
  $("smsBtn").addEventListener("click", runSmsCheck);
  $("smsSampleScam").addEventListener("click", () => {
    $("smsInput").value = "Your KYC is pending. Urgent: share OTP to avoid account block. Click link for refund.";
    runSmsCheck();
  });

  // History page
  $("logSearchBtn").addEventListener("click", () => loadLogs().catch((e) => showAlert(e.message)));
  $("logQuery").addEventListener("keydown", (e) => { if (e.key === "Enter") loadLogs().catch((err) => showAlert(err.message)); });
  $("clearHistoryBtn").addEventListener("click", clearHistory);

  // Analytics
  $("analyticsRefreshBtn").addEventListener("click", () => loadAnalytics().catch((e) => showAlert(e.message)));

  // Threat Monitor — manual refresh button
  $("threatRefreshBtn").addEventListener("click", () => loadThreatIntel(true).catch((e) => showAlert(e.message)));

  // Camera
  $("scanQrBtn").addEventListener("click",  () => openScanner($("qrInput"),  (p) => analyzeQr(p)));
  $("scanUpiBtn").addEventListener("click", () => openScanner($("upiPayload"), null));
  $("scanCloseBtn").addEventListener("click", closeScanner);
  $("scanModal").addEventListener("click", (e) => { if (e.target === $("scanModal")) closeScanner(); });
  $("scanFlipBtn").addEventListener("click", () => { _scanFacingMode = _scanFacingMode === "environment" ? "user" : "environment"; startCameraStream(); });
  $("scanUploadBtn").addEventListener("click", () => $("scanFileInput").click());
  $("scanFileInput").addEventListener("change", (e) => { decodeImageFile(e.target.files[0]); e.target.value = ""; });

  // QR Diff — drop zones, camera scan buttons, compare/reset buttons
  setupDiffDrop("diffDrop1", "diffFile1", 0);
  setupDiffDrop("diffDrop2", "diffFile2", 1);
  $("diffScanBtn1").addEventListener("click",   () => openDiffScanner(0));
  $("diffScanBtn2").addEventListener("click",   () => openDiffScanner(1));
  $("diffClearBtn1").addEventListener("click",  () => { _setDiffPayload(0, null); $("diffPayload1").textContent = ""; $("diffReport").hidden = true; });
  $("diffClearBtn2").addEventListener("click",  () => { _setDiffPayload(1, null); $("diffPayload2").textContent = ""; $("diffReport").hidden = true; });
  $("diffCompareBtn").addEventListener("click", () => runDiff());
  $("diffResetBtn").addEventListener("click",   () => resetDiff());
  _updateDiffState();   // initialise button/hint state on page load

  // Onboarding
  $("onboardDone").addEventListener("click", completeOnboarding);

  // Handle hash navigation
  const hash = window.location.hash.replace("#", "");
  if (hash && document.getElementById("page-" + hash)) navigate(hash);

  // Initial data load
  try {
    const h = await api("/api/health");
    $("statusDot").className = "api-dot online";
    $("statusText").textContent = "API online · " + h.service;
  } catch (_) {
    $("statusDot").className = "api-dot offline";
    $("statusText").textContent = "API offline";
  }
  await Promise.all([loadHistory(), loadStats()]).catch((e) => showAlert(e.message));
});
