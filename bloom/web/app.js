/* Bloom dashboard client. Vanilla JS, no build step. */
"use strict";
const TOKEN = window.BLOOM_TOKEN;
document.getElementById("ver").textContent = window.BLOOM_VERSION || "1.0.0";

// ---- tiny helpers ----
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const el = (tag, cls, html) => { const e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; };
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

async function api(path, opts = {}) {
  const headers = Object.assign({ "X-Bloom-Token": TOKEN }, opts.headers || {});
  if (opts.body) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { ...opts, headers });
  if (!res.ok) throw new Error("HTTP " + res.status);
  return res.json();
}
const post = (path, data) => api(path, { method: "POST", body: JSON.stringify(data || {}) });

function toast(msg) {
  const t = $("#toast"); t.textContent = msg; t.classList.add("show");
  clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove("show"), 3200);
}

function confirmModal(title, body) {
  return new Promise((resolve) => {
    $("#modal-title").textContent = title;
    $("#modal-body").innerHTML = body;
    const m = $("#modal"); m.classList.add("show");
    const done = (v) => { m.classList.remove("show"); resolve(v); };
    $("#modal-ok").onclick = () => done(true);
    $("#modal-cancel").onclick = () => done(false);
  });
}

// poll a background job to completion
async function waitJob(jobId, onProgress) {
  for (;;) {
    const j = await api("/api/job/" + jobId);
    if (onProgress) onProgress(j);
    if (j.status === "done") return j.result;
    if (j.status === "error") throw new Error(j.message || "job failed");
    await new Promise((r) => setTimeout(r, 500));
  }
}

// ---- mobile off-canvas nav ----
const app = document.querySelector(".app");
$("#hamburger") && $("#hamburger").addEventListener("click", () => app.classList.toggle("nav-open"));
$("#nav-backdrop") && $("#nav-backdrop").addEventListener("click", () => app.classList.remove("nav-open"));

// ---- navigation ----
$$(".nav-item").forEach((b) => b.addEventListener("click", () => { switchView(b.dataset.view); app.classList.remove("nav-open"); }));
function switchView(v) {
  $$(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.view === v));
  $$(".view").forEach((s) => s.classList.toggle("active", s.id === "view-" + v));
  if (v === "cleanup" && !cleanupLoaded) scanJunk();
  if (v === "storage" && !storageLoaded) { loadDiskmap(null); loadLargeOld(); }
  if (v === "apps" && !appsLoaded) loadApps();
  if (v === "duplicates" && !dupRootsLoaded) loadDupRoots();
  if (v === "maintenance" && !maintLoaded) loadMaintenance();
  if (v === "security" && !securityLoaded) loadSecurity();
  if (v === "freespace" && !fsLoaded) loadFreespace();
  if (v === "privacy" && !privLoaded) loadPrivacy();
  if (v === "activity") loadActivity();
  if (v === "settings") loadSettings();
  setMemLive(v === "memory");
}

// ---- health header ----
function pct(v) { return Math.max(0, Math.min(100, v || 0)); }
async function loadHealth() {
  let h;
  try { h = await api("/api/health"); } catch { return; }
  const cards = [
    { label: "Disk", value: h.disk.free_h + " free", sub: h.disk.percent + "% used of " + h.disk.total_h, p: h.disk.percent },
    { label: "Memory", value: h.memory.percent + "%", sub: h.memory.used_h + " of " + h.memory.total_h, p: h.memory.percent },
    { label: "CPU load", value: h.cpu.percent + "%", sub: h.cpu.cores + " cores · load " + h.cpu.load1, p: h.cpu.percent },
    battCard(h.battery, h.uptime),
  ];
  const grid = $("#health-grid"); grid.innerHTML = "";
  cards.forEach((c) => {
    const card = el("div", "hcard");
    card.innerHTML = `<div class="ring" style="--p:${pct(c.p)}"></div>
      <div class="h-label">${esc(c.label)}</div>
      <div class="h-value">${esc(c.value)}</div>
      <div class="h-sub">${esc(c.sub)}</div>`;
    grid.appendChild(card);
  });
  $("#mini-disk").textContent = h.disk.free_h;
  $("#mini-mem").textContent = h.memory.percent + "%";
}
function battCard(b, up) {
  if (!b || !b.present) return { label: "Uptime", value: up.text, sub: "since last restart", p: 0 };
  const extra = b.max_capacity ? (b.max_capacity + "% max cap") : (b.condition || b.power);
  return { label: "Battery", value: (b.percent != null ? b.percent + "%" : "—"), sub: (b.charging ? "charging · " : "") + extra + (b.cycles ? " · " + b.cycles + " cyc" : ""), p: b.percent || 0 };
}

// ---- Smart Scan ----
$("#smart-scan").addEventListener("click", runSmartScan);
async function runSmartScan() {
  const btn = $("#smart-scan"); btn.disabled = true;
  const status = $("#scan-status"); const out = $("#smart-results"); out.innerHTML = "";
  const add = (icon, title, sub, val) => {
    const row = el("div", "result-row");
    row.innerHTML = `<div class="r-icon">${icon}</div><div class="r-main"><div class="r-title">${esc(title)}</div><div class="r-sub">${esc(sub)}</div></div><div class="r-val">${esc(val)}</div>`;
    out.appendChild(row);
  };
  try {
    status.textContent = "Scanning junk…";
    const junk = await api("/api/junk");
    const total = junk.categories.reduce((a, c) => a + c.size, 0);
    lastJunk = junk.categories;
    add("✦", "Cleanable junk", junk.categories.filter(c => c.size > 0).map(c => c.label).slice(0, 4).join(", ") || "Nothing significant", human(total));

    status.textContent = "Checking security…";
    const sec = await api("/api/security");
    const clam = sec.clamav.installed ? (sec.clamav.db_present ? "ClamAV ready" : "ClamAV installed, signatures missing") : "ClamAV not installed";
    add("🛡", "Protection", `Gatekeeper ${sec.protection.gatekeeper} · SIP ${sec.protection.sip} · XProtect ${sec.protection.xprotect_version}`, sec.protection.gatekeeper === "enabled" ? "OK" : "Check");
    add("🦠", "Virus scanner", clam, sec.clamav.installed ? "✓" : "Set up");

    status.textContent = "Reviewing startup items…";
    const persist = await api("/api/security/persistence");
    const flagged = persist.items.filter((i) => i.suspicious).length;
    add("⚡", "Startup items", persist.items.length + " launch agents/daemons", flagged ? flagged + " to review" : "All signed");

    add("▦", "Reclaim now", "Open Cleanup to review and free space", human(total));
    status.textContent = "Scan complete.";
    const go = el("div", "toolbar"); go.style.marginTop = "16px";
    go.innerHTML = `<div class="spacer"></div>`;
    const b = el("button", "btn primary", "Review & clean " + human(total));
    b.onclick = () => { switchView("cleanup"); renderJunk(lastJunk); };
    go.appendChild(b); out.appendChild(go);
  } catch (e) {
    status.textContent = "Scan failed: " + e.message;
  } finally { btn.disabled = false; }
}

// ---- Cleanup ----
let cleanupLoaded = false, lastJunk = [];
$("#rescan-junk").addEventListener("click", scanJunk);
$("#select-all").addEventListener("click", () => { $$("#junk-list input[type=checkbox]").forEach((c) => (c.checked = true)); updateSelected(); });
$("#clean-btn").addEventListener("click", doClean);

async function scanJunk() {
  cleanupLoaded = true;
  const list = $("#junk-list"); list.innerHTML = `<div class="empty">Scanning…</div>`;
  try { const r = await api("/api/junk"); lastJunk = r.categories; renderJunk(r.categories); }
  catch (e) { list.innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
}
function renderJunk(cats) {
  cleanupLoaded = true;
  const list = $("#junk-list"); list.innerHTML = "";
  const withSize = cats.filter((c) => c.size > 0);
  if (!withSize.length) { list.innerHTML = `<div class="empty">No significant junk found. Your Mac is tidy. ✨</div>`; updateSelected(); return; }
  withSize.forEach((c) => {
    const card = el("label", "jcard");
    card.innerHTML = `<input type="checkbox" data-key="${esc(c.key)}" data-size="${c.size}" checked>
      <div class="j-main"><div class="j-title">${esc(c.label)}</div><div class="j-desc">${esc(c.description)}</div></div>
      <div class="j-size">${esc(c.size_h)}</div>`;
    list.appendChild(card);
  });
  $$("#junk-list input").forEach((c) => c.addEventListener("change", updateSelected));
  updateSelected();
}
function updateSelected() {
  const boxes = $$("#junk-list input[type=checkbox]:checked");
  const total = boxes.reduce((a, b) => a + Number(b.dataset.size), 0);
  $("#selected-size").textContent = human(total);
  $("#clean-btn").disabled = boxes.length === 0;
}
async function doClean() {
  const boxes = $$("#junk-list input[type=checkbox]:checked");
  const keys = boxes.map((b) => b.dataset.key);
  const total = boxes.reduce((a, b) => a + Number(b.dataset.size), 0);
  const ok = await confirmModal("Clean selected junk?",
    `This will permanently remove <b>${human(total)}</b> across ${keys.length} categor${keys.length === 1 ? "y" : "ies"}. These are caches, logs, and temp files that apps rebuild as needed.`);
  if (!ok) return;
  const btn = $("#clean-btn"); btn.disabled = true; btn.textContent = "Cleaning…";
  try {
    const { job } = await post("/api/clean", { categories: keys });
    const res = await waitJob(job);
    toast(`Freed ${res.freed_h}` + (res.skipped_count ? ` · ${res.skipped_count} skipped` : ""));
    await scanJunk(); loadHealth();
  } catch (e) { toast("Clean failed: " + e.message); }
  finally { btn.textContent = "Clean selected"; }
}

// ---- Storage ----
let storageLoaded = false, storagePath = null, storageStack = [];
$("#storage-home").addEventListener("click", () => { storageStack = []; loadDiskmap(null); });
$("#storage-up").addEventListener("click", () => { const p = storageStack.pop(); loadDiskmap(p != null ? p : null, true); });
async function loadDiskmap(path, isUp) {
  storageLoaded = true;
  const box = $("#diskmap"); box.innerHTML = `<div class="empty">Measuring…</div>`;
  try {
    const r = await api("/api/diskmap" + (path ? "?path=" + encodeURIComponent(path) : ""));
    if (!isUp && storagePath != null && storagePath !== r.path) storageStack.push(storagePath);
    storagePath = r.path;
    $("#storage-crumb").textContent = r.path + "  ·  " + r.total_h;
    box.innerHTML = "";
    if (!r.children.length) { box.innerHTML = `<div class="empty">Empty or unreadable.</div>`; return; }
    const max = r.children[0].size || 1;
    r.children.forEach((c) => {
      const row = el("div", "bar-row" + (c.is_dir ? " dir" : ""));
      row.innerHTML = `<div class="b-fill" style="width:${(c.size / max * 100).toFixed(1)}%"></div>
        <div class="b-name">${c.is_dir ? "📁 " : "📄 "}${esc(c.name)}</div><div class="b-size">${esc(c.size_h)}</div>`;
      if (c.is_dir) row.onclick = () => loadDiskmap(c.path);
      box.appendChild(row);
    });
  } catch (e) { box.innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
}
async function loadLargeOld() {
  const box = $("#large-old"); box.innerHTML = `<div class="empty">Scanning home folder…</div>`;
  try {
    const r = await api("/api/large-old");
    box.innerHTML = "";
    if (!r.files.length) { box.innerHTML = `<div class="empty">No large, old files found.</div>`; return; }
    r.files.forEach((f) => {
      const card = el("div", "jcard");
      card.innerHTML = `<div class="j-main"><div class="j-title">${esc(f.name)}</div><div class="j-path">${esc(f.path)}</div></div>
        <div style="text-align:right"><div class="j-size">${esc(f.size_h)}</div><div class="j-desc">${f.age_days}d old</div></div>
        <button class="btn small" data-reveal="${esc(f.path)}">Reveal</button>`;
      box.appendChild(card);
    });
    $$("#large-old [data-reveal]").forEach((b) => b.onclick = () => reveal(b.dataset.reveal));
  } catch (e) { box.innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
}
function reveal(p) { toast("Path: " + p); navigator.clipboard && navigator.clipboard.writeText(p); }

// ---- Apps / Uninstaller ----
let appsLoaded = false, allApps = [];
$("#reload-apps").addEventListener("click", loadApps);
$("#app-search").addEventListener("input", () => renderApps($("#app-search").value));
async function loadApps() {
  appsLoaded = true;
  const box = $("#app-list"); box.innerHTML = `<div class="empty">Loading apps…</div>`;
  try { const r = await api("/api/apps"); allApps = r.apps; renderApps(""); }
  catch (e) { box.innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
}
function renderApps(filter) {
  const box = $("#app-list"); box.innerHTML = "";
  const f = (filter || "").toLowerCase();
  const sort = ($("#app-sort") && $("#app-sort").value) || "size";
  let apps = allApps.filter((a) => a.name.toLowerCase().includes(f));
  apps = apps.slice().sort((a, b) =>
    sort === "name" ? a.name.toLowerCase().localeCompare(b.name.toLowerCase()) : b.size - a.size);
  if (!apps.length) { box.innerHTML = `<div class="empty">No apps match.</div>`; return; }
  apps.forEach((a) => {
    const card = el("div", "jcard");
    card.innerHTML = `<div class="j-main"><div class="j-title">${esc(a.name)}</div><div class="j-path">${esc(a.bundle_id || a.path)}</div></div>
      <div class="j-size">${esc(a.size_h)}</div>
      <button class="btn small danger" >Uninstall</button>`;
    card.querySelector("button").onclick = () => uninstallApp(a);
    box.appendChild(card);
  });
}
async function uninstallApp(a) {
  let leftovers = [];
  try { leftovers = (await api("/api/leftovers?path=" + encodeURIComponent(a.path) + (a.bundle_id ? "&bundle_id=" + encodeURIComponent(a.bundle_id) : ""))).leftovers; } catch {}
  const list = leftovers.length ? "<ul style='margin:8px 0 0;padding-left:18px'>" + leftovers.slice(0, 8).map((l) => `<li>${esc(l.path.replace(/^.*Library\//, "…/Library/"))} <span style="color:var(--muted)">(${l.size_h})</span></li>`).join("") + (leftovers.length > 8 ? `<li>+${leftovers.length - 8} more…</li>` : "") + "</ul>" : "<p>No leftover files detected.</p>";
  const ok = await confirmModal(`Uninstall ${esc(a.name)}?`,
    `The app and the following support files will be moved to the <b>Trash</b> (recoverable):${list}`);
  if (!ok) return;
  try {
    const res = await post("/api/uninstall", { path: a.path, bundle_id: a.bundle_id });
    if (res.errors && res.errors.length) toast("Uninstall issue: " + res.errors[0]);
    else { toast(`Moved ${a.name} + ${res.trashed.length - 1} items to Trash (${res.freed_h})`); loadApps(); loadHealth(); }
  } catch (e) { toast("Failed: " + e.message); }
}

// ---- Maintenance ----
let maintLoaded = false;
async function loadMaintenance() {
  maintLoaded = true;
  const box = $("#maint-list"); box.innerHTML = `<div class="empty">Loading…</div>`;
  try {
    const r = await api("/api/maintenance/tasks");
    box.innerHTML = "";
    r.tasks.forEach((t) => {
      const card = el("div", "jcard");
      card.innerHTML = `<div class="j-main"><div class="j-title">${esc(t.label)} ${t.admin ? '<span class="tag flag">admin</span>' : ""}</div><div class="j-desc">${esc(t.description)}</div></div>
        <button class="btn small">Run</button>`;
      card.querySelector("button").onclick = () => runMaint(t, card.querySelector("button"));
      box.appendChild(card);
    });
  } catch (e) { box.innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
}
async function runMaint(t, btn) {
  if (t.admin) {
    const ok = await confirmModal(t.label, esc(t.description) + "<br><br>macOS will ask for your admin password.");
    if (!ok) return;
  }
  btn.disabled = true; btn.textContent = "Running…";
  try {
    const res = await post("/api/maintenance/run", { task: t.key });
    toast(res.ok ? t.label + " ✓" : t.label + " failed: " + (res.error || "").split("\n")[0]);
  } catch (e) { toast("Failed: " + e.message); }
  finally { btn.disabled = false; btn.textContent = "Run"; }
}

// ---- Security ----
let securityLoaded = false;
$("#scan-persist").addEventListener("click", scanPersistence);
async function loadSecurity() {
  securityLoaded = true;
  try {
    const sec = await api("/api/security");
    const p = sec.protection;
    const grid = $("#protection"); grid.innerHTML = "";
    const items = [
      ["Gatekeeper", p.gatekeeper, p.gatekeeper === "enabled"],
      ["System Integrity (SIP)", p.sip, p.sip.startsWith("enabled")],
      ["XProtect", "v" + p.xprotect_version, p.xprotect_version !== "unknown"],
    ];
    items.forEach(([label, val, good]) => {
      const c = el("div", "prot");
      c.innerHTML = `<div class="p-label">${esc(label)}</div><div class="p-value"><span class="dot ${good ? "good" : "bad"}"></span>${esc(val)}</div>`;
      grid.appendChild(c);
    });
    renderClamav(sec.clamav);
  } catch (e) { toast("Security load failed: " + e.message); }
}
function renderClamav(c) {
  const badge = $("#clamav-badge"); const body = $("#clamav-body");
  if (!c.installed) {
    badge.textContent = "not installed"; badge.className = "badge bad";
    body.innerHTML = `<p>ClamAV isn't installed yet. Install it with Homebrew, then come back to update signatures and scan:</p>
      <pre style="background:var(--bg);padding:12px;border-radius:8px;overflow:auto;">brew install clamav</pre>
      <p>Once installed, click <b>Update signatures</b> below.</p>` + clamButtons(false);
  } else {
    const dbTxt = c.db_present ? `signatures ${c.db_age_days == null ? "" : c.db_age_days + "d old"}` : "no signatures yet";
    badge.textContent = c.db_present ? "ready" : "needs signatures";
    badge.className = "badge " + (c.db_present ? "good" : "warn");
    body.innerHTML = `<p>Engine installed. ${esc(dbTxt)}.</p>` + clamButtons(true);
  }
  wireClamButtons();
}
function clamButtons(installed) {
  return `<div class="toolbar" style="margin-top:12px">
    <button class="btn" id="clam-update">Update signatures</button>
    <button class="btn primary" id="clam-scan" ${installed ? "" : "disabled"}>Scan Home folder</button>
    <div class="spacer"></div><div id="clam-progress" style="color:var(--muted)"></div></div>
    <div id="clam-result"></div>`;
}
function wireClamButtons() {
  const u = $("#clam-update"); if (u) u.onclick = clamUpdate;
  const s = $("#clam-scan"); if (s) s.onclick = clamScan;
}
async function clamUpdate() {
  const prog = $("#clam-progress"); prog.textContent = "Starting…";
  try {
    const { job } = await post("/api/security/update", {});
    const res = await waitJob(job, (j) => prog.textContent = j.message);
    prog.textContent = res.ok ? "Signatures updated ✓" : "Update failed";
    if (!res.ok) $("#clam-result").innerHTML = `<pre style="background:var(--bg);padding:10px;border-radius:8px;overflow:auto;color:var(--muted)">${esc((res.error || res.output || "").slice(-800))}</pre>`;
    loadSecurity();
  } catch (e) { prog.textContent = "Failed: " + e.message; }
}
async function clamScan() {
  const prog = $("#clam-progress"); const out = $("#clam-result"); out.innerHTML = ""; prog.textContent = "Scanning…";
  try {
    const { job } = await post("/api/security/scan", { path: "~" });
    const res = await waitJob(job, (j) => prog.textContent = j.message);
    if (res.error) { prog.textContent = "Error"; out.innerHTML = `<div class="empty">${esc(res.error)}</div>`; return; }
    if (res.clean) { prog.textContent = "Clean ✓"; out.innerHTML = `<div class="prot" style="margin-top:10px"><div class="p-value"><span class="dot good"></span>No threats found</div></div>`; }
    else {
      prog.textContent = res.infected.length + " infected";
      out.innerHTML = `<div class="empty" style="border-color:var(--bad);color:var(--bad)">${res.infected.length} infected file(s):</div>` +
        res.infected.map((i) => `<div class="list-item"><div class="li-main"><div>${esc(i.signature)}</div><div class="li-sub">${esc(i.path)}</div></div><span class="tag flag">quarantine</span></div>`).join("");
    }
  } catch (e) { prog.textContent = "Failed: " + e.message; }
}
async function scanPersistence() {
  const body = $("#persist-body"); body.innerHTML = `<div class="empty">Inspecting launch agents & daemons…</div>`;
  try {
    const r = await api("/api/security/persistence");
    body.innerHTML = "";
    const flagged = r.items.filter((i) => i.suspicious);
    const head = el("p"); head.innerHTML = `${r.items.length} startup items · <b style="color:${flagged.length ? "var(--bad)" : "var(--good)"}">${flagged.length} flagged</b> as unsigned/non-Apple.`;
    body.appendChild(head);
    r.items.forEach((i) => {
      const row = el("div", "list-item");
      const canDisable = i.scope === "user" && !i.label.startsWith("com.apple.") && !i.label.includes("bloom");
      row.innerHTML = `<div class="li-main"><div>${esc(i.label)} <span style="color:var(--muted);font-size:12px">(${esc(i.scope)})</span></div><div class="li-sub">${esc(i.program)}</div></div>
        <span class="tag ${i.suspicious ? "flag" : "ok"}">${i.suspicious ? "review" : "signed"}</span>
        ${canDisable ? '<button class="btn small" data-disable>Disable</button>' : ""}`;
      const dbtn = row.querySelector("[data-disable]");
      if (dbtn) dbtn.onclick = async () => {
        const ok = await confirmModal(`Disable ${esc(i.label)}?`,
          "Stops it and moves its launcher to Bloom's DisabledAgents folder. Fully reversible — re-enable below anytime.");
        if (!ok) return;
        const res = await post("/api/background/disable", { name: i.label });
        toast(res.ok ? `Disabled ${res.label}` : "Refused: " + res.error);
        scanPersistence();
      };
      body.appendChild(row);
    });
    // disabled items, re-enable
    const dis = await api("/api/background/disabled");
    if (dis.items.length) {
      const h = el("p"); h.innerHTML = `<b>Disabled by Bloom (${dis.items.length}):</b>`;
      h.style.marginTop = "14px"; body.appendChild(h);
      dis.items.forEach((d) => {
        const row = el("div", "list-item");
        row.innerHTML = `<div class="li-main"><div>${esc(d.label)}</div><div class="li-sub">${esc(d.name)}</div></div>
          <button class="btn small" data-enable>Re-enable</button>`;
        row.querySelector("[data-enable]").onclick = async () => {
          const res = await post("/api/background/enable", { name: d.name });
          toast(res.ok ? `Re-enabled ${res.label}` : "Failed: " + res.error);
          scanPersistence();
        };
        body.appendChild(row);
      });
    }
  } catch (e) { body.innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
}

// ---- shared: move paths to Trash via a background job ----
async function trashPaths(paths, onProgress) {
  const { job } = await post("/api/trash", { paths });
  return waitJob(job, onProgress);
}

// ============ Uninstaller: sort ============
$("#app-sort").addEventListener("change", () => renderApps($("#app-search").value));

// ============ Duplicates ============
let dupKind = "files", dupData = null, dupRootsLoaded = false;
$$("#dup-seg .seg-btn").forEach((b) => b.addEventListener("click", () => {
  $$("#dup-seg .seg-btn").forEach((x) => x.classList.toggle("active", x === b));
  dupKind = b.dataset.dup;
  // Default photos to the Pictures preset, files to common folders.
  const sel = $("#dup-scope");
  if (sel && sel.options.length > 1) sel.selectedIndex = dupKind === "photos" ? 1 : 0;
}));
$("#dup-scan").addEventListener("click", scanDuplicates);

async function loadDupRoots() {
  dupRootsLoaded = true;
  try {
    const r = await api("/api/roots");
    const sel = $("#dup-scope"); sel.innerHTML = "";
    r.presets.forEach((p) => {
      const o = document.createElement("option");
      o.textContent = p.label; o.dataset.roots = JSON.stringify(p.roots);
      sel.appendChild(o);
    });
  } catch (e) { /* leave default */ }
}
function dupScopeRoots() {
  const sel = $("#dup-scope"); const opt = sel && sel.selectedOptions[0];
  try { return opt && opt.dataset.roots ? JSON.parse(opt.dataset.roots) : null; }
  catch { return null; }
}
$("#dup-select-all").addEventListener("click", () => {
  $$("#dup-list input[type=checkbox]").forEach((c) => { if (!c.disabled) c.checked = true; });
  updateDupSelected();
});
$("#dup-clear").addEventListener("click", () => {
  $$("#dup-list input[type=checkbox]").forEach((c) => (c.checked = false));
  updateDupSelected();
});
$("#dup-delete").addEventListener("click", deleteDuplicates);

async function scanDuplicates() {
  const btn = $("#dup-scan"); btn.disabled = true;
  const prog = $("#dup-progress");
  prog.innerHTML = `<div class="pbar"><i></i></div><div class="scan-status">Starting…</div>`;
  const bar = prog.querySelector("i"), st = prog.querySelector(".scan-status");
  $("#dup-list").innerHTML = ""; $("#dup-actions").style.display = "none"; $("#dup-summary").textContent = "";
  try {
    const { job } = await post("/api/duplicates/scan", { kind: dupKind, roots: dupScopeRoots() });
    const res = await waitJob(job, (j) => { bar.style.width = (j.progress * 100) + "%"; st.textContent = j.message; });
    dupData = res; prog.innerHTML = ""; renderDuplicates(res);
  } catch (e) { prog.innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
  finally { btn.disabled = false; }
}
function renderDuplicates(res) {
  const box = $("#dup-list"); box.innerHTML = "";
  $("#dup-summary").innerHTML = res.group_count
    ? `${res.group_count} groups · ${res.duplicate_count} extra copies · <b>${res.reclaimable_h}</b>` : "";
  if (!res.group_count) {
    box.innerHTML = `<div class="empty">No identical ${res.kind === "photos" ? "photos" : "files"} found. 🎉</div>`;
    $("#dup-actions").style.display = "none"; return;
  }
  $("#dup-actions").style.display = "flex";
  res.groups.forEach((g, gi) => {
    const group = el("div", "dup-group");
    const head = el("div", "dup-group-head");
    head.innerHTML = `<div><div class="dg-title">${esc(g.files[0].name)}</div><div class="dg-sub">${g.count} identical copies · ${g.size_h} each</div></div><div class="dg-reclaim">reclaim ${g.reclaimable_h}</div>`;
    group.appendChild(head);
    g.files.forEach((f, fi) => {
      const row = el("div", "dup-file");
      const isKeeper = fi === g.keep;
      const thumb = res.kind === "photos"
        ? `<img class="dup-thumb" loading="lazy" src="/api/file?path=${encodeURIComponent(f.path)}&token=${TOKEN}" onerror="this.replaceWith(Object.assign(document.createElement('div'),{className:'dup-thumb'}))">`
        : `<div class="dup-thumb" style="display:grid;place-items:center;font-size:20px">📄</div>`;
      row.innerHTML = `${thumb}
        <input type="checkbox" data-size="${f.size}" data-path="${esc(f.path)}" ${isKeeper ? "disabled" : "checked"}>
        <div class="df-main"><div class="df-name">${esc(f.name)}</div><div class="df-path">${esc(f.folder)}</div></div>
        ${isKeeper ? '<span class="keeper-tag">✓ keeping</span>' : `<span class="keeper-pick" data-gi="${gi}" data-fi="${fi}">keep this one</span>`}`;
      group.appendChild(row);
    });
    box.appendChild(group);
  });
  $$("#dup-list input[type=checkbox]").forEach((c) => c.addEventListener("change", updateDupSelected));
  $$("#dup-list .keeper-pick").forEach((k) => k.addEventListener("click", () => {
    dupData.groups[+k.dataset.gi].keep = +k.dataset.fi; renderDuplicates(dupData);
  }));
  updateDupSelected();
}
function updateDupSelected() {
  const boxes = $$("#dup-list input[type=checkbox]:checked");
  const total = boxes.reduce((a, b) => a + Number(b.dataset.size), 0);
  $("#dup-selected").textContent = human(total);
  const btn = $("#dup-delete"); btn.disabled = boxes.length === 0;
  btn.textContent = boxes.length ? `Move ${boxes.length} to Trash (${human(total)})` : "Move selected to Trash";
}
async function deleteDuplicates() {
  const boxes = $$("#dup-list input[type=checkbox]:checked");
  const paths = boxes.map((b) => b.dataset.path);
  const total = boxes.reduce((a, b) => a + Number(b.dataset.size), 0);
  const ok = await confirmModal("Move duplicates to Trash?",
    `${paths.length} duplicate file(s) totaling <b>${human(total)}</b> will be moved to the Trash. One copy of each is kept — restore from Trash anytime.`);
  if (!ok) return;
  const btn = $("#dup-delete"); btn.disabled = true; btn.textContent = "Moving…";
  try {
    const res = await trashPaths(paths);
    toast(`Moved ${res.trashed} to Trash · freed ${res.freed_h}` + (res.rejected.length ? ` · ${res.rejected.length} skipped` : ""));
    scanDuplicates(); loadHealth();
  } catch (e) { toast("Failed: " + e.message); btn.disabled = false; btn.textContent = "Move selected to Trash"; }
}

// ============ Screenshots ============
let ssData = null; const ssSel = new Set();
$("#ss-scan").addEventListener("click", scanScreenshots);
$("#ss-select-all").addEventListener("click", () => { if (ssData) { ssData.items.forEach((r) => ssSel.add(r.path)); renderScreenshots(); } });
$("#ss-clear").addEventListener("click", () => { ssSel.clear(); renderScreenshots(); });
$("#ss-delete").addEventListener("click", deleteScreenshots);

async function scanScreenshots() {
  const btn = $("#ss-scan"); btn.disabled = true;
  const prog = $("#ss-progress");
  prog.innerHTML = `<div class="pbar"><i></i></div><div class="scan-status">Starting…</div>`;
  const bar = prog.querySelector("i"), st = prog.querySelector(".scan-status");
  $("#ss-grid").innerHTML = "";
  try {
    const { job } = await post("/api/screenshots/scan", {});
    const res = await waitJob(job, (j) => { bar.style.width = (j.progress * 100) + "%"; st.textContent = j.message; });
    ssData = res; ssSel.clear(); prog.innerHTML = ""; renderScreenshots();
  } catch (e) { prog.innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
  finally { btn.disabled = false; }
}
function renderScreenshots() {
  const grid = $("#ss-grid"); grid.innerHTML = "";
  if (!ssData || !ssData.count) { grid.innerHTML = `<div class="empty">No screenshots found.</div>`; updateSsSelected(); return; }
  ssData.items.forEach((r) => {
    const card = el("div", "shot" + (ssSel.has(r.path) ? " sel" : ""));
    card.innerHTML = `<div class="shot-check">${ssSel.has(r.path) ? "✓" : ""}</div>
      <div class="thumb-wrap"><img loading="lazy" src="/api/file?path=${encodeURIComponent(r.path)}&token=${TOKEN}" onerror="this.style.display='none'"></div>
      <div class="shot-meta"><div class="shot-name">${esc(r.name)}</div><div class="shot-sub">${esc(r.size_h)} · ${r.age_days}d ago</div></div>`;
    card.onclick = () => { ssSel.has(r.path) ? ssSel.delete(r.path) : ssSel.add(r.path); renderScreenshots(); };
    grid.appendChild(card);
  });
  updateSsSelected();
}
function updateSsSelected() {
  let total = 0; if (ssData) ssData.items.forEach((r) => { if (ssSel.has(r.path)) total += r.size; });
  $("#ss-selected").textContent = human(total);
  const btn = $("#ss-delete"); btn.disabled = ssSel.size === 0;
  btn.textContent = ssSel.size ? `Move ${ssSel.size} to Trash (${human(total)})` : "Move selected to Trash";
}
async function deleteScreenshots() {
  const paths = [...ssSel]; let total = 0;
  ssData.items.forEach((r) => { if (ssSel.has(r.path)) total += r.size; });
  const ok = await confirmModal("Move screenshots to Trash?",
    `${paths.length} screenshot(s) totaling <b>${human(total)}</b> will be moved to the Trash.`);
  if (!ok) return;
  const btn = $("#ss-delete"); btn.disabled = true; btn.textContent = "Moving…";
  try {
    const res = await trashPaths(paths);
    toast(`Moved ${res.trashed} to Trash · freed ${res.freed_h}`);
    scanScreenshots(); loadHealth();
  } catch (e) { toast("Failed: " + e.message); btn.disabled = false; }
}

// ---- shared size formatter (mirror of backend) ----
function human(n) {
  n = Number(n) || 0; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (Math.abs(n) >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? Math.round(n) : n.toFixed(1)) + " " + u[i];
}

// ============ Memory (live) ============
let memTimer = null;
function setMemLive(on) {
  if (on && !memTimer) { refreshMemory(); memTimer = setInterval(refreshMemory, 3000); }
  if (!on && memTimer) { clearInterval(memTimer); memTimer = null; }
}
$("#mem-free").addEventListener("click", async () => {
  const ok = await confirmModal("Free Memory Now?",
    "Runs macOS <code>purge</code> to release inactive memory and cached files. macOS will ask for your admin password. Apps stay open.");
  if (!ok) return;
  const btn = $("#mem-free"); btn.disabled = true; btn.textContent = "Freeing…";
  try {
    const before = (await api("/api/memory")).stats.used;
    const res = await post("/api/maintenance/run", { task: "free_ram" });
    await new Promise((r) => setTimeout(r, 2500));
    const after = (await api("/api/memory")).stats.used;
    const delta = before - after;
    toast(res.ok ? (delta > 0 ? `Freed ${human(delta)} of memory` : "Memory refreshed") : "Failed: " + (res.error || "").split("\n")[0]);
    refreshMemory();
  } catch (e) { toast("Failed: " + e.message); }
  finally { btn.disabled = false; btn.textContent = "Free Memory Now"; }
});
async function refreshMemory() {
  let d;
  try { d = await api("/api/memory"); } catch { return; }
  const s = d.stats;
  $("#mem-pct").textContent = s.percent + "%";
  const pr = $("#mem-pressure");
  pr.textContent = "pressure: " + s.pressure;
  pr.className = "mem-pressure" + (s.pressure === "warning" ? " warn" : s.pressure === "critical" ? " crit" : "");
  $("#mem-sub").textContent = s.used_h + " used of " + s.total_h;
  $("#mem-swap").textContent = s.swap.total > 0 ? `Swap: ${s.swap.used_h} of ${s.swap.total_h}` : "Swap: none in use";
  const bars = $("#mem-bars"); bars.innerHTML = "";
  s.breakdown.forEach((b) => {
    const pct = s.total ? (b.bytes / s.total * 100) : 0;
    const row = el("div", "mem-bar-row");
    row.innerHTML = `<div class="mb-label">${esc(b.label)}</div>
      <div class="mem-bar mb-${esc(b.key)}"><i style="width:${pct.toFixed(1)}%"></i></div>
      <div class="mb-val">${esc(b.h)}</div>`;
    bars.appendChild(row);
  });
  const box = $("#mem-procs");
  const max = d.top.length ? d.top[0].rss : 1;
  box.innerHTML = "";
  d.top.forEach((p) => {
    const card = el("div", "jcard proc-row");
    card.innerHTML = `<div class="p-name"><div class="j-title">${esc(p.name)}</div><div class="j-desc">pid ${p.pid}${p.user !== d.top[0].user ? " · " + esc(p.user) : ""}</div></div>
      <div class="proc-bar"><i style="width:${(p.rss / max * 100).toFixed(0)}%"></i></div>
      <div class="p-rss">${esc(p.rss_h)}</div>
      ${p.killable ? '<button class="btn small">Quit</button>' : '<span class="tag ok">system</span>'}`;
    const btn = card.querySelector("button");
    if (btn) btn.onclick = () => quitProc(p);
    box.appendChild(card);
  });
}
async function quitProc(p) {
  const ok = await confirmModal(`Quit ${esc(p.name)}?`,
    `Politely asks <b>${esc(p.name)}</b> (pid ${p.pid}, using ${p.rss_h}) to quit — same as ⌘Q. Unsaved work in that app may prompt you to save.`);
  if (!ok) return;
  try {
    const res = await post("/api/memory/quit", { pid: p.pid });
    toast(res.ok ? `Asked ${p.name} to quit` : "Refused: " + res.error);
    setTimeout(refreshMemory, 1200);
  } catch (e) { toast("Failed: " + e.message); }
}

// ============ Free Space ============
let fsLoaded = false, fsData = null;
$("#fs-rescan").addEventListener("click", loadFreespace);
$("#fs-free").addEventListener("click", doFreespace);
$$("#view-freespace .link").forEach((a) => a.addEventListener("click", () => switchView(a.dataset.go)));
async function loadFreespace() {
  fsLoaded = true;
  $("#fs-list").innerHTML = `<div class="empty">Scanning quick wins…</div>`;
  try {
    const { job } = await post("/api/diskspace", {});
    const res = await waitJob(job);
    fsData = res; renderFreespace(res);
  } catch (e) { $("#fs-list").innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
}
function renderFreespace(res) {
  const hero = $("#fs-hero");
  hero.innerHTML = `<div class="fs-line"><span class="fs-free">${esc(res.disk.free_h)} free</span>
      <span class="fs-meta">of ${esc(res.disk.total_h)} · ${res.disk.percent}% used</span>
      <span class="spacer"></span>
      <span class="fs-reclaim">↺ ${esc(res.reclaimable_h)} reclaimable right now</span></div>
    <div class="fs-track"><i style="width:${res.disk.percent}%"></i></div>`;
  const box = $("#fs-list"); box.innerHTML = "";
  const wins = res.wins.filter((w) => w.size > 0);
  if (!wins.length) { box.innerHTML = `<div class="empty">Nothing to reclaim — disk is already tidy. ✨</div>`; updateFsSelected(); return; }
  wins.forEach((w) => {
    const card = el("label", "jcard");
    card.innerHTML = `<input type="checkbox" data-key="${esc(w.key)}" data-kind="${esc(w.kind)}" data-size="${w.size}" ${w.kind === "trash" ? "" : "checked"}>
      <div class="j-main"><div class="j-title">${esc(w.label)}</div><div class="j-desc">${esc(w.description)}</div></div>
      <div class="j-size">${esc(w.size_h)}</div>`;
    box.appendChild(card);
  });
  $$("#fs-list input").forEach((c) => c.addEventListener("change", updateFsSelected));
  updateFsSelected();
}
function updateFsSelected() {
  const boxes = $$("#fs-list input:checked");
  const total = boxes.reduce((a, b) => a + Number(b.dataset.size), 0);
  $("#fs-selected").textContent = human(total);
  const btn = $("#fs-free"); btn.disabled = boxes.length === 0;
  btn.textContent = boxes.length ? `Free up ${human(total)} now` : "Free up now";
}
async function doFreespace() {
  const boxes = $$("#fs-list input:checked");
  const cats = boxes.filter((b) => b.dataset.kind === "junk").map((b) => b.dataset.key);
  const emptyTrash = boxes.some((b) => b.dataset.kind === "trash");
  const total = boxes.reduce((a, b) => a + Number(b.dataset.size), 0);
  const ok = await confirmModal("Free up disk space?",
    `Clears <b>${human(total)}</b>: caches, logs and temp files apps rebuild as needed` +
    (emptyTrash ? ", and <b>permanently empties the Trash</b>." : ". (Trash left untouched.)"));
  if (!ok) return;
  const btn = $("#fs-free"); btn.disabled = true; btn.textContent = "Freeing…";
  const prog = $("#fs-progress");
  prog.innerHTML = `<div class="pbar"><i></i></div><div class="scan-status">Working…</div>`;
  const bar = prog.querySelector("i"), st = prog.querySelector(".scan-status");
  try {
    const { job } = await post("/api/diskspace/free", { categories: cats, empty_trash: emptyTrash });
    const res = await waitJob(job, (j) => { bar.style.width = (j.progress * 100) + "%"; st.textContent = j.message; });
    prog.innerHTML = "";
    toast(`Freed ${res.freed_h} — disk now has ${res.disk_free_now_h} free`);
    loadFreespace(); loadHealth();
  } catch (e) { prog.innerHTML = ""; toast("Failed: " + e.message); }
}

// ============ Privacy ============
let privLoaded = false, privData = null;
$("#priv-rescan").addEventListener("click", loadPrivacy);
async function loadPrivacy() {
  privLoaded = true;
  $("#priv-list").innerHTML = `<div class="empty">Scanning browsers…</div>`;
  try { privData = await api("/api/privacy"); renderPrivacy(privData); }
  catch (e) { $("#priv-list").innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
}
function renderPrivacy(d) {
  const box = $("#priv-list"); box.innerHTML = "";
  d.browsers.forEach((b) => {
    const card = el("div", "priv-card");
    const head = el("div", "priv-head");
    head.innerHTML = `<div class="pv-name">${esc(b.label)}</div>
      ${b.running ? '<span class="badge warn">running</span><button class="btn small" data-quit>Quit browser</button>'
                  : '<span class="badge good">not running</span>'}`;
    card.appendChild(head);
    const grid = el("div", "priv-items");
    b.items.forEach((it) => {
      const lab = el("label", "priv-item");
      lab.innerHTML = `<input type="checkbox" data-item="${esc(it.key)}" data-size="${it.size}" ${it.key === "cache" ? "checked" : ""}>
        <div class="pi-main"><div class="pi-label">${esc(it.label)}</div><div class="pi-desc">${esc(it.description)}</div></div>
        <div class="pi-size">${esc(it.size_h)}</div>`;
      grid.appendChild(lab);
    });
    card.appendChild(grid);
    const foot = el("div", "priv-foot");
    foot.innerHTML = `<div class="spacer"></div><button class="btn danger small" data-clear ${b.running ? "disabled" : ""}>${b.running ? "Quit browser to clear" : "Clear selected"}</button>`;
    card.appendChild(foot);
    const quitBtn = head.querySelector("[data-quit]");
    if (quitBtn) quitBtn.onclick = async () => {
      quitBtn.disabled = true; quitBtn.textContent = "Quitting…";
      const r = await post("/api/privacy/quit-browser", { browser: b.key });
      toast(r.ok ? `${b.label} quit` : "Couldn't quit: " + r.error);
      setTimeout(loadPrivacy, 1200);
    };
    foot.querySelector("[data-clear]").onclick = () => clearBrowser(b, card);
    box.appendChild(card);
  });
  // recents card
  const rec = el("div", "priv-card");
  rec.innerHTML = `<div class="priv-head"><div class="pv-name">macOS Recent Items</div></div>
    <div class="sub" style="margin:0 0 10px">Finder & app "Recents" lists (${esc(d.recents.size_h)}). Doesn't touch any actual files.</div>
    <div class="priv-foot"><div class="spacer"></div><button class="btn small" id="rec-clear" ${d.recents.count ? "" : "disabled"}>Clear recent-items lists</button></div>`;
  rec.querySelector("#rec-clear").onclick = async () => {
    const ok = await confirmModal("Clear recent items?", "Finder and app Recents menus will be emptied. Files themselves are untouched.");
    if (!ok) return;
    const r = await post("/api/privacy/clear-recents", {});
    toast(r.ok ? "Recent-items lists cleared" : "Failed");
    loadPrivacy();
  };
  box.appendChild(rec);
}
async function clearBrowser(b, card) {
  const boxes = [...card.querySelectorAll("input:checked")];
  if (!boxes.length) { toast("Nothing selected for " + b.label); return; }
  const items = boxes.map((x) => x.dataset.item);
  const total = boxes.reduce((a, x) => a + Number(x.dataset.size), 0);
  const cookieWarn = items.includes("cookies")
    ? "<br><br>⚠️ <b>Cookies are selected — you'll be signed out of websites</b> and will need to log in again." : "";
  const ok = await confirmModal(`Clear ${esc(b.label)} data?`,
    `Removes ${items.join(", ")} (${human(total)}).${cookieWarn}`);
  if (!ok) return;
  const prog = $("#priv-progress");
  prog.innerHTML = `<div class="pbar"><i></i></div><div class="scan-status">Clearing…</div>`;
  try {
    const { job } = await post("/api/privacy/clear", { browser: b.key, items });
    const res = await waitJob(job, (j) => {
      prog.querySelector("i").style.width = (j.progress * 100) + "%";
      prog.querySelector(".scan-status").textContent = j.message;
    });
    prog.innerHTML = "";
    toast(res.ok ? `Cleared ${res.freed_h} from ${b.label}` : res.error);
    loadPrivacy();
  } catch (e) { prog.innerHTML = ""; toast("Failed: " + e.message); }
}

// ---- Full Disk Access banner ----
async function checkFDA() {
  try {
    const r = await api("/api/perms");
    $("#fda-banner").style.display = r.full_disk_access ? "none" : "flex";
    return r.full_disk_access;
  } catch { return true; }
}
$("#fda-open").addEventListener("click", () => { post("/api/open-fda", {}); toast("Opening System Settings → Full Disk Access…"); });
$("#fda-recheck").addEventListener("click", async () => {
  const ok = await checkFDA();
  toast(ok ? "Full Disk Access granted ✓ — try a scan!" : "Still no access. Grant it, then quit & reopen Bloom.");
});

// ============ Health score (dashboard banner) ============
const TONE_COLOR = { good: "var(--good)", warn: "var(--warn)", bad: "var(--bad)" };
async function loadHealthScore() {
  let d;
  try { d = await api("/api/healthscore"); } catch { return; }
  $("#score-banner").style.display = "flex";
  const ring = $("#score-ring");
  ring.style.setProperty("--p", d.score);
  ring.style.setProperty("--c", TONE_COLOR[d.tone] || "var(--good)");
  $("#score-num").textContent = d.score;
  $("#score-grade").textContent = d.grade;
  const box = $("#score-issues"); box.innerHTML = "";
  if (!d.issues.length) {
    box.innerHTML = `<span class="score-chip allgood">✓ No issues found</span>`;
  } else {
    d.issues.slice(0, 6).forEach((i) => {
      const chip = el("span", "score-chip " + i.sev, esc(i.text));
      chip.onclick = () => switchView(i.view);
      box.appendChild(chip);
    });
  }
}

// ============ Activity log ============
async function loadActivity() {
  const box = $("#activity-list"); box.innerHTML = `<div class="empty">Loading…</div>`;
  try {
    const d = await api("/api/history");
    $("#activity-summary").innerHTML = d.summary.count
      ? `${d.summary.count} action(s) logged · <b>${d.summary.total_freed_h}</b> freed all-time` : "";
    box.innerHTML = "";
    if (!d.entries.length) { box.innerHTML = `<div class="empty">No activity yet. Cleanups, uninstalls and privacy clears will appear here.</div>`; return; }
    const icons = { "Cleanup": "✦", "Moved to Trash": "🗑", "Privacy cleared": "👁", "Uninstalled app": "⊟", "Freed space": "◇" };
    d.entries.forEach((e) => {
      const row = el("div", "act-row");
      row.innerHTML = `<div class="act-icon">${icons[e.action] || "•"}</div>
        <div class="act-main"><div class="act-action">${esc(e.action)}${e.recoverable ? ' <span class="tag ok">recoverable</span>' : ""}</div>
        <div class="act-detail">${esc(e.detail || "")}</div></div>
        <div class="act-freed">${e.freed ? esc(e.freed_h) : ""}</div>
        <div class="act-when">${fmtWhen(e.ts)}</div>`;
      box.appendChild(row);
    });
  } catch (e) { box.innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
}
function fmtWhen(ts) {
  const d = new Date(ts * 1000), now = Date.now() / 1000, diff = now - ts;
  if (diff < 60) return "just now";
  if (diff < 3600) return Math.floor(diff / 60) + "m ago";
  if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
  return d.toLocaleDateString([], { month: "short", day: "numeric" });
}

// ============ Settings ============
const SETTINGS_META = [
  { key: "alerts_enabled", label: "Proactive alerts", desc: "Notify me in the menu bar when something needs attention.", type: "bool" },
  { key: "disk_alert_percent", label: "Disk-full alert at", desc: "Warn when disk usage reaches this percentage.", type: "num", suffix: "%" },
  { key: "memory_alert_pressure", label: "Memory pressure alerts", desc: "Warn when macOS reports critical memory pressure.", type: "bool" },
  { key: "malware_alerts", label: "Malware alerts", desc: "Warn if a virus scan finds threats.", type: "bool" },
  { key: "signature_auto_update", label: "Auto-update virus signatures", desc: "Keep ClamAV definitions fresh automatically.", type: "bool" },
];
async function loadSettings() {
  const box = $("#settings-list"); box.innerHTML = `<div class="empty">Loading…</div>`;
  $("#ver2") && ($("#ver2").textContent = window.BLOOM_VERSION);
  try {
    const { settings } = await api("/api/settings");
    box.innerHTML = "";
    SETTINGS_META.forEach((m) => {
      const row = el("div", "set-row");
      let control;
      if (m.type === "bool") {
        control = `<label class="switch"><input type="checkbox" ${settings[m.key] ? "checked" : ""}><span class="track"></span></label>`;
      } else {
        control = `<input class="select set-num" type="number" min="50" max="99" value="${settings[m.key]}"><span class="set-desc">${m.suffix || ""}</span>`;
      }
      row.innerHTML = `<div class="set-main"><div class="set-label">${esc(m.label)}</div><div class="set-desc">${esc(m.desc)}</div></div>${control}`;
      const input = row.querySelector("input");
      input.addEventListener("change", async () => {
        const val = m.type === "bool" ? input.checked : Math.max(50, Math.min(99, Number(input.value) || 90));
        if (m.type === "num") input.value = val;
        await post("/api/settings", { settings: { [m.key]: val } });
        toast("Saved");
      });
      box.appendChild(row);
    });
    loadRemoteCard();
  } catch (e) { box.innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
}
async function loadRemoteCard() {
  const box = $("#remote-card"); if (!box) return;
  try {
    const r = await api("/api/remote");
    box.innerHTML = "";
    const row = el("div", "set-row");
    row.innerHTML = `<div class="set-main"><div class="set-label">Enable remote access</div>
      <div class="set-desc">Serves the dashboard to your Wi-Fi on port ${r.port}. Anyone with the link below can control this Mac — keep it private.</div></div>
      <label class="switch"><input type="checkbox" id="remote-toggle" ${r.enabled ? "checked" : ""}><span class="track"></span></label>`;
    box.appendChild(row);
    if (r.enabled && r.url) {
      const card = el("div", "priv-card");
      card.innerHTML = `<div class="set-label">Open this on your iPhone/iPad</div>
        <code class="remote-url">${esc(r.url)}</code>
        <div class="priv-foot"><button class="btn small" id="remote-copy">Copy link</button>
          <span class="remote-note">⚠️ Only share on your own network. This link controls your Mac.</span></div>`;
      box.appendChild(card);
      $("#remote-copy").onclick = () => { navigator.clipboard && navigator.clipboard.writeText(r.url); toast("Link copied"); };
    } else if (r.enabled && !r.url) {
      box.appendChild(el("div", "empty", "Enabled, but couldn't detect your Wi-Fi IP. Are you connected to a network?"));
    }
    $("#remote-toggle").addEventListener("change", async (e) => {
      const on = e.target.checked;
      if (on) {
        const ok = await confirmModal("Enable remote access?",
          "This lets any device on your Wi-Fi open Bloom and run cleanups on this Mac, using a private link. Only do this on a network you trust.");
        if (!ok) { e.target.checked = false; return; }
      }
      await post("/api/remote", { enabled: on });
      toast(on ? "Remote access on" : "Remote access off");
      loadRemoteCard();
    });
  } catch (e) { box.innerHTML = `<div class="empty">Failed: ${esc(e.message)}</div>`; }
}

// ============ Personalized welcome (greeting + quote) ============
const BLOOM_NAME = "Brieanna";
// Motivational quotes from historical Black women (each attributed).
const BLOOM_QUOTES = [
  ["Nothing will work unless you do.", "Maya Angelou"],
  ["You may encounter many defeats, but you must not be defeated.", "Maya Angelou"],
  ["Every great dream begins with a dreamer.", "Harriet Tubman"],
  ["You must never be fearful about what you are doing when it is right.", "Rosa Parks"],
  ["If they don't give you a seat at the table, bring a folding chair.", "Shirley Chisholm"],
  ["Caring for myself is not self-indulgence, it is self-preservation.", "Audre Lorde"],
  ["Invest in the human soul. It might be a diamond in the rough.", "Mary McLeod Bethune"],
  ["The way to right wrongs is to turn the light of truth upon them.", "Ida B. Wells"],
  ["There is no agony like bearing an untold story inside you.", "Zora Neale Hurston"],
  ["If you want to fly, you have to give up the things that weigh you down.", "Toni Morrison"],
  ["Nobody's free until everybody's free.", "Fannie Lou Hamer"],
  ["Struggle is a never-ending process. Freedom is never really won.", "Coretta Scott King"],
  ["I got my start by giving myself a start.", "Madam C.J. Walker"],
  ["Truth is powerful and it prevails.", "Sojourner Truth"],
  ["Never underestimate the power of dreams and the influence of the human spirit.", "Wilma Rudolph"],
  ["The most common way people give up their power is by thinking they don't have any.", "Alice Walker"],
  ["You've got to learn to leave the table when love's no longer being served.", "Nina Simone"],
  ["Give light and people will find the way.", "Ella Baker"],
  ["Like what you do, and then you will do your best.", "Katherine Johnson"],
  ["Never be limited by other people's limited imaginations.", "Mae Jemison"],
  ["I am changing the things I cannot accept.", "Angela Davis"],
  ["There is no limit to what we, as women, can accomplish.", "Michelle Obama"],
  ["Turn your wounds into wisdom.", "Oprah Winfrey"],
  ["I can be changed by what happens to me, but I refuse to be reduced by it.", "Maya Angelou"],
];

function bloomGreeting() {
  // Time-of-day by US Eastern time, regardless of the Mac's own timezone.
  let hour = 12;
  try {
    hour = parseInt(new Intl.DateTimeFormat("en-US", {
      timeZone: "America/New_York", hour: "2-digit", hour12: false, hourCycle: "h23",
    }).format(new Date()), 10);
  } catch (e) { hour = new Date().getHours(); }
  if (hour >= 5 && hour < 12) return "Good morning";
  if (hour >= 12 && hour < 17) return "Good afternoon";
  return "Good evening";
}

function freshWelcome() {
  const g = $("#welcome-greeting");
  if (g) g.textContent = `${bloomGreeting()}, ${BLOOM_NAME}`;
  const q = BLOOM_QUOTES[Math.floor(Math.random() * BLOOM_QUOTES.length)];
  const qe = $("#welcome-quote"), ae = $("#welcome-author");
  if (qe) qe.textContent = `“${q[0]}”`;
  if (ae) ae.textContent = `— ${q[1]}`;
}
window.freshWelcome = freshWelcome;
freshWelcome();  // populate before the splash fades in

// ---- welcome splash: remove from the DOM once its fade completes ----
(() => {
  const w = $("#welcome");
  if (!w) return;
  w.addEventListener("animationend", (e) => {
    if (e.animationName === "welcome-fade") w.classList.add("done");
  });
  setTimeout(() => w.classList.add("done"), 4000); // failsafe
})();

// ---- boot ----
loadHealth();
loadHealthScore();
checkFDA();
setInterval(loadHealth, 15000);
setInterval(loadHealthScore, 60000);
