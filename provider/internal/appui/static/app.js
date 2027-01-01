(() => {
  const TOKEN = window.kuvioToken;
  const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
  const TITLES = {
    overview: ["Overview", "Local compute node control"],
    schedule: ["Schedule", "Weekly availability windows"],
    compute: ["Compute", "Capacity and daily usage limits"],
    account: ["Account", "Connection, credentials, and diagnostics"],
  };

  let state = null;
  let view = "overview";
  let doctorChecks = null;
  let busy = false;

  const $ = (sel) => document.querySelector(sel);
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[c]);
  const fmtUSD = (n) => "$" + Number(n || 0).toFixed(6).replace(/0+$/, "").replace(/\.$/, "") || "$0";
  const fmtGBs = (n) => Number(n || 0).toFixed(2);
  const pct = (used, limit) => limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;

  async function api(path, method = "GET", body) {
    const res = await fetch(path, {
      method,
      headers: { "X-Kuvio-Token": TOKEN, ...(body ? { "Content-Type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) {
      let msg = `Request failed (${res.status})`;
      try { msg = (await res.json()).error || msg; } catch {}
      throw new Error(msg);
    }
    return res.status === 204 ? {} : res.json();
  }

  function toast(message, kind = "") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message;
    $("#toasts").append(el);
    setTimeout(() => el.remove(), 3800);
  }

  async function action(fn, successMsg) {
    if (busy) return;
    busy = true;
    try {
      await fn();
      if (successMsg) toast(successMsg, "ok");
      await load();
    } catch (err) {
      toast(err.message, "error");
      await load();
    } finally {
      busy = false;
    }
  }

  async function load() {
    try {
      state = await api("/api/state");
      render();
    } catch (err) {
      $("#view").innerHTML = `<div class="card card-body"><h2>Unable to load provider state</h2><p class="hint">${esc(err.message)}</p></div>`;
    }
  }

  function renderChrome() {
    const cfg = state.config;
    const running = state.metrics.running;
    $("#page-title").textContent = TITLES[view][0];
    $("#page-sub").textContent = TITLES[view][1];
    $("#endpoint").textContent = `127.0.0.1:${state.port}`;
    $("#foot-version").textContent = `kuvio-provider v${state.version}`;

    const foot = $("#foot-status");
    foot.innerHTML = `<span class="dot ${running ? "on" : "off"}"></span> ${running ? "Node running" : "Node stopped"}`;
    $("#toggle-btn").textContent = running ? "Stop node" : "Start node";
    $("#toggle-btn").className = running ? "btn btn-danger" : "btn btn-primary";
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  }

  function render() {
    renderChrome();
    const host = $("#view");
    if (view === "overview") host.innerHTML = renderOverview();
    else if (view === "schedule") host.innerHTML = renderSchedule();
    else if (view === "compute") host.innerHTML = renderCompute();
    else host.innerHTML = renderAccount();
    bindView();
  }

  function setupBanner() {
    if (state.token_set) return "";
    return `
      <div class="banner banner-accent">
        <div>
          <h2>Connect this machine to Kuvio</h2>
          <p>Create an access token in your hosted console, then add it under <strong>Account</strong> to start contributing compute.</p>
        </div>
        <button class="btn btn-primary" data-action="goto-account">Connect account</button>
      </div>`;
  }

  function renderOverview() {
    const cfg = state.config;
    const m = state.metrics;
    const u = state.usage;
    const earnings = state.earnings || {};
    const running = m.running;
    const statusBadge = running
      ? `<span class="badge badge-ok">● Running</span>`
      : `<span class="badge badge-warn">○ Stopped</span>`;
    const platformStatus = state.platform?.status;
    const routingBadge = platformStatus?.status === "active"
      ? `<span class="badge badge-ok">Active</span>`
      : `<span class="badge badge-warn">${esc(platformStatus?.status || (state.token_set ? "Paused" : "Not connected"))}</span>`;
    const budgetText = u.limit_gb_sec > 0
      ? `${fmtGBs(u.used_gb_sec)} / ${fmtGBs(u.limit_gb_sec)} GB-s`
      : `${fmtGBs(u.used_gb_sec)} GB-s · unlimited`;

    return `
      <div class="stack">
        ${setupBanner()}
        <div class="card">
          <div class="card-head">
            <div>
              <h2>Node status</h2>
              <p class="hint">${esc(cfg.node_name)} · ${esc(cfg.region)} · ${esc(cfg.api_url)}</p>
            </div>
            <div style="display:flex;gap:8px;align-items:center">${statusBadge}${routingBadge}</div>
          </div>
          <div class="card-body">
            <div class="grid-2">
              <div>
                <p class="hint">${running ? "This node is heartbeating and claiming jobs inside your published windows." : "Start the node to register this machine and claim available jobs."}</p>
                ${m.last_error ? `<p class="hint" style="color:var(--red);margin-top:8px">Last error: ${esc(m.last_error)}</p>` : ""}
                <div class="form-actions">
                  <button class="btn ${running ? "btn-danger" : "btn-primary"}" data-action="toggle">${running ? "Stop node" : "Start node"}</button>
                  <button class="btn btn-secondary" data-action="goto-schedule">Edit schedule</button>
                  <button class="btn btn-secondary" data-action="goto-compute">Compute limits</button>
                </div>
              </div>
              <div class="kv-list">
                <div class="kv-row"><span class="kv-key">Active jobs</span><span class="kv-val mono">${m.active_jobs} / ${m.capacity}</span></div>
                <div class="kv-row"><span class="kv-key">Last heartbeat</span><span class="kv-val mono">${m.last_heartbeat ? esc(new Date(m.last_heartbeat).toLocaleTimeString()) : "—"}</span></div>
                <div class="kv-row"><span class="kv-key">Daily compute (${esc(u.date)})</span><span class="kv-val mono">${budgetText}</span></div>
                <div class="kv-row"><span class="kv-key">Available earnings</span><span class="kv-val mono">${fmtUSD(earnings.available_usd)}</span></div>
              </div>
            </div>
          </div>
        </div>

        <div class="grid-4">
          <div class="card card-body"><p class="metric-label">Jobs today</p><p class="metric-value">${u.jobs}</p><p class="metric-sub">${u.errors} failed</p></div>
          <div class="card card-body"><p class="metric-label">Compute used</p><p class="metric-value">${fmtGBs(u.used_gb_sec)}</p><p class="metric-sub">GB-seconds today</p></div>
          <div class="card card-body"><p class="metric-label">Concurrency</p><p class="metric-value">${cfg.max_concurrent_jobs}</p><p class="metric-sub">max local jobs</p></div>
          <div class="card card-body"><p class="metric-label">Lifetime earnings</p><p class="metric-value">${fmtUSD(earnings.total_earnings_usd)}</p><p class="metric-sub">70% revenue share</p></div>
        </div>

        <div class="card">
          <div class="card-head"><h2>Recent activity</h2><span class="hint">${(state.activity || []).length} events</span></div>
          <div class="card-body">
            ${(state.activity || []).length === 0 ? `<p class="hint">No activity yet.</p>` : `
              <ul class="activity">${state.activity.slice(0, 12).map((e) => `
                <li><time>${esc(new Date(e.time).toLocaleTimeString())}</time><span class="msg ${esc(e.level)}">${esc(e.message)}</span></li>
              `).join("")}</ul>`}
          </div>
        </div>
      </div>`;
  }

  function renderSchedule() {
    const schedules = state.schedules || [];
    const todayIdx = (new Date().getDay() + 6) % 7;
    const status = state.platform?.status;
    const rows = DAYS.map((day, idx) => {
      const windows = schedules.filter((s) => (s.day_of_week || s.day) === day);
      const bars = windows.map((s) => {
        const [sh, sm] = String(s.start_time).split(":").map(Number);
        const [eh, em] = String(s.end_time).split(":").map(Number);
        const left = (sh * 60 + sm) / 1440 * 100;
        const width = ((eh * 60 + em) - (sh * 60 + sm)) / 1440 * 100;
        return `<span style="left:${left}%;width:${width}%"></span>`;
      }).join("");
      return `
        <div class="day-row">
          <div class="day-name ${idx === todayIdx ? "today" : ""}">${day}${idx === todayIdx ? " · today" : ""}</div>
          <div>
            <div class="timeline">${bars}</div>
            <div class="window-chips">${windows.length ? windows.map((w) => esc(w.start_time + "–" + w.end_time)).join(" · ") : "Unavailable"}</div>
          </div>
          <div>${windows.map((w) => `<button class="btn btn-ghost btn-sm" data-action="del-window" data-id="${esc(w.id)}" title="Remove window">✕</button>`).join("")}</div>
        </div>`;
    }).join("");

    return `
      <div class="stack">
        ${setupBanner()}
        <div class="card">
          <div class="card-head">
            <div><h2>Weekly availability</h2><p class="hint">Jobs only route to this node during published windows on the current weekday.</p></div>
            <div style="display:flex;gap:8px">
              <button class="btn btn-secondary btn-sm" data-action="preset" data-preset="24/7">24/7</button>
              <button class="btn btn-secondary btn-sm" data-action="preset" data-preset="weekdays">Weekdays 9–6</button>
              <button class="btn btn-secondary btn-sm" data-action="preset" data-preset="clear">Clear all</button>
            </div>
          </div>
          <div class="card-body">${rows}</div>
        </div>

        <div class="grid-2">
          <div class="card">
            <div class="card-head"><h2>Add a window</h2></div>
            <div class="card-body">
              <form id="schedule-form" class="form-row">
                <div class="field"><label for="sch-day">Day</label>
                  <select id="sch-day" name="day">${DAYS.map((d, i) => `<option ${i === todayIdx ? "selected" : ""}>${d}</option>`).join("")}</select>
                </div>
                <div class="field"><label for="sch-start">Start</label><input id="sch-start" name="start" type="time" value="09:00" required /></div>
                <div class="field"><label for="sch-end">End</label><input id="sch-end" name="end" type="time" value="17:00" required /></div>
                <button class="btn btn-primary" type="submit">Add window</button>
              </form>
              <p class="hint" style="margin-top:12px">Overlapping windows on the same day are rejected. Touching windows are allowed.</p>
            </div>
          </div>
          <div class="card">
            <div class="card-head"><h2>Routing status</h2>${status?.status === "active" ? `<span class="badge badge-ok">Active</span>` : `<span class="badge badge-warn">${esc(status?.status || (state.token_set ? "Paused" : "Not connected"))}</span>`}</div>
            <div class="card-body">
              <p class="hint">Pausing keeps your schedules and history but stops new executions from routing to your nodes.</p>
              <div class="form-actions">
                <button class="btn btn-secondary" data-action="pause" ${status?.status === "paused" ? "disabled" : ""}>Pause routing</button>
                <button class="btn btn-primary" data-action="resume" ${status?.status === "active" ? "disabled" : ""}>Resume routing</button>
              </div>
            </div>
          </div>
        </div>
      </div>`;
  }

  function renderCompute() {
    const cfg = state.config;
    const u = state.usage;
    const fill = pct(u.used_gb_sec, u.limit_gb_sec);
    return `
      <div class="stack">
        ${setupBanner()}
        <div class="card">
          <div class="card-head"><h2>Compute allowance</h2><span class="badge badge-neutral">${u.limit_gb_sec > 0 ? `${fmtGBs(u.limit_gb_sec)} GB-s / day` : "Unlimited"}</span></div>
          <div class="card-body">
            <p class="hint">Today's usage resets at 00:00 UTC. Once the daily budget is exhausted, this agent stops claiming jobs until tomorrow.</p>
            <div class="bar"><span style="width:${fill}%"></span></div>
            <p class="hint" style="margin-top:8px"><strong>${fmtGBs(u.used_gb_sec)} GB-s</strong> used${u.limit_gb_sec > 0 ? ` of ${fmtGBs(u.limit_gb_sec)} (${fill}%)` : ""} · ${u.jobs} jobs · ${u.errors} failed</p>
          </div>
        </div>

        <div class="card">
          <div class="card-head"><h2>Node capacity &amp; limits</h2><p class="hint">Applied to the node on save</p></div>
          <div class="card-body">
            <form id="compute-form">
              <div class="grid-2" style="gap:16px">
                <div class="field"><label for="c-name">Node name</label><input id="c-name" name="node_name" value="${esc(cfg.node_name)}" required /></div>
                <div class="field"><label for="c-region">Region label</label><input id="c-region" name="region" value="${esc(cfg.region)}" placeholder="home, eu-west…" /></div>
                <div class="field"><label for="c-cpu">CPU cores advertised</label><input id="c-cpu" name="cpu_cores" type="number" min="1" max="128" value="${cfg.cpu_cores}" required /><small>Shown in your hosted node list.</small></div>
                <div class="field"><label for="c-mem">Memory per job (MB)</label><input id="c-mem" name="memory_mb" type="number" min="64" max="65536" step="64" value="${cfg.memory_mb}" required /><small>Also used to calculate GB-seconds consumed.</small></div>
                <div class="field"><label for="c-conc">Max concurrent jobs</label><input id="c-conc" name="max_concurrent_jobs" type="number" min="1" max="16" value="${cfg.max_concurrent_jobs}" required /><small>Hard cap on functions executing on this machine at once.</small></div>
                <div class="field"><label for="c-budget">Daily compute budget (GB-s)</label><input id="c-budget" name="daily_compute_limit_gb_sec" type="number" min="0" step="0.1" value="${cfg.daily_compute_limit_gb_sec}" /><small>0 means unlimited. Example: 2 cores × 1 GB × 3600 s = 3600 GB-s/hour.</small></div>
                <div class="field"><label for="c-poll">Poll interval (ms)</label><input id="c-poll" name="poll_ms" type="number" min="100" max="30000" step="100" value="${cfg.poll_ms}" required /><small>How often the agent checks for work.</small></div>
              </div>
              <div class="form-actions">
                <button class="btn btn-primary" type="submit">Save compute settings</button>
                <span class="hint" style="margin-left:8px">${state.metrics.running ? "The node will restart briefly to apply changes." : "Saved locally; starts when the node starts."}</span>
              </div>
            </form>
          </div>
        </div>
      </div>`;
  }

  function renderAccount() {
    const cfg = state.config;
    const checks = doctorChecks || [];
    return `
      <div class="stack">
        <div class="card">
          <div class="card-head"><h2>Connection</h2>${state.token_set ? `<span class="badge badge-ok">Token configured</span>` : `<span class="badge badge-warn">Not connected</span>`}</div>
          <div class="card-body">
            <ol class="steps" style="margin-bottom:18px">
              <li>Sign in at <a href="https://kuvio.dev/app/tokens" target="_blank" rel="noopener">kuvio.dev/app/tokens</a> and create a provider access token.</li>
              <li>Paste the token below and save. The agent validates it and registers this machine.</li>
              <li>Set your schedule and compute allowance, then start the node.</li>
            </ol>
            <form id="account-form">
              <div class="grid-2" style="gap:16px">
                <div class="field"><label for="a-url">API URL</label><input id="a-url" name="api_url" value="${esc(cfg.api_url)}" required /></div>
                <div class="field"><label for="a-token">Access token</label><input id="a-token" name="token" type="password" placeholder="${state.token_set ? "Already configured — paste to replace" : "Paste provider token"}" autocomplete="off" /></div>
              </div>
              <div class="form-actions"><button class="btn btn-primary" type="submit">Save &amp; validate</button></div>
            </form>
            <p class="hint" style="margin-top:12px">Config is stored at <code class="code-inline">${esc(state.config_path)}</code> with mode 0600.</p>
            ${state.platform_error ? `<p class="hint" style="color:var(--red);margin-top:8px">API error: ${esc(state.platform_error)}</p>` : ""}
          </div>
        </div>

        <div class="card">
          <div class="card-head"><h2>Diagnostics</h2><button class="btn btn-secondary btn-sm" data-action="doctor">Run checks</button></div>
          <div class="card-body">
            ${checks.length === 0 ? `<p class="hint">Run diagnostics to verify API connectivity, token validity, availability windows, and online nodes.</p>` : `
              <ul class="checks">${checks.map((c) => `
                <li><span class="dot ${c.ok ? "on" : "err"}"></span><span>${esc(c.label)}</span><span class="check-detail">${esc(c.detail)}</span></li>
              `).join("")}</ul>`}
          </div>
        </div>

        <div class="card">
          <div class="card-head"><h2>Install &amp; service details</h2></div>
          <div class="card-body">
            <p class="hint">The installer downloads a signed-checksum binary for your platform from <code class="code-inline">https://kuvio.dev/downloads/</code>. Use <code class="code-inline">kuvio-provider app</code> to reopen this dashboard, or <code class="code-inline">kuvio-provider doctor</code> from the terminal.</p>
          </div>
        </div>
      </div>`;
  }

  function bindView() {
    const scheduleForm = $("#schedule-form");
    if (scheduleForm) scheduleForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const f = new FormData(scheduleForm);
      action(() => api("/api/schedules", "POST", {
        day_of_week: f.get("day"), start_time: f.get("start"), end_time: f.get("end"),
      }), "Availability window added");
    });

    const computeForm = $("#compute-form");
    if (computeForm) computeForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const f = new FormData(computeForm);
      action(() => api("/api/config", "PUT", {
        node_name: f.get("node_name"),
        region: f.get("region"),
        cpu_cores: Number(f.get("cpu_cores")),
        memory_mb: Number(f.get("memory_mb")),
        max_concurrent_jobs: Number(f.get("max_concurrent_jobs")),
        daily_compute_limit_gb_sec: Number(f.get("daily_compute_limit_gb_sec")),
        poll_ms: Number(f.get("poll_ms")),
      }), "Compute settings saved");
    });

    const accountForm = $("#account-form");
    if (accountForm) accountForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const f = new FormData(accountForm);
      const body = { api_url: f.get("api_url") };
      if (f.get("token")) body.token = f.get("token");
      action(async () => {
        await api("/api/config", "PUT", body);
        doctorChecks = null;
      }, "Connection saved");
    });
  }

  document.addEventListener("click", (e) => {
    const nav = e.target.closest(".nav-item");
    if (nav) { view = nav.dataset.view; render(); return; }
    const btn = e.target.closest("[data-action]");
    if (!btn) return;
    const act = btn.dataset.action;
    if (act.startsWith("goto-")) { view = act.slice(5); render(); return; }
    if (act === "toggle" || btn.id === "toggle-btn") {
      const running = state?.metrics.running;
      action(() => api(`/api/agent/${running ? "stop" : "start"}`, "POST", {}),
        running ? "Node stopped" : "Node started");
    } else if (act === "del-window") {
      action(() => api("/api/schedules/" + encodeURIComponent(btn.dataset.id), "DELETE"), "Window removed");
    } else if (act === "preset") {
      action(() => api("/api/schedules", "POST", { preset: btn.dataset.preset }), "Schedule updated");
    } else if (act === "pause" || act === "resume") {
      action(() => api(`/api/status/${act}`, "POST", {}), act === "pause" ? "Routing paused" : "Routing resumed");
    } else if (act === "doctor" || btn.id === "doctor-btn") {
      action(async () => { doctorChecks = (await api("/api/doctor")).checks; view = "account"; });
    }
  });

  load();
  setInterval(() => {
    if (!state) return;
    const editing = ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement?.tagName);
    if (!editing || view === "overview" || view === "schedule") load();
  }, 4000);
})();
