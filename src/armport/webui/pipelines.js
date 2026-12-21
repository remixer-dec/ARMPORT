"use strict";

// SR stage pipelines: polls /api/v1/sr-pipelines and drives start/stop/restart.
(() => {
  const list = document.getElementById("pipelines");
  const message = document.getElementById("message");
  const live = document.getElementById("live");
  const POLL_MS = 3000;
  const CYCLE_MS = 2400; // Shared animation cycle (pipelines.css).
  let busy = false;
  let timer = null;
  const openLogs = new Set();

  function el(tag, attributes = {}, children = []) {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(attributes)) {
      if (value === undefined || value === null || value === false) continue;
      if (name === "text") node.textContent = String(value);
      else if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
      else node.setAttribute(name, value === true ? "" : String(value));
    }
    for (const child of [].concat(children)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  // The dashboard CSP (style-src 'self') drops inline style attributes;
  // CSSOM assignments are allowed.
  function bar(percent) {
    const fill = el("i");
    fill.style.width = `${Math.max(0, Math.min(100, percent)).toFixed(1)}%`;
    return fill;
  }

  function show(text, notice = false) {
    message.textContent = text || "";
    message.className = notice ? "pipeline-message notice" : "pipeline-message";
  }

  async function request(url, options = {}) {
    const response = await fetch(url, {
      ...options,
      headers: { Accept: "application/json", ...(options.body ? { "Content-Type": "application/json" } : {}) },
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.message || `${response.status} ${response.statusText}`);
    return body;
  }

  function when(value) {
    if (!value) return "";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
  }

  function duration(stage) {
    if (!stage.started_at) return "";
    const end = stage.ended_at && stage.status !== "running" ? new Date(stage.ended_at) : new Date();
    const seconds = Math.max(0, Math.round((end - new Date(stage.started_at)) / 1000));
    const d = Math.floor(seconds / 86400), h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60), s = seconds % 60;
    return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : m ? `${m}m ${s}s` : `${s}s`;
  }

  // "running 12m 3s" / "took 2h 13m" + when; adopted/approved stages were not run here.
  function timeCell(stage) {
    const span = duration(stage);
    if (stage.status === "running") {
      return [el("strong", { text: span ? `running ${span}` : "running" }), el("br"),
              `since ${when(stage.started_at)}`];
    }
    if (stage.adopted) {
      if (stage.timing_source_run && span) return [el("strong", { text: `took ${span}` }), el("br"),
        `ended ${when(stage.ended_at)}`, el("br"), `reused from ${stage.timing_source_run}`];
      return [el("strong", { text: "adopted" }), el("br"), "not timed"];
    }
    if (stage.approved) return [el("strong", { text: "approved" }), el("br"), "manual step"];
    if (!stage.started_at) return [stage.recovered ? "timing unavailable" : "—"];
    return [el("strong", { text: `${stage.status === "passed" ? "took" : "ran"} ${span}` }), el("br"),
            `ended ${when(stage.ended_at)}`, stage.timing_observed ? " · observed" : ""];
  }

  function stageProgress(stage) {
    const progress = stage.progress;
    if (!progress) return "";
    const parts = [];
    if (progress.phase) parts.push(progress.phase);
    if (typeof progress.progress === "number") parts.push(`${progress.progress.toFixed(1)}%`);
    const done = progress.items_completed ?? progress.completed, total = progress.items_total ?? progress.total;
    if (typeof total === "number" && total > 0) parts.push(`${done}/${total}`);
    if (typeof progress.eta === "number" && progress.eta > 0) parts.push(`ETA ${Math.round(progress.eta / 60)}m`);
    return parts.join(" · ");
  }

  async function act(pipeline, action, payload = {}, confirmText = "") {
    if (busy || (confirmText && !window.confirm(confirmText))) return;
    busy = true;
    show("");
    try {
      await request(`/api/v1/sr-pipelines/${encodeURIComponent(pipeline.id)}/${action}`, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      show(`${pipeline.id}: ${action} accepted`, true);
    } catch (reason) {
      show(`${pipeline.id}: ${reason.message}`);
    } finally {
      busy = false;
      refresh();
    }
  }

  function overall(pipeline) {
    const running = pipeline.stages.find((stage) => stage.status === "running");
    const fraction = running && running.progress && typeof running.progress.progress === "number"
      ? running.progress.progress / 100 : 0;
    return pipeline.total ? 100 * (pipeline.passed + fraction) / pipeline.total : 0;
  }

  function renderStageRow(pipeline, stage) {
    const key = `${pipeline.id}/${stage.id}`;
    const gate = stage.gate || {};
    const canRestart = !pipeline.supervisor_running && !["skipped", "blocked"].includes(stage.status)
      && (stage.status !== "pending" || stage.attempts > 0);
    const resultCell = el("td", { class: "result" }, [
      stage.reason ? el("div", { class: "reason", text: stage.reason }) : null,
      stage.result ? el("div", { text: stage.result }) : null,
      gate.counts ? el("div", { text: Object.entries(gate.counts).map(
        ([label, count]) => `${label} ${count.toLocaleString()}`).join(" · ") }) : null,
      gate.detail ? el("div", { class: "gate", text: `gate: ${gate.decision} · ${gate.detail}` }) : null,
      stage.status === "running" ? el("div", { class: "gate", text: stageProgress(stage) }) : null,
      stage.status === "running" && stage.progress && typeof stage.progress.progress === "number"
        ? el("div", { class: "stage-bar" }, [bar(stage.progress.progress)]) : null,
      stage.log_tail && stage.log_tail.length
        ? el("details", { open: openLogs.has(key) || stage.status === "failed",
                          ontoggle: (event) => event.target.open ? openLogs.add(key) : openLogs.delete(key) }, [
            el("summary", { class: "muted", text: "log tail" }),
            el("pre", { class: "log-tail", text: stage.log_tail.join("\n") }),
          ])
        : null,
    ]);
    return el("tr", { class: stage.status }, [
      el("td", { class: "stage-id" }, [stage.id, el("small", { text: stage.title }),
                                       stage.description ? el("p", { class: "stage-about", text: stage.description }) : null]),
      el("td", {}, [el("span", { class: "status", "data-status": stage.status, text: stage.status }),
                    stage.adopted ? el("span", { class: "adopted", text: stage.timing_source_run ? "reused" : "adopted" }) : null]),
      el("td", { class: "run" }, stage.run
        ? el("a", { href: `/#${new URLSearchParams({ p: pipeline.id, s: stage.id })}`, title: "Show this run's results and logs", text: stage.run })
        : "—"),
      el("td", { class: "time", text: stage.attempts ? String(stage.attempts) : "—" }),
      resultCell,
      el("td", { class: "time" }, timeCell(stage)),
      el("td", {}, [stage.status === "manual" ? el("button", {
        class: "quiet", disabled: pipeline.supervisor_running, title: "Confirm this manual step",
        text: "Approve",
        onclick: () => {
          const note = window.prompt(`Approve ${stage.id}: ${stage.reason}\nNote (what was confirmed):`);
          if (note && note.trim()) act(pipeline, "approve", { stage: stage.id, note });
        },
      }) : el("button", {
        class: "quiet", disabled: !canRestart, title: "Retry this stage; qualification keeps its validated construction and checkpoints",
        text: "Restart",
        onclick: () => act(pipeline, "restart", { stage: stage.id },
          `Restart ${stage.id} and every dependent stage of ${pipeline.id}? Earlier runs are kept.`),
      })]),
    ]);
  }

  function renderPipeline(pipeline) {
    if (pipeline.status === "invalid") {
      return el("section", { class: "panel pipeline-card" }, [
        el("div", { class: "pipeline-top" }, [el("div", {}, [
          el("p", { class: "kicker", text: "invalid definition" }),
          el("h2", { text: pipeline.id }),
          el("p", { class: "reason", text: pipeline.error }),
        ])]),
      ]);
    }
    const running = pipeline.supervisor_running;
    const current = pipeline.stages.find((stage) => stage.status === "running");
    const percent = overall(pipeline);
    const done = pipeline.status === "complete";
    return el("section", { class: "panel pipeline-card" }, [
      el("div", { class: "pipeline-top" }, [
        el("div", {}, [
          el("p", { class: "kicker", text: [pipeline.project ? `project ${pipeline.project}` : "pipeline",
                                            pipeline.graph ? `graph ${pipeline.graph}` : "",
                                            pipeline.queued ? "supervisor queued" : ""].filter(Boolean).join(" · ") }),
          el("h2", { text: pipeline.title || pipeline.id }),
          el("p", { class: "reason", text: current ? `running ${current.id} · ${stageProgress(current)}`
                                                   : (pipeline.stop_reason || "") }),
          ...(pipeline.holds || []).map((hold) => el("p", { class: "hold", "data-state": hold.state,
            text: `${hold.resource} stages ${hold.state === "released" ? "released" : hold.state === "wait" ? "wait" : "held"}: ${hold.detail}` })),
          !running && !pipeline.runnable && (pipeline.blockers || []).length
            ? el("ul", { class: "blockers" }, pipeline.blockers.map((item) =>
                el("li", { text: `${item.stage} — ${item.reason}` })))
            : null,
        ]),
        el("div", { class: "pipeline-actions" }, [
          el("span", { class: "status", "data-status": pipeline.status, text: pipeline.status }),
          el("button", { class: "primary", disabled: running || done || !pipeline.runnable, text: "Start / resume",
                         title: running ? "Supervisor is running" : !pipeline.runnable
                           ? "Nothing can run: see the blockers listed on the left" : "Run every ready stage",
                         onclick: () => act(pipeline, "start") }),
          el("button", { class: "danger", disabled: !running, text: "Stop",
                         onclick: () => act(pipeline, "stop", {}, `Stop ${pipeline.id}? The running stage is interrupted; resuming re-runs it in a new version.`) }),
        ]),
      ]),
      el("div", { class: "pipeline-progress" }, [
        el("div", { class: current ? "progress-track live" : "progress-track" }, [bar(percent)]),
        // The pipeline's "passed" count includes skipped stages.
        el("small", { text: `${pipeline.passed - (pipeline.skipped || 0)} passed`
          + (pipeline.skipped ? ` + ${pipeline.skipped} skipped` : "") + ` of ${pipeline.total} stages`
          + (pipeline.blocked ? ` · ${pipeline.blocked} blocked` : "") + ` · ${percent.toFixed(1)}%` }),
      ]),
      el("div", { class: "stage-rail" }, pipeline.stages.map((stage) =>
        el("span", { class: "stage-chip", "data-status": stage.status, title: `${stage.title}: ${stage.status}${stage.reason ? ` (${stage.reason})` : ""}`, text: stage.id }))),
      el("div", { class: "stage-table-wrap" }, [el("table", { class: "stage-table" }, [
        el("thead", {}, [el("tr", {}, ["Stage", "Status", "Run", "Attempts", "Result", "Time", ""].map((name) => el("th", { text: name })))]),
        el("tbody", {}, pipeline.stages.map((stage) => renderStageRow(pipeline, stage))),
      ])]),
    ]);
  }

  async function refresh() {
    clearTimeout(timer);
    try {
      const document_ = await request("/api/v1/sr-pipelines");
      const pipelines = document_.pipelines || [];
      // Rebuilt rows restart their animations; a negative delay resumes the shared cycle.
      list.style.setProperty("--phase", `-${Math.round(performance.now() % CYCLE_MS)}ms`);
      list.replaceChildren(...(pipelines.length ? pipelines.map(renderPipeline)
        : [el("div", { class: "panel pipeline-empty" }, ["No pipelines yet. ", el("a", { href: "/new-pipeline.html", text: "Create one from an APK" }), "."])]));
      live.classList.add("connected");
      live.lastElementChild.textContent = `updated ${new Date().toLocaleTimeString()}`;
    } catch (reason) {
      live.classList.remove("connected");
      live.lastElementChild.textContent = "disconnected";
      show(reason.message);
    } finally {
      timer = setTimeout(refresh, POLL_MS);
    }
  }

  refresh();
})();
