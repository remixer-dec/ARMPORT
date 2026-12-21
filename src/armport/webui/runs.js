"use strict";

// SR runs: every pipeline stage, its attempts and the runs it produced, with
// each run's gate, logs and result documents drawn as figures.
(() => {
  const $ = (selector) => document.querySelector(selector);
  const pipelineSelect = $("#pipeline");
  const summary = $("#pipeline-summary");
  const filter = $("#filter");
  const stagesElement = $("#stages");
  const others = $("#others");
  const otherList = $("#other-list");
  const runElement = $("#run");
  const live = $("#live");
  const message = $("#message");
  const POLL_MS = 15000;
  const PASS = new Set(["pass", "passed", "qualified", "complete", "completed", "ok", "success", "succeeded", "ready", "linked", "packaged", "true", "match", "matched"]);
  const FAIL = new Set(["fail", "failed", "stop", "error", "rejected", "mismatch", "blocked", "false", "invalid", "missing"]);
  const PATH_KEY = /(^|_)(dir|directory|path|root|file|child|source|log|url)$/;
  const SKIP_KEY = /(^|_)(schema|version|sha256|sha|hash|digest|seed|pid|port|id)$|_sha256$|_hash$|_id$/;

  let documentRuns = null;
  let selection = { pipeline: "", stage: "", ref: "" };
  let detailToken = 0;
  let timer = null;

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

  async function getJson(url) {
    const response = await fetch(url, { headers: { Accept: "application/json" } });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.message || `${response.status} ${response.statusText}`);
    return body;
  }

  function showError(reason) {
    message.textContent = reason instanceof Error ? reason.message : String(reason);
    message.hidden = false;
    window.setTimeout(() => { message.hidden = true; }, 7000);
  }

  const humanize = (value) => String(value ?? "").replaceAll("_", " ").replaceAll("-", " ");
  const number = (value) => Number.isInteger(value) ? value.toLocaleString() : Number(value).toLocaleString(undefined, { maximumFractionDigits: 2 });
  function when(value) {
    if (!value) return "";
    const date = typeof value === "number" ? new Date(value * 1000) : new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
  }
  function seconds(total) {
    const value = Math.max(0, Math.round(total));
    const d = Math.floor(value / 86400), h = Math.floor((value % 86400) / 3600), m = Math.floor((value % 3600) / 60), s = value % 60;
    return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : m ? `${m}m ${s}s` : `${s}s`;
  }
  function span(start, end) {
    if (!start || !end) return "";
    return seconds((new Date(end) - new Date(start)) / 1000);
  }
  function bytes(value) {
    const amount = Number(value || 0);
    if (amount < 1024) return `${amount} B`;
    if (amount < 1024 ** 2) return `${(amount / 1024).toFixed(1)} KiB`;
    if (amount < 1024 ** 3) return `${(amount / 1024 ** 2).toFixed(1)} MiB`;
    return `${(amount / 1024 ** 3).toFixed(2)} GiB`;
  }
  function verdict(value) {
    const key = String(value ?? "").toLowerCase();
    return PASS.has(key) ? "pass" : FAIL.has(key) ? "fail" : "other";
  }
  function badge(value) {
    const state = verdict(value);
    return el("span", { class: `verdict ${state}` }, [el("i", { text: state === "pass" ? "✓" : state === "fail" ? "✕" : "•" }), String(value)]);
  }
  function bar(percent, state = "") {
    const fill = el("i", { class: state });
    fill.style.width = `${Math.max(0, Math.min(100, percent)).toFixed(2)}%`;
    return el("div", { class: "figure-track" }, [fill]);
  }

  // -- Result documents as figures -------------------------------------------------
  const RATIO_PAIRS = [["numerator", "denominator"], ["accepted_numerator", "accepted_denominator"],
    ["passed", "total"], ["completed", "total"], ["covered", "total"], ["qualified", "denominator"],
    ["accepted", "total"], ["actual", "expected"], ["numerator", "expected"]];

  function analyze(document) {
    const found = { verdicts: [], stats: [], ratios: [], counts: [], checks: [], facts: [], lists: [] };
    const label = (path) => path.slice(-2).map(humanize).join(" · ");
    function walk(value, path, depth) {
      if (Array.isArray(value)) {
        const records = value.filter((item) => item && typeof item === "object" && !Array.isArray(item));
        const named = records.length === value.length && value.length <= 8 && depth < 3
          && records.every((item) => typeof (item.library ?? item.name ?? item.stage ?? item.id) === "string");
        // A few named records (one per library, stage...) are drawn one by one.
        if (named) records.forEach((item) => walk(item, [...path, item.library ?? item.name ?? item.stage ?? item.id], depth + 1));
        else if (records.length) found.lists.push({ label: label(path), count: value.length });
        return;
      }
      if (!value || typeof value !== "object") return;
      let entries = Object.entries(value);
      for (const [a, b] of RATIO_PAIRS) {
        if (typeof value[a] === "number" && typeof value[b] === "number" && value[b] > 0) {
          found.ratios.push({ label: label(path) || humanize(a), numerator: value[a], denominator: value[b] });
          entries = entries.filter(([name]) => name !== a && name !== b);
          break;
        }
      }
      const objects = entries.filter(([, item]) => item && typeof item === "object" && !Array.isArray(item));
      if (objects.length >= 2 && objects.length === entries.length && objects.every(([, item]) => typeof (item.status ?? item.decision) === "string")) {
        found.checks.push({ label: label(path) || "checks", items: objects.map(([name, item]) => ({ name, status: item.status ?? item.decision, detail: item.detail ?? item.reason ?? "" })) });
        return;
      }
      const numeric = entries.filter(([name, item]) => typeof item === "number" && !SKIP_KEY.test(name));
      if (numeric.length >= 3 && numeric.length === entries.length && depth > 0) {
        found.counts.push({ label: label(path), items: numeric });
        return;
      }
      for (const [name, item] of entries) {
        const here = [...path, name];
        if (/^(decision|status|result|verdict|outcome)$/.test(name) && typeof item === "string" && item.length <= 40) {
          found.verdicts.push({ label: depth ? label(here) : humanize(name), value: item });
        } else if (typeof item === "number" && !SKIP_KEY.test(name)) {
          found.stats.push({ label: label(here), value: item, name, depth });
        } else if (typeof item === "boolean") {
          found.facts.push({ label: label(here), value: item ? "yes" : "no" });
        } else if (typeof item === "string" && !SKIP_KEY.test(name) && !PATH_KEY.test(name) && item.length <= 90 && !/^[0-9a-f]{24,}$/i.test(item)) {
          found.facts.push({ label: label(here), value: item });
        } else if (item && typeof item === "object" && depth < 4) {
          walk(item, here, depth + 1);
        }
      }
    }
    walk(document, [], 0);
    return found;
  }

  function statValue(stat) {
    if (/seconds$/.test(stat.name)) return seconds(stat.value);
    if (/bytes$/.test(stat.name)) return bytes(stat.value);
    return number(stat.value);
  }

  function figure(path, document) {
    const found = analyze(document);
    const parts = [];
    if (found.verdicts.length) parts.push(el("div", { class: "figure-verdicts" }, found.verdicts.slice(0, 6).map((item) =>
      el("span", { class: "figure-verdict", title: item.label }, [badge(item.value), el("small", { text: item.label })]))));
    for (const ratio of found.ratios.slice(0, 6)) {
      const percent = 100 * ratio.numerator / ratio.denominator;
      parts.push(el("div", { class: "figure-ratio", title: `${number(ratio.numerator)} of ${number(ratio.denominator)}` }, [
        el("div", { class: "figure-ratio-head" }, [el("span", { text: ratio.label }),
          el("b", { text: `${number(ratio.numerator)} / ${number(ratio.denominator)}` }), el("small", { text: ratio.numerator === ratio.denominator || percent === 0 ? `${percent.toFixed(0)}%` : `${(Math.floor(percent * 100) / 100).toFixed(2)}%` })]),
        bar(percent, percent >= 100 ? "full" : ""),
      ]));
    }
    const stats = found.stats.sort((a, b) => a.depth - b.depth).slice(0, 12);
    if (stats.length) parts.push(el("div", { class: "figure-stats" }, stats.map((stat) =>
      el("div", { title: `${stat.label}: ${stat.value}` }, [el("strong", { text: statValue(stat) }), el("span", { text: stat.label })]))));
    for (const group of found.checks.slice(0, 4)) {
      parts.push(el("div", { class: "figure-block" }, [el("p", { class: "figure-label", text: group.label }),
        el("ul", { class: "figure-checks" }, group.items.map((item) => el("li", { class: verdict(item.status), title: item.detail ? String(item.detail) : null }, [
          el("i", { text: verdict(item.status) === "pass" ? "✓" : verdict(item.status) === "fail" ? "✕" : "–" }),
          el("span", { text: humanize(item.name) }), el("small", { text: item.status }),
        ])))]));
    }
    for (const group of found.counts.slice(0, 5)) {
      const items = [...group.items].sort((a, b) => b[1] - a[1]);
      const top = Math.max(...items.map(([, value]) => Math.abs(value)), 1);
      const shown = items.slice(0, 10);
      parts.push(el("div", { class: "figure-block" }, [el("p", { class: "figure-label", text: group.label }),
        el("div", { class: "figure-bars" }, shown.map(([name, value]) => el("div", { class: "figure-bar", title: `${humanize(name)}: ${number(value)}` }, [
          el("span", { text: humanize(name) }), bar(100 * Math.abs(value) / top), el("b", { text: /seconds$/.test(group.label) ? seconds(value) : number(value) }),
        ]))),
        items.length > shown.length ? el("small", { class: "muted", text: `+${items.length - shown.length} more` }) : null]));
    }
    if (found.facts.length || found.lists.length) {
      parts.push(el("dl", { class: "figure-facts" }, [
        ...found.facts.slice(0, 10).map((item) => el("div", {}, [el("dt", { text: item.label }), el("dd", { text: item.value })])),
        ...found.lists.slice(0, 6).map((item) => el("div", {}, [el("dt", { text: item.label }), el("dd", { text: `${number(item.count)} records` })])),
      ]));
    }
    const raw = JSON.stringify(document, null, 2);
    return el("article", { class: "panel figure-card" }, [
      el("header", {}, [el("h4", { text: path.split("/").pop() }), el("small", { class: "mono", text: path })]),
      ...(parts.length ? parts : [el("p", { class: "muted", text: "No numbers or decisions in this document." })]),
      el("details", { class: "figure-raw" }, [el("summary", { text: "JSON" }),
        el("pre", { text: raw.length > 40000 ? `${raw.slice(0, 40000)}\n…` : raw })]),
    ]);
  }

  // -- Sidebar ------------------------------------------------------------------------
  const currentPipeline = () => documentRuns?.pipelines.find((item) => item.id === selection.pipeline) || null;

  function writeHash() {
    const params = new URLSearchParams();
    if (selection.pipeline) params.set("p", selection.pipeline);
    if (selection.stage) params.set("s", selection.stage);
    if (selection.ref) params.set("r", selection.ref);
    history.replaceState(null, "", `#${params}`);
  }

  function readHash() {
    const params = new URLSearchParams(location.hash.slice(1));
    selection = { pipeline: params.get("p") || "", stage: params.get("s") || "", ref: params.get("r") || "" };
  }

  function select(stage, ref) {
    selection.stage = stage || "";
    selection.ref = ref || "";
    writeHash();
    renderSidebar();
    loadRun();
  }

  function attemptButton(stage, attempt) {
    const active = attempt.ref && attempt.ref === selection.ref;
    return el("button", {
      class: `runs-attempt${active ? " selected" : ""}${attempt.exists ? "" : " gone"}`, disabled: !attempt.ref,
      title: attempt.exists ? attempt.result || "" : "Run directory was deleted",
      onclick: () => select(stage.id, attempt.ref),
    }, [
      el("span", { class: "mono", text: attempt.run || "no directory" }),
      el("small", {}, [attempt.decision ? badge(attempt.decision) : el("span", { class: "muted", text: attempt.exit_code == null ? "unfinished" : `exit ${attempt.exit_code}` }),
        ` #${attempt.attempt ?? "?"} · ${when(attempt.ended_at || attempt.started_at)}${attempt.exists ? "" : " · deleted"}${attempt.adopted ? " · adopted" : ""}`]),
    ]);
  }

  function renderSidebar() {
    const pipeline = currentPipeline();
    if (!pipeline) return;
    const query = filter.value.trim().toLowerCase();
    const matches = (stage) => !query || stage.id.toLowerCase().includes(query) || (stage.title || "").toLowerCase().includes(query)
      || stage.attempts.some((attempt) => (attempt.run || "").toLowerCase().includes(query));
    summary.textContent = pipeline.status === "invalid" ? pipeline.error
      : `${pipeline.status} · ${pipeline.passed}/${pipeline.total} done${pipeline.skipped ? ` (${pipeline.skipped} skipped)` : ""} · runs in ${pipeline.runs_root}`;
    stagesElement.replaceChildren(...pipeline.stages.filter(matches).map((stage) => {
      const open = stage.id === selection.stage;
      return el("div", { class: `runs-stage${open ? " open" : ""}` }, [
        el("button", { class: "runs-stage-head", onclick: () => select(stage.id, stage.ref || stage.attempts.find((item) => item.ref)?.ref) }, [
          el("span", { class: "stage-chip", "data-status": stage.status, text: stage.id }),
          el("small", { class: "mono", text: stage.run || (stage.attempts.length ? "" : humanize(stage.status)) }),
          stage.attempts.length ? el("em", { text: `${stage.attempts.length}×`, title: `${stage.attempts.length} attempts` }) : null,
        ]),
        open && stage.attempts.length ? el("div", { class: "runs-attempts" }, stage.attempts.map((attempt) => attemptButton(stage, attempt))) : null,
      ]);
    }));
    const otherRuns = pipeline.other_runs.filter((item) => !query || item.run.toLowerCase().includes(query));
    others.hidden = !pipeline.other_runs.length;
    others.querySelector("summary").textContent = `Runs not attached to a stage (${otherRuns.length})`;
    otherList.replaceChildren(...otherRuns.slice(0, 300).map((item) => el("button", {
      class: `runs-attempt${item.ref === selection.ref ? " selected" : ""}`, onclick: () => select("", item.ref),
    }, [el("span", { class: "mono", text: item.run }), el("small", { text: when(item.modified) })])));
  }

  // -- Run view -----------------------------------------------------------------------
  function stageRecord() {
    return currentPipeline()?.stages.find((stage) => stage.id === selection.stage) || null;
  }

  async function loadRun() {
    const token = ++detailToken;
    if (!selection.ref) {
      const stage = stageRecord();
      runElement.replaceChildren(el("div", { class: "panel runs-empty" }, stage
        ? [el("span", { class: "stage-chip", "data-status": stage.status, text: stage.id }), ` has not produced a run yet: ${stage.reason || humanize(stage.status)}.`]
        : "Choose a stage or a run on the left."));
      return;
    }
    runElement.replaceChildren(el("div", { class: "panel runs-empty", text: "Loading run…" }));
    try {
      const params = new URLSearchParams({ ref: selection.ref });
      if (selection.stage) params.set("stage", selection.stage);
      const detail = await getJson(`/api/v1/sr-runs/detail?${params}`);
      if (token !== detailToken) return;
      renderRun(detail);
    } catch (reason) {
      if (token === detailToken) runElement.replaceChildren(el("div", { class: "panel runs-empty", text: reason.message }));
    }
  }

  function renderRun(detail) {
    const stage = stageRecord();
    const use = detail.used_by.find((item) => item.stage === selection.stage && item.current)
      || [...detail.used_by].reverse().find((item) => item.stage === selection.stage) || detail.used_by[detail.used_by.length - 1];
    const gate = stage && stage.ref === detail.ref ? stage.gate : null;
    const header = el("section", { class: "panel runs-head" }, [
      el("div", {}, [
        el("p", { class: "kicker", text: use ? `${use.pipeline} · ${use.stage} · attempt ${use.attempt}` : "not attached to a pipeline stage" }),
        el("h2", { class: "mono", text: detail.run }),
        el("p", { class: "muted mono", text: detail.ref }),
        stage && stage.ref === detail.ref && stage.reason ? el("p", { class: "runs-reason", text: stage.reason }) : null,
        use?.result ? el("p", { class: "runs-result mono", text: use.result }) : null,
      ]),
      el("div", { class: "runs-head-side" }, [
        use?.decision ? badge(use.decision) : stage && stage.ref === detail.ref ? el("span", { class: "status", "data-status": stage.status, text: stage.status }) : null,
        el("dl", { class: "runs-times" }, [
          use?.started_at ? el("div", {}, [el("dt", { text: "started" }), el("dd", { text: when(use.started_at) })]) : null,
          use?.ended_at ? el("div", {}, [el("dt", { text: "took" }), el("dd", { text: span(use.started_at, use.ended_at) })]) : null,
          !use && detail.modified ? el("div", {}, [el("dt", { text: "modified" }), el("dd", { text: when(detail.modified) })]) : null,
        ]),
      ]),
    ]);
    const sections = [header];
    const stagesUsing = [...new Map(detail.used_by.map((item) => [`${item.pipeline}/${item.stage}`, item])).values()];
    if (stagesUsing.length > 1) {
      sections.push(el("section", { class: "runs-used" }, [el("span", { class: "muted", text: "Also used by" }),
        ...stagesUsing.filter((item) => item.stage !== selection.stage).map((item) => el("button", {
          class: "stage-chip", "data-status": verdict(item.decision) === "pass" ? "passed" : verdict(item.decision) === "fail" ? "failed" : "pending",
          title: item.result || "", onclick: () => { selection.pipeline = item.pipeline; pipelineSelect.value = item.pipeline; select(item.stage, detail.ref); },
          text: item.stage,
        }))]));
    }
    if (gate && gate.counts && Object.keys(gate.counts).length) {
      sections.push(figure("pipeline gate", { decision: gate.decision, detail: gate.detail, counts: gate.counts }));
    }
    if (!detail.exists) sections.push(el("div", { class: "panel runs-empty", text: "This run directory no longer exists; only the pipeline record remains." }));
    const figures = el("div", { class: "figure-grid" }, detail.documents.map((item) => figure(item.path, item.document)));
    if (detail.documents.length) sections.push(el("h3", { class: "runs-section", text: "Results" }), figures);
    const loaded = new Set(detail.documents.map((item) => item.path));
    const more = detail.results.filter((item) => !loaded.has(item.path));
    if (more.length) {
      sections.push(el("div", { class: "runs-more" }, [el("span", { class: "muted", text: "More results" }),
        ...more.map((item) => el("button", { class: "quiet", title: bytes(item.size), text: item.path, onclick: async (event) => {
          const button = event.currentTarget;
          button.disabled = true;
          try {
            const result = await getJson(`/api/v1/sr-runs/result?${new URLSearchParams({ ref: detail.ref, path: item.path })}`);
            figures.prepend(figure(result.path, result.document));
            if (!figures.isConnected) runElement.insertBefore(figures, button.parentElement);
            button.remove();
          } catch (reason) { showError(reason); button.disabled = false; }
        } }))]));
    }
    if (detail.logs.length) {
      sections.push(el("h3", { class: "runs-section", text: "Logs" }));
      const failed = use && verdict(use.decision) !== "pass";
      sections.push(...detail.logs.map((log, index) => el("details", { class: "panel runs-log", open: failed && index === 0 }, [
        el("summary", {}, [el("span", { class: "mono", text: log.name }), el("small", { class: "muted", text: ` ${bytes(log.size)} · last ${log.lines.length} lines` })]),
        el("pre", { class: "log-tail", text: log.lines.join("\n") }),
      ])));
    }
    runElement.replaceChildren(...sections);
  }

  // -- Data ---------------------------------------------------------------------------
  async function refresh(first = false) {
    window.clearTimeout(timer);
    try {
      documentRuns = await getJson("/api/v1/sr-runs");
      const pipelines = documentRuns.pipelines;
      if (!pipelines.length) {
        runElement.replaceChildren(el("div", { class: "panel runs-empty" }, ["No SR pipelines yet. ", el("a", { href: "/new-pipeline.html", text: "Create one from an APK" }), "."]));
        return;
      }
      if (!pipelines.some((item) => item.id === selection.pipeline)) {
        selection = { pipeline: (pipelines.find((item) => item.stages.some((stage) => stage.attempts.length)) || pipelines[0]).id, stage: "", ref: "" };
      }
      pipelineSelect.replaceChildren(...pipelines.map((item) => el("option", { value: item.id, text: `${item.title || item.id} · ${item.status}` })));
      pipelineSelect.value = selection.pipeline;
      if (first && !selection.ref) {
        const pipeline = currentPipeline();
        const focus = pipeline.stages.find((stage) => stage.id === selection.stage)
          || pipeline.stages.find((stage) => stage.status === "running") || pipeline.stages.find((stage) => stage.status === "failed")
          || [...pipeline.stages].reverse().find((stage) => stage.ref);
        if (focus) { selection.stage = focus.id; selection.ref = focus.ref || ""; writeHash(); }
      }
      renderSidebar();
      if (first) loadRun();
      live.classList.add("connected");
      live.lastElementChild.textContent = `updated ${new Date().toLocaleTimeString()}`;
    } catch (reason) {
      live.classList.remove("connected");
      live.lastElementChild.textContent = "disconnected";
      showError(reason);
    } finally {
      timer = window.setTimeout(refresh, POLL_MS);
    }
  }

  pipelineSelect.addEventListener("change", () => {
    selection = { pipeline: pipelineSelect.value, stage: "", ref: "" };
    const pipeline = currentPipeline();
    const focus = pipeline && ([...pipeline.stages].reverse().find((stage) => stage.ref));
    if (focus) { selection.stage = focus.id; selection.ref = focus.ref; }
    writeHash();
    renderSidebar();
    loadRun();
  });
  filter.addEventListener("input", renderSidebar);
  window.addEventListener("hashchange", () => {
    readHash();
    const stage = stageRecord();
    if (stage && !selection.ref) selection.ref = stage.ref || "";
    pipelineSelect.value = selection.pipeline;
    renderSidebar();
    loadRun();
  });
  readHash();
  refresh(true);
})();
