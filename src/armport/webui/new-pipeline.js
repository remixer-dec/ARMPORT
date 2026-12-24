"use strict";

// New SR pipeline: inspect an APK, edit the proposed configuration, create it.
(() => {
  const $ = (selector) => document.querySelector(selector);
  const message = $("#message");
  let options = null;
  let inspection = null;
  let proposal = null;
  let translations = null;  // { csv, languages: [column names] }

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

  async function request(url, body) {
    const response = await fetch(url, body === undefined ? { headers: { Accept: "application/json" } } : {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.message || `${response.status} ${response.statusText}`);
    return result;
  }

  function showError(reason) {
    message.textContent = reason instanceof Error ? reason.message : String(reason);
    message.hidden = false;
    window.setTimeout(() => { message.hidden = true; }, 9000);
  }

  const hex = (value) => `0x${Number(value).toString(16)}`;
  const mib = (value) => Number(value) < 1024 ** 2 ? `${(Number(value) / 1024).toFixed(1)} KiB`
    : `${(Number(value) / 1024 ** 2).toFixed(1)} MiB`;
  const MOD_EFFECTS = { safe: "mods: safe", limits: "mods: limited", breaking: "mods: can break" };
  const ENGINES = { unity: "Unity", unreal: "Unreal Engine", opengl: "OpenGL ES" };
  const GROUP_NOTES = {
    "optimized-native": ["Build the optimized APK", "The normal result: the game with optimized, device-tested ARM64 libraries."],
    "baseline-native": ["Also build an unoptimized APK", "Ready earlier. Useful for a first try, or to check whether an optimization causes a problem."],
  };

  function unityFacts(unity) {
    if (!unity) return "";
    const runtime = unity.scripting === "il2cpp" ? ", C# already compiled (IL2CPP)"
      : unity.scripting === "mono" ? `, C# run by Mono${unity.mono_version ? ` ${unity.mono_version}` : ""}` : "";
    return ` · Unity ${unity.version || "(unknown version)"}${runtime}`;
  }

  // -- Step 1: APK -------------------------------------------------------------------
  async function inspect() {
    const apk = $("#apk").value.trim();
    if (!apk) { showError("Choose or upload an APK first"); return; }
    $("#inspect").disabled = true;
    $("#apk-note").textContent = "Reading the APK's ARMv7 libraries…";
    try {
      inspection = await request("/api/v1/sr-new/inspect", { apk });
      proposal = { ...inspection.proposal, endpoint: options.endpoint };
      $("#apk").value = inspection.apk;
      $("#apk-note").textContent = `${inspection.libraries.length} ARMv7 libraries`
        + (inspection.apk.startsWith("upload:") ? " · kept in memory until you create the pipeline" : "")
        + (inspection.other_abis.length ? ` · also ships ${inspection.other_abis.join(", ")}` : "")
        + unityFacts(inspection.unity);
      $("#game-text").hidden = !inspection.unity;
      clearTranslations();
      $("#steps").hidden = false;
      renderAll();
    } catch (reason) {
      $("#apk-note").textContent = "";
      showError(reason);
    } finally {
      $("#inspect").disabled = false;
    }
  }

  async function upload(file) {
    $("#apk-note").textContent = `Uploading ${file.name}…`;
    try {
      const response = await fetch(`/api/v1/uploads/apk?filename=${encodeURIComponent(file.name)}`, {
        method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: file,
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.message || response.statusText);
      $("#apk").value = result.path;
      await inspect();
    } catch (reason) {
      $("#apk-note").textContent = "";
      showError(reason);
    }
  }

  // -- Game text of Unity games ------------------------------------------------------
  function clearTranslations() {
    translations = null;
    $("#text-upload").value = "";
    $("#text-note").textContent = "";
  }

  async function downloadText() {
    $("#text-download").disabled = true;
    try {
      const { csv } = await request("/api/v1/sr-new/text", { apk: inspection.apk });
      const link = el("a", { href: URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" })),
        download: `${proposal.project}-text.csv` });
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(link.href), 10000);
    } catch (reason) { showError(reason); } finally { $("#text-download").disabled = false; }
  }

  function csvRows(text) {
    const rows = [[]];
    const cell = /("(?:[^"]|"")*"|[^",\r\n]*)(,|\r?\n|$)/gy;
    for (let match; cell.lastIndex < text.length && (match = cell.exec(text));) {
      rows.at(-1).push(match[1].startsWith('"') ? match[1].slice(1, -1).replaceAll('""', '"') : match[1]);
      if (match[2] !== ",") rows.push([]);
    }
    return rows.filter((row) => row.length);
  }

  async function loadTranslations(file) {
    clearTranslations();
    const csv = await file.text();
    const [head = [], ...rows] = csvRows(csv.replace(/^\uFEFF/, ""));
    const known = ["id", "place", "group", "language", "source", "likely", "max_length"];
    const languages = head.map((name, index) => [name, rows.filter((row) => row[index]).length])
      .filter(([name, filled]) => name && filled && !known.includes(name));
    if (!head.includes("id") || !languages.length) {
      $("#text-note").textContent = "This file has no filled translation column.";
      return;
    }
    const found = { csv, languages: languages.map(([name]) => name) };
    const note = `Languages: ${languages.map(([name, filled]) => `${name} (${filled} of ${rows.length} texts)`).join(", ")}.`;
    $("#text-note").textContent = `${note} Checking…`;
    try {
      const { unshown } = await request("/api/v1/sr-new/text-check", { apk: inspection.apk, ...found });
      translations = found;
      $("#text-note").textContent = [note, ...Object.entries(unshown).map(([language, fonts]) =>
        `${language}: these fonts of the game are pictures without some letters, which will be missing: ${
          Object.entries(fonts).map(([font, letters]) => `${font} (${letters.slice(0, 12)}${letters.length > 12 ? "…" : ""})`).join(", ")}.`)].join(" ");
    } catch (reason) {
      clearTranslations();
      showError(reason);
    }
  }

  // -- Steps 2-6: edit the proposal ------------------------------------------------
  const selectedNames = () => proposal.libraries.map((item) => item.name);

  async function reselect(names) {
    try {
      readForm();
      const keep = { project: proposal.project, pipeline: proposal.pipeline, endpoint: proposal.endpoint,
        optimizations: proposal.optimizations, disabled_groups: proposal.disabled_groups,
        instruction_canaries: proposal.instruction_canaries, mod_support: proposal.mod_support,
        game_options: proposal.game_options };
      const next = await request("/api/v1/sr-new/propose", { libraries: inspection.libraries, selected: names, project: proposal.project });
      proposal = { ...next, ...keep };
      renderAll();
    } catch (reason) { showError(reason); }
  }

  function renderLibraries() {
    const chosen = new Set(selectedNames());
    const shipped = new Set(inspection.libraries.map((item) => item.name));
    const system = new Set(inspection.system_libraries);
    const need = (name) => chosen.has(name) ? ["need-selected", "Translated in this pipeline"]
      : shipped.has(name) ? ["need-missing", "In this APK but not picked"]
        : system.has(name) ? ["", "Provided by Android"] : ["need-missing", "Not in this APK and not part of Android"];
    const names = (values) => el("div", { class: "names" }, values);
    $("#libraries").replaceChildren(
      el("thead", {}, el("tr", {}, [["", ""], ["Library", ""], ["File size", "num"], ["In memory", "num"], ["Needs", ""], ["GL uploads", ""]]
        .map(([name, kind]) => el("th", { class: kind, text: name })))),
      el("tbody", {}, inspection.libraries.map((item) => el("tr", { class: item.error ? "unusable" : "" }, [
        el("td", {}, el("input", { type: "checkbox", "aria-label": `Translate ${item.name}`, checked: chosen.has(item.name), disabled: Boolean(item.error || item.build),
          onchange: (event) => reselect(inspection.libraries.map((entry) => entry.name)
            .filter((name) => name === item.name ? event.target.checked : chosen.has(name))) })),
        el("td", {}, [el("b", { class: "mono", text: item.name }),
          item.error ? el("small", { text: item.error })
            : item.build ? el("small", { text: "the game's C# code, compiled by the pipeline; the game cannot run without it" })
            : item.entry.startsWith("lib/") ? null : el("small", { text: `from ${item.entry.slice(0, item.entry.lastIndexOf("/") + 1)}` })]),
        el("td", { class: "num", text: mib(item.size) }),
        el("td", { class: "num", text: item.error ? "–" : mib(item.span) }),
        el("td", {}, names((item.needed || []).map((name) => el("span", { class: need(name)[0], title: need(name)[1], text: name })))),
        el("td", {}, item.gl_uploads?.length ? names(item.gl_uploads.map((name) => el("span", { text: name }))) : "–"),
      ]))),
    );
    const unpicked = inspection.libraries.filter((item) => !item.error && !chosen.has(item.name)).map((item) => item.name);
    const runtimeLoads = inspection.runtime_named_loads && unpicked.length
      ? [`The game can load libraries by name while it runs. If it loads ${unpicked.join(" or ")}, that will fail, because it is not picked.`] : [];
    $("#warnings").replaceChildren(...[...inspection.game_notes, ...inspection.java_warnings, ...runtimeLoads, ...proposal.warnings].map((text) => el("li", { text })));
  }

  function renderNames() {
    $("#project").value = proposal.project;
    $("#pipeline").value = proposal.pipeline;
    $("#title").value = proposal.title;
    checkNames();
  }

  function checkNames() {
    const taken = options.pipelines.includes($("#pipeline").value.trim());
    $("#names-note").textContent = taken ? `A pipeline named ${$("#pipeline").value.trim()} already exists; choose another id.` : "";
    $("#names-note").className = taken ? "new-error" : "muted";
  }

  function renderLayout() {
    const row = (name, base, note) => el("tr", {}, [el("td", { class: "mono", text: name }), el("td", { class: "mono", text: hex(base) }), el("td", { text: note })]);
    $("#layout").replaceChildren(
      el("thead", {}, el("tr", {}, ["Library", "Address", "Role"].map((name) => el("th", { text: name })))),
      el("tbody", {}, [
        ...proposal.libraries.map((item) => row(item.name, item.guest_base,
          item.name === proposal.runtime_owner ? "Game code; also carries the shared translation runtime"
            : item.build ? "The game's C# code, compiled by the pipeline" : "Game code")),
        proposal.android_cxx_base ? row("libstdc++.so", proposal.android_cxx_base, "Android's C++ support functions, built by the pipeline") : null,
        proposal.guest_libc_base ? row("libc32.so", proposal.guest_libc_base,
          `${proposal.guest_libc_functions.length} Android system functions this game needs as 32-bit code, built by the pipeline`) : null,
        row("Compatibility layer", proposal.support_base, "Added by the pipeline: system functions the translated code expects"),
      ]),
    );
    const mods = proposal.mod_support !== false;
    const others = selectedNames().filter((name) => name !== proposal.runtime_owner);
    $("#mod-support").checked = mods;
    $("#lookup").hidden = !mods || !others.length;
    $("#lookup-libraries").replaceChildren(...others.map((name) => el("label", {}, [
      el("input", { type: "checkbox", checked: proposal.lookup_owners.includes(name), onchange: (event) => {
        proposal.lookup_owners = proposal.lookup_owners.filter((other) => other !== name);
        if (event.target.checked) proposal.lookup_owners.push(name);
      } }), el("span", { class: "mono", text: name })])));
  }

  function renderGameOptions() {
    const extras = proposal.game_options;
    const mods = proposal.mod_support !== false;
    $("#game-options").hidden = !inspection.engine;
    $("#engine").textContent = ENGINES[inspection.engine] || "";
    $("#game-options-off").hidden = !mods;
    for (const [id, on] of [["#immersive", extras.immersive], ["#refresh", Boolean(extras.refresh_rate)], ["#booster", extras.thread_booster], ["#shape", Boolean(extras.shape)]]) {
      $(id).disabled = mods;
      $(id).checked = !mods && on;
    }
    $("#depth").closest("label").hidden = !inspection.unity?.shallow_depth;
    $("#depth").checked = extras.deep_depth;
    $("#refresh-choice").hidden = mods || !extras.refresh_rate;
    if (extras.refresh_rate) $("#refresh-rate").value = String(extras.refresh_rate);
  }

  function readGameOptions() {
    const rate = $("#refresh-rate").value;
    proposal.game_options = { immersive: $("#immersive").checked, thread_booster: $("#booster").checked,
      shape: $("#shape").checked ? "choose" : "", deep_depth: $("#depth").checked,
      refresh_rate: !$("#refresh").checked ? "" : /^\d+$/.test(rate) ? Number(rate) : rate };
    renderGameOptions();
  }

  function renderStages() {
    $("#endpoint").value = proposal.endpoint || "";
    $("#canaries").checked = proposal.instruction_canaries;
    $("#groups").replaceChildren(...options.groups.map((group) => el("label", { class: "check-row" }, [
      el("input", { type: "checkbox", checked: !proposal.disabled_groups.includes(group.name), onchange: (event) => {
        proposal.disabled_groups = proposal.disabled_groups.filter((name) => name !== group.name);
        if (!event.target.checked) proposal.disabled_groups.push(group.name);
      } }),
      el("span", {}, [el("b", { text: GROUP_NOTES[group.name]?.[0] || group.name }),
        GROUP_NOTES[group.name] ? el("small", { text: GROUP_NOTES[group.name][1] }) : null]),
    ])));
  }

  function renderOptimizations() {
    const enabled = new Set(proposal.optimizations);
    const toggle = (item, on) => {
      const next = new Set(proposal.optimizations);
      if (on) { next.add(item.name); item.requires.forEach((name) => next.add(name)); }
      else {
        next.delete(item.name);
        options.optimizations.filter((other) => other.requires.includes(item.name)).forEach((other) => next.delete(other.name));
      }
      proposal.optimizations = [...next].sort();
      renderOptimizations();
    };
    const row = (item) => el("label", { class: "opt-row", title: item.disclaimer }, [
      el("input", { type: "checkbox", checked: enabled.has(item.name), onchange: (event) => toggle(item, event.target.checked) }),
      el("b", { class: "mono", text: item.name }),
      el("span", {}, [item.summary, item.note ? el("small", { text: item.note }) : null]),
      el("span", { class: "opt-goal", text: item.goal.replace("+", " + ") }),
      el("span", { class: `mods-${item.mods}`, text: MOD_EFFECTS[item.mods] }),
    ]);
    const section = (title, items) => [el("h3", { text: title }), ...items.map(row)];
    $("#optimizations").replaceChildren(
      ...section("On by default", options.optimizations.filter((item) => item.default)),
      ...section("Off by default", options.optimizations.filter((item) => !item.default)),
    );
  }

  function renderAll() {
    renderLibraries();
    renderNames();
    renderLayout();
    renderGameOptions();
    renderStages();
    renderOptimizations();
  }

  // -- Step 7: create -------------------------------------------------------------------
  function readForm() {
    proposal.project = $("#project").value.trim();
    proposal.pipeline = $("#pipeline").value.trim();
    proposal.title = $("#title").value.trim();
    proposal.endpoint = $("#endpoint").value.trim();
    proposal.instruction_canaries = $("#canaries").checked;
  }

  async function create() {
    readForm();
    $("#create").disabled = true;
    $("#result").textContent = "Creating…";
    try {
      const result = await request("/api/v1/sr-new/create", { apk: inspection.apk,
        proposal: { ...proposal, ...(proposal.mod_support === false ? {} : { game_options: {} }),
          ...(translations ? { game_text: translations } : {}) }, start: $("#start").checked });
      options.pipelines.push(result.pipeline);
      $("#result").replaceChildren(`${result.pipeline} created${result.started ? " and started" : ""}: ${result.files.length} files written. `,
        el("a", { href: `/#${new URLSearchParams({ p: result.pipeline })}`, text: "Open in SR runs" }), " · ",
        el("a", { href: "/pipelines.html", text: "Pipelines" }));
    } catch (reason) {
      $("#result").textContent = "";
      showError(reason);
    } finally {
      $("#create").disabled = false;
    }
  }

  async function start() {
    try {
      options = await request("/api/v1/sr-new/options");
      $("#apk-list").replaceChildren(...options.apks.map((path) => el("option", { value: path })));
      if (options.apks.length && !$("#apk").value) $("#apk").value = options.apks[0];
      $("#apk-note").textContent = options.apks.length ? `${options.apks.length} APKs found in the workspace` : "No APKs in the workspace yet; upload one or type a path.";
    } catch (reason) { showError(reason); }
  }

  $("#inspect").addEventListener("click", inspect);
  $("#apk").addEventListener("keydown", (event) => { if (event.key === "Enter") inspect(); });
  $("#apk-upload").addEventListener("change", (event) => { const file = event.target.files?.[0]; if (file) upload(file); });
  $("#text-download").addEventListener("click", downloadText);
  $("#text-upload").addEventListener("change", (event) => { const file = event.target.files?.[0]; if (file) loadTranslations(file); });
  $("#mod-support").addEventListener("change", (event) => { proposal.mod_support = event.target.checked; renderLayout(); renderGameOptions(); });
  for (const id of ["#immersive", "#refresh", "#refresh-rate", "#shape", "#depth", "#booster"]) $(id).addEventListener("change", readGameOptions);
  $("#pipeline").addEventListener("input", checkNames);
  $("#create").addEventListener("click", create);
  start();
})();
