"use strict";

// New SR pipeline: inspect an APK, edit the proposed configuration, create it.
(() => {
  const $ = (selector) => document.querySelector(selector);
  const message = $("#message");
  let options = null;
  let inspection = null;
  let proposal = null;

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
  const mib = (value) => `${(Number(value) / 1024 / 1024).toFixed(1)} MiB`;
  const list = (value) => value.split(",").map((item) => item.trim()).filter(Boolean);
  function parseBase(value) {
    const number = Number(value.trim());
    if (!Number.isInteger(number) || number < 0) throw new Error(`Not an address: ${value}`);
    return number;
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
        + (inspection.other_abis.length ? ` · also ships ${inspection.other_abis.join(", ")}` : "");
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
      const response = await fetch(`/api/v1/uploads/input?filename=${encodeURIComponent(file.name)}`, {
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

  // -- Steps 2-6: edit the proposal ------------------------------------------------
  const selectedNames = () => proposal.libraries.map((item) => item.name);

  async function reselect(names) {
    try {
      const keep = { project: proposal.project, pipeline: proposal.pipeline, endpoint: proposal.endpoint,
        optimizations: proposal.optimizations, disabled_groups: proposal.disabled_groups,
        instruction_canaries: proposal.instruction_canaries, mod_support: proposal.mod_support };
      const next = await request("/api/v1/sr-new/propose", { libraries: inspection.libraries, selected: names, project: proposal.project });
      proposal = { ...next, ...keep };
      renderAll();
    } catch (reason) { showError(reason); }
  }

  function renderLibraries() {
    const chosen = new Set(selectedNames());
    $("#libraries").replaceChildren(
      el("thead", {}, el("tr", {}, ["", "Library", "Size", "Load span", "Needs", "GL uploads"].map((name) => el("th", { text: name })))),
      el("tbody", {}, inspection.libraries.map((item) => el("tr", { class: item.error ? "unusable" : "" }, [
        el("td", {}, el("input", { type: "checkbox", checked: chosen.has(item.name), disabled: Boolean(item.error),
          onchange: (event) => {
            const names = inspection.libraries.map((entry) => entry.name)
              .filter((name) => name === item.name ? event.target.checked : chosen.has(name));
            reselect(names);
          } })),
        el("td", { class: "mono", text: item.name }),
        el("td", { text: mib(item.size) }),
        el("td", { text: item.error || mib(item.span) }),
        el("td", { class: "chips" }, (item.needed || []).map((name) => el("span", { text: name }))),
        el("td", { class: "chips" }, (item.gl_uploads || []).map((name) => el("span", { text: name }))),
      ]))),
    );
    $("#warnings").replaceChildren(...proposal.warnings.map((text) => el("li", { text })));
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
    $("#layout").replaceChildren(
      el("thead", {}, el("tr", {}, ["Library", "Tag", "Guest base", "Links to (product)", "Android libraries", "Lookup owner"].map((name) => el("th", { text: name })))),
      el("tbody", {}, proposal.libraries.map((item) => el("tr", {}, [
        el("td", { class: "mono", text: item.name }),
        el("td", {}, el("input", { value: item.tag, class: "mono short", onchange: (event) => { item.tag = event.target.value.trim(); } })),
        el("td", {}, el("input", { value: hex(item.guest_base), class: "mono short", onchange: (event) => {
          try { item.guest_base = parseBase(event.target.value); } catch (reason) { showError(reason); event.target.value = hex(item.guest_base); }
        } })),
        el("td", {}, el("input", { value: item.dependencies.join(", "), class: "mono", onchange: (event) => { item.dependencies = list(event.target.value); } })),
        el("td", {}, el("input", { value: item.android_libraries.join(", "), class: "mono", onchange: (event) => { item.android_libraries = list(event.target.value); } })),
        el("td", {}, el("input", { type: "checkbox", checked: proposal.lookup_owners.includes(item.name),
          title: "Defines lookup veneers for calls into other product libraries; never the runtime owner",
          onchange: (event) => {
            proposal.lookup_owners = proposal.lookup_owners.filter((name) => name !== item.name);
            if (event.target.checked) proposal.lookup_owners.push(item.name);
          } })),
      ]))),
    );
    for (const [id, key] of [["#runtime", "runtime_owner"], ["#runner", "runner_library"]]) {
      $(id).replaceChildren(...selectedNames().map((name) => el("option", { value: name, text: name })));
      $(id).value = proposal[key];
      $(id).onchange = (event) => { proposal[key] = event.target.value; };
    }
    $("#support-base").value = hex(proposal.support_base);
    $("#mod-support").checked = proposal.mod_support !== false;
  }

  function renderStages() {
    $("#endpoint").value = proposal.endpoint || "";
    $("#canaries").checked = proposal.instruction_canaries;
    $("#groups").replaceChildren(...options.groups.map((group) => el("label", { class: "new-check" }, [
      el("input", { type: "checkbox", checked: !proposal.disabled_groups.includes(group.name), onchange: (event) => {
        proposal.disabled_groups = proposal.disabled_groups.filter((name) => name !== group.name);
        if (!event.target.checked) proposal.disabled_groups.push(group.name);
      } }),
      el("span", {}, [el("b", { text: group.name }), el("small", { text: group.stages.join(", ") })]),
    ])));
  }

  function renderOptimizations() {
    const enabled = new Set(proposal.optimizations);
    $("#optimizations").replaceChildren(...options.optimizations.map((item) => el("label", { class: `new-option${item.mods === "breaking" ? " breaking" : ""}` }, [
      el("input", { type: "checkbox", checked: enabled.has(item.name), onchange: (event) => {
        const next = new Set(proposal.optimizations);
        if (event.target.checked) { next.add(item.name); item.requires.forEach((name) => next.add(name)); }
        else {
          next.delete(item.name);
          options.optimizations.filter((other) => other.requires.includes(item.name)).forEach((other) => next.delete(other.name));
        }
        proposal.optimizations = [...next].sort();
        renderOptimizations();
      } }),
      el("span", {}, [
        el("b", { class: "mono", text: item.name }),
        el("small", { class: "tags" }, [el("i", { text: item.goal }), el("i", { class: `mods-${item.mods}`, text: `mods: ${item.mods}` }),
          item.arch !== "armv8.0" ? el("i", { class: "mods-limits", text: item.arch }) : null,
          item.requires.length ? el("i", { text: `needs ${item.requires.join(", ")}` }) : null]),
        item.disclaimer ? el("small", { text: item.disclaimer }) : null,
        item.hold ? el("small", { class: "hold", text: `Held off by default: ${item.hold}` }) : null,
      ]),
    ])));
  }

  function renderAll() {
    renderLibraries();
    renderNames();
    renderLayout();
    renderStages();
    renderOptimizations();
  }

  // -- Step 7: create -------------------------------------------------------------------
  async function create() {
    try {
      proposal.project = $("#project").value.trim();
      proposal.pipeline = $("#pipeline").value.trim();
      proposal.title = $("#title").value.trim();
      proposal.endpoint = $("#endpoint").value.trim();
      proposal.instruction_canaries = $("#canaries").checked;
      proposal.mod_support = $("#mod-support").checked;
      proposal.support_base = parseBase($("#support-base").value);
    } catch (reason) { showError(reason); return; }
    $("#create").disabled = true;
    $("#result").textContent = "Creating…";
    try {
      const result = await request("/api/v1/sr-new/create", { apk: inspection.apk, proposal, start: $("#start").checked });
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
  $("#pipeline").addEventListener("input", checkNames);
  $("#create").addEventListener("click", create);
  start();
})();
