"use strict";

// Artifacts: side-by-side comparison (A blue, B orange) of a pipeline's
// input/output libraries and of its local APKs.
(() => {
  const $ = (selector) => document.querySelector(selector);
  const pipelineSelect = $("#pipeline");
  const librariesElement = $("#libraries");
  const apksElement = $("#apks");
  const message = $("#message");
  const summaries = new Map();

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
    window.setTimeout(() => { message.hidden = true; }, 8000);
  }

  const number = (value) => Number(value || 0).toLocaleString();
  function bytes(value) {
    const amount = Number(value || 0);
    if (amount < 1024) return `${amount} B`;
    if (amount < 1024 ** 2) return `${(amount / 1024).toFixed(1)} KiB`;
    if (amount < 1024 ** 3) return `${(amount / 1024 ** 2).toFixed(1)} MiB`;
    return `${(amount / 1024 ** 3).toFixed(2)} GiB`;
  }
  function ratio(a, b) {
    if (!a || !b) return "";
    const value = b / a;
    return value >= 1 ? `×${value.toFixed(2)}` : `${((1 - value) * 100).toFixed(1)}% smaller`;
  }

  function summary(kind, path) {
    const key = `${kind}:${path}`;
    if (!summaries.has(key)) {
      summaries.set(key, getJson(`/api/v1/sr-artifacts/${kind}?path=${encodeURIComponent(path)}`)
        .catch((reason) => { summaries.delete(key); throw reason; }));
    }
    return summaries.get(key);
  }

  function bar(value, top, side) {
    const fill = el("i", { class: side });
    fill.style.width = `${top ? Math.max(0.4, 100 * value / top) : 0}%`;
    return el("span", { class: "pair-track" }, [fill]);
  }

  // Two bars per category, one scale for the whole figure.
  function pairedBars(rows, format) {
    const top = Math.max(1, ...rows.flatMap((row) => [row.a ?? 0, row.b ?? 0]));
    return el("div", { class: "pair-bars" }, rows.map((row) => el("div", { class: "pair-row" }, [
      el("span", { class: "pair-name mono", text: row.name, title: row.name }),
      el("div", { class: "pair-values" }, [
        el("div", { title: `A ${row.name}: ${row.a == null ? "absent" : format(row.a)}` }, [bar(row.a ?? 0, top, "side-a"), el("b", { text: row.a == null ? "—" : format(row.a) })]),
        el("div", { title: `B ${row.name}: ${row.b == null ? "absent" : format(row.b)}` }, [bar(row.b ?? 0, top, "side-b"), el("b", { text: row.b == null ? "—" : format(row.b) })]),
      ]),
    ])));
  }

  function factTable(rows, a, b) {
    return el("table", { class: "compare-facts" }, [
      el("thead", {}, el("tr", {}, [el("th"), el("th", { class: "side-a-text", text: "A" }), el("th", { class: "side-b-text", text: "B" }), el("th", { text: "B vs A" })])),
      el("tbody", {}, rows.map(([label, get, format = number, compare = true]) => {
        const left = a ? get(a) : null, right = b ? get(b) : null;
        return el("tr", {}, [el("th", { text: label }), el("td", { text: left == null ? "—" : format(left) }),
          el("td", { text: right == null ? "—" : format(right) }),
          el("td", { class: "muted", text: compare && typeof left === "number" && typeof right === "number" ? ratio(left, right) : "" })]);
      })),
    ]);
  }

  function chips(a, b) {
    const left = new Set(a || []), right = new Set(b || []);
    return el("div", { class: "compare-chips" }, [...new Set([...left, ...right])].sort().map((name) =>
      el("span", { class: left.has(name) && right.has(name) ? "both" : left.has(name) ? "only-a" : "only-b",
        title: left.has(name) && right.has(name) ? "in A and B" : left.has(name) ? "only in A" : "only in B", text: name })));
  }

  function picker(options, value, onchange) {
    const select = el("select", { onchange: (event) => onchange(event.target.value) },
      options.map((item, index) => el("option", { value: String(index), text: item.exists ? `${item.label} · ${bytes(item.size)}` : `${item.label} (missing)`, disabled: !item.exists })));
    select.value = String(value);
    return select;
  }

  // -- Libraries ----------------------------------------------------------------------
  function libraryCard(library) {
    const available = library.artifacts.map((item, index) => ({ ...item, index })).filter((item) => item.exists);
    let a = available[0]?.index ?? 0;
    let b = available.length > 1 ? available[available.length - 1].index : a;
    const body = el("div", { class: "compare-body" });
    const card = el("section", { class: "panel compare-card" }, [
      el("header", {}, [el("h3", { class: "mono", text: library.name }), el("small", { class: "muted", text: library.kind || "" }),
        el("label", { class: "side-a-text" }, ["A ", picker(library.artifacts, a, (value) => { a = Number(value); load(); })]),
        el("label", { class: "side-b-text" }, ["B ", picker(library.artifacts, b, (value) => { b = Number(value); load(); })])]),
      body,
    ]);
    async function load() {
      const left = library.artifacts[a], right = library.artifacts[b];
      body.replaceChildren(el("p", { class: "muted", text: "Reading ELF headers…" }));
      try {
        const same = a === b;
        const [x, y] = await Promise.all([left.exists ? summary("elf", left.path) : null, right.exists && !same ? summary("elf", right.path) : null]);
        renderLibrary(body, left, same ? null : right, x, y);
      } catch (reason) { body.replaceChildren(el("p", { class: "artifacts-error", text: reason.message })); }
    }
    if (available.length) load();
    else body.replaceChildren(el("p", { class: "muted", text: "No artifact of this library exists on disk." }));
    return card;
  }

  function renderLibrary(body, left, right, a, b) {
    const sections = new Map();
    for (const [side, document] of [["a", a], ["b", b]]) {
      for (const section of document?.sections || []) {
        if (!section.alloc || !section.size) continue;
        const row = sections.get(section.name) || { name: section.name, a: null, b: null };
        row[side] = section.size;
        sections.set(section.name, row);
      }
    }
    const rows = [...sections.values()].sort((x, y) => Math.max(y.a ?? 0, y.b ?? 0) - Math.max(x.a ?? 0, x.b ?? 0));
    const shown = rows.slice(0, 14);
    const rest = rows.length - shown.length;
    body.replaceChildren(
      el("div", { class: "compare-paths" }, [el("span", { class: "side-a-text mono", text: `A ${left.path}` }),
        right ? el("span", { class: "side-b-text mono", text: `B ${right.path}` }) : el("span", { class: "muted", text: "Only one artifact of this library exists; pick another for B to compare." })]),
      el("div", { class: "compare-columns" }, [
        factTable([
          ["File size", (x) => x.size, bytes],
          ["Machine", (x) => x.machine, String, false],
          ["Load span", (x) => x.load_span, bytes],
          ["Exported symbols", (x) => x.exports],
          ["Imported symbols", (x) => x.imports],
          ["Symbol table", (x) => x.symtab_symbols],
          ["Sections", (x) => x.sections?.length],
          ["SONAME", (x) => x.soname || "—", String, false],
        ], a, b),
        el("div", { class: "compare-figure" }, [el("p", { class: "figure-label", text: "Loaded sections, bytes" }), pairedBars(shown, bytes),
          rest > 0 ? el("small", { class: "muted", text: `+${rest} smaller sections` }) : null]),
      ]),
      el("div", { class: "compare-figure" }, [el("p", { class: "figure-label", text: "Needed libraries (blue only in A, orange only in B)" }), chips(a?.needed, b?.needed)]),
    );
  }

  // -- APKs -------------------------------------------------------------------------------
  function apkCard(apks) {
    const options = [{ label: "none", exists: true, size: 0, path: null }, ...apks];
    let a = apks.length ? 1 : 0;
    let b = apks.length > 1 ? 2 : 0;
    const body = el("div", { class: "compare-body" });
    const card = el("section", { class: "panel compare-card" }, [
      el("header", {}, [el("h3", { text: "Local APKs" }),
        el("label", { class: "side-a-text" }, ["A ", picker(options, a, (value) => { a = Number(value); load(); })]),
        el("label", { class: "side-b-text" }, ["B ", picker(options, b, (value) => { b = Number(value); load(); })])]),
      body,
    ]);
    async function load() {
      body.replaceChildren(el("p", { class: "muted", text: "Reading APK entries…" }));
      try {
        const [x, y] = await Promise.all([options[a].path ? summary("apk", options[a].path) : null, options[b].path ? summary("apk", options[b].path) : null]);
        renderApk(body, x, y);
      } catch (reason) { body.replaceChildren(el("p", { class: "artifacts-error", text: reason.message })); }
    }
    load();
    return card;
  }

  function renderApk(body, a, b) {
    const groups = [...new Set([...Object.keys(a?.groups || {}), ...Object.keys(b?.groups || {})])]
      .map((name) => ({ name, a: a?.groups[name]?.size ?? null, b: b?.groups[name]?.size ?? null }))
      .sort((x, y) => Math.max(y.a ?? 0, y.b ?? 0) - Math.max(x.a ?? 0, x.b ?? 0));
    const sections = [
      el("div", { class: "compare-columns" }, [
        factTable([
          ["File size", (x) => x.size, bytes],
          ["Entries", (x) => x.entries],
          ["ABIs", (x) => x.abis.join(", ") || "none", String, false],
          ["v1 signature", (x) => (x.signature.v1 ? "yes" : "no"), String, false],
          ["v2+ signing block", (x) => (x.signature.v2_or_later ? "yes" : "no"), String, false],
        ], a, b),
        el("div", { class: "compare-figure" }, [el("p", { class: "figure-label", text: "Uncompressed size by part" }), pairedBars(groups, bytes)]),
      ]),
    ];
    if (a && b) {
      const left = new Map(a.files.map((item) => [item.name, item])), right = new Map(b.files.map((item) => [item.name, item]));
      const changes = [];
      for (const name of new Set([...left.keys(), ...right.keys()])) {
        const x = left.get(name), y = right.get(name);
        if (x && y && x.crc === y.crc) continue;
        changes.push({ name, change: !x ? "only in B" : !y ? "only in A" : "changed", a: x?.size ?? null, b: y?.size ?? null,
          delta: (y?.size ?? 0) - (x?.size ?? 0) });
      }
      changes.sort((x, y) => Math.abs(y.delta) - Math.abs(x.delta) || x.name.localeCompare(y.name));
      sections.push(el("div", { class: "compare-figure" }, [
        el("p", { class: "figure-label", text: `${changes.length} entries differ · ${a.files.length - changes.filter((item) => item.change !== "only in B").length} identical` }),
        changes.length ? el("table", { class: "compare-diff" }, [
          el("thead", {}, el("tr", {}, ["Entry", "Change", "A", "B", "Δ"].map((name) => el("th", { text: name })))),
          el("tbody", {}, changes.slice(0, 200).map((item) => el("tr", { class: item.change.replaceAll(" ", "-") }, [
            el("td", { class: "mono", text: item.name }), el("td", { text: item.change }),
            el("td", { text: item.a == null ? "—" : bytes(item.a) }), el("td", { text: item.b == null ? "—" : bytes(item.b) }),
            el("td", { text: `${item.delta > 0 ? "+" : item.delta < 0 ? "−" : ""}${bytes(Math.abs(item.delta))}` }),
          ]))),
        ]) : null,
        changes.length > 200 ? el("small", { class: "muted", text: `+${changes.length - 200} more` }) : null,
      ]));
    }
    body.replaceChildren(...sections);
  }

  function packageCard(item) {
    const record = item.record;
    return el("section", { class: "panel compare-card" }, [
      el("header", {}, [el("h3", { text: `Packaged APK · ${item.stage}` }), el("small", { class: "muted mono", text: item.run })]),
      el("dl", { class: "package-facts" }, [
        ["Decision", record.decision], ["On the builder", record.builder_apk], ["Libraries", (record.libraries || []).join(", ")],
        ["Named symbols", (record.guest_symbols || []).join(", ") || "none"], ["Installation", record.installation], ["Detail", record.detail],
      ].map(([label, value]) => el("div", {}, [el("dt", { text: label }), el("dd", { class: label === "On the builder" || label === "Detail" ? "mono" : "", text: value ?? "—" })]))),
    ]);
  }

  async function loadPipeline(id) {
    librariesElement.replaceChildren(el("div", { class: "panel artifacts-empty", text: "Loading…" }));
    apksElement.replaceChildren();
    try {
      const document = await getJson(`/api/v1/sr-artifacts?pipeline=${encodeURIComponent(id)}`);
      librariesElement.replaceChildren(...(document.libraries.length ? document.libraries.map(libraryCard)
        : [el("div", { class: "panel artifacts-empty", text: "This pipeline declares no libraries." })]));
      apksElement.replaceChildren(
        ...(document.apks.length ? [apkCard(document.apks)] : [el("div", { class: "panel artifacts-empty", text: "No local APKs for this pipeline." })]),
        ...document.packages.map(packageCard));
    } catch (reason) {
      librariesElement.replaceChildren(el("div", { class: "panel artifacts-empty", text: reason.message }));
    }
  }

  async function start() {
    try {
      const { pipelines } = await getJson("/api/v1/sr-pipelines");
      if (!pipelines.length) {
        librariesElement.replaceChildren(el("div", { class: "panel artifacts-empty" }, ["No SR pipelines yet. ", el("a", { href: "/new-pipeline.html", text: "Create one from an APK" }), "."]));
        return;
      }
      let saved = new URLSearchParams(location.hash.slice(1)).get("p") || "";
      try { saved ||= window.localStorage.getItem("armport.artifactsPipeline") || ""; } catch (_) {}
      pipelineSelect.replaceChildren(...pipelines.map((item) => el("option", { value: item.id, text: item.title || item.id })));
      pipelineSelect.value = pipelines.some((item) => item.id === saved) ? saved : (pipelines.find((item) => item.passed > 0) || pipelines[0]).id;
      loadPipeline(pipelineSelect.value);
    } catch (reason) { showError(reason); }
  }

  pipelineSelect.addEventListener("change", () => {
    try { window.localStorage.setItem("armport.artifactsPipeline", pipelineSelect.value); } catch (_) {}
    history.replaceState(null, "", `#p=${encodeURIComponent(pipelineSelect.value)}`);
    loadPipeline(pipelineSelect.value);
  });
  start();
})();
