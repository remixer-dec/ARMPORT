"use strict";

// SR opcode coverage: census exact PCs per instruction family against the
// device-qualified form ledger of the selected pipeline (/api/v1/sr-opcodes).
const pipelineSelect = document.querySelector("#pipeline-select");
const filterInput = document.querySelector("#opcode-filter");
const sortSelect = document.querySelector("#sort");
const rowsElement = document.querySelector("#opcode-rows");
const messageElement = document.querySelector("#message");
const sourcesElement = document.querySelector("#sources");
let report = null;

const number = (value) => Number(value || 0).toLocaleString();
const escapeHtml = (value) => String(value).replace(/[&<>"']/g, (character) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;",
})[character]);

function percent(value) {
  if (value === null || value === undefined) return "—";
  // Round down so a family with one fallback PC never reads as 100%.
  return value >= 100 || value === 0 ? `${value.toFixed(0)}%` : `${(Math.floor(value * 100) / 100).toFixed(2)}%`;
}

async function getJson(url) {
  const response = await fetch(url, { headers: { Accept: "application/json" } });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.message || `${response.status} ${response.statusText}`);
  return body;
}

function renderRows() {
  if (!report) return;
  const query = filterInput.value.trim().toLowerCase();
  const order = {
    pcs: (a, b) => b.pcs - a.pcs || a.opcode.localeCompare(b.opcode),
    coverage: (a, b) => (a.coverage_percent ?? 101) - (b.coverage_percent ?? 101) || b.pcs - a.pcs,
    name: (a, b) => a.opcode.localeCompare(b.opcode),
  }[sortSelect.value];
  const rows = report.items.filter((row) => row.opcode.toLowerCase().includes(query)).sort(order);
  rowsElement.innerHTML = rows.length ? rows.map((row) => {
    const share = row.coverage_percent;
    // Waived PCs are accepted by rule (e.g. hle_native: svc runs as native code)
    // and fallback PCs through qualified lookup; only PCs outside all three are a gap.
    const gap = row.pcs - row.qualified_pcs - row.waived_pcs - row.held_out_pcs;
    const state = share === null ? "not-in-census" : gap > 0 ? "uncovered" : share >= 100 ? "covered"
      : row.waived_pcs > row.qualified_pcs ? "waived" : "partial";
    const libraries = Object.entries(row.libraries).map(([name, pcs]) => `${name}: ${number(pcs)}`).join(" · ");
    const reasons = Object.entries(row.waived_reasons || {}).map(([reason, pcs]) => `${reason} ${number(pcs)}`).join(", ");
    return `<tr class="${state}" title="${escapeHtml(libraries || "not in the census")}">`
      + `<td>${escapeHtml(row.opcode)}</td><td>${number(row.pcs)}</td><td>${number(row.forms)}</td>`
      + `<td>${number(row.qualified_pcs)}</td><td>${number(row.waived_pcs)}${reasons ? `<small class="waived-reason">${escapeHtml(reasons)}</small>` : ""}</td><td>${number(row.held_out_pcs)}</td>`
      + `<td><span class="coverage-track"><i data-width="${share ?? 0}"></i></span><b>${percent(share)}</b></td></tr>`;
  }).join("") : '<tr><td class="opcode-empty" colspan="7">No families match this filter.</td></tr>';
  // The CSP drops inline style attributes; set bar widths through the CSSOM.
  for (const fill of rowsElement.querySelectorAll("i[data-width]")) fill.style.width = `${Math.min(100, Number(fill.dataset.width))}%`;
  messageElement.textContent = `${rows.length} of ${report.items.length} families shown`;
}

function showSummary() {
  const total = report.total_pcs;
  document.querySelector("#family-count").textContent = number(report.items.length);
  document.querySelector("#pc-count").textContent = number(total);
  document.querySelector("#qualified").textContent = number(report.qualified_pcs);
  document.querySelector("#qualified-share").textContent = total ? percent(100 * report.qualified_pcs / total) : "";
  document.querySelector("#unqualified").textContent = `${number(report.waived_pcs)} · ${number(report.held_out_pcs)}`;
  const census = report.census.map((item) => item.library).join(", ") || "none";
  const ledgers = report.ledgers.map((item) => item.stage).join(", ") || "none yet";
  sourcesElement.textContent = `Census: ${census} · device ledger: ${ledgers}`;
}

async function loadCoverage(pipelineId) {
  report = null;
  rowsElement.innerHTML = "";
  messageElement.textContent = "Loading coverage…";
  try {
    report = await getJson(`/api/v1/sr-opcodes?pipeline=${encodeURIComponent(pipelineId)}`);
    if (!report.census.length) {
      messageElement.textContent = "This pipeline has no passed funnel stage yet, so there is no instruction census.";
      return;
    }
    showSummary();
    renderRows();
  } catch (error) {
    messageElement.textContent = error.message;
  }
}

async function start() {
  try {
    const { pipelines } = await getJson("/api/v1/sr-pipelines");
    if (!pipelines.length) {
      messageElement.textContent = "No SR pipelines under <workspace>/pipelines/.";
      return;
    }
    let saved = "";
    try { saved = window.localStorage.getItem("armport.opcodePipeline") || ""; } catch (_) {}
    pipelineSelect.innerHTML = pipelines.map((item) => `<option value="${escapeHtml(item.id)}">${escapeHtml(item.title || item.id)}</option>`).join("");
    pipelineSelect.value = pipelines.some((item) => item.id === saved) ? saved
      : (pipelines.find((item) => item.passed > 0) || pipelines[0]).id;
    await loadCoverage(pipelineSelect.value);
  } catch (error) {
    messageElement.textContent = error.message;
  }
}

pipelineSelect.addEventListener("change", () => {
  try { window.localStorage.setItem("armport.opcodePipeline", pipelineSelect.value); } catch (_) {}
  loadCoverage(pipelineSelect.value);
});
filterInput.addEventListener("input", renderRows);
sortSelect.addEventListener("change", renderRows);
start();
