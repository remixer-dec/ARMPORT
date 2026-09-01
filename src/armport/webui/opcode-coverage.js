"use strict";

const runSelect = document.querySelector("#run-select");
const filterInput = document.querySelector("#opcode-filter");
const rowsElement = document.querySelector("#opcode-rows");
const messageElement = document.querySelector("#message");
const coverageFileInput = document.querySelector("#coverage-file");
const opcodeCountElement = document.querySelector("#opcode-count");
const instructionCountElement = document.querySelector("#instruction-count");
const coveragePercentElement = document.querySelector("#coverage-percent");
let allRows = [];

// The catalog keeps common ARMv7 families visible even when a selected binary
// does not contain them. Unusual or vendor-specific mnemonics are appended
// from the run's decoded instruction records below.
let ARM_OPCODE_CATALOG = [];
let mnemonicFamily;
const familyRulesReady = getJson("/opcode-families.json").then((rules) => {
  ARM_OPCODE_CATALOG = rules.families;
  mnemonicFamily = createArmMnemonicClassifier(rules);
});

function escapeHtml(value) {
  return String(value).replace(/[&<>\"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;",
  })[character]);
}

function selectedRunId(runs) {
  let saved = "";
  try { saved = window.localStorage.getItem("armport.selectedRun") || ""; } catch (_) {}
  return runs.some((run) => run.run_id === saved) ? saved : (runs[0]?.run_id || "");
}

async function getJson(url) {
  const response = await fetch(url, { headers: { Accept: "application/json" } });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.message || `${response.status} ${response.statusText}`);
  return body;
}

function renderRows() {
  const query = filterInput.value.trim().toLowerCase();
  const rows = allRows.filter((row) => row.opcode.toLowerCase().includes(query));
  rowsElement.innerHTML = rows.length ? rows.map((row) => {
    const percent = Number(row.coverage_percent || 0);
    const notObserved = !row.instructions;
    const complete = !notObserved && percent >= 100;
    const partial = row.covered > 0 && !complete;
    const status = notObserved ? "not-observed" : complete ? "covered" : partial ? "partial" : "uncovered";
    return `<tr class="${status}"><td>${escapeHtml(row.opcode)}</td>`
      + `<td>${row.instructions}</td><td>${row.covered}</td>`
      + `<td><meter class="coverage-meter" min="0" max="100" value="${percent}">${percent.toFixed(0)}%</meter>${percent.toFixed(0)}%</td>`
      + `<td><span class="status-pill">${status.replace("-", " ")}</span></td></tr>`;
  }).join("") : '<tr><td class="opcode-empty" colspan="5">No opcodes match this filter.</td></tr>';
  messageElement.textContent = `${rows.length} opcode${rows.length === 1 ? "" : "s"} shown`;
}

function rowsWithCatalog(items) {
  const observed = new Map((items || []).map((row) => [row.opcode, row]));
  return [...new Set([...ARM_OPCODE_CATALOG, ...observed.keys()])]
    .sort()
    .map((opcode) => observed.get(opcode) || {
      opcode, instructions: 0, covered: 0, verified: 0, translated: 0, coverage_percent: 0,
    });
}

function showCoverage(items, totalInstructions, coveredInstructions) {
  allRows = rowsWithCatalog(items);
  opcodeCountElement.textContent = allRows.length;
  instructionCountElement.textContent = `${coveredInstructions || 0} / ${totalInstructions || 0}`;
  coveragePercentElement.textContent = `${totalInstructions ? (100 * coveredInstructions / totalInstructions).toFixed(1) : "0.0"}%`;
  renderRows();
}

function aggregateRecords(records) {
  const aggregate = new Map();
  for (const record of records) {
    const opcode = mnemonicFamily(record?.mnemonic);
    if (!opcode) continue;
    const row = aggregate.get(opcode) || { opcode, instructions: 0, covered: 0, verified: 0, translated: 0 };
    row.instructions += 1;
    if (record.status === "verified") row.verified += 1;
    if (record.status === "translated") row.translated += 1;
    row.covered = row.verified + row.translated;
    row.coverage_percent = 100 * row.covered / row.instructions;
    aggregate.set(opcode, row);
  }
  return [...aggregate.values()];
}

async function loadCoverage(runId) {
  if (!runId) {
    allRows = [];
    rowsElement.innerHTML = '<tr><td class="opcode-empty" colspan="5">No runs are available yet.</td></tr>';
    messageElement.textContent = "Upload an ARMv7 library from the dashboard to collect coverage.";
    opcodeCountElement.textContent = "0";
    instructionCountElement.textContent = "0";
    coveragePercentElement.textContent = "0%";
    return;
  }
  messageElement.textContent = "Loading coverage…";
  const report = await getJson(`/api/v1/runs/${encodeURIComponent(runId)}/opcode-coverage`);
  showCoverage(report.items, report.total_instructions, report.covered_instructions);
}

async function loadLocalCoverage(file) {
  try {
    await familyRulesReady;
    const text = await file.text();
    let records;
    try {
      const value = JSON.parse(text);
      records = Array.isArray(value) ? value : value.items || [];
    } catch (_) {
      records = text.split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line));
    }
    const items = aggregateRecords(records);
    const total = items.reduce((sum, row) => sum + row.instructions, 0);
    const covered = items.reduce((sum, row) => sum + row.covered, 0);
    showCoverage(items, total, covered);
    messageElement.textContent = `${file.name} · ${allRows.length} opcodes listed`;
  } catch (error) {
    messageElement.textContent = `Could not read ${file.name}: ${error.message}`;
  }
}

async function start() {
  try {
    await familyRulesReady;
  } catch (error) {
    coverageFileInput.disabled = true;
    runSelect.disabled = true;
    messageElement.textContent = `Could not load opcode families: ${error.message}`;
    return;
  }
  try {
    const workspace = await getJson("/api/v1/workspace");
    const runs = workspace.workspace?.runs || [];
    runSelect.innerHTML = runs.map((run) => `<option value="${escapeHtml(run.run_id)}">${escapeHtml(run.relative_path || run.name || run.run_id)}</option>`).join("");
    runSelect.value = selectedRunId(runs);
    await loadCoverage(runSelect.value);
  } catch (error) {
    runSelect.innerHTML = '<option>Static file mode</option>';
    runSelect.disabled = true;
    showCoverage([], 0, 0);
    messageElement.textContent = "Static server detected. Choose a translation-coverage.jsonl file above, or run `armport ui` for live coverage.";
  }
}

runSelect.addEventListener("change", () => {
  try { window.localStorage.setItem("armport.selectedRun", runSelect.value); } catch (_) {}
  loadCoverage(runSelect.value).catch((error) => { messageElement.textContent = error.message; });
});
filterInput.addEventListener("input", renderRows);
coverageFileInput.addEventListener("change", () => {
  const file = coverageFileInput.files?.[0];
  if (file) loadLocalCoverage(file);
});
start();
