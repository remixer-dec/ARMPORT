"use strict";

const { createApp, ref, shallowRef, computed, watch, onMounted, onUnmounted } = Vue;
const uiCore = ARMportUI;

createApp({
  setup() {
    // API documents are immutable snapshots. Deep proxies add substantial setup and
    // dependency-tracking cost without providing useful reactivity here.
    const workspace = shallowRef(null);
    const selectedRunId = ref("");
    const runSnapshot = shallowRef(null);
    const functions = shallowRef([]);
    const functionsTotal = ref(0);
    const functionQuery = ref("");
    const functionStatus = ref("");
    const functionEngine = ref("");
    const selectedFunctionId = ref("");
    const functionDetail = shallowRef(null);
    const dependencyDocument = shallowRef(null);
    const problems = shallowRef([]);
    const problemsTotal = ref(0);
    const problemReasons = shallowRef({});
    const problemQuery = ref("");
    const problemReason = ref("");
    const selectedProblemId = ref("");
    const recentEvents = shallowRef([]);
    const lastEventId = ref(0);
    const streamConnected = ref(false);
    const showLaunch = ref(false);
    const launchForm = ref({ config: "" });
    const inputFile = shallowRef(null);
    const configFile = shallowRef(null);
    const inputDragActive = ref(false);
    const configDragActive = ref(false);
    const busy = ref(false);
    const error = ref("");
    const notice = ref("");
    let stream = null;
    let eventBatcher = null;
    let filterTimer = null;
    let problemTimer = null;
    let refreshTimer = null;
    let runLoadEpoch = 0;
    let workspaceRequestId = 0;
    let functionRequestId = 0;
    let problemRequestId = 0;
    let detailRequestId = 0;
    let refreshCollections = false;
    let streamRefreshInFlight = false;
    let streamRefreshQueued = false;

    const pipelineStages = [
      { key: "inventory", label: "inventory" },
      { key: "target_resolve", label: "target" },
      { key: "scan", label: "scan" },
      { key: "eligibility", label: "eligibility" },
      { key: "analyze", label: "analyze" },
      { key: "layout", label: "layout" },
      { key: "function_production", label: "translate" },
      { key: "function_publication", label: "verify" },
      { key: "link", label: "link" },
      { key: "elf_audit", label: "ELF audit" },
      { key: "loader_validate", label: "load" },
      { key: "validate", label: "behavior" },
      { key: "application_validate", label: "app" },
      { key: "reproduce", label: "reproduce" },
      { key: "publish", label: "publish" },
    ];
    const apkStages = [
      { key: "apk_inventory", label: "APK inventory" },
      { key: "apk_translate", label: "native libraries" },
      { key: "apk_repack", label: "repack + sign" },
      { key: "apk_complete", label: "APK evidence" },
    ];
    const activeStatuses = new Set(["queued", "running", "cancel_requested"]);
    const runs = computed(() => workspace.value?.runs || []);
    const workspaceLayout = computed(() => workspace.value?.workspace_layout || {});
    const availableConfigs = computed(() => workspaceLayout.value.configs || []);
    const defaultSigning = computed(() => workspaceLayout.value.default_signing || { available: false, warning: "Default signing key has not been provisioned." });
    const toolchain = computed(() => workspace.value?.translation_toolchain || { available: true });
    const selectedRun = computed(() => runs.value.find((item) => item.run_id === selectedRunId.value) || null);
    const stages = computed(() => runInputPath(selectedRun.value).toLowerCase().endsWith(".apk") ? apkStages : pipelineStages);
    const selectedProblem = computed(() => problems.value.find((item) => item.block_id === selectedProblemId.value) || null);
    const artifacts = computed(() => runSnapshot.value?.available_artifacts || []);
    const dependencies = computed(() => dependencyDocument.value?.dependency_resolution?.dependencies || []);
    const activeJob = computed(() => activeStatuses.has(selectedRun.value?.job?.status));
    const targetName = computed(() => {
      const profile = selectedRun.value?.target_profile;
      return profile?.name || profile?.id || profile?.profile_id || "target not configured";
    });
    const gateEntries = computed(() => Object.entries(selectedRun.value?.release_gates || {}));
    const passedGateCount = computed(() => gateEntries.value.filter((item) => item[1]).length);
    const releaseReady = computed(() => gateEntries.value.length > 0 && passedGateCount.value === gateEntries.value.length);
    const functionCounts = computed(() => {
      const manifests = selectedRun.value?.counts?.manifests || {};
      return {
        total: Number(selectedRun.value?.counts?.extracted || functionsTotal.value || 0),
        verified: Number(manifests.verified || 0),
      };
    });
    const verifiedByEngine = computed(() => {
      const values = {};
      const engines = selectedRun.value?.translation?.engines || {};
      for (const [name, evidence] of Object.entries(engines)) values[name] = Number(evidence.source_instructions_verified || 0);
      return values;
    });
    const verifiedTotal = computed(() => Object.values(verifiedByEngine.value).reduce((left, right) => left + right, 0));
    const methodMix = computed(() => {
      const ordered = ["rules", "llm", "edge"];
      const names = [...ordered.filter((name) => name in verifiedByEngine.value), ...Object.keys(verifiedByEngine.value).filter((name) => !ordered.includes(name))];
      return names.map((name) => ({
        name: ordered.includes(name) ? name : "other",
        count: verifiedByEngine.value[name],
        percent: verifiedTotal.value ? (100 * verifiedByEngine.value[name]) / verifiedTotal.value : 0,
      }));
    });
    // The CLI labels progress stages with their position ("scan [3/16]").
    const stageKey = (value) => String(value || "").replace(/ \[\d+\/\d+\]$/, "");
    const currentStage = computed(() => stageKey(selectedRun.value?.progress?.current_stage));
    const completedStageSet = computed(() => new Set((selectedRun.value?.progress?.completed_stages || []).map(stageKey)));
    const completionPercent = computed(() => {
      if (effectiveStatus(selectedRun.value) === "linked" || selectedRun.value?.job?.status === "succeeded") return 100;
      const complete = stages.value.filter((stage) => completedStageSet.value.has(stage.key)).length;
      const current = currentStage.value ? 0.35 : 0;
      return Math.min(99, 100 * (complete + current) / stages.value.length);
    });
    const currentStageLabel = computed(() => {
      if (currentStage.value) return `working: ${humanize(currentStage.value)}`;
      if (selectedRun.value?.job?.status === "interrupted") return "interrupted — verified resume available when inputs still match";
      if (releaseReady.value) return "all release evidence passed";
      return humanize(effectiveStatus(selectedRun.value));
    });
    const problemReasonEntries = computed(() => Object.entries(problemReasons.value).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));
    const topProblemReason = computed(() => problemReasonEntries.value[0]?.[0] || "no unresolved reasons");
    const engineNames = computed(() => [...new Set([...Object.keys(verifiedByEngine.value), ...functions.value.flatMap((item) => item.engines || [])])].sort());

    async function fetchJson(url, options = {}) {
      const response = await fetch(url, {
        ...options,
        headers: { Accept: "application/json", ...(options.headers || {}) },
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(body.message || `${response.status} ${response.statusText}`);
      return body;
    }

    async function postJson(url, body) {
      return fetchJson(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
    }

    async function uploadFile(kind, file) {
      return fetchJson(`/api/v1/uploads/${kind}?filename=${encodeURIComponent(file.name)}`, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: file,
      });
    }

    async function loadWorkspace() {
      const requestId = ++workspaceRequestId;
      try {
        const nextWorkspace = await fetchJson("/api/v1/workspace");
        if (requestId !== workspaceRequestId) return;
        workspace.value = nextWorkspace;
        if (!availableConfigs.value.includes(launchForm.value.config)) {
          launchForm.value.config = availableConfigs.value[0] || "";
        }
        if (!runs.value.some((run) => run.run_id === selectedRunId.value)) {
          selectedRunId.value = uiCore.restoreRunId(window.localStorage, runs.value);
        }
      } catch (reason) {
        if (requestId === workspaceRequestId) showError(reason);
      }
    }

    async function loadRun(runId) {
      const epoch = ++runLoadEpoch;
      closeStream();
      functionDetail.value = null;
      selectedFunctionId.value = "";
      selectedProblemId.value = "";
      if (typeof runId !== "string" || !runId) {
        runSnapshot.value = null;
        dependencyDocument.value = null;
        functions.value = [];
        problems.value = [];
        return;
      }
      try {
        window.localStorage.setItem("armport.selectedRun", runId);
        const [snapshot, dependency, eventPage] = await Promise.all([
          fetchJson(`/api/v1/runs/${encodeURIComponent(runId)}`),
          fetchJson(`/api/v1/runs/${encodeURIComponent(runId)}/dependencies`),
          fetchJson(`/api/v1/runs/${encodeURIComponent(runId)}/events?after=0&limit=500`),
        ]);
        if (epoch !== runLoadEpoch || selectedRunId.value !== runId) return;
        runSnapshot.value = snapshot;
        dependencyDocument.value = dependency;
        recentEvents.value = uiCore.mergeEvents([], eventPage.events, 120);
        lastEventId.value = eventPage.last_event_id;
        await Promise.all([loadFunctions(runId, epoch), loadProblems(runId, epoch)]);
        if (epoch === runLoadEpoch && selectedRunId.value === runId) openStream(runId, epoch);
      } catch (reason) {
        if (epoch === runLoadEpoch) showError(reason);
      }
    }

    async function loadFunctions(runId = selectedRunId.value, epoch = runLoadEpoch) {
      if (!runId) return;
      const requestId = ++functionRequestId;
      const params = new URLSearchParams({ limit: "500" });
      if (functionQuery.value) params.set("query", functionQuery.value);
      if (functionStatus.value) params.set("status", functionStatus.value);
      if (functionEngine.value) params.set("engine", functionEngine.value);
      try {
        const page = await fetchJson(`/api/v1/runs/${encodeURIComponent(runId)}/functions?${params}`);
        if (requestId !== functionRequestId || epoch !== runLoadEpoch || selectedRunId.value !== runId) return;
        functions.value = page.items;
        functionsTotal.value = page.total;
      } catch (reason) {
        if (requestId === functionRequestId && epoch === runLoadEpoch) showError(reason);
      }
    }

    async function loadProblems(runId = selectedRunId.value, epoch = runLoadEpoch) {
      if (!runId) return;
      const requestId = ++problemRequestId;
      const params = new URLSearchParams({ limit: "500" });
      if (problemQuery.value) params.set("query", problemQuery.value);
      if (problemReason.value) params.set("reason", problemReason.value);
      try {
        const page = await fetchJson(`/api/v1/runs/${encodeURIComponent(runId)}/problems?${params}`);
        if (requestId !== problemRequestId || epoch !== runLoadEpoch || selectedRunId.value !== runId) return;
        problems.value = page.items;
        problemsTotal.value = page.total;
        problemReasons.value = page.reason_counts;
        if (!problems.value.some((item) => item.block_id === selectedProblemId.value)) selectedProblemId.value = problems.value[0]?.block_id || "";
      } catch (reason) {
        if (requestId === problemRequestId && epoch === runLoadEpoch) showError(reason);
      }
    }

    async function selectFunction(functionId) {
      selectedFunctionId.value = functionId;
      const runId = selectedRunId.value;
      const epoch = runLoadEpoch;
      const requestId = ++detailRequestId;
      try {
        const detail = await fetchJson(`/api/v1/runs/${encodeURIComponent(runId)}/function?function_id=${encodeURIComponent(functionId)}`);
        if (requestId !== detailRequestId || epoch !== runLoadEpoch || selectedFunctionId.value !== functionId) return;
        functionDetail.value = detail;
      } catch (reason) {
        if (requestId === detailRequestId && epoch === runLoadEpoch) showError(reason);
      }
    }

    async function selectProblem(problem) {
      selectedProblemId.value = problem.block_id;
      if (problem.function_id) await selectFunction(problem.function_id);
    }

    function openStream(runId, epoch) {
      closeStream();
      const source = new EventSource(uiCore.eventStreamUrl(runId, lastEventId.value));
      stream = source;
      eventBatcher = uiCore.createEventBatcher((events) => {
        if (stream !== source || epoch !== runLoadEpoch || selectedRunId.value !== runId) return;
        const cursor = events.reduce((latest, event) => Math.max(latest, Number(event.event_id || 0)), lastEventId.value);
        lastEventId.value = cursor;
        recentEvents.value = uiCore.mergeEvents(recentEvents.value, events, 120);
        const reloadCollections = events.some((event) => event.type === "job_completed" || event.type === "function_translation_completed");
        scheduleStreamRefresh(runId, epoch, reloadCollections);
      }, { delay: 80 });
      source.onopen = () => {
        if (stream === source) streamConnected.value = true;
      };
      source.onerror = () => {
        if (stream === source) streamConnected.value = false;
      };
      source.onmessage = (message) => {
        if (stream !== source || epoch !== runLoadEpoch || selectedRunId.value !== runId) return;
        try { eventBatcher.push(JSON.parse(message.data)); }
        catch (reason) { showError(reason); }
      };
    }

    function scheduleStreamRefresh(runId, epoch, reloadCollections = false) {
      refreshCollections ||= reloadCollections;
      if (refreshTimer !== null) return;
      refreshTimer = window.setTimeout(() => {
        refreshTimer = null;
        refreshFromStream(runId, epoch);
      }, 220);
    }

    async function refreshFromStream(runId, epoch) {
      if (epoch !== runLoadEpoch || selectedRunId.value !== runId) return;
      if (streamRefreshInFlight) {
        streamRefreshQueued = true;
        return;
      }
      streamRefreshInFlight = true;
      const reloadCollections = refreshCollections;
      refreshCollections = false;
      try {
        await loadWorkspace();
        if (epoch !== runLoadEpoch || selectedRunId.value !== runId) return;
        if (reloadCollections) await Promise.all([loadFunctions(runId, epoch), loadProblems(runId, epoch)]);
      } finally {
        streamRefreshInFlight = false;
        if (streamRefreshQueued) {
          streamRefreshQueued = false;
          scheduleStreamRefresh(selectedRunId.value, runLoadEpoch);
        }
      }
    }

    function closeStream() {
      if (eventBatcher) eventBatcher.dispose();
      eventBatcher = null;
      if (stream) {
        stream.onopen = null;
        stream.onerror = null;
        stream.onmessage = null;
        stream.close();
      }
      stream = null;
      streamConnected.value = false;
      window.clearTimeout(refreshTimer);
      refreshTimer = null;
      refreshCollections = false;
      streamRefreshQueued = false;
    }

    async function startJob() {
      busy.value = true;
      try {
        if (!inputFile.value) throw new Error("Choose an APK or SO file first");
        const uploadedInput = await uploadFile("input", inputFile.value);
        let configPath = launchForm.value.config;
        if (configFile.value) {
          const uploadedConfig = await uploadFile("config", configFile.value);
          configPath = uploadedConfig.path;
          launchForm.value.config = configPath;
        }
        if (!configPath) throw new Error("Choose or upload a release configuration");
        const body = { input: uploadedInput.path, config: configPath };
        const job = await postJson("/api/v1/jobs", body);
        showLaunch.value = false;
        inputFile.value = null;
        configFile.value = null;
        showNotice(`Started ${job.job_id}`);
        await loadWorkspace();
        const run = runs.value.find((item) => item.job?.job_id === job.job_id);
        if (run) selectedRunId.value = run.run_id;
      } catch (reason) { showError(reason); }
      finally { busy.value = false; }
    }

    function chooseInputFile(event) { setInputFile(event.target.files?.[0] || null); }
    function chooseConfigFile(event) { setConfigFile(event.target.files?.[0] || null); }
    function dropInputFile(event) {
      inputDragActive.value = false;
      setInputFile(event.dataTransfer?.files?.[0] || null);
    }
    function dropConfigFile(event) {
      configDragActive.value = false;
      setConfigFile(event.dataTransfer?.files?.[0] || null);
    }
    function setInputFile(file) {
      if (file && !/[.](apk|so)$/i.test(file.name)) {
        showError("Android input must be an .apk or .so file");
        return;
      }
      inputFile.value = file;
    }
    function setConfigFile(file) {
      if (file && !/[.]json$/i.test(file.name)) {
        showError("Release configuration must be a .json file");
        return;
      }
      configFile.value = file;
    }

    async function resumeRun() {
      if (!selectedRunId.value) return;
      busy.value = true;
      try {
        const job = await postJson(`/api/v1/runs/${encodeURIComponent(selectedRunId.value)}/resume`, {});
        showNotice(`Resumed ${job.job_id} from matching checkpoints`);
        await loadWorkspace();
      } catch (reason) { showError(reason); }
      finally { busy.value = false; }
    }

    async function cancelJob() {
      const jobId = selectedRun.value?.job?.job_id;
      if (!jobId) return;
      busy.value = true;
      try {
        await postJson(`/api/v1/jobs/${encodeURIComponent(jobId)}/cancel`, {});
        showNotice(`Cancellation requested for ${jobId}`);
        await loadWorkspace();
      } catch (reason) { showError(reason); }
      finally { busy.value = false; }
    }

    function showError(reason) {
      error.value = reason instanceof Error ? reason.message : String(reason);
      window.setTimeout(() => { error.value = ""; }, 7000);
    }
    function showNotice(message) {
      notice.value = message;
      window.setTimeout(() => { notice.value = ""; }, 5000);
    }
    function effectiveStatus(run) { return run?.job && activeStatuses.has(run.job.status) ? run.job.status : (run?.job?.status === "interrupted" ? "interrupted" : run?.status || "discovered"); }
    function runInputPath(run) {
      const input = run?.input ?? run?.job?.launch?.input;
      return typeof input === "string" ? input : String(input?.path || "");
    }
    // A failed run stops after its last completed stage; mark the next one as the failure.
    const failedStage = computed(() => {
      if (effectiveStatus(selectedRun.value) !== "failed") return "";
      if (currentStage.value) return currentStage.value;
      return stages.value.find((stage) => !completedStageSet.value.has(stage.key))?.key || "";
    });
    function stageClass(stage) {
      const current = currentStage.value;
      return { seen: completedStageSet.value.has(stage) || current === stage, current: current === stage, failed: failedStage.value === stage };
    }
    function stageDuration(stage) {
      const item = selectedRun.value?.stage_timings?.find((entry) => stageKey(entry.stage) === stage);
      return item ? formatDuration(item.duration_ms) : "";
    }

    const humanize = (value) => String(value || "").replaceAll("_", " ").replaceAll("-", " ");
    const hex = (value) => `+0x${Number(value || 0).toString(16).padStart(4, "0")}`;
    const operandText = (instruction) => instruction.operands_text || instruction.op_str || "";
    const instructionClass = (instruction) => `instruction-${uiCore.instructionState(instruction)}`;
    const offsetRange = (problem) => problem.start_offset == null ? "module-wide" : `${hex(problem.start_offset)}–${hex(problem.end_offset)}`;
    const formatBytes = (value) => {
      const amount = Number(value || 0);
      if (amount < 1024) return `${amount} B`;
      if (amount < 1024 ** 2) return `${(amount / 1024).toFixed(1)} KiB`;
      return `${(amount / 1024 ** 2).toFixed(1)} MiB`;
    };
    const formatDuration = (value) => Number(value) < 1000 ? `${Number(value).toFixed(0)} ms` : `${(Number(value) / 1000).toFixed(1)} s`;

    watch(selectedRunId, loadRun);
    watch([functionQuery, functionStatus, functionEngine], () => {
      window.clearTimeout(filterTimer);
      filterTimer = window.setTimeout(loadFunctions, 180);
    });
    watch([problemQuery, problemReason], () => {
      window.clearTimeout(problemTimer);
      problemTimer = window.setTimeout(loadProblems, 180);
    });
    onMounted(loadWorkspace);
    onUnmounted(() => {
      runLoadEpoch += 1;
      closeStream();
      window.clearTimeout(filterTimer);
      window.clearTimeout(problemTimer);
      window.clearTimeout(refreshTimer);
    });

    return {
      workspace, runs, selectedRunId, selectedRun, runSnapshot, stages, functions,
      functionsTotal, functionQuery, functionStatus, functionEngine,
      selectedFunctionId, functionDetail, dependencies, artifacts, problems,
      problemsTotal, problemQuery, problemReason, problemReasonEntries,
      selectedProblemId, selectedProblem, recentEvents, lastEventId,
      streamConnected, showLaunch, launchForm, inputFile, configFile,
      inputDragActive, configDragActive,
      availableConfigs, defaultSigning, toolchain, busy, error, notice, targetName,
      gateEntries, passedGateCount, releaseReady, methodMix, verifiedTotal,
      functionCounts, completionPercent, currentStageLabel, topProblemReason,
      engineNames, activeJob, selectFunction, selectProblem, startJob,
      chooseInputFile, chooseConfigFile, dropInputFile, dropConfigFile, resumeRun,
      cancelJob, effectiveStatus, stageClass, stageDuration, humanize,
      hex, operandText, instructionClass, offsetRange, formatBytes,
    };
  },
}).mount("#app");
