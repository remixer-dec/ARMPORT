(function (scope) {
  "use strict";

  function mergeEvents(current, incoming, limit) {
    const byId = new Map();
    for (const event of [...(current || []), ...(incoming || [])]) {
      const id = Number(event && event.event_id);
      if (Number.isFinite(id) && id > 0) byId.set(id, event);
    }
    return [...byId.values()]
      .sort((left, right) => Number(left.event_id) - Number(right.event_id))
      .slice(-Math.max(1, Number(limit) || 80));
  }

  function createEventBatcher(onFlush, options) {
    if (typeof onFlush !== "function") throw new TypeError("onFlush must be a function");
    const settings = options || {};
    const delay = Math.max(0, Number(settings.delay) || 0);
    const schedule = settings.schedule || ((callback, wait) => setTimeout(callback, wait));
    const cancel = settings.cancel || ((timer) => clearTimeout(timer));
    let pending = [];
    let timer = null;
    let disposed = false;

    function flush() {
      timer = null;
      if (disposed || !pending.length) return;
      const events = pending;
      pending = [];
      onFlush(events);
    }

    function push(event) {
      if (disposed) return;
      pending.push(event);
      if (timer === null) timer = schedule(flush, delay);
    }

    function dispose() {
      disposed = true;
      pending = [];
      if (timer !== null) cancel(timer);
      timer = null;
    }

    return Object.freeze({ dispose, flush, push });
  }

  function eventStreamUrl(runId, cursor) {
    return `/api/v1/runs/${encodeURIComponent(runId)}/events/stream?after=${Math.max(0, Number(cursor) || 0)}`;
  }

  function restoreRunId(storage, runs) {
    let remembered = "";
    try { remembered = storage && storage.getItem("armport.selectedRun") || ""; }
    catch (_) { remembered = ""; }
    return (runs || []).some((run) => run.run_id === remembered)
      ? remembered
      : ((runs || [])[0]?.run_id || "");
  }

  function instructionState(instruction) {
    if (instruction?.problem) return "problem";
    const status = instruction?.coverage?.status;
    if (status === "verified") return "verified";
    if (status === "translated") return "translated";
    return "uncovered";
  }

  scope.ARMportUI = Object.freeze({
    createEventBatcher,
    eventStreamUrl,
    instructionState,
    mergeEvents,
    restoreRunId,
  });
})(globalThis);
