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
    eventStreamUrl,
    instructionState,
    mergeEvents,
    restoreRunId,
  });
})(globalThis);
