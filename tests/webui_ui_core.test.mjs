import assert from "node:assert/strict";

await import("../src/armport/webui/ui-core.js");

const core = globalThis.ARMportUI;

{
  assert.equal(
    core.eventStreamUrl("run/a", 41),
    "/api/v1/runs/run%2Fa/events/stream?after=41",
  );
  assert.deepEqual(
    core.mergeEvents(
      [{ event_id: 40 }, { event_id: 41, type: "old" }],
      [{ event_id: 41, type: "replayed" }, { event_id: 42 }],
      80,
    ),
    [{ event_id: 40 }, { event_id: 41, type: "replayed" }, { event_id: 42 }],
  );
}

{
  const storage = { getItem: () => "run-b" };
  assert.equal(
    core.restoreRunId(storage, [{ run_id: "run-a" }, { run_id: "run-b" }]),
    "run-b",
  );
  assert.equal(
    core.restoreRunId(storage, [{ run_id: "run-a" }]),
    "run-a",
  );
}

{
  assert.equal(core.instructionState({ problem: true }), "problem");
  assert.equal(
    core.instructionState({ coverage: { status: "verified" } }),
    "verified",
  );
  assert.equal(core.instructionState({}), "uncovered");
}

process.stdout.write("dashboard browser-state tests passed\n");
