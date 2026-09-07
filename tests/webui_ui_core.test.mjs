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
  const scheduled = [];
  const cancelled = [];
  const batches = [];
  const batcher = core.createEventBatcher(
    (events) => batches.push(events),
    {
      delay: 75,
      schedule(callback, delay) {
        const timer = { callback, delay };
        scheduled.push(timer);
        return timer;
      },
      cancel(timer) { cancelled.push(timer); },
    },
  );

  for (let eventId = 1; eventId <= 1000; eventId += 1) {
    batcher.push({ event_id: eventId });
  }
  assert.equal(scheduled.length, 1, "one timer is shared by an event burst");
  assert.equal(scheduled[0].delay, 75);
  scheduled[0].callback();
  assert.equal(batches.length, 1);
  assert.equal(batches[0].length, 1000);
  assert.equal(batches[0][0].event_id, 1);
  assert.equal(batches[0][999].event_id, 1000);

  batcher.push({ event_id: 1001 });
  batcher.dispose();
  scheduled[1].callback();
  assert.equal(batches.length, 1, "disposing drops stale-run events");
  assert.deepEqual(cancelled, [scheduled[1]]);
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
