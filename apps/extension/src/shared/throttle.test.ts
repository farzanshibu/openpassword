import assert from "node:assert/strict";
import { mock, test } from "node:test";
import { throttled } from "./throttle.ts";

const settle = async () => {
  for (let i = 0; i < 5; i++) await Promise.resolve();
};

test("a page that changes all the time is looked at now and then, and rarer when looking is slow", async () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    let clock = 0;
    let cost = 1;
    let runs = 0;
    const trigger = throttled(() => void (runs++, (clock += cost)), 100, { now: () => clock });
    const churn = async (ms: number) => {
      for (let i = 0; i < ms; i += 10) {
        for (let k = 0; k < 20; k++) trigger();
        mock.timers.tick(10);
        await settle();
      }
    };
    await churn(1000);
    assert.ok(runs >= 8 && runs <= 10, `${runs} runs for 2000 changes in a second`);
    cost = 200; // 200 ms of work each time: at most 5% of the time
    await churn(1000);
    runs = 0;
    await churn(8000);
    assert.equal(runs, 2);
    trigger();
    trigger.stop();
    runs = 0;
    mock.timers.tick(60_000);
    trigger();
    mock.timers.tick(60_000);
    assert.equal(runs, 0, "stopped");
  } finally {
    mock.timers.reset();
  }
});

test("a change while it's still busy is looked at afterwards; an error doesn't stop it", async () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    let runs = 0;
    let done = () => {};
    const trigger = throttled(() => (++runs === 1 ? new Promise<void>((r) => (done = r)) : Promise.reject(new Error("gone"))), 10, { now: () => 0 });
    trigger();
    mock.timers.tick(10);
    trigger();
    mock.timers.tick(100);
    assert.equal(runs, 1);
    done();
    await settle();
    mock.timers.tick(10);
    await settle();
    assert.equal(runs, 2);
    trigger();
    mock.timers.tick(10);
    assert.equal(runs, 3);
  } finally {
    mock.timers.reset();
  }
});
