import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Wait, type WaitStrategy } from "testcontainers";
import { afterAll, describe, expect, it, vi } from "vitest";

import { record, recordingWait, tearDown, type Recorded } from "./diagnose.js";
import { RecordedMySqlContainer } from "./mysql-container.js";

const dir = mkdtempSync(join(tmpdir(), "capsule-diagnose-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function frame(stream: number, line: string): Buffer {
  const header = Buffer.from([stream, 0, 0, 0, 0, 0, 0, 0]);
  header.writeUInt32BE(Buffer.byteLength(line), 4);
  return Buffer.concat([header, Buffer.from(line)]);
}

const container: Recorded = {
  id: "abc",
  inspect: async () => ({ State: { ExitCode: 3 } }),
  logs: async () => Buffer.concat([frame(1, "out\n"), frame(2, "err\n")]),
};

async function quietly(run: () => Promise<void>): Promise<void> {
  const stderr = vi.spyOn(process.stderr, "write").mockReturnValue(true);
  try {
    await run();
  } finally {
    stderr.mockRestore();
  }
}

describe("record", () => {
  it("keeps the exit state and the log of both streams", async () => {
    const path = join(dir, "nested", "ok.log");
    await quietly(() => record(container, "why", path));
    expect(readFileSync(path, "utf8")).toBe(
      '==> container abc: why\nState: {"ExitCode":3}\nLast 200 log lines:\nout\nerr\n\n',
    );
  });

  it("keeps the log when inspect fails", async () => {
    const path = join(dir, "no-state.log");
    const gone = async () => Promise.reject(new Error("gone"));
    await quietly(() => record({ ...container, inspect: gone }, "why", path));
    const kept = readFileSync(path, "utf8");
    expect(kept).toContain("State: unavailable: Error: gone");
    expect(kept).toContain("out\nerr\n");
  });

  it("cancels a log read that never answers, keeping the state", async () => {
    const path = join(dir, "no-log.log");
    let cancelled = false;
    const hung: Recorded["logs"] = ({ abortSignal }) =>
      new Promise<Buffer>(() => {
        abortSignal.addEventListener("abort", () => (cancelled = true));
      });
    await quietly(() => record({ ...container, logs: hung }, "why", path, 20));
    const kept = readFileSync(path, "utf8");
    expect(cancelled).toBe(true);
    expect(kept).toContain('State: {"ExitCode":3}');
    expect(kept).toContain("unavailable: Error: no answer in 20 ms");
  });

  it("does not throw when the file cannot be written", async () => {
    await quietly(() => record(container, "why", dir));
  });
});

function never(error: Error): WaitStrategy {
  return {
    waitUntilReady: async () => Promise.reject(error),
    withStartupTimeout() {
      return this;
    },
    isStartupTimeoutSet: () => false,
    getStartupTimeout: () => 1,
  };
}

it("rethrows the readiness error after recording the container", async () => {
  const original = new Error("never ready");
  const seen: string[] = [];
  const wait = recordingWait(never(original), async (failed, why) => {
    seen.push(`${failed.id} ${why}`);
  });
  await expect(
    wait.waitUntilReady(container as never, undefined as never),
  ).rejects.toBe(original);
  expect(seen).toEqual(["abc not ready: Error: never ready"]);
});

it("rethrows the readiness error when recording fails", async () => {
  const original = new Error("never ready");
  const wait = recordingWait(never(original), async () => {
    throw new Error("recording");
  });
  await quietly(() =>
    expect(
      wait.waitUntilReady(container as never, undefined as never),
    ).rejects.toBe(original),
  );
});

describe("tearDown", () => {
  async function run(failed: boolean, clean: () => Promise<void>) {
    const calls: string[] = [];
    const done = tearDown(
      failed,
      async (why) => void calls.push(why),
      async () => {
        calls.push("clean");
        await clean();
      },
      async () => calls.push("stop"),
    );
    return { calls, done };
  }

  it("records before cleaning up when a test failed", async () => {
    const { calls, done } = await run(true, async () => {});
    await done;
    expect(calls).toEqual(["a test failed", "clean", "stop"]);
  });

  it("records a failing stop and rethrows", async () => {
    const original = new Error("refused");
    const seen: string[] = [];
    await expect(
      tearDown(
        false,
        async (why) => void seen.push(why),
        async () => {},
        async () => Promise.reject(original),
      ),
    ).rejects.toBe(original);
    expect(seen).toEqual(["teardown failed: Error: refused"]);
  });

  it("records a failing cleanup, stops and rethrows", async () => {
    const original = new Error("gone");
    const { calls, done } = await run(false, async () => {
      throw original;
    });
    await expect(done).rejects.toBe(original);
    expect(calls).toEqual(["clean", "teardown failed: Error: gone", "stop"]);
  });
});

const docker =
  process.env.ARTIFACT_MYSQL_TEST === "1" &&
  process.env.ARTIFACT_MYSQL_URL === undefined;

// A container that runs `script` in place of the server.
function standIn(path: string, script: string, ready?: WaitStrategy) {
  return new RecordedMySqlContainer("mysql:8.4", path, ready)
    .withEntrypoint(["/bin/sh", "-c"])
    .withCommand([script]);
}

describe.skipIf(!docker)("a container that stops", () => {
  it("is recorded when it stops while it is waited for", async () => {
    const path = join(dir, "waited.log");
    const ports = Wait.forListeningPorts();
    // Stops the container only once readiness has begun.
    const stopThenWait: WaitStrategy = {
      async waitUntilReady(started, boundPorts, startTime) {
        const options = { stdout: true, follow: false } as const;
        await vi.waitFor(
          async () =>
            expect(String(await started.logs(options))).toContain("trapped"),
          { timeout: 30_000, interval: 100 },
        );
        await started.kill({ signal: "SIGUSR1" });
        await started.wait();
        await ports.waitUntilReady(started, boundPorts, startTime);
      },
      withStartupTimeout(ms) {
        ports.withStartupTimeout(ms);
        return this;
      },
      isStartupTimeoutSet: () => ports.isStartupTimeoutSet(),
      getStartupTimeout: () => ports.getStartupTimeout(),
    };
    const stopping = standIn(
      path,
      "trap 'exit 3' USR1; echo trapped; while :; do sleep 0.1; done",
      stopThenWait,
    );
    await quietly(() =>
      expect(stopping.start()).rejects.toThrow("is not running"),
    );
    const kept = readFileSync(path, "utf8");
    expect(kept).toContain("not ready:");
    expect(kept).toContain('"ExitCode":3');
    expect(kept).toContain("trapped");
  }, 180_000);

  it("is recorded when its start fails before it is waited for", async () => {
    const path = join(dir, "early.log");
    // Fails in the hook testcontainers runs before the wait strategy.
    class FailsEarly extends RecordedMySqlContainer {
      protected override async containerStarting(): Promise<void> {
        throw new Error("before readiness");
      }
    }
    const failing = new FailsEarly("mysql:8.4", path)
      .withEntrypoint(["/bin/sh", "-c"])
      .withCommand(["echo started-early; sleep 60"]);
    await quietly(() =>
      expect(failing.start()).rejects.toThrow("before readiness"),
    );
    const kept = readFileSync(path, "utf8");
    expect(kept).toContain("start failed: Error: before readiness");
    expect(kept).toContain('"Status":"running"');
  }, 180_000);
});
