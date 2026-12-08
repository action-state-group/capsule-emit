import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it, vi } from "vitest";

import { record, recordingWait, type Recorded } from "./diagnose.js";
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

  it("keeps the state when the log never answers", async () => {
    const path = join(dir, "no-log.log");
    const hung = () => new Promise<Buffer>(() => {});
    await quietly(() => record({ ...container, logs: hung }, "why", path, 20));
    const kept = readFileSync(path, "utf8");
    expect(kept).toContain('State: {"ExitCode":3}');
    expect(kept).toContain("unavailable: Error: no answer in 20 ms");
  });

  it("does not throw when the file cannot be written", async () => {
    await quietly(() => record(container, "why", dir));
  });
});

it("rethrows the readiness error after recording the container", async () => {
  const original = new Error("never ready");
  const seen: string[] = [];
  const wait = recordingWait(
    {
      waitUntilReady: async () => Promise.reject(original),
      withStartupTimeout() {
        return this;
      },
      isStartupTimeoutSet: () => false,
      getStartupTimeout: () => 1,
    },
    async (failed, why) => {
      seen.push(`${failed.id} ${why}`);
    },
  );
  await expect(
    wait.waitUntilReady(container as never, undefined as never),
  ).rejects.toBe(original);
  expect(seen).toEqual(["abc not ready: Error: never ready"]);
});

const docker =
  process.env.ARTIFACT_MYSQL_TEST === "1" &&
  process.env.ARTIFACT_MYSQL_URL === undefined;

it.skipIf(!docker)(
  "records a container that stops while it is waited for",
  async () => {
    const path = join(dir, "stopped.log");
    const stopping = new RecordedMySqlContainer("mysql:8.4", path)
      .withEntrypoint(["/bin/sh", "-c"])
      .withCommand(["echo stopping-on-purpose; sleep 5; exit 3"]);
    await quietly(async () => {
      await expect(stopping.start()).rejects.toThrow("is not running");
    });
    const kept = readFileSync(path, "utf8");
    expect(kept).toContain('"ExitCode":3');
    expect(kept).toContain("stopping-on-purpose");
  },
  180_000,
);
