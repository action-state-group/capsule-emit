// Keeps a failed test container's exit state and last log lines
// (https://github.com/action-state-group/capsule-evidence/issues/708).
// testcontainers removes a container that fails to become ready before its
// start() rejects, so the record is taken inside the wait strategy.
import { appendFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";

import type { WaitStrategy } from "testcontainers/build/wait-strategies/wait-strategy.js";

const TAIL = 200;

/** The part of a Docker container handle the record reads. */
export interface Recorded {
  id: string;
  inspect(): Promise<{ State: unknown }>;
  logs(options: {
    stdout: true;
    stderr: true;
    tail: number;
    follow: false;
  }): Promise<Buffer>;
}

// Docker prefixes each chunk of a non-TTY container's log with an 8-byte
// header: the stream, three zero bytes and the chunk's length.
function text(log: Buffer): string {
  const chunks: Buffer[] = [];
  let at = 0;
  while (
    at + 8 <= log.length &&
    log[at]! <= 2 &&
    log.readUIntBE(at + 1, 3) === 0
  ) {
    const end = at + 8 + log.readUInt32BE(at + 4);
    chunks.push(log.subarray(at + 8, end));
    at = end;
  }
  chunks.push(log.subarray(at));
  return Buffer.concat(chunks).toString("utf8");
}

async function attempt(
  read: () => Promise<string>,
  timeoutMs: number,
): Promise<string> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      read(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new Error(`no answer in ${timeoutMs} ms`)),
          timeoutMs,
        );
      }),
    ]);
  } catch (error) {
    return `unavailable: ${String(error)}`;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Writes the record to stderr and, given a path, appends it there. It never
 * throws, so the failure that called for it stays the one reported.
 */
export async function record(
  container: Recorded,
  why: string,
  path: string | undefined,
  timeoutMs = 10_000,
): Promise<void> {
  const [state, log] = await Promise.all([
    attempt(
      async () => JSON.stringify((await container.inspect()).State),
      timeoutMs,
    ),
    attempt(
      async () =>
        text(
          await container.logs({
            stdout: true,
            stderr: true,
            tail: TAIL,
            follow: false,
          }),
        ),
      timeoutMs,
    ),
  ]);
  const report = `==> container ${container.id}: ${why}\nState: ${state}\nLast ${TAIL} log lines:\n${log}\n`;
  process.stderr.write(report);
  if (path === undefined) return;
  try {
    await mkdir(dirname(path), { recursive: true });
    await appendFile(path, report);
    process.stderr.write(`container record written to ${path}\n`);
  } catch (error) {
    process.stderr.write(`container record not written: ${String(error)}\n`);
  }
}

/** `inner`, calling `failed` with the container before a failure propagates. */
export function recordingWait(
  inner: WaitStrategy,
  failed: (container: Recorded, why: string) => Promise<void>,
): WaitStrategy {
  const wait: WaitStrategy = {
    async waitUntilReady(container, boundPorts, startTime) {
      try {
        await inner.waitUntilReady(container, boundPorts, startTime);
      } catch (error) {
        await failed(
          container as unknown as Recorded,
          `not ready: ${String(error)}`,
        );
        throw error;
      }
    },
    withStartupTimeout(ms) {
      inner.withStartupTimeout(ms);
      return wait;
    },
    isStartupTimeoutSet: () => inner.isStartupTimeoutSet(),
    getStartupTimeout: () => inner.getStartupTimeout(),
  };
  return wait;
}
