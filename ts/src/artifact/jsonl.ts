// JSONL artifact backend. One UTF-8 file scopes to exactly one namespace; the
// namespace is a construction-time parameter, not persisted per line. Each line
// is the JSON serialization of a Record terminated by a single \n, using the
// same wire shape as the Go artifact.Record: snake_case keys (capsule_id,
// producer_envelope, content_sha256), Uint8Array fields as standard base64, and
// an empty artifacts array as [] (not null). This makes files portable to the
// Go JSONL store in either direction. Records are immutable except via explicit
// purge. Assumes a single writer.
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

import {
  ArtifactError,
  Base64,
  CAPSULE,
  StoreConfig,
  classOf,
  storageChecksum,
  wireJson,
  type Artifact,
  type Record,
  type RecordClass,
  type RetentionState,
  type StoreOptions,
} from "./record.js";
import {
  MemoryIndex,
  normalizePaths,
  type IndexStore,
  type Page,
  type Query,
} from "./lookup.js";

const ID_PATTERN = /^[0-9a-f]{64}$/u;

/** Byte span of a single JSONL line (including its trailing \n). */
interface LineSpan {
  offset: number;
  length: number;
}

// ---- Serialization helpers --------------------------------------------------

interface StoredArtifact {
  name: string;
  binding?: string;
  content?: string;
  state: string;
  content_sha256?: string;
}

interface StoredRecord {
  capsule_id: string;
  class?: string;
  capsule: string;
  producer_envelope: string;
  artifacts: StoredArtifact[];
}

/**
 * Serializes a Record to its one-line JSON wire form (no trailing newline). Keys
 * are emitted in the same order as the Go `artifact.Record` struct
 * (`name,binding,content,state,content_sha256`) so the bytes are byte-identical
 * across the Go and TypeScript stores; `class` follows `capsule_id` and is
 * omitted for `capsule`. Exported for the shared golden-line test;
 * `undefined` values are dropped, reproducing Go's `omitempty`.
 */
export function encodeRecord(record: Record): string {
  const stored = {
    capsule_id: record.capsuleId,
    class: classOf(record) === CAPSULE ? undefined : record.class,
    capsule: new Base64(record.capsule),
    producer_envelope: new Base64(record.producerEnvelope),
    artifacts: record.artifacts.map((a) => ({
      name: a.name,
      binding: a.binding || undefined,
      content: a.content === undefined ? undefined : new Base64(a.content),
      state: a.state,
      content_sha256: a.contentSha256 || undefined,
    })),
  };
  return wireJson(stored);
}

// Standard base64 with padding, as Python's strict decoder reads it:
// `Buffer.from` would skip what it cannot decode. The first character outside
// the alphabet is searched for, because a record can be hundreds of MiB.
function fromBase64(value: unknown): Uint8Array {
  if (typeof value === "string" && value.length % 4 === 0) {
    const end = value.search(/[^A-Za-z0-9+/]/u);
    const padding = end === -1 ? "" : value.slice(end, end + 3);
    if (padding === "" || padding === "=" || padding === "==")
      return new Uint8Array(Buffer.from(value, "base64"));
  }
  throw new ArtifactError("corrupt", "invalid base64 in JSONL store");
}

/**
 * Parses a JSON line back to a Record. Throws ArtifactError("corrupt") on
 * failure. Exported alongside encodeRecord as the store's wire codec.
 */
export function decodeRecord(line: string): Record {
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    throw new ArtifactError("corrupt", "invalid JSON in JSONL store");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new ArtifactError("corrupt", "malformed record in JSONL store");
  }
  const stored = parsed as StoredRecord;
  if (
    typeof stored.capsule_id !== "string" ||
    (stored.class !== undefined && typeof stored.class !== "string") ||
    !Array.isArray(stored.artifacts)
  ) {
    throw new ArtifactError("corrupt", "malformed record in JSONL store");
  }
  const artifacts: Artifact[] = (stored.artifacts as unknown[]).map((raw) => {
    if (raw === null || typeof raw !== "object")
      throw new ArtifactError("corrupt", "malformed artifact in JSONL store");
    const sa = raw as StoredArtifact;
    if (
      typeof sa.name !== "string" ||
      typeof sa.state !== "string" ||
      (sa.binding !== undefined && typeof sa.binding !== "string") ||
      (sa.content_sha256 !== undefined && typeof sa.content_sha256 !== "string")
    )
      throw new ArtifactError("corrupt", "malformed artifact in JSONL store");
    const a: Artifact = {
      name: sa.name,
      state: sa.state as RetentionState,
    };
    if (sa.binding !== undefined) a.binding = sa.binding as Artifact["binding"];
    if (sa.content !== undefined) a.content = fromBase64(sa.content);
    if (sa.content_sha256) a.contentSha256 = sa.content_sha256;
    return a;
  });
  const record: Record = {
    capsuleId: stored.capsule_id,
    capsule: fromBase64(stored.capsule),
    producerEnvelope: fromBase64(stored.producer_envelope),
    artifacts,
  };
  // An unknown name, "" included, is kept: verification reports it as invalid.
  if (stored.class !== undefined && stored.class !== CAPSULE)
    record.class = stored.class as RecordClass;
  return record;
}

// ---- Index helpers ----------------------------------------------------------

/**
 * Scans the file and builds capsuleId -> LineSpan. Last-occurrence-wins is a
 * defensive tie-break for duplicates; a well-formed file has exactly one line
 * per capsuleId. Unparseable lines are skipped silently.
 */
function indexLine(
  index: Map<string, LineSpan>,
  body: Buffer,
  offset: number,
): void {
  if (body.length === 0) return;
  try {
    const obj = JSON.parse(body.toString("utf8")) as { capsule_id?: unknown };
    if (typeof obj.capsule_id === "string") {
      // length includes the trailing \n, matching readSpan and put.
      index.set(obj.capsule_id, { offset, length: body.length + 1 });
    }
  } catch {
    // Skip lines that fail to parse during index construction.
  }
}

/** One line of the file: its bytes, with the "\n" unless the line is torn. */
interface Line {
  raw: Buffer;
  offset: number;
  complete: boolean;
}

// Streams the file in fixed chunks, so peak memory scales with one line, not
// the whole store, which may exceed what one Buffer can hold. A line is joined
// once, when its end is found: a record can be hundreds of MiB.
function* readLines(filePath: string): Generator<Line> {
  const fd = fs.openSync(filePath, "r");
  try {
    const chunk = Buffer.allocUnsafe(1 << 16);
    let parts: Buffer[] = []; // the current partial line
    let offset = 0; // file offset where it began
    let position = 0; // file offset of the next unread byte
    for (;;) {
      const n = fs.readSync(fd, chunk, 0, chunk.length, position);
      if (n === 0) break;
      const data = chunk.subarray(0, n);
      let from = 0;
      for (let nl = data.indexOf(0x0a); nl !== -1; ) {
        parts.push(data.subarray(from, nl + 1));
        yield { raw: Buffer.concat(parts), offset, complete: true };
        parts = [];
        from = nl + 1;
        offset = position + from;
        nl = data.indexOf(0x0a, from);
      }
      // Copied: the next read reuses the chunk.
      if (from < n) parts.push(Buffer.from(data.subarray(from)));
      position += n;
    }
    if (parts.length > 0)
      yield { raw: Buffer.concat(parts), offset, complete: false };
  } finally {
    fs.closeSync(fd);
  }
}

// A trailing partial line (no final \n) is left unindexed; only the
// id -> (offset,length) index is retained.
function scanIndex(filePath: string): Map<string, LineSpan> {
  const index = new Map<string, LineSpan>();
  if (!fs.existsSync(filePath)) return index;
  for (const { raw, offset, complete } of readLines(filePath))
    if (complete) indexLine(index, raw.subarray(0, raw.length - 1), offset);
  return index;
}

/**
 * Reads the exact bytes described by span using a file descriptor seek, then
 * strips the trailing \n. Returns fewer bytes than span.length if the file is
 * shorter (e.g., external truncation); callers that receive a partial or empty
 * string will encounter a JSON parse error in decodeRecord.
 */
function readSpan(filePath: string, span: LineSpan): string {
  const buf = Buffer.alloc(span.length);
  const fd = fs.openSync(filePath, "r");
  try {
    const bytesRead = fs.readSync(fd, buf, 0, span.length, span.offset);
    const end =
      bytesRead > 0 && buf[bytesRead - 1] === 0x0a ? bytesRead - 1 : bytesRead;
    return buf.subarray(0, end).toString("utf8");
  } finally {
    fs.closeSync(fd);
  }
}

// ---- Store ------------------------------------------------------------------

/**
 * An application-importable JSONL artifact store. The caller owns the file
 * path and the trusted keys. A namespace isolates a collection; it must not
 * implicitly be a log ID.
 */
export class JsonlArtifactStore implements IndexStore {
  private readonly config: StoreConfig;
  // Map iteration follows first insertion, which is admission order: purge
  // rebuilds it in file order.
  private index: Map<string, LineSpan>;
  // The index extension's declaration lives only in this store: a JSONL file
  // stores records and nothing else.
  private lookup = new MemoryIndex();

  public constructor(
    private readonly filePath: string,
    public readonly namespace: string,
    trusted: readonly Uint8Array[],
    options?: StoreOptions,
  ) {
    this.config = new StoreConfig(namespace, trusted, options);
    this.index = scanIndex(filePath);
  }

  /** Creates an empty JSONL file if it does not already exist. */
  public async init(): Promise<void> {
    if (!fs.existsSync(this.filePath)) {
      fs.writeFileSync(this.filePath, "");
    }
  }

  /** Persists an immutable record atomically, accepting byte-identical retries. */
  public async put(record: Record): Promise<void> {
    const prepared = await this.config.admit(record);
    const hash = storageChecksum(prepared);

    const existing = this.index.get(prepared.capsuleId);
    if (existing !== undefined) {
      // Record already exists: check for idempotent retry or conflict.
      const line = readSpan(this.filePath, existing);
      const stored = decodeRecord(line);
      if (stored.capsuleId !== prepared.capsuleId)
        throw new ArtifactError(
          "corrupt",
          "index points to a different capsule",
        );
      await this.config.verify(stored);
      if (storageChecksum(stored) !== hash)
        throw new ArtifactError("conflict", "immutable record conflict");
      for (const a of stored.artifacts)
        if (a.state === "purged")
          throw new ArtifactError("purged", "originals were purged");
      return; // byte-identical retry with no purged artifacts
    }

    // New record: append to file and update in-memory index. The file must
    // already exist (created by init); a missing file is an error rather than
    // a silent provision, matching the Go and sqlite backends.
    const line = encodeRecord(prepared) + "\n";
    const lineBuf = Buffer.from(line, "utf8");
    let offset = fs.statSync(this.filePath).size;
    // Terminate a torn last line first, so the new record starts its own line
    // instead of merging into the damaged one and vanishing on the next open.
    let prefix = Buffer.alloc(0);
    if (offset > 0) {
      const last = Buffer.alloc(1);
      const fd = fs.openSync(this.filePath, "r");
      try {
        if (fs.readSync(fd, last, 0, 1, offset - 1) !== 1)
          throw new ArtifactError("corrupt", "store shrank during put");
      } finally {
        fs.closeSync(fd);
      }
      if (last[0] !== 0x0a) {
        prefix = Buffer.from("\n");
        offset += 1;
      }
    }
    fs.appendFileSync(this.filePath, Buffer.concat([prefix, lineBuf]));
    this.index.set(prepared.capsuleId, { offset, length: lineBuf.length });
    this.lookup.add(prepared.capsuleId, prepared.capsule, prepared.class);
  }

  /**
   * Creates the file as `init` does, then declares index paths for this store
   * and indexes the records in the file, in file order.
   */
  public async initIndex(paths: readonly string[]): Promise<void> {
    const normalized = normalizePaths(paths);
    await this.init();
    if (this.lookup.isDeclared()) this.lookup.declare(normalized);
    else this.lookup = this.rebuilt(normalized);
  }

  /** Replaces the declared index paths and rebuilds the index from the file. */
  public async reindex(paths: readonly string[]): Promise<void> {
    const normalized = normalizePaths(paths);
    await this.init();
    this.lookup = this.rebuilt(normalized);
  }

  /** Returns one page of IDs matching the query, in admission order. */
  public async find(query?: Query): Promise<Page> {
    return this.lookup.find(query);
  }

  // A new index over every readable record, swapped in only once complete, so
  // a failed read leaves the previous one in place. A line that no longer
  // decodes as a record is left out; get reports it as corrupt.
  private rebuilt(normalized: string[]): MemoryIndex {
    const lookup = new MemoryIndex();
    lookup.reset(normalized);
    for (const [id, span] of this.index) {
      try {
        const record = decodeRecord(readSpan(this.filePath, span));
        if (record.capsuleId === id)
          lookup.add(id, record.capsule, record.class);
      } catch (error) {
        if (!(error instanceof ArtifactError && error.code === "corrupt"))
          throw error;
      }
    }
    return lookup;
  }

  /** Loads a coherent snapshot and verifies authenticity and original digests. */
  public async get(id: string): Promise<Record> {
    if (!ID_PATTERN.test(id)) throw new ArtifactError("invalid", "capsule id");
    const span = this.index.get(id);
    if (span === undefined)
      throw new ArtifactError("not_found", "capsule not found");
    const line = readSpan(this.filePath, span);
    const record = decodeRecord(line);
    if (record.capsuleId !== id)
      throw new ArtifactError("corrupt", "index points to a different capsule");
    await this.config.verify(record);
    return record;
  }

  /**
   * Deletes business originals, retaining the exact Capsule/envelope, inventory
   * and tombstones. Rewrites the file atomically via a temp file and rename.
   * Only present artifacts are erased; never_retained and already-purged
   * artifacts are unchanged (idempotent). Erasure requires only namespace-scoped
   * existence, not signer verification.
   */
  public async purge(id: string): Promise<void> {
    if (!ID_PATTERN.test(id)) throw new ArtifactError("invalid", "capsule id");
    if (!this.index.has(id))
      throw new ArtifactError("not_found", "capsule not found");

    const srcMode = fs.statSync(this.filePath).mode & 0o777;
    const resolvedDir = path.dirname(path.resolve(this.filePath));
    const tmpPath = path.join(
      resolvedDir,
      `.tmp-${randomBytes(12).toString("hex")}`,
    );
    const newIndex = new Map<string, LineSpan>();
    let writeOffset = 0;

    try {
      // Exclusive create ("wx"): never follow a pre-existing path or symlink.
      const outFd = fs.openSync(tmpPath, "wx");
      try {
        // chmod after creation so the mode is not filtered by the process
        // umask; inside the try so the finally still closes outFd if it throws.
        fs.fchmodSync(outFd, srcMode);
        for (const { raw, complete } of readLines(this.filePath)) {
          if (!complete) {
            // Keep a torn last line byte for byte, still unindexed.
            fs.writeFileSync(outFd, raw);
            break;
          }
          const lineStr = raw.subarray(0, raw.length - 1).toString("utf8");

          // Default: copy the line's bytes unchanged.
          let outBuf: Buffer = raw;
          let lineCapsuleId: string | undefined;

          if (lineStr.length > 0) {
            // Parse just enough to find capsuleId; skip unparseable lines.
            let obj: { capsule_id?: unknown } | undefined;
            try {
              obj = JSON.parse(lineStr) as { capsule_id?: unknown };
            } catch {
              obj = undefined;
            }
            if (obj !== undefined && typeof obj.capsule_id === "string") {
              lineCapsuleId = obj.capsule_id;
              if (lineCapsuleId === id) {
                // May throw ArtifactError("corrupt") if the line is malformed;
                // the outer catch will clean up the temp file.
                const existing = decodeRecord(lineStr);
                const purgedRecord: Record = {
                  ...existing,
                  artifacts: existing.artifacts.map((a) => {
                    if (a.state !== "present") return a;
                    return {
                      ...a,
                      content: undefined,
                      state: "purged" as RetentionState,
                    };
                  }),
                };
                outBuf = Buffer.from(encodeRecord(purgedRecord) + "\n", "utf8");
              }
            }
          }

          if (lineCapsuleId !== undefined) {
            newIndex.set(lineCapsuleId, {
              offset: writeOffset,
              length: outBuf.length,
            });
          }
          // writeFileSync, unlike writeSync, never writes only a part.
          fs.writeFileSync(outFd, outBuf);
          writeOffset += outBuf.length;
        }
      } finally {
        fs.closeSync(outFd);
      }

      fs.renameSync(tmpPath, this.filePath);
      this.index = newIndex;
    } catch (error) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore temp-file cleanup errors.
      }
      throw error;
    }
  }
}
