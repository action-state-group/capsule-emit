// Neutral artifact record model: it persists exact sealed Capsules, Producer
// Envelopes, and associated business originals. It neither seals nor appends to
// a CLL. This module imports no storage driver; the sqlite and mysql backends
// build on it. It is the byte-compatible TypeScript port of the Go module's
// artifact package.
import { createHash } from "node:crypto";

import {
  asJsonObject,
  decodeStrictJson,
  isHex64,
  jsonDigest,
} from "../aac/index.js";
import type { ParsedJson } from "../aac/index.js";
import { verifyEnvelope } from "../envelope.js";
import { decodePayload, verifyCapsule } from "../verify.js";

/**
 * A supported AAC format-4 JSON-DIGEST location, not a free-form JSON pointer.
 * The payload commitment's current wire field is `agent_input_digest`.
 */
export type DigestField =
  | "model_attestation.compute_attestation.agent_input_digest"
  | "model_attestation.compute_attestation.agent_output_digest"
  | "effect.request_digest"
  | "effect.response_digest";

export const PAYLOAD_DIGEST: DigestField =
  "model_attestation.compute_attestation.agent_input_digest";
export const AGENT_OUTPUT_DIGEST: DigestField =
  "model_attestation.compute_attestation.agent_output_digest";
export const EFFECT_REQUEST_DIGEST: DigestField = "effect.request_digest";
export const EFFECT_RESPONSE_DIGEST: DigestField = "effect.response_digest";

const DIGEST_FIELDS: ReadonlySet<string> = new Set<DigestField>([
  PAYLOAD_DIGEST,
  AGENT_OUTPUT_DIGEST,
  EFFECT_REQUEST_DIGEST,
  EFFECT_RESPONSE_DIGEST,
]);

/**
 * Availability, not authenticity. Purged originals cannot be resurrected by
 * retrying a write. `never_retained` must be explicit.
 */
export type RetentionState = "present" | "purged" | "never_retained";

export const PRESENT: RetentionState = "present";
export const PURGED: RetentionState = "purged";
export const NEVER_RETAINED: RetentionState = "never_retained";

/**
 * What a record is (the contract's `class`). A `capsule` is authenticated and
 * producer signed; an `unsigned_capsule` is content addressed but names no
 * signer; an `entry` is opaque bytes that nothing authenticates, kept under the
 * `capsuleId` the caller names.
 */
export type RecordClass = "capsule" | "unsigned_capsule" | "entry";

export const CAPSULE: RecordClass = "capsule";
export const UNSIGNED_CAPSULE: RecordClass = "unsigned_capsule";
export const ENTRY: RecordClass = "entry";

const OPT_IN_CLASSES: ReadonlySet<unknown> = new Set([UNSIGNED_CAPSULE, ENTRY]);

/** A stable code for each failure the Go package distinguishes with a sentinel. */
export type ArtifactErrorCode =
  | "invalid"
  | "conflict"
  | "not_found"
  | "purged"
  | "digest_mismatch"
  | "untrusted_signer"
  | "corrupt"
  | "unsupported";

export class ArtifactError extends Error {
  public constructor(
    public readonly code: ArtifactErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "ArtifactError";
  }
}

/**
 * An exact original, normally named `payload` or `agent_output`. Additional
 * names support effect preimages and application attachments. An absent (empty)
 * `binding` means NOT authenticated by a Capsule digest. `contentSha256`
 * protects exact-byte storage integrity; it is not a signature claim and is
 * different from the JCS digest referenced by `binding`.
 */
export interface Artifact {
  name: string;
  binding?: DigestField | "" | undefined;
  content?: Uint8Array | undefined;
  state: RetentionState;
  contentSha256?: string | undefined;
}

/**
 * Groups a Capsule with one Producer Envelope and its originals. Content is
 * copied, never resealed or reserialized. Records are immutable except for the
 * explicit purge of originals. An omitted artifact is undeclared, not evidence
 * that it was never retained. An `unsigned_capsule` or `entry` has an empty
 * `producerEnvelope`, and an `entry` has no artifacts.
 */
export interface Record {
  capsuleId: string;
  /** Absent means `capsule`, which is how the stores return one. */
  class?: RecordClass | undefined;
  capsule: Uint8Array;
  producerEnvelope: Uint8Array;
  artifacts: Artifact[];
}

/** The record's class. Only an absent one is the default: `""` is unknown. */
export function classOf(record: Record): RecordClass {
  return record.class === undefined ? CAPSULE : record.class;
}

/** Options of {@link verify}. */
export interface VerifyOptions {
  /** The classes accepted besides `capsule`; default none. */
  admit?: Iterable<RecordClass> | undefined;
  /** Accept a Producer Envelope from any signer; takes no trusted keys. */
  anySigner?: boolean | undefined;
}

/** A store's construction options, besides its trusted keys. */
export interface StoreOptions extends VerifyOptions {
  /**
   * The largest record `put` admits, counting Capsule, envelope and original
   * bytes: 1 to {@link MAX_RECORD_BYTES_CEILING}, default
   * {@link DEFAULT_MAX_RECORD_BYTES}. Reads are not limited by it.
   */
  maxRecordBytes?: number | undefined;
}

/** Separates a verified preimage from an unbound attachment. */
export interface ArtifactVerification {
  state: RetentionState;
  bound: boolean;
  verified: boolean;
}

const NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u;
const ID_PATTERN = /^[0-9a-f]{64}$/u;

const MAX_ARTIFACTS = 64;
const MAX_ENVELOPE = 65_535;
/** The default `maxRecordBytes`. */
export const DEFAULT_MAX_RECORD_BYTES = 8 * 1024 * 1024;
/** The largest `maxRecordBytes` a store accepts. */
export const MAX_RECORD_BYTES_CEILING = 256 * 1024 * 1024;

function rawDigest(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

function digestAt(capsule: ParsedJson, field: DigestField): string {
  if (!DIGEST_FIELDS.has(field))
    throw new ArtifactError("invalid", `unsupported digest field ${field}`);
  let value: ParsedJson | undefined = capsule;
  for (const key of field.split(".")) {
    const object = asJsonObject(value);
    if (object === undefined)
      throw new ArtifactError("invalid", `missing ${field}`);
    value = object[key];
    if (value === undefined)
      throw new ArtifactError("invalid", `missing ${field}`);
  }
  if (typeof value !== "string" || !ID_PATTERN.test(value))
    throw new ArtifactError("invalid", `malformed ${field}`);
  return value;
}

/**
 * The `record_type` of a padding record (Evidence Layer -00, "What a Checkpoint
 * Reveals"): a log leaf that is not a Capsule. A store admits it beside
 * Capsules, so `get` can return one; a caller that needs a Capsule checks
 * `record_type`.
 */
export const PADDING_RECORD_TYPE = "padding";

/** A stored padding record's closed member set, as AAC's padding vectors pin it. */
const PADDING_MEMBERS = new Set([
  "capsule_id",
  "record_type",
  "epistemic_type",
  "store_nonce",
]);

/**
 * Authenticates the stored Capsule bytes: an AAC format-4 Capsule through
 * Class 1, or, for the `capsule` class only, a padding record through its
 * closed shape. Either way the computed ID must equal the record's.
 */
async function verifyCapsuleBytes(record: Record): Promise<void> {
  let decoded: { [member: string]: ParsedJson } | undefined;
  try {
    decoded = asJsonObject(decodeStrictJson(record.capsule));
  } catch {
    // Not strict JSON: verifyCapsule below reports it.
  }
  if (
    classOf(record) === CAPSULE &&
    decoded?.record_type === PADDING_RECORD_TYPE
  )
    return verifyPadding(record.capsuleId, decoded);
  let capsuleId: string | undefined;
  try {
    capsuleId = (await verifyCapsule(record.capsule)).capsuleId;
  } catch (error) {
    throw new ArtifactError(
      "invalid",
      `capsule verification: ${String(error)}`,
    );
  }
  if (capsuleId !== record.capsuleId)
    throw new ArtifactError("invalid", "capsule verification");
}

/**
 * Checks a padding record: exactly its four members, `epistemic_type`
 * `producer_claim`, a 64-lowercase-hex `store_nonce`, and a `capsule_id` that
 * is the JSON-DIGEST of the record without `capsule_id`. AAC's strict decoder
 * keeps a `__proto__` member as an own property (agent-action-capsule#224), so
 * `Object.keys` sees every member.
 */
async function verifyPadding(
  id: string,
  padding: { [member: string]: ParsedJson },
): Promise<void> {
  for (const member of Object.keys(padding))
    if (!PADDING_MEMBERS.has(member))
      throw new ArtifactError(
        "invalid",
        `padding record carries ${JSON.stringify(member)}`,
      );
  if (padding.epistemic_type !== "producer_claim")
    throw new ArtifactError("invalid", "padding record epistemic_type");
  if (!isHex64(padding.store_nonce))
    throw new ArtifactError("invalid", "padding record store_nonce");
  const body = Object.fromEntries(
    Object.entries(padding).filter(([member]) => member !== "capsule_id"),
  );
  if (padding.capsule_id !== id || (await jsonDigest(body)) !== id)
    throw new ArtifactError("invalid", "padding record capsule id");
}

/** The `admit` option as a set of known class names, else `invalid`. */
function admittedClasses(admit: unknown): ReadonlySet<RecordClass> {
  if (admit === undefined) return new Set();
  if (
    typeof admit !== "object" ||
    admit === null ||
    typeof (admit as { [Symbol.iterator]?: unknown })[Symbol.iterator] !==
      "function"
  )
    throw new ArtifactError("invalid", "admit must list record classes");
  const names = [...(admit as Iterable<unknown>)];
  if (!names.every((name) => OPT_IN_CLASSES.has(name)))
    throw new ArtifactError("invalid", "admit lists an unknown record class");
  return new Set(names as RecordClass[]);
}

// A class this library does not know is `invalid`; one it knows but the caller
// does not admit is `unsupported`. `capsule` is always admitted.
function checkClass(
  recordClass: RecordClass,
  admit: ReadonlySet<RecordClass>,
): void {
  if (recordClass === CAPSULE) return;
  if (!OPT_IN_CLASSES.has(recordClass))
    throw new ArtifactError("invalid", "record class");
  if (!admit.has(recordClass))
    throw new ArtifactError(
      "unsupported",
      `the store does not admit ${recordClass} records`,
    );
}

/** The validated `admit` and `anySigner` of a store or a `verify` call. */
interface Checks {
  admit: ReadonlySet<RecordClass>;
  anySigner: boolean;
}

// `anySigner` takes no trusted keys, so pinned keys are never ignored.
function checks(
  trusted: readonly Uint8Array[],
  options: VerifyOptions,
): Checks {
  const admit = admittedClasses(options.admit);
  const anySigner: unknown =
    options.anySigner === undefined ? false : options.anySigner;
  if (typeof anySigner !== "boolean" || (anySigner && trusted.length > 0))
    throw new ArtifactError("invalid", "anySigner takes no trusted keys");
  return { admit, anySigner };
}

/**
 * Checks a record as its class requires. A `capsule` is authenticated, its
 * signer authorized against caller-owned trusted keys (any signer with
 * `anySigner`), and every available bound original verified using emit's JCS.
 * The other classes are refused unless named in `admit`, because they carry no
 * signature: an `unsigned_capsule` has its content and originals checked, and
 * an `entry` is not checked at all. It does not verify CLL inclusion, external
 * references, or business correctness.
 */
export async function verify(
  record: Record,
  trusted: readonly Uint8Array[],
  options: VerifyOptions = {},
): Promise<Map<string, ArtifactVerification>> {
  return verifyChecked(record, trusted, checks(trusted, options));
}

// The Producer Envelope of a `capsule` record, over its ID.
async function verifySigner(
  record: Record,
  trusted: readonly Uint8Array[],
  anySigner: boolean,
): Promise<void> {
  const envelope = await verifyEnvelope(
    record.capsuleId,
    record.producerEnvelope,
  );
  if (!envelope.ok || envelope.publicKey === undefined)
    throw new ArtifactError(
      "invalid",
      `envelope: ${envelope.findings.map((f) => f.code).join(",")}`,
    );
  const signer = envelope.publicKey;
  let authorized = anySigner;
  for (const key of trusted)
    if (key.length === 32 && equalBytes(key, signer)) authorized = true;
  if (!authorized)
    throw new ArtifactError(
      "untrusted_signer",
      "producer signer is not trusted",
    );
}

async function verifyChecked(
  record: Record,
  trusted: readonly Uint8Array[],
  { admit, anySigner }: Checks,
): Promise<Map<string, ArtifactVerification>> {
  const recordClass = classOf(record);
  checkClass(recordClass, admit);
  if (!ID_PATTERN.test(record.capsuleId))
    throw new ArtifactError("invalid", "capsule id");
  if (recordClass !== CAPSULE && record.producerEnvelope.length > 0)
    throw new ArtifactError(
      "invalid",
      `an ${recordClass} record has no producer envelope`,
    );
  if (recordClass === ENTRY) {
    if (record.artifacts.length > 0)
      throw new ArtifactError("invalid", "an entry record has no artifacts");
    return new Map();
  }
  await verifyCapsuleBytes(record);
  if (recordClass === CAPSULE) await verifySigner(record, trusted, anySigner);

  const capsule = decodePayload(record.capsule);
  const results = new Map<string, ArtifactVerification>();
  for (const a of record.artifacts) {
    if (!NAME_PATTERN.test(a.name))
      throw new ArtifactError("invalid", "artifact name");
    if (results.has(a.name))
      throw new ArtifactError("invalid", `duplicate artifact ${a.name}`);
    let committed = "";
    if (a.binding) committed = digestAt(capsule, a.binding);
    const check: ArtifactVerification = {
      state: a.state,
      bound: Boolean(a.binding),
      verified: false,
    };
    switch (a.state) {
      case "present": {
        if (a.content === undefined)
          throw new ArtifactError("invalid", `missing content for ${a.name}`);
        if (a.contentSha256 && a.contentSha256 !== rawDigest(a.content))
          throw new ArtifactError("corrupt", a.name);
        if (a.binding) {
          let digest: string;
          try {
            digest = await jsonDigest(decodeStrictJson(a.content));
          } catch {
            throw new ArtifactError(
              "digest_mismatch",
              `${a.name} (${a.binding})`,
            );
          }
          if (digest !== committed)
            throw new ArtifactError(
              "digest_mismatch",
              `${a.name} (${a.binding})`,
            );
          check.verified = true;
        }
        break;
      }
      case "purged": {
        if (a.content !== undefined || !ID_PATTERN.test(a.contentSha256 ?? ""))
          throw new ArtifactError("invalid", "invalid purge tombstone");
        break;
      }
      case "never_retained": {
        if (a.content !== undefined || (a.contentSha256 ?? "") !== "")
          throw new ArtifactError("invalid", "never-retained content");
        break;
      }
      default:
        throw new ArtifactError("invalid", "retention state");
    }
    results.set(a.name, check);
  }
  return results;
}

/** Bytes that {@link wireJson} writes as a standard-base64 string. */
export class Base64 {
  public constructor(public readonly bytes: Uint8Array) {}
}

/**
 * `JSON.stringify` for the checksum and the JSONL line, except that base64
 * members are concatenated: they need no escaping, and Node 26 aborts the
 * process serializing one of a record near the size ceiling.
 */
export function wireJson(value: unknown): string {
  if (value instanceof Base64)
    return `"${Buffer.from(value.bytes).toString("base64")}"`;
  if (Array.isArray(value)) return `[${value.map(wireJson).join(",")}]`;
  if (typeof value !== "object" || value === null) return JSON.stringify(value);
  const members = Object.entries(value)
    .filter(([, member]) => member !== undefined)
    .map(([key, member]) => `${JSON.stringify(key)}:${wireJson(member)}`);
  return `{${members.join(",")}}`;
}

/**
 * Commits the exact envelope/Capsule and complete artifact inventory, including
 * original byte hashes. It survives intentional purge while detecting missing
 * rows, changed bindings, or accidental corruption. It is byte-identical to the
 * Go `StorageChecksum` so a shared database is portable across languages: it is
 * `sha256` over Go `encoding/json` of the normalized record (declaration-order
 * fields, `class` only when it is not `capsule`, standard-base64 byte fields, `omitempty` semantics). It is NOT an
 * additional producer authentication claim.
 */
export function storageChecksum(record: Record): string {
  const artifacts = record.artifacts.map((a) => ({ ...a }));
  for (const a of artifacts) {
    a.content = undefined;
    if (a.state === "purged") a.state = "present";
  }
  artifacts.sort((x, y) => (x.name < y.name ? -1 : x.name > y.name ? 1 : 0));
  // Field insertion order below mirrors the Go struct declaration order, and
  // wireJson emits no whitespace, so the bytes match encoding/json for
  // this store's constrained hex/base64/enum values.
  const encodedArtifacts = artifacts.map((a) => {
    // Assign in Go struct declaration order (name, binding, state,
    // content_sha256) so the insertion order matches.
    const object: {
      name: string;
      binding?: string;
      state?: string;
      content_sha256?: string;
    } = { name: a.name };
    if (a.binding) object.binding = a.binding;
    object.state = a.state;
    if (a.contentSha256) object.content_sha256 = a.contentSha256;
    return object;
  });
  const recordClass = classOf(record);
  const encoded = {
    capsule_id: record.capsuleId,
    // The undefined member of a `capsule` record is dropped.
    class: recordClass === CAPSULE ? undefined : recordClass,
    capsule: new Base64(record.capsule),
    producer_envelope: new Base64(record.producerEnvelope),
    artifacts: encodedArtifacts,
  };
  // Go marshals this shape with encoding/json/v2, which encodes an empty
  // inventory as [] (not v1's null); wireJson agrees, so the checksum
  // matches the Go store byte-for-byte over a shared database.
  return createHash("sha256").update(wireJson(encoded)).digest("hex");
}

/**
 * A deep copy sharing no mutable state with `record`. `class` is kept only
 * when it is not the default. `new Uint8Array` copies in one block, where
 * `Uint8Array.from` would iterate a large record byte by byte.
 */
export function copyRecord(record: Record): Record {
  const copy: Record = {
    capsuleId: record.capsuleId,
    capsule: new Uint8Array(record.capsule),
    producerEnvelope: new Uint8Array(record.producerEnvelope),
    artifacts: record.artifacts.map((a) => ({
      ...a,
      content: a.content === undefined ? undefined : new Uint8Array(a.content),
    })),
  };
  if (classOf(record) !== CAPSULE) copy.class = record.class;
  return copy;
}

/**
 * Copies a caller record's mutable buffers, fills exact-byte checksums, and
 * enforces admission limits. It does not authenticate a producer; backends
 * must also call verify with caller-configured trusted keys before persistence.
 */
export function prepare(
  record: Record,
  { maxRecordBytes = DEFAULT_MAX_RECORD_BYTES }: StoreOptions = {},
): Record {
  const prepared = copyRecord(record);
  const { capsule, producerEnvelope, artifacts } = prepared;
  let size = capsule.length + producerEnvelope.length;
  if (
    artifacts.length > MAX_ARTIFACTS ||
    producerEnvelope.length > MAX_ENVELOPE
  )
    throw new ArtifactError("invalid", "record limits");
  for (const a of artifacts) {
    if (a.state === "purged")
      throw new ArtifactError("purged", "originals were purged");
    const content = a.content ?? new Uint8Array();
    size += content.length;
    if (a.state === "present") {
      const digest = rawDigest(content);
      if (a.contentSha256 && a.contentSha256 !== digest)
        throw new ArtifactError("corrupt", "content checksum");
      a.contentSha256 = digest;
    }
  }
  if (size > maxRecordBytes)
    throw new ArtifactError(
      "invalid",
      `record exceeds ${maxRecordBytes} bytes`,
    );
  return prepared;
}

/**
 * A store's validated construction options, and the admission and read checks
 * that apply them. Used by the built-in backends; not part of the `./artifact`
 * subpath.
 */
export class StoreConfig {
  private readonly trusted: Uint8Array[];
  private readonly checks: Checks;
  private readonly maxRecordBytes: number;

  public constructor(
    namespace: string,
    trusted: readonly Uint8Array[],
    options: StoreOptions = {},
  ) {
    this.checks = checks(trusted, options);
    if (
      !NAME_PATTERN.test(namespace) ||
      (!this.checks.anySigner && trusted.length === 0)
    )
      throw new ArtifactError("invalid", "store configuration");
    this.trusted = trusted.map((key) => {
      if (key.length !== 32)
        throw new ArtifactError("invalid", "public key size");
      return Uint8Array.from(key);
    });
    const max =
      options.maxRecordBytes === undefined
        ? DEFAULT_MAX_RECORD_BYTES
        : options.maxRecordBytes;
    if (!Number.isInteger(max) || max < 1 || max > MAX_RECORD_BYTES_CEILING)
      throw new ArtifactError(
        "invalid",
        `maxRecordBytes must be 1 to ${MAX_RECORD_BYTES_CEILING}`,
      );
    this.maxRecordBytes = max;
  }

  /** The admission steps up to insertion (`put`): class, prepare, verify. */
  public async admit(record: Record): Promise<Record> {
    checkClass(classOf(record), this.checks.admit);
    const prepared = prepare(record, { maxRecordBytes: this.maxRecordBytes });
    await this.verify(prepared);
    return prepared;
  }

  /** The fail-closed checks of a read. */
  public async verify(record: Record): Promise<void> {
    await verifyChecked(record, this.trusted, this.checks);
  }
}

/**
 * The backend-neutral artifact store contract, specified in
 * docs/artifact-store.md and checked by the shared conformance suite
 * (`./artifact/conformance`). Constructors stay per backend because each takes
 * its own storage handle.
 */
export interface Store {
  /** The storage scope the store was constructed with. */
  readonly namespace: string;
  /** Provisions storage. Idempotent; never alters existing data. */
  init(): Promise<void>;
  /** Admits an immutable record, accepting byte-identical retries. */
  put(record: Record): Promise<void>;
  /** Returns a stored record after fail-closed verification. */
  get(id: string): Promise<Record>;
  /** Erases a record's present originals, keeping their commitments. */
  purge(id: string): Promise<void>;
}

/**
 * The optional transactional extension: `put` and `get` joined to a
 * caller-owned transaction `Tx` (a mysql2 `PoolConnection`, a better-sqlite3
 * `Database`). Only the SQL backends implement it; detect it with
 * {@link isTxStore}. `putTx` never commits or retries; on any error the caller
 * rolls back the whole transaction. With `lock`, `getTx` serializes the read
 * with concurrent `putTx` and `purge` on the same record (MySQL `FOR UPDATE`;
 * SQLite already serializes writers).
 */
export interface TxStore<Tx> extends Store {
  putTx(tx: Tx, record: Record): Promise<void>;
  getTx(tx: Tx, id: string, lock?: boolean): Promise<Record>;
}

/** Reports whether a store implements the transactional extension. */
export function isTxStore<Tx = unknown>(store: Store): store is TxStore<Tx> {
  const candidate = store as Partial<TxStore<Tx>>;
  return (
    typeof candidate.putTx === "function" &&
    typeof candidate.getTx === "function"
  );
}
