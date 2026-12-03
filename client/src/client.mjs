// whisperbox client — the WhisperBox protocol for non-C++ platforms (the Android app).
// A behavioural mirror of whisperbox_core_impl.cpp (desktop/hub): same events, same
// signatures, same admission gates, same sealing, same snapshot shape, same catch-up.
// Transport- and storage-agnostic (both injected), so it runs under Node for the
// cross-implementation tests against the real C++ core, and under React Native/Hermes.
//
// Built from the shared reference packages — nothing protocol-relevant is re-implemented:
//   contract/merge.mjs (min-HLC, signer-keyed dedup), contract/hlc.mjs (Clock),
//   contract/events.mjs (deterministic ids), contract/crypto-portable.mjs (identity,
//   signing, ECIES), engine/engine.mjs (fold + creator view), and loam-sync's RBSR
//   catch-up (fp/ids/need) over event keys.
import { mergeOne, mergeWhisperbox, eventKey } from "../../contract/src/merge.mjs";
import { Clock, MAX_HLC_CTR, compareHlc } from "../../contract/src/hlc.mjs";
import { TOPIC, EventType, formPublishId, responseSubmitId, responseConfirmId, formCloseId, formReopenId, formUpdateId, formCoOwnerId, responseConfirmBatchId, responseReplyId,
  responseReceiptId, isReceiptTag, isReceiptProof, MAX_RECEIPT_TAGS } from "../../contract/src/events.mjs";
import * as C from "../../contract/src/crypto-portable.mjs";
import { validateAnswers, emptyAnswer as emptyAnswerOf, scoreAnswers } from "../../contract/src/answers.mjs";
import { computeState, creatorView, maxPerRespondentOf, resolveReceipts, validConfirmationId } from "../../engine/src/engine.mjs";
import { buildInitial, respond } from "../../loam-sync-pkg/dist/catchup.js";

// how far a network time may be from the answer's own HLC and still count (R5-3, as the core)
export const NET_HLC_TOL_MS = 10 * 60 * 1000;
export { TOPIC };
// ── wire v2 (ADR 0024): every form lives on one of 16 bucket topics (same as the core's formTopic) ──
export const WIRE_SHARD = "/waku/2/rs/2/1";
/** Sealed answers are padded to one of these plaintext sizes (ADR 0030). */
export const ANSWER_SIZE_CLASSES = [1024, 4096, 16384, 36864];
export function wireTopicFor(formId) {
  return "/whisperbox/2/form-" + C.sha256Hex("whisperbox.bucket.v2" + String(formId).toLowerCase())[0] + "/proto";
}
/** The bucket (one hex digit) a form lives in: all an ASK names (ADR 0029). */
export const bucketOf = (formId) => C.sha256Hex("whisperbox.bucket.v2" + String(formId).toLowerCase())[0];
export const isWireTopic = (t) => typeof t === "string" && t.startsWith("/whisperbox/2/form-");
const formIdOfEvent = (e) => (e?.type === EventType.FORM_PUBLISH ? lc(e?.payload?.id ?? "") : lc(e?.payload?.formId ?? ""));
const lc = (s) => String(s ?? "").toLowerCase();
const isHexAddr = (s) => /^0x[0-9a-f]{40}$/.test(s);
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function b64decode(s) {
  const out = []; let val = 0, bits = -8;
  for (const ch of s) {
    if (ch === "=") break;
    const v = B64.indexOf(ch); if (v < 0) continue;
    val = (val << 6) | v; bits += 6;
    if (bits >= 0) { out.push((val >> bits) & 0xff); bits -= 8; }
  }
  return Uint8Array.from(out);
}
const confirmIdLegacy = (formId, respondent) => C.sha256Hex(lc(formId) + "|" + lc(respondent)).slice(0, 16);
function confirmIdOf(r, formId) {
  return typeof r.confirmationId === "string" && r.confirmationId ? r.confirmationId : confirmIdLegacy(formId, r.respondent);
}
// Definition fields set on publish and changeable with form.update (same as the core).
function editableFromDef(def, sealPub = "") {
  const quiz = def.quiz && typeof def.quiz === "object" && !Array.isArray(def.quiz) && Object.keys(def.quiz).length ? def.quiz : null;
  return {
    title: typeof def.title === "string" ? def.title : "", description: typeof def.description === "string" ? def.description : "",
    expiresAt: typeof def.expiresAt === "number" ? def.expiresAt : null, questions: Array.isArray(def.questions) ? def.questions : [],
    whitelist: def.whitelist && typeof def.whitelist === "object" ? def.whitelist : { type: "none", value: "" },
    ...(Number.isInteger(def.maxResponses) && def.maxResponses > 0 ? { maxResponses: def.maxResponses } : {}),
    ...(def.showResponseCount === true ? { showResponseCount: true } : {}),
    ...(typeof def.thankYou === "string" && def.thankYou ? { thankYou: def.thankYou } : {}),
    ...(def.shuffleQuestions === true ? { shuffleQuestions: true } : {}),
    ...(def.anonymous === true ? { anonymous: true } : {}),
    // quiz: the answer key travels sealed to the form key (only creator + co-owners read it)
    ...(quiz && sealPub ? { quizKey: C.toHex(C.sealToCreator(null, sealPub, JSON.stringify(quiz))) } : {}),
    ...(def.allowEdits === true ? { allowEdits: true, editWindowMinutes: Number.isInteger(def.editWindowMinutes) && def.editWindowMinutes > 0 ? def.editWindowMinutes : 15 } : {}),
    // answers per respondent (ADR 0022): omitted at the default 1; 0 = unlimited
    ...(maxPerRespondentOf(def) !== 1 ? { maxPerRespondent: maxPerRespondentOf(def) } : {}),
  };
}
// Writers refuse combinations the protocol doesn't define (same as the core).
function defConflict(def) {
  if (def.anonymous === true && def.whitelist && def.whitelist.type !== "none") return "an anonymous form can't be members-only (that needs real addresses)";
  if (def.allowEdits === true && maxPerRespondentOf(def) !== 1) return "a form that takes several answers per person can't also allow edits (each answer is final)";
  return "";
}
function emptyAnswer(v) {
  return v === null || v === undefined || (typeof v === "string" && v.trim() === "") || (Array.isArray(v) && v.length === 0);
}
function whitelistAddresses(wl) {
  return String(wl?.value ?? "").split(/[,\s]+/).map((a) => lc(a.trim())).filter(Boolean);
}

/** Parse a share link or bare id → { formId, by } (by = creator pinned by the link). */
// null = not a usable link: a malformed escape, a form id that isn't one, or a creator that isn't
// an address (review 2026-10-22: these used to throw, or wait for a form that can't exist).
const FORM_ID_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/;
export function parseLink(input) {
  const t = String(input || "").trim();
  if (!t.startsWith("whisperbox://")) return t && FORM_ID_RE.test(lc(t)) ? { formId: lc(t), by: null } : null;
  const q = t.slice(t.indexOf("?") + 1);
  let params;
  try { params = Object.fromEntries(q.split("&").map((kv) => { const i = kv.indexOf("="); return i < 0 ? [kv, ""] : [kv.slice(0, i), decodeURIComponent(kv.slice(i + 1))]; })); }
  catch { return null; }
  if (!params.id || !FORM_ID_RE.test(lc(params.id))) return null;
  const by = lc(params.by || "");
  if (by && !isHexAddr(by)) return null;
  return { formId: lc(params.id), by: by || null };
}


// ── Shape validation, the same rules as whisperbox_core's wellFormedEvent (review 2026-10-22) ──
// Untrusted JSON from the topic: anything that fails is dropped before it can be merged or folded,
// so the phone and the desktop keep the same event set under hostile input.
/** The network time (ms) of a received message from loam-transport's meta, or 0: ts is in ns,
 *  tsMs its ms; none, nonsense or further ahead of our clock than an HLC may be = 0. */
export function netMsOf(meta, now) {
  if (!meta || typeof meta !== "object") return 0;
  let t = Number(meta.tsMs);
  if (!(t > 0)) { const ns = Number(meta.ts); t = ns > 1e15 ? Math.floor(ns / 1e6) : 0; }
  // never in the future; a live frame's must be about now (FR-6). A Store copy carries the message's
  // network timestamp from when it was published: deadlines and closes are judged by it, not by the
  // sender's own clock (Václav 2026-11-13, audit W2-11; as the core)
  if (!(t > 1e12) || t > now + MAX_CLOCK_LEAD_MS) return 0;
  if (meta.source !== "history" && t < now - MAX_CLOCK_LEAD_MS) return 0;
  // a Store copy: never after we hold it, never before the 6 h window the core asks Stores for (the
  // host doesn't tell us its window): a Store can't date an answer to 2003 (audit R3-3/R3-4)
  if (meta.source === "history") return Math.floor(Math.min(now, Math.max(t, now - 6 * 3600000)));
  return Math.floor(t);
}
export const MAX_CLOCK_LEAD_MS = 5 * 60 * 1000;
// UTF-8 bytes, as the core counts (std::string::size): UTF-16 units let a 40,000-char Czech title
// through here that every desktop refused (audit W2-8). No TextEncoder: Hermes doesn't have one.
export function utf8Bytes(str) {
  let n = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x80) n += 1; else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length && (str.charCodeAt(i + 1) & 0xfc00) === 0xdc00) { n += 4; i++; }
    else n += 3;
  }
  return n;
}
const isStr = (o, k, max = 4096, req = true) => (!(k in o) ? !req : typeof o[k] === "string" && (o[k].length <= max / 4 || utf8Bytes(o[k]) <= max) && (!req || o[k].length > 0));
const optStr = (o, k, max = 65536) => !(k in o) || o[k] === null || (typeof o[k] === "string" && (o[k].length <= max / 4 || utf8Bytes(o[k]) <= max));
const optBool = (o, k) => !(k in o) || o[k] === null || typeof o[k] === "boolean";
const optNum = (o, k) => !(k in o) || o[k] === null || (typeof o[k] === "number" && Number.isFinite(o[k]));
// numbers the fold does arithmetic on, bounded (open-review 2026-10-30, FR-2; same as the C++ engine)
const optNumIn = (o, k, lo, hi) => !(k in o) || o[k] === null || (typeof o[k] === "number" && Number.isFinite(o[k]) && o[k] >= lo && o[k] <= hi);
const MAX_TIME_MS = 1e14, MAX_NUMBER_BOUND = 1e15;
const isInt = (x) => Number.isInteger(x) && x >= 0;
const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
export const wellFormedQuestion = (q) => isObj(q) && isStr(q, "id", 128) && isStr(q, "type", 64)
  && optStr(q, "text") && optStr(q, "help") && optStr(q, "minLabel", 512) && optStr(q, "maxLabel", 512) && optStr(q, "style", 32)
  && optBool(q, "required") && optBool(q, "allowOther") && optBool(q, "shuffleOptions") && optNumIn(q, "min", -MAX_NUMBER_BOUND, MAX_NUMBER_BOUND) && optNumIn(q, "max", -MAX_NUMBER_BOUND, MAX_NUMBER_BOUND)
  && (!("options" in q) || q.options === null || (Array.isArray(q.options) && q.options.length <= 500 && q.options.every((o) => typeof o === "string" && o.length <= 4096)))
  && (q.type !== "scale" || scaleOk(q));
// a scale is drawn as one button per step: whole numbers, min <= max, at most MAX_SCALE_SPAN steps
// apart (open-review 2026-11-01, FR-7: a 0..1000000 scale froze the view; same as the C++ engine)
export const MAX_SCALE_SPAN = 100;
function scaleOk(q) {
  const lo = q.min ?? 1, hi = q.max ?? 5;
  return Number.isInteger(lo) && Number.isInteger(hi) && lo <= hi && hi - lo <= MAX_SCALE_SPAN;
}
export const wellFormedFormFields = (f) => isObj(f)
  && (!("questions" in f) || f.questions === null || (Array.isArray(f.questions) && f.questions.length <= 500 && f.questions.every(wellFormedQuestion)))
  && optStr(f, "title") && optStr(f, "description") && optStr(f, "thankYou") && optStr(f, "quizKey", 4096)
  && optNumIn(f, "expiresAt", 0, MAX_TIME_MS) && optNumIn(f, "maxResponses", 0, 1e6) && optNumIn(f, "editWindowMinutes", 0, 525600) && optNumIn(f, "createdAt", 0, MAX_TIME_MS) && optNumIn(f, "maxPerRespondent", 0, 1e6)
  && ["showResponseCount", "shuffleQuestions", "anonymous", "allowEdits"].every((b) => optBool(f, b))
  && (!("whitelist" in f) || f.whitelist === null || (isObj(f.whitelist) && optStr(f.whitelist, "type", 32) && optStr(f.whitelist, "value", 1 << 20)));
/** One event, serialized (open-review FR-6; Logos Delivery carries ~150 KB). Same as the C++ core. */
export const MAX_EVENT_BYTES = 256 * 1024;
// What one event may be to be SENT (audit W2-1; as the core's kMaxWireEventBytes): Delivery refuses
// over 150 KiB and the wire is base64 twice. Peers still accept up to MAX_EVENT_BYTES.
export const MAX_WIRE_EVENT_BYTES = 80000;
// one form's answers can't fill the node's cap (audit R2-3; as the core)
export const MAX_ANSWERS_PER_FORM = 20000;
const sendable = (e) => { try { return utf8Bytes(JSON.stringify(e)) <= MAX_WIRE_EVENT_BYTES; } catch { return false; } };
/** A decoded frame, and how deep its JSON may nest (open-review FR-1). */
export const MAX_FRAME_BYTES = 1 << 20;
export const MAX_JSON_DEPTH = 32;
// open-review 2026-11-01, FR-3 (same as the core): new answers a minute from the network, and the log caps
export const RESP_BUDGET = 600;
export const MAX_LOG_RESPONSES = 50000;
export const MAX_LOG_BYTES = 256 * 1024 * 1024;
export const LOG_RESERVE_BYTES = 32 * 1024 * 1024;
/** true when the JSON text nests deeper than max (counted outside strings, without parsing). */
export function jsonTooDeep(text, max) {
  let d = 0, inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inStr) { if (c === 92) i++; else if (c === 34) inStr = false; continue; }
    if (c === 34) inStr = true;
    else if (c === 91 || c === 123) { if (++d > max) return true; }
    else if (c === 93 || c === 125) d--;
  }
  return false;
}
export function wellFormedEvent(e) {
  if (!isObj(e) || !isStr(e, "id", 512) || !isStr(e, "type", 64)) return false;
  try { if (utf8Bytes(JSON.stringify(e)) > MAX_EVENT_BYTES) return false; } catch { return false; }
  if ("v" in e && !Number.isInteger(e.v)) return false;
  if (!optStr(e, "dev", 256) || !optStr(e, "pub", 256) || !optStr(e, "sig", 512)) return false;
  const h = e.hlc;
  if (!isObj(h) || !isInt(h.wall) || h.wall < 0 || !isInt(h.ctr) || h.ctr < 0 || h.ctr > MAX_HLC_CTR || !optStr(h, "dev", 256)) return false;
  const p = e.payload;
  if (!isObj(p)) return false;
  // canonical hex only (lower case, whole bytes): the id hashes the text (FR-10, as the C++ engine)
  if (e.type === EventType.RESPONSE_SUBMIT) return isStr(p, "encryptedPayload", MAX_EVENT_BYTES) && p.encryptedPayload.length % 2 === 0 && /^[0-9a-f]*$/.test(p.encryptedPayload) && e.id === responseSubmitId(p.encryptedPayload);
  if (e.type === EventType.FORM_PUBLISH) return isStr(p, "id", 128) && isStr(p, "creator", 64) && optStr(p, "publicKey", 256) && wellFormedFormFields(p) && e.id === formPublishId(p.id);
  // a blinded receipt (ADR 0026): tags only, never signed (a signature would name its sender)
  if (e.type === EventType.RESPONSE_RECEIPT) return !e.pub && !e.sig && Object.keys(p).length === 1 && Array.isArray(p.r)
    && p.r.length > 0 && p.r.length <= MAX_RECEIPT_TAGS
    && p.r.every((x) => isObj(x) && Object.keys(x).length === 2 && isReceiptTag(x.t) && isReceiptProof(x.s))
    && new Set(p.r.map((x) => x.t)).size === p.r.length && e.id === responseReceiptId(p.r);
  if (!isStr(p, "formId", 128) || !isStr(p, "author", 64)) return false;
  if (e.type === EventType.RESPONSE_CONFIRM) {
    if ("confirmationIds" in p) return Array.isArray(p.confirmationIds) && p.confirmationIds.length <= 1000 && p.confirmationIds.every((c) => typeof c === "string" && c.length <= 128);
    return isStr(p, "confirmationId", 128);
  }
  if (e.type === EventType.FORM_UPDATE) return "form" in p && wellFormedFormFields(p.form);
  if (e.type === EventType.FORM_COOWNER) return isStr(p, "owner", 64) && isStr(p, "sealedKey", 4096);
  if (e.type === EventType.RESPONSE_REPLY) return isStr(p, "to", 128) && isStr(p, "sealed", 1 << 20);
  if (e.type === EventType.FORM_CLOSE) return optNumIn(p, "expiresAt", 0, MAX_TIME_MS);   // as the core (audit W2-8)
  return e.type === EventType.FORM_REOPEN;
}
export function wellFormedCatchup(m) {
  if (!isObj(m) || !isStr(m, "t", 16) || !optStr(m, "from", 256) || !optStr(m, "lo", 512) || !optStr(m, "hi", 512)) return false;
  const strArr = (a, max) => Array.isArray(a) && a.length <= max && a.every((x) => typeof x === "string" && x.length <= 512);
  if (m.t === "fp") return strArr(m.fps, 64) && strArr(m.bounds, 64) && m.fps.length > 0 && m.bounds.length + 1 === m.fps.length;
  if (m.t === "ids" || m.t === "need") return strArr(m.ids, 5000);
  return false;
}

export class WhisperboxClient {
  /**
   * @param {object} o
   * @param {{get(k:string):Promise<string|null>, set(k:string,v:string):Promise<void>}} o.store       durable app data
   * @param {{get(k:string):Promise<string|null>, set(k:string,v:string):Promise<void>}} [o.secrets] identity key (defaults to store)
   * @param {(bytes:Uint8Array, topic?:string)=>Promise<void>} o.send   publish one frame (wire v2: on its bucket topic)
   * @param {(topics:string[])=>void} [o.join]   subscribe to bucket topics
   * @param {()=>any} [o.pull]   a Store pull of the joined topics
   * @param {()=>number} [o.now]
   * @param {number} [o.minuteMs]   tests only: a shorter "minute"
   */
  constructor(o) {
    this.store = o.store; this.secrets = o.secrets || o.store; this.sendRaw = o.send; this.now = o.now || (() => Date.now());
    this.log = []; this.watched = new Set(); this.pins = {}; this.mySubs = {}; // formId → my receipt id ("" = legacy)
    this.identity = null; this.deviceId = ""; this.clock = null; this.cardKeys = new Map();
    this.hidden = new Set(); this.myAnswers = {};
    this.coAccepted = new Set(); this.coDeclined = new Set(); this.netLive = new Set();   // co-owner invitations (R2-1), live net times (R2-5)
    this.drafts = {}; this.answerDrafts = {}; this.autoReceipts = new Set(); this.lastHousekeep = 0;
    this.seen = {};   // formId -> responses seen ("N new"); first sight = all seen
    this.nodeReady = false; this.listeners = new Set();
    this.diag = { rxRaw: 0, rxNew: 0, rxDup: 0, txTotal: 0, txErr: 0, admDropSig: 0, admDropType: 0, rbsrRx: 0, legacyReseeds: 0 };
    this.syncTries = 0; this.lastSyncAt = 0; this.lastReserveAt = 0; this.unsent = new Set();
    // wire v2 (ADR 0024): send(bytes, topic); join(topics) and pull() (a Store pull of joined topics)
    // come from the host's transport. Time can be shrunk for tests (o.minuteMs).
    this.joinHook = o.join || null; this.pullHook = o.pull || null;
    // receipts wait 1-5 min (random) in a per-bucket outbox, then go out as one event (ADR 0027 D);
    // tests pass receiptDelayMs: 0 to send at once
    this.receiptDelayMs = o.receiptDelayMs; this.rcptOutbox = {};
    this.minute = o.minuteMs || 60000; this.perEpoch = o.msgsPerEpoch || 10; this.republishMs = o.republishMs || 0;
    this.maxPerForm = o.maxAnswersPerForm || MAX_ANSWERS_PER_FORM;   // R2-3 (tests lower it)
    this.joined = new Set(); this.outQ = []; this.outSeq = 0; this.rlnTokens = this.perEpoch; this.rlnAt = 0;
    this.formSentAt = {}; this.formClosedSends = {}; this.askSentAt = {}; this.askCount = {}; this.askAnsweredAt = {};
    this.lastPullRound = 0;
    this.logBytes = 0; this.logResponses = 0; this.held = new Map(); this.heldBytes = new Map(); this.buckets = {}; this.firstSeen = {};
  }

  // ── lifecycle ──────────────────────────────────────────────────────────────────
  async init() {
    const priv = await this.secrets.get("wb-identity");
    this.identity = (priv && C.identityFromPriv(priv)) || null;
    if (!this.identity) { this.identity = C.generateIdentity(); await this.secrets.set("wb-identity", C.toHex(this.identity.priv)); }
    let dev = (await this.store.get("wb-device")) || "";
    if (!dev || dev === "whisperbox-core" || !/^[A-Za-z0-9_-]{1,64}$/.test(dev)) { dev = "wb-" + C.randomHex(6); await this.store.set("wb-device", dev); }
    this.deviceId = dev;
    this.clock = new Clock(dev);
    const parse = (s, d) => { try { return s ? JSON.parse(s) : d; } catch { return d; } };
    // Same repair as the core: drop unsigned form.publish placeholders, re-sort.
    const rawText = await this.store.get("wb-log");
    const raw = rawText && jsonTooDeep(String(rawText), MAX_JSON_DEPTH + 2) ? [] : parse(rawText, []);
    // wellFormedEvent also skips a peer's malformed event saved by an older version (review 2026-10-22).
    // Signed event types are verified again: admission did, but a stored log could carry an unsigned
    // close, update or co-owner grant (open-review FR-7).
    const signedType = (t) => [EventType.FORM_PUBLISH, EventType.RESPONSE_CONFIRM, EventType.FORM_CLOSE, EventType.FORM_REOPEN, EventType.FORM_UPDATE, EventType.FORM_COOWNER, EventType.RESPONSE_REPLY].includes(t);
    this.log = mergeWhisperbox((Array.isArray(raw) ? raw : []).filter((e) => wellFormedEvent(e) && (!signedType(e.type) || (e.sig && C.verifyEvent(e)))));
    this.recountLog();
    const lead = this.now() + MAX_CLOCK_LEAD_MS;
    for (const e of this.log) if (e.hlc.wall <= lead) this.clock.receive(e.hlc);   // never adopt a far-future clock
    this.watched = new Set(parse(await this.store.get("wb-watched"), []));
    this.pins = parse(await this.store.get("wb-pins"), {});
    this.mySubs = parse(await this.store.get("wb-mysubs"), {});
    this.hidden = new Set(parse(await this.store.get("wb-hidden"), []));
    this.myAnswers = parse(await this.store.get("wb-myanswers"), {});   // formId -> {answers, submittedAt}
    this.rcptOutbox = parse(await this.store.get("wb-rcpt-outbox"), {});   // bucket topic -> {due, items} receipts not sent yet
    const dr = parse(await this.store.get("wb-drafts"), {});
    this.drafts = dr.forms || {}; this.answerDrafts = dr.answers || {}; this.autoReceipts = new Set(dr.autoReceipts || []);
    this.seen = parse(await this.store.get("wb-seen"), {});
    // answer event id -> the earliest Logos Delivery timestamp (ms) this device saw for it (ADR 0019)
    const nt = parse(await this.store.get("wb-nettime"), {});
    this.netTimes = nt && typeof nt === "object" && !Array.isArray(nt) ? nt : {};
    const fs = parse(await this.store.get("wb-firstseen"), {});
    this.firstSeen = fs && typeof fs === "object" && !Array.isArray(fs) ? fs : {};
    // Form keys that came from a Keycard (not derivable from the identity): one secret per
    // form ("wb-fk-<formId>"), with the list of ids (not secret) in the plain store.
    this.cardKeys = new Map();
    for (const fid of parse(await this.store.get("wb-fk-index"), [])) {
      const k = C.identityFromPriv((await this.secrets.get("wb-fk-" + fid)) || "");
      if (k) this.cardKeys.set(fid, k);
    }
    // co-owner invitations: accepted / declined; on the first start with them, what I already
    // co-owned stays co-owned
    const co = parse(await this.store.get("wb-coowners"), null);
    this.coAccepted = new Set(co?.accepted || []); this.coDeclined = new Set(co?.declined || []);
    if (!co) {
      const me = lc(this.identity?.address ?? "");
      const st0 = this.state();   // only grants from the form's creator (R3-1)
      for (const e of this.log) if (e.type === EventType.FORM_COOWNER && lc(e.payload?.owner ?? "") === me && lc(st0.forms[lc(e.payload?.formId ?? "")]?.creator ?? "") === lc(e.payload?.author ?? "")) this.coAccepted.add(lc(e.payload?.formId ?? ""));
      this.saveCoOwners();
    }
    // which network times came live (a Store's report never overrides those); before this: all of them
    const nl = parse(await this.store.get("wb-nettime-live"), null);
    this.netLive = new Set(Array.isArray(nl) ? nl : Object.keys(this.netTimes));
    this.pruneUnwanted();
    this.emit();
  }
  /** Call when the transport is up (and again after any reconnect). */
  onConnected() {
    this.nodeReady = true; this.syncTries = 0; this.lastSyncAt = 0;
    this.joined.clear(); this.syncTopics(); this.pullAll(); this.drain(); this.emit();
  }
  onDisconnected() { this.nodeReady = false; this.emit(); }
  /** Drive from a ~1s timer: catch-up at 3s/10s/25s after connect, then every 60s;
   *  retries sends that failed while offline. */
  tick() {
    try { this._tick(); } catch (e) { this.lastError = String(e?.message || e); }
  }
  _tick() {
    if (!this.nodeReady) return;
    // wire v2 (ADR 0024): no catch-up rounds; the queue drains within the RLN budget
    for (const [topic, box] of Object.entries(this.rcptOutbox || {})) if (box && box.due <= this.now()) this.flushReceipts(topic);
    this.drain();
    if (this.now() - this.lastHousekeep >= Math.min(5000, this.minute / 12)) { this.lastHousekeep = this.now(); this.housekeeping(); this.wireSchedule(); }
  }
  /** Publish due scheduled drafts; close my forms at their answer cap / end date; send
   *  receipts for forms with automatic receipts. Same rules as the desktop core. */
  housekeeping() {
    for (const d of Object.values(this.drafts)) if (d.publishAt != null && d.publishAt <= this.now()) this.publishDraft(d.id);
    const st = this.state();
    const mine = Object.values(st.forms).filter((f) => f.creator === this.identity.address || this.isCoOwner(f));
    if (!mine.length) return;
    const cv = this.decrypt(st);
    for (const f of mine) {
      if (this.isCoOwner(f)) {   // co-owned: automatic receipts only (closing stays the creator's)
        if (this.autoReceipts.has(f.id) && (cv.responses[f.id] || []).some((r) => r.verified !== false && !(f.confirmations || []).includes(confirmIdOf(r, f.id)))) this.confirmAll(f.id);
        continue;
      }
      const got = (cv.responses[f.id] || []).filter((r) => r.verified !== false);   // a flood of unsigned answers can't close the form
      if (f.status === "open" && ((f.maxResponses && got.length >= f.maxResponses) || (f.expiresAt != null && this.now() > f.expiresAt))) this.closeForm(f.id);
      if (this.autoReceipts.has(f.id) && got.some((r) => !(f.confirmations || []).includes(confirmIdOf(r, f.id)))) this.confirmAll(f.id);
    }
  }
  subscribe(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  emit() { for (const fn of this.listeners) { try { fn(); } catch { /* listener */ } } }

  // ── wire ───────────────────────────────────────────────────────────────────────
  async sendEnvelope(obj, key, topic) {
    try { await this.sendRaw(C.utf8Encode(JSON.stringify(obj)), topic); this.diag.txTotal++; return true; }
    catch { this.diag.txErr++; return false; }
  }
  /** Form-state events go out as the whole form state in one message (ADR 0024). */
  broadcast(e) {
    if (e.type === EventType.RESPONSE_SUBMIT) return false;   // answers: sendEvents with their form
    const fid = formIdOfEvent(e);
    if (!fid) return false;
    if (e.type === EventType.RESPONSE_CONFIRM) { this.queueReceipt(fid, e); return true; }   // a receipt goes on its own
    this.publishFormState(fid, e.type === EventType.RESPONSE_REPLY ? 2 : 3);
    return true;
  }
  // Receipts, minimal (Václav 2026-11-13; mirror WhisperboxCoreImpl::queueReceipt): sent on their own,
  // never in the form state; receipts made while one waits in the queue join it (one frame per form)
  queueReceipt(fid, e) {
    this.rcptPending = this.rcptPending || {};
    const topic = wireTopicFor(fid);   // per bucket, not per form: one frame hides each form's count (ADR 0027)
    const pend = this.rcptPending[topic] || (this.rcptPending[topic] = []);
    if (pend.some((x) => x.id === e.id)) return;
    pend.push(e);
    this.sendEvents(fid, pend, 2, "rcpt:" + topic);
  }
  // A copy of an answer I hold and confirmed: the respondent is still retrying, so my receipt didn't
  // reach it - send that one receipt again, at most every 10 minutes
  resendReceiptFor(e) {
    const dec = this._opened?.get(e?.payload?.encryptedPayload)?.dec;
    const cid = typeof dec?.confirmationId === "string" ? dec.confirmationId : "", fid = lc(String(dec?.formId ?? ""));
    if (!cid || !fid) return;
    if (!this.interest().mine.has(fid)) return;
    if (!(this.state().forms[fid]?.confirmations || []).includes(cid)) return;   // not confirmed (named or verified blinded)
    // ONE receipt for this answer, not the batch it was in (audit R2-7); a fresh one, at most every 10 min
    const key = fid + "|" + cid;
    this.rcptResentAt = this.rcptResentAt || {};
    if (this.now() - (this.rcptResentAt[key] || 0) < 10 * this.minute) return;
    // and at most 30 re-sends per 10 minutes in all: old respondents can't read new receipts and keep
    // retrying (audit R6-9)
    this.rcptResends = (this.rcptResends || []).filter((t) => this.now() - t < 10 * this.minute);
    if (this.rcptResends.length >= 30) return;
    this.rcptResends.push(this.now());
    this.rcptResentAt[key] = this.now();
    // the receipt already sent, byte-identical: a fresh one with new decoys showed which entry is real
    // (anoncomms review of v3, item 1). Only if none is held (confirmed elsewhere), a new one.
    const st = this.state();
    const v = typeof dec.replyPub === "string" ? this.answerSecret(st, fid, cid, dec.replyPub.toLowerCase()) : null;
    const held = this.log.find((x) => (v && x.type === EventType.RESPONSE_RECEIPT && (x.payload?.r || []).some((y) => y.t === v.tag))
      || (x.type === EventType.RESPONSE_CONFIRM && formIdOfEvent(x) === fid && lc(x.payload?.author ?? "") === lc(this.identity.address)
        && (x.payload?.confirmationId === cid || (Array.isArray(x.payload?.confirmationIds) && x.payload.confirmationIds.includes(cid)))));
    if (held) this.queueReceipt(fid, held);
    else if (!(v && Object.values(this.rcptOutbox || {}).some((b) => (b?.items || []).some((x) => x.t === v.tag)))) this.emitReceipts(fid, [cid]);
  }
  relevantForms() {
    const out = new Set([...this.watched, ...Object.keys(this.mySubs), ...Object.keys(this.pins), ...Object.keys(this.answerDrafts), ...Object.keys(this.myAnswers)]);
    const st = this.state();
    for (const f of Object.values(st.forms)) if (f.creator === this.identity?.address || this.isCoOwner(f)) out.add(f.id);
    return out;
  }
  syncTopics() {
    if (!this.nodeReady) return;
    const fresh = [];
    for (const fid of this.relevantForms()) { const t = wireTopicFor(fid); if (!this.joined.has(t)) { this.joined.add(t); fresh.push(t); } }
    if (fresh.length) { try { this.joinHook?.(fresh); } catch { /* host */ } this.pullAll(); }
  }
  pullAll() {
    this.lastPullRound = this.now();
    this._histLeft = 5000; this._histSeen = 20000;   // events a pull may keep / make us look at (R2-4, R3-10)
    if (!this.pullHook || !this.nodeReady) return;
    try { Promise.resolve(this.pullHook()).then(() => this.emit(), () => {}); } catch { /* host */ }
  }
  // One queue for everything sent, within the node's RLN budget (perEpoch per 600 s; default 10).
  // Lower prio = sooner: 1 answer, 2 receipt/reply, 3 form change / ASK answer, 4 ASK, 5 re-publish,
  // 6 answer retry. The same key queued again replaces the queued message.
  enqueue(prio, topic, env, key) {
    const q = key ? this.outQ.find((m) => m.key === key) : null;
    if (q) { q.env = env; q.topic = topic; q.prio = Math.min(q.prio, prio); }
    else this.outQ.push({ prio, seq: this.outSeq++, topic, env, key });
    this.drain();
  }
  drain() {
    if (!this.nodeReady || !this.outQ.length) return;
    const now = this.now();
    if (!this.rlnAt) this.rlnAt = now;
    this.rlnTokens = Math.min(this.perEpoch, this.rlnTokens + ((now - this.rlnAt) * this.perEpoch) / 600000);
    this.rlnAt = now;
    while (this.rlnTokens >= 1 && this.outQ.length) {
      let bi = 0;
      for (let i = 1; i < this.outQ.length; i++) { const a = this.outQ[i], b = this.outQ[bi]; if (a.prio < b.prio || (a.prio === b.prio && a.seq < b.seq)) bi = i; }
      const m = this.outQ.splice(bi, 1)[0];
      this.rlnTokens -= 1;
      // receipts leave the pending set as they leave the queue; a failed send puts them back, so a
      // later receipt for the form re-queues them together
      const rf = typeof m.key === "string" && m.key.startsWith("rcpt:") ? m.key.slice(5).split("#")[0] : "";
      if (rf && this.rcptPending) delete this.rcptPending[rf];
      this.sendEnvelope(m.env, m.key, m.topic).then((ok) => {
        if (ok) return;
        this.rlnTokens = Math.min(this.perEpoch, this.rlnTokens + 1);
        m.tries = (m.tries || 0) + 1;
        if (m.tries >= 5) { this.diag.txDropped = (this.diag.txDropped || 0) + 1; return; }   // as the core: the schedules send it again later (R2-12)
        this.outQ.push(m);
        if (rf) { this.rcptPending = this.rcptPending || {}; const pend = this.rcptPending[rf] || (this.rcptPending[rf] = []); for (const e of m.env.events || []) if (!pend.some((x) => x.id === e.id)) pend.push(e); }
      });
    }
  }
  sendEvents(formId, events, prio, key) {
    const MAX = MAX_WIRE_EVENT_BYTES; let chunk = [], bytes = 0, part = 0;   // bytes once base64'd twice stay under 150 KiB (W2-1)
    const flush = () => { if (!chunk.length) return; this.enqueue(prio, wireTopicFor(formId), { v: 2, type: "EVENTS", events: chunk }, part ? key + "#" + part : key); part++; chunk = []; bytes = 0; };
    for (const e of events) {
      const n = utf8Bytes(JSON.stringify(e));
      if (n > MAX) { this.diag.txDropped = (this.diag.txDropped || 0) + 1; continue; }   // an old event too big for any frame: never sent
      if (bytes + n > MAX) flush(); chunk.push(e); bytes += n;
    }
    flush();
  }
  /** The form's state as the creator side knows it: publish, edits, close/re-open, co-owners, replies (not receipts: they go on their own). */
  publishFormState(formId, prio) {
    const f = this.state().forms[formId];
    if (!f) return;
    const authors = new Set([f.creator, ...((f.coOwners || []).map((c) => lc(c.address || "")))]);
    const evs = [];
    for (const e of this.log) {
      if (e.type === EventType.RESPONSE_SUBMIT || e.type === EventType.RESPONSE_CONFIRM || formIdOfEvent(e) !== formId) continue;   // receipts go on their own
      const author = lc(e.type === EventType.FORM_PUBLISH ? e.payload.creator : e.payload.author || "");
      if (e.type === EventType.FORM_PUBLISH ? author !== f.creator : !authors.has(author)) continue;
      if (e.type === EventType.FORM_PUBLISH) evs.unshift(e); else evs.push(e);
    }
    if (!evs.length) return;
    this.syncTopics();
    this.formSentAt[formId] = this.now();
    this.sendEvents(formId, evs, prio, "form:" + formId);
  }
  // An ASK for a bucket (or an older peer's for a form: its bucket): the creator side re-publishes its
  // open forms in that bucket, at most once per bucket per 10 min (ADR 0029)
  onAsk(env) {
    const b = typeof env.bucket === "string" && /^[0-9a-f]$/.test(env.bucket) ? env.bucket
      : typeof env.formId === "string" && env.formId && env.formId.length <= 128 ? bucketOf(lc(env.formId)) : "";
    if (!b) return;
    this.askAnsweredAt = this.askAnsweredAt || {};
    const now = this.now(), win = 10 * this.minute;
    if (this.askAnsweredAt[b] && now - this.askAnsweredAt[b] < win) return;
    this.askAnsweredAt[b] = now;   // empty buckets too: an ASK costs at most one scan per bucket (audit R10-2)
    // bounded (audit R10-1: one ASK re-published every open form in the bucket): the least recently sent
    // first, at most 3 per ASK and 6 per 10 min in all (a form just sent may still be missing from Store)
    this.askSends = (this.askSends || []).filter((t) => now - t < win);
    const st = this.state(), who = this.identity?.address;
    const mine = Object.values(st.forms)
      .filter((f) => (f.creator === who || this.isCoOwner(f)) && f.status === "open" && bucketOf(f.id) === b)
      .sort((x, y) => (this.formSentAt[x.id] || 0) - (this.formSentAt[y.id] || 0));
    for (const f of mine.slice(0, 3)) {
      if (this.askSends.length >= 6) break;
      this.askSends.push(now);
      this.publishFormState(f.id, 3);
    }
  }
  // When the next retry of an answer is due after send number k (0 = the first): 10 min x5, hourly x4,
  // then 6-hourly, each +/-30% at random (privacy review F4; as the core)
  retryNextAt(k) {
    const r = parseInt(C.randomHex(2), 16) / 65535;
    return this.now() + Math.floor((k < 5 ? 10 : k < 9 ? 60 : 360) * this.minute * (0.7 + 0.6 * r));
  }
  /** The schedule (ADR 0024): hourly re-publish (creator), ASK for missing forms, answer retries until the receipt. */
  wireSchedule() {
    if (!this.nodeReady) return;
    this.syncTopics();
    const now = this.now(), minute = this.minute, hour = this.republishMs || 60 * minute;
    const st = this.state();
    for (const f of Object.values(st.forms)) {
      if (f.creator !== this.identity?.address) continue;
      // every hour +/-25%, drawn at random per send (privacy review F5: a per-form fixed offset was
      // predictable from the public form id)
      this.formNextAt = this.formNextAt || {};
      const closed = f.status !== "open";
      if (closed && (this.formClosedSends[f.id] || 0) >= 3) continue;
      if (now < (this.formNextAt[f.id] ?? (this.formSentAt[f.id] || 0) + hour)) continue;
      this.formNextAt[f.id] = now + Math.floor(hour * (0.75 + 0.5 * (parseInt(C.randomHex(2), 16) / 65535)));
      if (closed) this.formClosedSends[f.id] = (this.formClosedSends[f.id] || 0) + 1;
      this.publishFormState(f.id, 5);
    }
    // A form opened from a link that hasn't arrived: ASK its BUCKET after 20 s, 10 min, 30 min, then
    // hourly (ADR 0029). The bucket (1 of 16) is all it names, so the respondent's interest in one form
    // stays hidden; the creator side answers at once - forms are public, its presence isn't worth a
    // slow first load (Václav 2026-11-14).
    const askBuckets = new Set();
    for (const fid of this.watched) {
      // held - unless it is another creator's form under that id and the link names someone else (W2-7)
      const pin = this.pins[fid];
      if (st.forms[fid] && (!pin || lc(st.forms[fid].creator || "") === lc(pin))) { delete this.askCount[fid]; continue; }
      // jittered (anoncomms: fixed gaps pinned the link-open time): 10-30 s, then 10, 20, 60 min +/-30%
      const r = () => parseInt(C.randomHex(2), 16) / 65535;
      this.askNextAt = this.askNextAt || {};
      if (this.askSentAt[fid] === undefined) { this.askSentAt[fid] = now; this.askNextAt[fid] = now + Math.floor(minute / 6 + (minute / 3) * r()); }
      const n = this.askCount[fid] || 0;
      if (n >= 26 || now < (this.askNextAt[fid] ?? 0)) continue;
      this.askSentAt[fid] = now; this.askCount[fid] = n + 1;
      this.askNextAt[fid] = now + Math.floor((n === 0 ? 10 : n === 1 ? 20 : 60) * minute * (0.7 + 0.6 * r()));
      askBuckets.add(bucketOf(fid));
    }
    for (const b of askBuckets) this.enqueue(4, "/whisperbox/2/form-" + b + "/proto", { v: 2, type: "ASK", bucket: b }, "ask:" + b);
    const retryAt = [10, 20, 30, 40, 50, 110, 170, 230, 290];
    let dirty = false;
    for (const [fid, entry] of Object.entries(this.myAnswers)) {
      const f = st.forms[fid]; if (!f) continue;
      for (const a of [entry, ...(entry.earlier || [])]) {
        if (!a || !a.eventId || !a.confirmationId || (f.confirmations || []).includes(a.confirmationId)) continue;
        const first = a.submittedAt || 0;
        if (!first || now - first > 14 * 24 * 60 * minute) continue;
        const n = a.retries || 0;
        // due at the jittered time set when last sent (F4: +/-30%); older entries: the fixed schedule
        const due = !a.sent ? 0 : Number.isInteger(a.nextAt) ? a.nextAt : first + minute * (n < 9 ? retryAt[n] : 290 + 360 * (n - 8));
        if (now < due) continue;
        const e = this.log.find((x) => x.id === a.eventId); if (!e) continue;
        this.sendEvents(fid, [e], a.sent ? 6 : 1, "ans:" + a.eventId);
        const k = a.sent ? n + 1 : 0;
        if (a.sent) a.retries = n + 1; else a.sent = true;
        a.nextAt = this.retryNextAt(k);
        dirty = true;
      }
    }
    if (dirty) this.saveMeta();
    if (now - this.lastPullRound >= 15 * minute) this.pullAll();
    this.drain();
  }
  /** Feed every decode candidate of ONE received message (loam-transport hands these
   *  over). Returns true when one of them was a WhisperBox envelope. meta (loam-transport
   *  with network timestamps) = {ts (ns), tsMs, source, bearer}; ts 0 = the bearer has none. */
  ingest(candidates, meta) {
    // Never throw: this runs inside native event callbacks, where an escaping exception
    // would take the app down. A bad message is counted and skipped.
    try { this._rxNetMs = netMsOf(meta, this.now()); this._rxLive = meta?.source !== "history"; return this._ingest(candidates); }
    catch (e) { this.diag.rxErr = (this.diag.rxErr || 0) + 1; this.lastError = String(e?.message || e); return false; }
  }
  _ingest(candidates) {
    this.diag.rxRaw++;
    for (const cand of candidates || []) {
      let text;
      try { text = C.utf8Decode(cand).trim(); } catch { continue; }
      if (text.length > MAX_FRAME_BYTES * 2) { this.diag.rxBad = (this.diag.rxBad || 0) + 1; continue; }
      for (const t of [text, (() => { try { return C.utf8Decode(b64decode(text)).trim(); } catch { return ""; } })()]) {
        if (!t || t[0] !== "{") continue;
        if (t.length > MAX_FRAME_BYTES || jsonTooDeep(t, MAX_JSON_DEPTH)) { this.diag.rxBad = (this.diag.rxBad || 0) + 1; continue; }
        let env; try { env = JSON.parse(t); } catch { continue; }
        if (this.handle(env)) return true;
      }
    }
    return false;
  }
  handle(env) {
    if (!env || typeof env !== "object") return false;
    // v1 catch-up (RBSR, SYNC_REQ): not answered any more - nobody serves anybody (ADR 0024)
    if (env.v === 2 && (env.t === "fp" || env.t === "ids" || env.t === "need")) return true;
    if (env.type === "SYNC_REQ") return true;
    if (env.type === "EVENT" && env.event && typeof env.event === "object") { this.ingestOne(env.event, false); return true; }
    if (env.type === "EVENTS" && Array.isArray(env.events)) {
      if (env.events.length > 2000) { this.diag.rxBad = (this.diag.rxBad || 0) + 1; return true; }
      if (this._rxLive !== false && !this.takeToken("ctl", 120)) { this.diag.ctlDropBudget = (this.diag.ctlDropBudget || 0) + 1; return true; }
      // publishes and co-owner grants first: a co-owner's receipt in the same bundle needs its grant (R3-6)
      const first = (e) => e && (e.type === EventType.FORM_PUBLISH || e.type === EventType.FORM_COOWNER);
      for (const e of [...env.events.filter(first), ...env.events.filter((x) => !first(x))]) { try { this.ingestOne(e, true); } catch { this.diag.rxBad = (this.diag.rxBad || 0) + 1; } }
      return true;
    }
    if (env.type === "ASK") {   // a live ASK only, and it costs a frame token (audit W2-3/W2-6)
      if (this._rxLive === false) return true;
      if (!this.takeToken("ctl", 120)) { this.diag.ctlDropBudget = (this.diag.ctlDropBudget || 0) + 1; return true; }
      this.onAsk(env); return true;
    }
    return false;
  }
  /** One event from the network (live, Store or a bundle): checks, budget (live only; a copy we hold
   *  costs nothing inside a bundle), signature, merge. True when new. */
  ingestOne(e, bundled) {
    if (!e || typeof e !== "object") return false;
      if (!wellFormedEvent(e)) { this.diag.admDropType++; return false; }
      if (e.hlc.wall > this.now() + MAX_CLOCK_LEAD_MS) { this.diag.admDropFuture = (this.diag.admDropFuture || 0) + 1; return false; }   // WB-3
      // Answers are unsigned on the wire: a node-wide budget, and the log a cap (open-review
      // 2026-11-01, FR-3; same numbers as the core). Every copy costs, a replayed one too, and signed
      // events have their own budget (2026-11-02, FR-2/FR-6), taken before the signature is checked
      // (2026-11-03, FR-6). A held answer is never replaced (its HLC is the sender's, FR-3); a signed
      // event's earlier copy is charged for its size (FR-1). The rest comes on a later catch-up round.
      const isResp = e.type === EventType.RESPONSE_SUBMIT;
      const key = eventKey(e);
      const held = this.held.get(key);
      const dup = held !== undefined && (isResp || compareHlc(e.hlc, held) >= 0);
      if (this._rxLive !== false && !(bundled && dup) && !this.takeToken(isResp ? "resp" : "sig", RESP_BUDGET)) { this.diag.admDropBudget = (this.diag.admDropBudget || 0) + 1; return false; }
      // a Store pull: duplicates cost too (R3-10)
      if (this._rxLive === false) { if ((this._histSeen ?? 20000) <= 0) { this.diag.storeDropCap = (this.diag.storeDropCap || 0) + 1; return false; } this._histSeen = (this._histSeen ?? 20000) - 1; }
      if (dup) { this.diag.rxDup++; if (isResp) this.resendReceiptFor(e); if (this.noteNetTime(e)) this.emit(); return false; }   // known without a scan or a verify
      if (!this.wanted(e)) { this.diag.admDropUnwanted = (this.diag.admDropUnwanted || 0) + 1; return false; }   // not a form or answer of mine: never stored
      // a Store pull keeps at most 5,000 new events (R2-4), counted after the keep-filter (R3-10)
      if (this._rxLive === false) { if ((this._histLeft ?? 5000) <= 0) { this.diag.storeDropCap = (this.diag.storeDropCap || 0) + 1; return false; } this._histLeft = (this._histLeft ?? 5000) - 1; }
      if (!this.admit(e)) return false;
      const eBytes = JSON.stringify(e).length;
      const oldBytes = held !== undefined ? (this.heldBytes.get(key) || 0) : 0;
      const grow = Math.max(0, eBytes - oldBytes);
      if (isResp ? (this.logResponses >= MAX_LOG_RESPONSES || this.logBytes + grow > MAX_LOG_BYTES) : (grow > 0 && this.logBytes + grow > MAX_LOG_BYTES + LOG_RESERVE_BYTES)) { this.diag.admDropFull = (this.diag.admDropFull || 0) + 1; return false; }
      this.noteNetTime(e);
      if (mergeOne(this.log, e)) {
        this.logBytes += eBytes - oldBytes;
        if (held === undefined && isResp) { this.logResponses++; this.noteNewAnswer(e); if (this._wantedForm) { this.respPerForm = this.respPerForm || {}; this.respPerForm[this._wantedForm] = (this.respPerForm[this._wantedForm] || 0) + 1; } }
        this.held.set(key, e.hlc); this.heldBytes.set(key, eBytes);
        if (isResp && !this.firstSeen[e.id]) { this.firstSeen[e.id] = this.now(); this.saveFirstSeenSoon(); }
        // a co-owner grant naming me is an invitation: nothing is pulled until it is accepted (R2-1)
        this.diag.rxNew++; this.clock.receive(e.hlc); this.saveLog(); this.emit();
      }
      else this.diag.rxDup++;
      return true;
  }
  // ADR 0019: keep the earliest network time per answer. A copy re-served during catch-up is
  // published again (a later time) and a store copy keeps the original, so the earliest is the
  // closest to when the respondent sent it. Returns true when it moved earlier.
  noteNetTime(e) {
    const t = this._rxNetMs;
    if (!t || e.type !== EventType.RESPONSE_SUBMIT) return false;
    const prev = this.netTimes[e.id];
    this.netLive = this.netLive || new Set();
    // must agree with the answer's own HLC; the earliest agreeing time wins (R5-3, as the core): a
    // dishonest Store can't date an honest answer after the close, an honest copy corrects a later claim
    if (this.netLive.has(e.id)) return false;   // the first live time is final (R2-5, R3-3)
    const hw = Number.isInteger(e.hlc?.wall) ? e.hlc.wall : -1;
    // sent inside the 10 minutes after its floored HLC, +/- the 5-min clock lead: [hw - 5, hw + 15] min
    // (ADR 0028 F3; audit R8-3)
    if (hw < 0 || t < hw - 5 * 60000 || t > hw + 15 * 60000) { this.diag.netDisagree = (this.diag.netDisagree || 0) + 1; return false; }
    if (prev && prev <= t) return false;
    if (this._rxLive !== false) this.netLive.add(e.id);
    this.netTimes[e.id] = t;
    // saved once per burst, not per copy (FR-6: a replayed answer rewrote the whole map each time)
    if (!this.netSaveTimer) this.netSaveTimer = setTimeout(() => { this.netSaveTimer = null; this.store.set("wb-nettime", JSON.stringify(this.netTimes)).catch?.(() => {}); this.store.set("wb-nettime-live", JSON.stringify([...this.netLive].filter((id) => id in this.netTimes))).catch?.(() => {}); }, 250);
    this.diag.netTs = (this.diag.netTs || 0) + 1;
    return true;
  }
  // Send an event for a peer that lacks it (mirror WhisperboxCoreImpl::serveEvent): an event served in
  // the last 2 s isn't sent again, and at most 300 a minute. A 40-byte "ids" frame used to make the
  // node re-broadcast its whole log every time (open-review FR-3).
  serve(e) {
    const now = this.now(), key = eventKey(e);
    if (!this._served) { this._served = new Map(); this._serveTokens = 300; this._serveAt = now; }
    const last = this._served.get(key);
    if (last !== undefined && now - last < 2000) { this.diag.serveSkipped = (this.diag.serveSkipped || 0) + 1; return false; }
    this._serveTokens = Math.min(300, this._serveTokens + ((now - this._serveAt) * 300) / 60000);
    this._serveAt = now;
    if (this._serveTokens < 1) { this.diag.serveSkipped = (this.diag.serveSkipped || 0) + 1; return false; }
    this._serveTokens -= 1;
    this._served.set(key, now);
    this.broadcast(e);
    return true;
  }
  // Admission gates (mirror WhisperboxCoreImpl::admitEvent).
  admit(e) {
    if (e.type === EventType.FORM_PUBLISH || e.type === EventType.RESPONSE_CONFIRM || e.type === EventType.FORM_CLOSE || e.type === EventType.FORM_REOPEN || e.type === EventType.FORM_UPDATE || e.type === EventType.FORM_COOWNER || e.type === EventType.RESPONSE_REPLY) {
      if (!C.verifyEvent(e)) { this.diag.admDropSig++; return false; }
      // the key answers are sealed to must be a curve point (open-review FR-4)
      if (e.type === EventType.FORM_PUBLISH && e.payload.publicKey && !C.validPubPoint(e.payload.publicKey)) { this.diag.admDropType++; return false; }
      return true;
    }
    if (e.type === EventType.RESPONSE_RECEIPT) {   // blinded (ADR 0026): never signed
      if (e.pub || e.sig) { this.diag.admDropSig++; return false; }
      return true;
    }
    if (e.type === EventType.RESPONSE_SUBMIT) {
      if (e.pub) { this.diag.admDropSig++; return false; } // a signature here would leak the respondent
      if (!e.payload || typeof e.payload.encryptedPayload !== "string") { this.diag.admDropType++; return false; }
      return true;
    }
    this.diag.admDropType++;
    return false;
  }

  // ── persistence ────────────────────────────────────────────────────────────────
  saveLog() { this.store.set("wb-log", JSON.stringify(this.log)).catch?.(() => {}); }
  saveMeta() {
    this.store.set("wb-watched", JSON.stringify([...this.watched]));
    this.store.set("wb-pins", JSON.stringify(this.pins));
    this.store.set("wb-mysubs", JSON.stringify(this.mySubs));
    this.store.set("wb-hidden", JSON.stringify([...this.hidden]));
    this.store.set("wb-myanswers", JSON.stringify(this.myAnswers));
  }
  /** Mark every response of a form as seen (the creator opened it). */
  markSeen(formId) {
    formId = lc(formId);
    const n = (this.decrypt(this.state()).responses[formId] || []).length;
    if (this.seen[formId] !== n) { this.seen[formId] = n; this.store.set("wb-seen", JSON.stringify(this.seen)); this.emit(); }
    return { ok: true, seen: n };
  }
  saveDrafts() {
    return this.store.set("wb-drafts", JSON.stringify({ forms: this.drafts, answers: this.answerDrafts, autoReceipts: [...this.autoReceipts] }));
  }
  // ── drafts (local) + scheduled publishing ──────────────────────────────────────
  /** d = {id?, def, publishAt?(ms)} -> {ok, draftId}. Never leaves this device. */
  saveDraft(d) {
    if (!d || typeof d.def !== "object") return { ok: false, error: "draft needs a def object" };
    const id = d.id || "draft-" + C.randomHex(4);
    this.drafts[id] = { id, def: d.def, updatedAt: this.now(), publishAt: Number.isFinite(d.publishAt) ? d.publishAt : null };
    this.saveDrafts(); this.emit();
    return { ok: true, draftId: id };
  }
  deleteDraft(id) { delete this.drafts[id]; this.saveDrafts(); this.emit(); return { ok: true }; }
  publishDraft(id) {
    const d = this.drafts[id];
    if (!d) return { ok: false, error: "unknown draft" };
    const r = this.createForm(d.def);
    if (r.ok) { delete this.drafts[id]; this.saveDrafts(); this.emit(); }
    return r;
  }
  /** Half-filled answers for a form (restored when it is opened again); [] clears. */
  saveAnswerDraft(formId, answers) {
    formId = lc(formId);
    if (!Array.isArray(answers) || !answers.length) delete this.answerDrafts[formId]; else this.answerDrafts[formId] = answers;
    this.saveDrafts();
    return { ok: true };
  }
  /** Hide from my lists (local only; nothing is deleted, unhideForm brings it back). */
  hideForm(formId) { formId = lc(formId); if (!formId) return { ok: false, error: "formId required" }; this.hidden.add(formId); this.saveMeta(); this.emit(); return { ok: true, formId }; }
  unhideForm(formId) { formId = lc(formId); this.hidden.delete(formId); this.saveMeta(); this.emit(); return { ok: true, formId }; }

  // ── authoring ──────────────────────────────────────────────────────────────────
  buildEvent(type, id, payload, sign) {
    const e = { v: 1, id, type, hlc: this.clock.send(this.now()), dev: this.deviceId, payload };
    return sign ? { ...e, ...C.signEvent(this.identity, e) } : e;
  }
  // An event peers would refuse is neither kept nor sent (open-review 2026-11-02, FR-9/FR-10).
  adopt(e) {
    if (!wellFormedEvent(e) || !sendable(e)) { this.lastError = "refused a local " + e.type + " peers would drop or that is too large to send"; return false; }
    const key = eventKey(e);
    if (mergeOne(this.log, e)) {
      const n = JSON.stringify(e).length;
      if (!this.held.has(key) && e.type === EventType.RESPONSE_SUBMIT) { this.logResponses++; this.noteNewAnswer(e); }
      this.logBytes += n - (this.heldBytes.get(key) || 0);
      this.held.set(key, e.hlc); this.heldBytes.set(key, n); this.clock.receive(e.hlc); this.saveLog();
    }
    if (e.type !== EventType.RESPONSE_SUBMIT) this.broadcast(e);   // answers: sendEvents with their form
    this.emit();
    return true;
  }
  // when this device first saw each answer (kept, never synced; FR-3), saved once per burst
  saveFirstSeenSoon() {
    if (this.firstSeenTimer) return;
    this.firstSeenTimer = setTimeout(() => { this.firstSeenTimer = null; this.store.set("wb-firstseen", JSON.stringify(this.firstSeen)).catch?.(() => {}); }, 250);
  }
  // a token bucket per kind: perMin a minute, a burst of the same
  takeToken(kind, perMin) {
    const now = this.now(), b = this.buckets[kind] || (this.buckets[kind] = { t: perMin, at: now });
    b.t = Math.min(perMin, b.t + (now - b.at) * perMin / 60000); b.at = now;
    if (b.t < 1) return false;
    b.t -= 1; return true;
  }
  // ── what this client keeps (mirror WhisperboxCoreImpl::wanted) ──────────────────
  // Václav, 2026-11-13: "we should not store forms and answers we do not care about". Signed events:
  // only forms I created, co-own, opened, answered or drafted. Answers: only mine, or ones a form key
  // of mine opens. Everything else is dropped on arrival and pruned from the log (audit W2-2).
  baseWants(fid) {
    return this.watched.has(fid) || fid in this.mySubs || fid in this.pins || fid in this.answerDrafts || fid in this.myAnswers || this.hidden.has(fid);
  }
  interest() {
    const who = this.identity?.address;
    if (this._int && this._int.n === this.log.length && this._int.who === who && this._int.nCard === (this.cardKeys?.size || 0)) return this._int;
    const st = this.state();
    const mine = new Set(Object.values(st.forms).filter((f) => f.creator === who || this.isCoOwner(f)).map((f) => f.id));
    const keys = this.formKeys(st);
    // a form of mine whose key isn't here (a Keycard key after a reinstall): its answers can't be told
    // from strangers' until the key is restored, so none is dropped meanwhile
    const keyMissing = Object.values(st.forms).some((f) => f.creator === who && f.publicKey && !keys.has(f.publicKey));
    const creator = {}, coOwners = {}, keyForm = {}, alts = {};
    const contested = new Set(), showCount = new Set();
    for (const f of Object.values(st.forms)) {
      creator[f.id] = lc(f.creator || ""); if (f.contested) contested.add(f.id); if (f.showResponseCount) showCount.add(f.id); coOwners[f.id] = new Set((f.coOwners || []).map((c) => lc(c.address || "")));
      if (f.publicKey) keyForm[f.publicKey] = f.id;
    }
    for (const e of this.log) if (e.type === EventType.FORM_PUBLISH) { const f = formIdOfEvent(e); alts[f] = (alts[f] || 0) + 1; }
    this._int = { n: this.log.length, who, mine, keys, keyMissing, nCard: this.cardKeys?.size || 0, creator, coOwners, keyForm, alts, contested, showCount };
    return this._int;
  }
  wanted(e) {
    this._wantedForm = "";
    if (!this.identity) return true;
    const me = lc(this.identity.address);
    if (e.type === EventType.RESPONSE_SUBMIT) {
      for (const a of Object.values(this.myAnswers)) {   // mine: kept until its receipt, and re-sent
        if (a?.eventId === e.id) return true;
        for (const x of a?.earlier || []) if (x?.eventId === e.id) return true;
      }
      const hex = e.payload?.encryptedPayload;
      const it = this.interest();
      if (it.keyMissing) {
        // a form key of mine isn't here yet (Keycard, after a reinstall): keep what can't be judged,
        // but a bounded number, not the whole bucket (audit R2-10); a pull follows addFormKey
        if (!this._pruning && (this._keyMissingKept = (this._keyMissingKept || 0) + 1) > 2000) return false;
        return true;
      }
      if (!it.keys.size || typeof hex !== "string") return false;
      for (const [pub, k] of it.keys) {
        try { C.eciesOpen(k, hex); } catch { continue; }
        this._wantedForm = it.keyForm[pub] || "";
        if (!this._pruning && this._wantedForm && (this.respPerForm?.[this._wantedForm] || 0) >= this.maxPerForm) return false;   // R2-3
        return true;
      }
      return false;
    }
    if (e.type === EventType.RESPONSE_RECEIPT) return this.receiptWanted(e);   // ADR 0026: by its tags
    const fid = formIdOfEvent(e);
    if (!fid) return false;
    const p = e.payload || {};
    const author = lc((e.type === EventType.FORM_PUBLISH ? p.creator : p.author) ?? "");
    if (author === me) return true;   // my own
    const it = this.interest();
    const pin = this.pins[fid] ? lc(this.pins[fid]) : "";
    const creator = pin || it.creator[fid] || "";
    if (e.type === EventType.FORM_COOWNER && lc(p.owner ?? "") === me) {   // a key shared with me: an invitation
      // only the creator can share its key (R3-1); creator unknown: a pending invitation, bounded
      // the creator a link named (R6-5: a first publish proves nothing); without a link, pending (<= 20 forms)
      if (pin) return author === pin && (this.coAccepted?.has(fid) || this.coDeclined?.has(fid) || this.pendingGrants() < 20);
      if (this.coAccepted?.has(fid)) return !!creator && author === creator;   // accepted before 1.1.4 (no link)
      return this.pendingGrants() < 20;
    }
    if (!(this.baseWants(fid) || it.mine.has(fid) || this.coAccepted?.has(fid))) return false;
    // who may write what (audit R2-2, as the core)
    if (e.type === EventType.FORM_PUBLISH) {
      if (pin && author === pin) return true;   // the link's creator
      if (this.coAccepted?.has(fid) && creator && author === creator) return true;   // the creator of a form I co-own
      return (it.alts[fid] || 0) < 4;           // a few others, bounded
    }
    if (!creator) return false;   // no creator known yet: only its publishes and invitations (R3-5)
    if (author === creator) return true;
    if (e.type === EventType.RESPONSE_CONFIRM || e.type === EventType.RESPONSE_REPLY) return !!it.coOwners[fid]?.has(author) || this.coOwnerGranted(fid, author);   // R3-6
    return false;
  }
  // Drop from the log what this client no longer keeps (on load, after a form is forgotten)
  pruneUnwanted() {
    if (!this.identity || !this.log.length) return 0;
    this._int = null; this.interest();   // from the whole log first: my own events always stay
    this.purgeOutbox();   // a forgotten / left form's receipts are never sent (R8-1)
    // my own answers are known by wb-myanswers; if it is behind wb-mysubs, an answer I can't open may be
    // mine: keep them all rather than lose one (audit R2-8)
    const ownUnsure = Object.keys(this.mySubs || {}).some((f) => !this.myAnswers[f]?.eventId);
    this.respPerForm = {}; this._pruning = true; this._keyMissingKept = 0;
    // unsure answers with no first-seen time: the newest 2,000 at most (R5-4, as the core)
    const unsureTotal = ownUnsure ? this.log.filter((e) => e.type === EventType.RESPONSE_SUBMIT && !this.firstSeen[e.id]).length : 0;
    let unsureSeen = 0;
    const kept = this.log.filter((e) => {
      const isResp = e.type === EventType.RESPONSE_SUBMIT;
      let keep = this.wanted(e);
      if (isResp && ownUnsure && !this.firstSeen[e.id] && unsureSeen++ >= unsureTotal - 2000 && !keep) keep = true;   // never received from the network = made here (R4-5)
      if (keep && isResp && this._wantedForm) this.respPerForm[this._wantedForm] = (this.respPerForm[this._wantedForm] || 0) + 1;
      return keep;
    });
    this._pruning = false;
    const dropped = this.log.length - kept.length;
    if (!dropped) return 0;
    this.log = kept;
    const ids = new Set(kept.map((e) => e.id));
    for (const m of [this.netTimes, this.firstSeen]) for (const id of Object.keys(m || {})) if (!ids.has(id)) delete m[id];
    this.recountLog(); this._int = null; this._opened = null;
    this.saveLog();
    this.store.set("wb-nettime", JSON.stringify(this.netTimes)).catch?.(() => {});
    this.store.set("wb-firstseen", JSON.stringify(this.firstSeen)).catch?.(() => {});
    this.diag.pruned = (this.diag.pruned || 0) + dropped;
    return dropped;
  }
  // A bucket no kept form is in any more: not pulled again (no unsubscribe exists; wanted() drops
  // what still arrives live) - audit W2-9
  dropUnusedBuckets() {
    const want = new Set([...this.relevantForms()].map((f) => wireTopicFor(f)));
    for (const t of [...this.joined]) if (isWireTopic(t) && !want.has(t)) this.joined.delete(t);
  }
  recountLog() {
    this.logBytes = 0; this.logResponses = 0; this.held = new Map(); this.heldBytes = new Map();
    this._rpEpoch = (this._rpEpoch || 0) + 1; this._rpNew = [];   // receipt pairs: rebuilt from the whole log (R7-2)
    for (const e of this.log) {
      const n = JSON.stringify(e).length, k = eventKey(e);
      this.logBytes += n; if (e.type === EventType.RESPONSE_SUBMIT) this.logResponses++;
      this.held.set(k, e.hlc); this.heldBytes.set(k, n);
    }
  }
  state() {
    const st = computeState(this.log, { identity: this.identity.address, prefer: this.pins });
    // blinded receipts I can verify (ADR 0027), and mine still in the outbox (they count here at once)
    const out = Object.values(this.rcptOutbox || {}).flatMap((b) => (b?.items || []).map((x) => [x.formId, x.cid, x.at]));
    if (st.receiptTags) out.push(...this.verifiedReceipts(st));
    return out.length ? resolveReceipts(st, out) : st;
  }
  // ── Blinded receipts v3 (ADR 0027) ──
  // The per-answer secret S (cached: an ECDH each): the respondent's from its reply key and the form's
  // public key, an owner's from the form key and the answer's reply key. null = can't be computed.
  answerSecret(st, formId, cid, replyPub) {
    this._rsec = this._rsec || new Map();
    const f = st.forms[formId];
    if (!f || !f.publicKey) return null;
    const k = formId + "|" + cid + "|" + (replyPub || "") + "|" + f.publicKey;
    if (this._rsec.has(k)) return this._rsec.get(k);
    let v = null;
    try {
      let S = null;   // both keys must be curve points (audit R7-5, as the core)
      if (replyPub) { const fk = this.formKeys(st).get(f.publicKey); if (fk && C.validPubPoint(replyPub)) S = C.receiptSecret(fk.priv, C.fromHex(replyPub)); }
      else if (C.validPubPoint(f.publicKey)) S = C.receiptSecret(C.deriveReplyKey(this.identity, formId, cid).priv, C.fromHex(f.publicKey));
      if (S) v = { S, tag: C.receiptTagOf(S, formId, cid), rtag: C.replyTagOf(S, formId, cid) };
    } catch { v = null; }
    if (this._rsec.size >= 60000) this._rsec.clear();
    this._rsec.set(k, v);
    return v;
  }
  // Every answer this device can name, with its secret: its own (reply key) and those it opened as the
  // form's creator or co-owner (the answer's reply key). [{formId, cid, S, tag, rtag}]
  // a new answer in the log: its pair is added on the next receiptPairs, without a rescan (R7-2)
  noteNewAnswer(e) {
    this._rpNew = this._rpNew || [];
    if (this._rpNew.length >= 60000) { this._rpEpoch = (this._rpEpoch || 0) + 1; this._rpNew = []; return; }
    this._rpNew.push(e);
  }
  // rebuilt only when my answers, keys, forms or the whole log change; new answers are added on their own
  // (audit R6-2, R6-7, R7-2: a rescan per answer was O(N^2))
  receiptPairs(st) {
    const key = [this.identity?.address, this._rpEpoch || 0, Object.keys(this.mySubs || {}).length, Object.values(this.myAnswers || {}).reduce((n, a) => n + 1 + (a?.earlier?.length || 0), 0),
      this.coAccepted?.size || 0, this.cardKeys?.size || 0, Object.keys(this.pins || {}).length, Object.keys(st.forms).length].join("|");
    if (this._rpairs && this._rpairs.key === key) {
      if (this._rpNew?.length) {
        const keys = this.formKeys(st);
        const list = [...this._rpairs.list];   // a new array: receiptWanted notices the change
        for (const e of this._rpNew) { const pr = this.pairOfAnswer(st, keys, e); if (pr) list.push(pr); }
        this._rpNew = []; this._rpairs = { key, list };
      }
      return this._rpairs.list;
    }
    const list = this.receiptPairsUncached(st);
    this._rpairs = { key, list }; this._rpNew = [];
    return list;
  }
  pairOfAnswer(st, keys, e) {
    if (!keys.size || e?.type !== EventType.RESPONSE_SUBMIT) return null;
    const d = this.openWith(keys, st, e.payload.encryptedPayload);
    // a receipt id of 1-128 characters only: a huge one went into confirmations (audit R6-3)
    if (!d || !validConfirmationId(d.confirmationId) || typeof d.replyPub !== "string" || !C.validPubPoint(d.replyPub)) return null;
    const fid = lc(String(d.formId)), v = this.answerSecret(st, fid, d.confirmationId, d.replyPub.toLowerCase());
    return v ? { formId: fid, cid: d.confirmationId, ...v } : null;
  }
  receiptPairsUncached(st) {
    const out = [];
    for (const fid of new Set([...Object.keys(this.mySubs || {}), ...Object.keys(this.myAnswers || {})])) {
      if (!st.forms[fid]) continue;
      for (const c of this.myCidsFor(fid)) { const v = this.answerSecret(st, fid, c, null); if (v) out.push({ formId: fid, cid: c, ...v }); }
    }
    const who = this.identity?.address;
    if (who && Object.values(st.forms).some((f) => f.creator === who || this.isCoOwner(f))) {
      const keys = this.formKeys(st);
      if (keys.size) for (const e of this.log) { const pr = this.pairOfAnswer(st, keys, e); if (pr) out.push(pr); }
    }
    return out;
  }
  // A proof counts only if signed by the form's creator or a co-owner; the earliest signed time wins.
  proofAt(st, pair, s) {
    this._rproof = this._rproof || new Map();
    const k = pair.formId + "|" + pair.cid + "|" + pair.tag + "|" + s;   // per answer, not per tag (R7-1)
    let o = this._rproof.get(k);
    if (o === undefined) { o = C.openReceiptProof(pair.S, pair.formId, pair.cid, s); if (this._rproof.size >= 60000) this._rproof.clear(); this._rproof.set(k, o); }
    if (!o) return null;
    const f = st.forms[pair.formId];
    const ok = f && (o.by === f.creator || (f.coOwners || []).some((c) => lc(c.address || "") === o.by));
    return ok ? o.at : null;
  }
  verifiedReceipts(st) {
    const out = [];
    for (const pr of this.receiptPairs(st)) {
      if (st.forms[pr.formId]?.showResponseCount) continue;   // its public count is named receipts only (audit R6-6)
      let at = null;
      for (const x of st.receiptTags[pr.tag] || []) { const a = this.proofAt(st, pr, x.s); if (a !== null && (at === null || a < at)) at = a; }
      if (at !== null) out.push([pr.formId, pr.cid, at]);
    }
    return out;
  }
  // a form that shows respondents the answer count counts PUBLIC receipts: there they stay named (ADR 0026)
  // (from the cached interest view: resendReceiptFor runs per duplicate answer, a fold each was a DoS)
  namedReceipts(formId) { return this.interest().showCount.has(formId); }
  // a blinded receipt is kept only if one of its entries is a valid proof for an answer I can name
  // ...and only if it brings a valid proof this node doesn't hold yet: a seen proof replayed with junk
  // entries used to be kept again and again (audit R6-1)
  receiptWanted(e) {
    const who = this.identity?.address;
    if (!this._rint || this._rint.n !== this.log.length || this._rint.who !== who) {
      const st = computeState(this.log, { identity: who, prefer: this.pins });
      this._rint = { n: this.log.length, who, st, byTag: null };
    }
    const st = this._rint.st;
    const pairs = this.receiptPairs(st);
    if (!this._rint.byTag || this._rint.pairs !== pairs) { this._rint.byTag = new Map(pairs.map((pr) => [pr.tag, pr])); this._rint.pairs = pairs; }
    return (e.payload?.r || []).some((x) => {
      const pr = this._rint.byTag.get(x?.t);
      if (!pr || (!this._pruning && (st.receiptTags?.[x.t] || []).some((y) => y.s === x.s))) return false;   // the prune judges what is held
      return this.proofAt(st, pr, x.s) !== null;
    });
  }
  // Receipts for these answers of formId, blinded (ADR 0026/0027): unsigned, a random device tag, a
  // 10-minute HLC, no form id and no author on the wire; per answer a tag + a sealed proof signed by me
  // (creator or co-owner), padded with decoys to a power of two. An answer without a reply key (before
  // 0.3.9) gets a named receipt. Sent on their own, per bucket.
  emitReceipts(formId, cids) {
    let n = 0;
    const all = [...new Set(cids.filter((c) => typeof c === "string" && c))];
    const named = (ids) => {
      for (let i = 0; i < ids.length; i += 100) {
        const b = ids.slice(i, i + 100);
        const e = b.length === 1
          ? this.buildEvent(EventType.RESPONSE_CONFIRM, responseConfirmId(formId, b[0]), { formId, confirmationId: b[0], author: this.identity.address }, true)
          : this.buildEvent(EventType.RESPONSE_CONFIRM, responseConfirmBatchId(formId, b), { formId, confirmationIds: b, author: this.identity.address }, true);
        if (!this.adopt(e)) break;   // adopt -> broadcast -> queueReceipt
        n++;
      }
    };
    if (this.namedReceipts(formId)) { named(all); return n; }   // the creator chose to show the count
    const st = this.state();
    const rp = new Map();
    for (const r of this.decrypt(st).responses[formId] || []) if (r.replyPub) rp.set(confirmIdOf(r, formId), r.replyPub);
    const blind = [], legacy = [];
    for (const c of all) {
      const v = rp.has(c) ? this.answerSecret(st, formId, c, rp.get(c)) : null;
      if (v) blind.push({ c, v }); else legacy.push(c);
    }
    if (legacy.length) named(legacy);
    if (!blind.length) return n;
    // into the bucket's outbox: sent after a random 1-5 min, with everything else queued for the bucket,
    // as ONE event (ADR 0027 D: no per-form groups, no answer-to-receipt timing)
    const at = this.now(), topic = wireTopicFor(formId);
    const box = this.rcptOutbox[topic] || (this.rcptOutbox[topic] = { due: at + this.receiptDelay(), items: [] });
    for (const { c, v } of blind) if (!box.items.some((x) => x.t === v.tag)) box.items.push({ formId, cid: c, at, t: v.tag, s: C.sealReceiptProof(v.S, this.identity, formId, c, at) });
    this.store.set("wb-rcpt-outbox", JSON.stringify(this.rcptOutbox)).catch?.(() => {});   // at once (audit R9-2)
    if (box.due <= at) this.flushReceipts(topic);
    return n + 1;
  }

  receiptDelay() {
    if (Number.isFinite(this.receiptDelayMs)) return this.receiptDelayMs;
    // 2-10 s: enough to send a confirm-all (and automatic receipts) as one event; the respondent sees
    // its receipt at once (ADR 0029: a 1-5 min wait only hid the creator's timing)
    return Math.floor(2000 + 8000 * (parseInt(C.randomHex(2), 16) / 65535));
  }
  // saved once per burst, not per confirmation (audit R8-5)
  saveOutbox() {
    if (this._outboxTimer) return;
    this._outboxTimer = setTimeout(() => { this._outboxTimer = null; this.store.set("wb-rcpt-outbox", JSON.stringify(this.rcptOutbox)).catch?.(() => {}); }, 250);
  }
  // receipts for forms I no longer create or co-own are never sent (audit R8-1: forget / leave)
  purgeOutbox() {
    const mine = this.interest().mine;
    let changed = false;
    for (const [topic, box] of Object.entries(this.rcptOutbox || {})) {
      const keep = (box?.items || []).filter((x) => mine.has(x.formId));
      if (keep.length !== (box?.items || []).length) changed = true;
      if (keep.length) box.items = keep; else { delete this.rcptOutbox[topic]; changed = true; }
    }
    if (changed) this.saveOutbox();
  }
  // One event per 32 receipts in the bucket, decoys to a power of two (at least 8), sorted by tag
  flushReceipts(topic) {
    this.purgeOutbox();   // R8-1
    const box = this.rcptOutbox[topic];
    delete this.rcptOutbox[topic];
    if (!box || !box.items?.length) { this.saveOutbox(); return 0; }
    let n = 0;
    const REAL = MAX_RECEIPT_TAGS / 2;
    for (let i = 0; i < box.items.length; i += REAL) {
      const chunk = box.items.slice(i, i + REAL);
      const entries = chunk.map((x) => ({ t: x.t, s: x.s }));
      let size = 8; while (size < entries.length) size *= 2;
      while (entries.length < size) entries.push(C.decoyReceiptEntry());
      entries.sort((a, b) => (a.t < b.t ? -1 : 1));   // decoys aren't last
      const tag = "wb-" + C.randomHex(6), wall = Math.floor(this.now() / 600000) * 600000;
      const e = { v: 1, id: responseReceiptId(entries), type: EventType.RESPONSE_RECEIPT, hlc: { wall, ctr: 0, dev: tag }, dev: tag, payload: { r: entries } };
      if (!this.adopt(e)) continue;
      this.queueReceipt(chunk[0].formId, e); n++;
    }
    this.saveOutbox();
    return n;
  }

  newFormId() { return "form-" + C.randomHex(4); }
  /** Store a form key that did not come from the identity (exported from a Keycard). Saved
   *  BEFORE the form is published, so a form is never out there without its key here. */
  async addFormKey(formId, privHex) {
    const fid = lc(formId);
    const k = C.identityFromPriv(privHex || "");
    if (!fid || !k) return { ok: false, error: "invalid form key" };
    const f = this.state().forms[fid];
    if (f && f.publicKey && f.publicKey !== k.pubHex) return { ok: false, error: "this key does not belong to that form (different Keycard?)" };
    await this.secrets.set("wb-fk-" + fid, C.toHex(k.priv));
    this.cardKeys.set(fid, k);
    this._int = null; this.pruneUnwanted();   // a restored key: answers kept meanwhile can be judged now
    if (this.nodeReady) this.pullAll();        // ...and the ones dropped over the bound come back from Store (R2-10)
    await this.store.set("wb-fk-index", JSON.stringify([...this.cardKeys.keys()]));
    this.emit();
    return { ok: true, pubHex: k.pubHex };
  }
  /** My forms whose answers I cannot open on this device (e.g. Keycard forms after a reinstall). */
  formsMissingKeys(st = this.state()) {
    const keys = this.formKeys(st);
    return Object.values(st.forms).filter((f) => f.creator === this.identity.address && f.publicKey && !keys.has(f.publicKey)).map((f) => f.id);
  }

  /** opts.publicKey: seal to a key stored with addFormKey (Keycard) instead of the derived one. */
  createForm(def, opts = {}) {
    if (!def || typeof def !== "object") return { ok: false, error: "def must be an object" };
    { const c = defConflict(def); if (c) return { ok: false, error: c }; }
    const formId = lc(def.id) || this.newFormId();
    // the id must fit the share link (FR-11, as the core)
    if (!FORM_ID_RE.test(formId)) return { ok: false, error: "a form id is 1-128 of a-z, 0-9, '.', '_', ':' and '-', starting with a letter or digit" };
    let publicKey = C.deriveFormKey(this.identity, formId).pubHex;
    if (opts.publicKey) {
      const ck = this.cardKeys.get(formId);
      if (!ck || ck.pubHex !== opts.publicKey) return { ok: false, error: "form key not stored on this device - not publishing a form nobody could read" };
      publicKey = ck.pubHex;
    }
    const p = {
      id: formId,
      // Sealing key = this form's OWN key: derived from the identity, or exported from a Keycard.
      creator: this.identity.address, publicKey, createdAt: this.now(),
      ...editableFromDef(def, publicKey),
    };
    const e = this.buildEvent(EventType.FORM_PUBLISH, formPublishId(formId), p, true);
    // the same shape check peers apply, or they'd drop it and our state would differ (open-review FR-5)
    if (!wellFormedEvent(e)) return { ok: false, error: "the form is too large or has a field peers would refuse" };
    if (!sendable(e)) return { ok: false, error: "the form is too large to send (about 78 KB at most) - shorten its texts" };   // W2-1
    this.adopt(e);
    return { ok: true, formId };
  }
  /** Edit a published form (creator): the full new definition, latest wins everywhere.
   *  Keep existing questions' ids - answers are stored by question id. */
  updateForm(formId, def) {
    formId = lc(formId);
    if (!def || typeof def !== "object") return { ok: false, error: "def must be an object" };
    { const c = defConflict(def); if (c) return { ok: false, error: c }; }
    const f = this.state().forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    if (f.creator !== this.identity.address) return { ok: false, error: "not the creator" };
    const ue = this.buildEvent(EventType.FORM_UPDATE, formUpdateId(formId, C.randomHex(6)), { formId, author: this.identity.address, form: editableFromDef(def, f.publicKey) }, true);
    if (!wellFormedEvent(ue)) return { ok: false, error: "the form is too large or has a field peers would refuse" };   // FR-5
    if (!sendable(ue)) return { ok: false, error: "the form is too large to send (about 78 KB at most) - shorten its texts" };   // W2-1
    this.adopt(ue);
    return { ok: true, formId };
  }
  // an invitation until accepted: a creator could otherwise make any respondent store its form (audit R2-1)
  isCoOwner(f) { return f.creator !== this.identity.address && (f.coOwners || []).some((c) => c.address === this.identity.address) && !!this.coAccepted?.has(f.id); }
  /** Co-owner invitations: grants naming me for forms I haven't accepted or declined (audit R2-1). */
  // the grant's author may share the form's key: it is the creator (link pin, else the fold), or none is known
  grantFromCreator(fid, author) {
    const creator = this.pins[fid] ? lc(this.pins[fid]) : (this.interest().creator[fid] || "");
    return !creator || creator === lc(author || "");
  }
  // who invited me to fid: the creator the form's LINK named (by=), if a grant of theirs names me; else
  // nobody. A bare id proves nothing: a fake first publish was "the creator" (R5-1, R6-5). As the core.
  inviterOf(fid) {
    const me = lc(this.identity?.address ?? "");
    const creator = this.pins[fid] ? lc(this.pins[fid]) : "";
    if (!creator) return "";
    return this.log.some((x) => x && x.type === EventType.FORM_COOWNER && lc(x.payload?.formId ?? "") === fid
      && lc(x.payload?.owner ?? "") === me && lc(x.payload?.author ?? "") === creator) ? creator : "";
  }
  // forms with a grant naming me that I haven't accepted or declined, shown or not (bounds held invitations)
  pendingGrants() {
    const me = lc(this.identity?.address ?? ""), forms = new Set();
    for (const x of this.log) {
      if (!x || x.type !== EventType.FORM_COOWNER || lc(x.payload?.owner ?? "") !== me) continue;
      const fid = lc(x.payload?.formId ?? "");
      if (!this.coAccepted?.has(fid) && !this.coDeclined?.has(fid)) forms.add(fid);
    }
    return forms.size;
  }
  coOwnerGranted(fid, who) {
    return this.log.some((x) => x && x.type === EventType.FORM_COOWNER && lc(x.payload?.formId ?? "") === fid && lc(x.payload?.owner ?? "") === who && this.grantFromCreator(fid, x.payload?.author));
  }
  coInvites() {
    const me = lc(this.identity?.address ?? ""), out = [], seen = new Set();
    for (const e of this.log) {
      if (!e || e.type !== EventType.FORM_COOWNER || lc(e.payload?.owner ?? "") !== me) continue;
      const fid = lc(e.payload?.formId ?? "");
      if (this.coAccepted.has(fid) || this.coDeclined.has(fid) || seen.has(fid)) continue;
      const from = this.inviterOf(fid);   // the link's creator only (R3-1, R5-1, R5-2, R6-5)
      if (from && lc(e.payload?.author ?? "") !== from) continue;
      seen.add(fid);
      // no link opened yet: shown, but accepting needs the creator's link (it names who made the form)
      out.push(from ? { formId: fid, from, at: e.hlc?.wall || 0 } : { formId: fid, needsLink: true, at: e.hlc?.wall || 0 });
    }
    return out;
  }
  saveCoOwners() { this.store.set("wb-coowners", JSON.stringify({ accepted: [...this.coAccepted], declined: [...this.coDeclined] })).catch?.(() => {}); }
  /** Accept a co-owner invitation: from then on the form and its answers are kept and pulled. */
  acceptCoOwner(formId) {
    formId = lc(formId);
    if (!this.inviterOf(formId)) {
      const me = lc(this.identity.address);
      const invited = this.log.some((x) => x && x.type === EventType.FORM_COOWNER && lc(x.payload?.formId ?? "") === formId && lc(x.payload?.owner ?? "") === me);
      return { ok: false, error: invited ? "open the form's link from its creator first - an invitation alone doesn't prove who made the form" : "no co-owner invitation for this form" };
    }
    // no pin (R4-1): the fold decides the creator; the grant counts only if its author is that creator
    this.coAccepted.add(formId); this.coDeclined.delete(formId); this.saveCoOwners();
    this._int = null; this._opened = null;
    if (this.nodeReady) { this.syncTopics(); this.pullAll(); }
    this.emit();
    return { ok: true, formId };
  }
  /** Decline an invitation, or stop co-owning a form: its events and answers go from this device. */
  leaveCoOwner(formId) {
    formId = lc(formId);
    const me = lc(this.identity.address);
    const invited = this.coAccepted.has(formId) || this.log.some((x) => x && x.type === EventType.FORM_COOWNER && lc(x.payload?.formId ?? "") === formId && lc(x.payload?.owner ?? "") === me);
    if (!invited) return { ok: false, error: "no co-owner invitation for this form" };   // R3-7
    this.coAccepted.delete(formId); this.coDeclined.add(formId); this.saveCoOwners();
    this._int = null; this._opened = null;
    this.pruneUnwanted(); this.dropUnusedBuckets(); this.emit();
    return { ok: true, formId };
  }
  coOwnedIds(st) { return Object.values(st.forms).filter((f) => this.isCoOwner(f)).map((f) => f.id); }
  /** Share a form's key with a co-owner (creator): they can read answers + send receipts.
   *  code = their co-owner code (33-byte compressed public key, hex). Can't be revoked. */
  addCoOwner(formId, code) {
    formId = lc(formId); code = String(code || "").trim().toLowerCase();
    if (!/^0[23][0-9a-f]{64}$/.test(code)) return { ok: false, error: "that isn't a co-owner code (66 hex characters)" };
    const st = this.state();
    const f = st.forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    if (f.creator !== this.identity.address) return { ok: false, error: "not the creator" };
    // a legacy form's key IS the identity key: never share it (open-review 2026-11-01, FR-1; same as the core)
    if (f.publicKey === this.identity.pubHex) return { ok: false, error: "this form was made before per-form keys: its key is your identity key, so it can't be shared with a co-owner - duplicate it as a new form and add co-owners there" };
    const key = this.formKeys(st).get(f.publicKey);
    if (key && key.priv && this.identity.priv && C.toHex(key.priv) === C.toHex(this.identity.priv)) return { ok: false, error: "this form was made before per-form keys: its key is your identity key, so it can't be shared with a co-owner - duplicate it as a new form and add co-owners there" };
    if (!key) return { ok: false, error: "this form's key isn't on this device" };
    const owner = "0x" + C.sha256Hex(C.fromHex(code)).slice(24);
    if (owner === this.identity.address) return { ok: false, error: "that's your own code" };
    let sealedKey;
    try { sealedKey = C.toHex(C.sealToCreator(null, code, C.toHex(key.priv))); } catch { return { ok: false, error: "that co-owner code isn't a valid key" }; }
    this.adopt(this.buildEvent(EventType.FORM_COOWNER, formCoOwnerId(formId, owner), { formId, author: this.identity.address, owner, sealedKey }, true));
    return { ok: true, owner };
  }
  closeForm(formId) {
    formId = lc(formId);
    const f = this.state().forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    if (f.creator !== this.identity.address) return { ok: false, error: "not the creator" };
    this.adopt(this.buildEvent(EventType.FORM_CLOSE, formCloseId(formId, C.randomHex(6)), { formId, expiresAt: null, author: this.identity.address }, true));
    return { ok: true };
  }
  /** Re-open a closed form; answers sealed while it was closed stay dropped. */
  reopenForm(formId) {
    formId = lc(formId);
    const f = this.state().forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    if (f.creator !== this.identity.address) return { ok: false, error: "not the creator" };
    if (f.status === "open") return { ok: false, error: "form is already open" };
    if (f.expiresAt != null && this.now() > f.expiresAt) return { ok: false, error: "its end date has passed - duplicate it as a new form" };
    if (f.maxResponses && (this.decrypt(this.state()).responses[formId] || []).filter((r) => r.verified !== false).length >= f.maxResponses) return { ok: false, error: "it reached its answer limit - duplicate it as a new form" };
    this.adopt(this.buildEvent(EventType.FORM_REOPEN, formReopenId(formId, C.randomHex(6)), { formId, author: this.identity.address }, true));
    return { ok: true };
  }
  /** Receipts for every unconfirmed response, 100 per event. */
  confirmAll(formId) {
    formId = lc(formId);
    const st = this.state();
    const f = st.forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    if (f.creator !== this.identity.address && !this.isCoOwner(f)) return { ok: false, error: "not the creator or a co-owner" };
    // an unverified answer proves nothing: no automatic receipt for it (open-review FR-5)
    const todo = (this.decrypt(st).responses[formId] || []).filter((r) => r.verified !== false).map((r) => confirmIdOf(r, formId)).filter((c) => c && !(f.confirmations || []).includes(c));
    const events = this.emitReceipts(formId, todo);   // blinded, 100 a message (ADR 0026)
    return { ok: true, confirmed: todo.length, events };
  }
  setAutoReceipts(formId, on) {
    formId = lc(formId);
    if (on) this.autoReceipts.add(formId); else this.autoReceipts.delete(formId);
    this.saveDrafts(); this.emit();
    if (on) this.confirmAll(formId);
    return { ok: true, autoReceipts: !!on };
  }
  confirmResponse(formId, respondent) {
    formId = lc(formId); respondent = lc(respondent);
    const st = this.state();
    const f = st.forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    if (f.creator !== this.identity.address && !this.isCoOwner(f)) return { ok: false, error: "not the creator or a co-owner" };
    // only a verified answer: an unsigned one can claim anyone's address (FR-8, as the core)
    const mine = (this.decrypt(st).responses[formId] || []).filter((x) => typeof x.respondent === "string" && lc(x.respondent) === respondent);
    const r = mine.find((x) => x.verified !== false);
    if (!r && mine.length) return { ok: false, error: "that answer isn't signed by the address it names, so it can't get a receipt" };
    if (!r) return { ok: false, error: "no decrypted response from that respondent" };
    const cid = confirmIdOf(r, formId);
    if (!this.emitReceipts(formId, [cid])) return { ok: false, error: "the receipt couldn't be made" };
    return { ok: true, confirmationId: cid };
  }
  /** Receipt for ONE answer by its receipt id: several-answer forms have one per answer (ADR 0022). */
  confirmAnswer(formId, confirmationId) {
    formId = lc(formId);
    const st = this.state();
    const f = st.forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    if (f.creator !== this.identity.address && !this.isCoOwner(f)) return { ok: false, error: "not the creator or a co-owner" };
    const r = (this.decrypt(st).responses[formId] || []).find((x) => confirmIdOf(x, formId) === confirmationId);
    if (!r) return { ok: false, error: "no decrypted answer with that receipt id" };
    if (r.verified === false) return { ok: false, error: "that answer isn't signed by the address it names, so it can't get a receipt" };
    if (!this.emitReceipts(formId, [confirmationId])) return { ok: false, error: "the receipt couldn't be made" };
    return { ok: true, confirmationId };
  }
  submitResponse(formId, answers) {
    formId = lc(formId);
    if (!Array.isArray(answers)) return { ok: false, error: "answers must be an array of {questionId,value}" };
    const f = this.state().forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    if (f.status !== "open") return { ok: false, error: "form is closed" };
    if (f.expiresAt != null && this.now() > f.expiresAt) return { ok: false, error: "this form closed at its end date" };
    // Answer edits (same rule as the creator's view): within the window after the FIRST
    // answer, before the creator's receipt; reuses the receipt id; always signed.
    let isEdit = false, firstAt = 0;
    const perResp = maxPerRespondentOf(f);   // ADR 0022: several answers per respondent, each final
    const myCount = formId in this.mySubs ? 1 + ((this.myAnswers[formId]?.earlier || []).length) : 0;
    if (perResp !== 1 && myCount > 0) {
      if (perResp > 0 && myCount >= perResp) return { ok: false, error: perResp === 1 ? "you already answered this form" : `this form takes at most ${perResp} answers from one person` };
    } else if (formId in this.mySubs) {
      if (!f.allowEdits) return { ok: false, error: "you already answered this form" };
      firstAt = this.myAnswers[formId]?.firstSubmittedAt ?? this.myAnswers[formId]?.submittedAt ?? 0;
      const cid0 = this.mySubs[formId];
      if (cid0 && (f.confirmations || []).includes(cid0)) return { ok: false, error: "the creator already sent you a receipt - your answer is final" };
      if (!firstAt || this.now() - firstAt > (f.editWindowMinutes || 15) * 60000) return { ok: false, error: "the time to edit your answer is over" };
      isEdit = true;
    }
    if (!f.publicKey) return { ok: false, error: "form not synced yet - try again in a moment" };
    const pin = this.pins[formId] || "";
    if (!pin) return { ok: false, error: "open this form from its creator's link or QR code to answer: a bare form id doesn't say who made it, so anyone could publish a form under it" };
    if (pin && pin !== f.creator) return { ok: false, error: "this form's creator doesn't match the link you opened - refusing to send answers" };
    if (f.contested && pin !== f.creator) return { ok: false, error: "two different people published a form with this id - open it from the creator's link to answer" };
    const wl = f.whitelist?.type || "none";
    if (wl === "addresses" && !whitelistAddresses(f.whitelist).includes(this.identity.address)) return { ok: false, error: "this form only accepts listed addresses" };
    if (wl !== "none" && wl !== "addresses") return { ok: false, error: `whitelist type '${wl}' is not supported` };
    const byQ = new Map(answers.map((a) => [a?.questionId, a?.value]));
    const bad = validateAnswers(f.questions, answers);   // types, ranges, required (same rules as the core)
    if (bad) return { ok: false, error: bad.error };
    const submittedAt = this.now();
    const confirmationId = isEdit && this.mySubs[formId] ? this.mySubs[formId] : C.randomHex(8);
    // anonymous form: answer as the per-form identity (no link to my address / other forms)
    const me = f.anonymous ? C.deriveAnonIdentity(this.identity, formId) : this.identity;
    const resp = { formId, respondent: me.address, submittedAt, answers };
    // Every answer is signed by the respondent it names (ADR 0019): nobody can answer in someone
    // else's name or replace their answer. Inside the sealed payload, so the wire names nobody.
    const inner = { signature: C.signInner(me, resp), pub: me.pubHex };
    // one-off key for private replies / quiz scores to this answer (re-derivable, unlinkable)
    const replyPub = C.deriveReplyKey(this.identity, formId, confirmationId).pubHex;
    // padded to a size class (1, 4, 16 or 36 KiB of plaintext): the sealed length used to tell which form
    // a blob answers (privacy review F2; ADR 0030; as the core). `pad` is outside the inner signature.
    const body = { ...resp, ...inner, confirmationId, replyPub };
    const len = utf8Bytes(JSON.stringify(body));
    for (const cls of ANSWER_SIZE_CLASSES) if (len + 9 <= cls) { body.pad = "0".repeat(cls - len - 9); break; }
    const sealed = C.toHex(C.sealToCreator(null, f.publicKey, JSON.stringify(body)));
    const e = this.buildEvent(EventType.RESPONSE_SUBMIT, responseSubmitId(sealed), { encryptedPayload: sealed }, false);
    // A fresh random tag per answer on the wire (was sha256(deviceId|formId): the device id is public
    // in every signed event, so the tag linked anonymous answers to a device - review 2026-10-22, WB-5).
    const tag = "wb-" + C.randomHex(6);
    // its clock to the 10 minutes, not the device's millisecond HLC (privacy review F3: a fine clock
    // linked a respondent's answers and frames); a counter keeps edits in one window in order
    const W = Math.floor(this.now() / 600000) * 600000;
    // the counter continues from my answers already in this window - also after a restart (R8-2)
    const mineIds = new Set(Object.values(this.myAnswers || {}).flatMap((a) => [a?.eventId, ...(a?.earlier || []).map((x) => x?.eventId)]).filter(Boolean));
    let top = -1; for (const x of this.log) if (x.type === EventType.RESPONSE_SUBMIT && mineIds.has(x.id) && x.hlc.wall === W) top = Math.max(top, x.hlc.ctr);
    const prev = this._ansHlc && this._ansHlc.wall === W ? this._ansHlc.ctr : -1;
    this._ansHlc = { wall: W, ctr: Math.max(prev, top) + 1 };
    e.dev = tag; e.hlc = { wall: W, ctr: this._ansHlc.ctr, dev: tag };
    // peers refuse an event over 256 KiB: say so instead of keeping an answer nobody gets (FR-10, as the core)
    if (!wellFormedEvent(e) || !sendable(e)) return { ok: false, error: "these answers are too long to send - shorten the longest ones" };   // W2-1: also small enough to SEND
    // the answers sent before (several-answer forms): kept, newest last; the latest is the main entry
    const earlier = perResp !== 1 && myCount > 0 && this.myAnswers[formId]
      ? [...(this.myAnswers[formId].earlier || []), { answers: this.myAnswers[formId].answers, submittedAt: this.myAnswers[formId].submittedAt, confirmationId: this.mySubs[formId] || null,
          ...(this.myAnswers[formId].eventId ? { eventId: this.myAnswers[formId].eventId, sent: this.myAnswers[formId].sent, retries: this.myAnswers[formId].retries } : {}) }]
      : null;
    this.mySubs[formId] = confirmationId;
    // eventId + confirmationId: the answer goes out again until its receipt (ADR 0024)
    this.myAnswers[formId] = { answers, submittedAt, firstSubmittedAt: isEdit ? firstAt : submittedAt, ...(earlier ? { earlier } : {}),
      eventId: e.id, confirmationId, sent: false, retries: 0 };   // private copy: the sealed blob only opens for the creator
    this.saveMeta();
    if (this.answerDrafts[formId]) { delete this.answerDrafts[formId]; this.saveDrafts(); }
    this.adopt(e);
    if (this.nodeReady) { this.sendEvents(formId, [e], 1, "ans:" + e.id); this.myAnswers[formId].sent = true; this.myAnswers[formId].nextAt = this.retryNextAt(0); this.saveMeta(); }
    return { ok: true, eventId: e.id };
  }
  importForm(input) {
    const l = parseLink(input);
    if (!l || !l.formId) return { ok: false, error: "not a WhisperBox link or form id" };
    // the first link's creator is pinned: a later link naming another creator is refused (FR-5, as the core)
    const pin = this.pins[l.formId];
    if (l.by && pin && pin !== l.by) return { ok: false, error: `this link names creator ${l.by}, but you opened this form from a link by ${pin}. Remove the form from this device first if you trust the new link.` };
    const have = !!this.state().forms[l.formId];
    this.watched.add(l.formId);
    if (l.by && !pin) this.pins[l.formId] = l.by;
    this.saveMeta();
    // its bucket from Store (ADR 0024) - also when the bucket is already joined: a form nobody here
    // opened was dropped on arrival (Václav 2026-11-13), so being in its bucket doesn't mean having it
    if (!have && this.nodeReady) { const before = this.joined.size; this.syncTopics(); if (this.joined.size === before) this.pullAll(); }
    this.emit();
    return { ok: true, formId: l.formId, pending: !have };
  }
  /** A form as a file (ADR 0023): the creator's signed publish + updates, to ship inside another app. */
  exportForm(formId) {
    formId = lc(formId);
    const f = this.state().forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    const pub = this.log.find((e) => e.type === EventType.FORM_PUBLISH && e.id === "form:" + formId && lc(e.payload?.creator ?? "") === f.creator);
    if (!pub) return { ok: false, error: "this device doesn't hold the form's signed definition yet" };
    const ups = this.log.filter((e) => e.type === EventType.FORM_UPDATE && lc(e.payload?.formId ?? "") === formId && lc(e.payload?.author ?? "") === f.creator);
    const file = { whisperbox: "form", v: 1, formId, creator: f.creator, title: f.title || "", link: `whisperbox://form?id=${formId}&by=${f.creator}`, events: [pub, ...ups],
      // since 1.3.1, so a co-owner's receipt counts with the creator off; older versions ignore the key
      grants: this.log.filter((e) => e.type === EventType.FORM_COOWNER && lc(e.payload?.formId ?? "") === formId && lc(e.payload?.author ?? "") === f.creator) };
    return { ok: true, formId, file: JSON.stringify(file, null, 2) };
  }
  /** Open a form from such a file: every event checked as if from the network, the creator pinned (as the core). */
  importFormFile(text) {
    let file = null;
    try { file = jsonTooDeep(String(text), MAX_JSON_DEPTH) ? null : JSON.parse(String(text)); } catch { file = null; }
    if (!file || typeof file !== "object" || file.whisperbox !== "form" || !Array.isArray(file.events) || !file.events.length || file.events.length > 64) return { ok: false, error: "that isn't a WhisperBox form file" };
    if (file.v !== 1) return { ok: false, error: "this form file is from a newer WhisperBox - update it" };
    const pub = file.events[0];
    if (!wellFormedEvent(pub) || pub.type !== EventType.FORM_PUBLISH || !C.verifyEvent(pub)) return { ok: false, error: "the form in this file isn't signed by its creator" };
    const formId = lc(pub.payload.id ?? ""), creator = lc(pub.payload.creator ?? "");
    if (!FORM_ID_RE.test(formId) || !/^0x[0-9a-f]{40}$/.test(creator) || pub.id !== "form:" + formId) return { ok: false, error: "the form in this file is malformed" };
    for (const e of file.events.slice(1))
      if (!wellFormedEvent(e) || e.type !== EventType.FORM_UPDATE || lc(e.payload?.formId ?? "") !== formId || lc(e.payload?.author ?? "") !== creator || !C.verifyEvent(e))
        return { ok: false, error: "this file carries something other than its creator's form - refusing it" };
    const grants = file.grants ?? [];
    if (!Array.isArray(grants) || grants.length > 64) return { ok: false, error: "the form in this file is malformed" };
    for (const e of grants)
      if (!wellFormedEvent(e) || e.type !== EventType.FORM_COOWNER || lc(e.payload?.formId ?? "") !== formId || lc(e.payload?.author ?? "") !== creator || !C.verifyEvent(e))
        return { ok: false, error: "this file carries something other than its creator's form - refusing it" };
    const r = this.importForm(`whisperbox://form?id=${formId}&by=${creator}`);
    if (!r.ok) return r;
    // through the network's admission path (shape, budget, signature, caps)
    // one call per event: ingest() takes candidates for ONE message and stops at the first that decodes
    for (const e of [...file.events, ...grants]) this.ingest([C.utf8Encode(JSON.stringify({ v: 1, type: "EVENT", event: e }))]);
    const have = this.state().forms[formId]?.creator === creator;
    this.emit();
    return { ok: true, formId, creator, pending: !have };
  }
  forgetForm(formId) {
    // off this device: the link it was opened from (pin), hidden or not (FR-13, as the core's deleteLocalForm)
    formId = lc(formId); this.watched.delete(formId); delete this.pins[formId]; this.hidden.delete(formId); this.saveMeta();
    // forgetting a form I co-own leaves it too: its receipts waiting to go out are dropped (audit R9-1)
    if (this.coAccepted.delete(formId)) { this.coDeclined.add(formId); this.saveCoOwners(); this._int = null; this._opened = null; }
    this.pruneUnwanted(); this.dropUnusedBuckets();   // its events go too, unless I created, co-own or answered it (audit W2-9)
    this.emit();
    return { ok: true };
  }
  /** One form at a glance (another app's card): title, status, counts. Answer counts only for
   *  the creator / a co-owner (a sealed answer doesn't say its form); receipts are public. */
  formSummary(formId) {
    formId = lc(formId);
    const snap = this.snapshot();
    const f = snap.state.forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    const canRead = !!(f.mine || f.coOwner);
    const out = { ok: true, formId, title: f.title || "", status: f.status || "open", expiresAt: f.expiresAt ?? null, createdAt: f.createdAt || 0,
      mine: !!f.mine, coOwner: !!f.coOwner, canRead, receipts: Array.isArray(f.confirmations) ? f.confirmations.length : 0 };
    if (canRead) {
      const list = snap.creatorView?.responses?.[formId] || [];
      const last = list.reduce((m, r) => (typeof r.submittedAt === "number" && r.submittedAt > m ? r.submittedAt : m), 0);
      Object.assign(out, { responses: list.length, newResponses: f.newResponses || 0, lastResponseAt: last || null });
    }
    return out;
  }
  shareUri(formId) {
    const f = this.state().forms[lc(formId)];
    if (!f) return { ok: false, error: "unknown form" };
    return { ok: true, uri: `whisperbox://form?id=${f.id}&by=${f.creator}` };
  }
  resync() { if (!this.nodeReady) return { ok: false, error: "not connected" }; this.syncTopics(); this.pullAll(); for (const fid of this.watched) { this.askSentAt[fid] = 0; if (this.askNextAt) this.askNextAt[fid] = 0; } return { ok: true }; }

  // ── read side (same shape as the core's snapshot) ──────────────────────────────
  // Opening keys for MY forms, by sealing pubkey: the form's own derived key, or the identity
  // key for legacy (0.2.0-and-earlier) forms whose publicKey is the identity pub.
  formKeys(st) {
    const keys = new Map();
    this._derived = this._derived || new Map();
    this._coKeys = this._coKeys || new Map();
    for (const f of Object.values(st.forms)) {
      if (this.isCoOwner(f)) {   // the creator sealed this form's key to me (form.coowner)
        const c = f.coOwners.find((x) => x.address === this.identity.address);
        const ck = f.id + "|" + c.sealedKey;
        if (!this._coKeys.has(ck)) { let k = null; try { k = C.identityFromPriv(C.utf8Decode(C.eciesOpen(this.identity, c.sealedKey))); } catch { k = null; } this._coKeys.set(ck, k); }
        const k = this._coKeys.get(ck);
        if (k && k.pubHex === f.publicKey) keys.set(k.pubHex, k);
        continue;
      }
      if (f.creator !== this.identity.address || !f.publicKey) continue;
      const ck = this.cardKeys.get(f.id);
      if (ck && ck.pubHex === f.publicKey) { keys.set(ck.pubHex, ck); continue; }
      if (f.publicKey === this.identity.pubHex) { keys.set(f.publicKey, this.identity); continue; }
      let k = this._derived.get(f.id);
      if (!k) { k = C.deriveFormKey(this.identity, f.id); this._derived.set(f.id, k); }
      if (k.pubHex === f.publicKey) keys.set(k.pubHex, k);
    }
    return keys;
  }
  // Trial-open against every key (a sealed blob does not say which form it is for - on
  // purpose, that would publish per-form answer counts). Results are cached per blob; a miss
  // is retried only when the key set grows.
  openWith(keys, st, hex) {
    this._opened = this._opened || new Map();
    const c = this._opened.get(hex);
    if (c && (c.dec || c.nKeys === keys.size)) return c.dec;
    let dec = null;
    for (const k of keys.values()) {
      let pt; try { pt = C.eciesOpen(k, hex); } catch { continue; }
      // what's sealed inside is the sender's: the same size and depth limit as a frame (open-review 2026-10-30, FR-1)
      try { const txt = C.utf8Decode(pt); dec = txt.length > MAX_EVENT_BYTES || jsonTooDeep(txt, MAX_JSON_DEPTH) ? null : JSON.parse(txt); } catch { dec = null; break; }
      // The key that opened it must be the sealing key of the form it claims to answer.
      const f = dec && st.forms[String(dec.formId ?? "").toLowerCase()];
      if (!f || f.publicKey !== k.pubHex) dec = null;
      break;
    }
    this._opened.set(hex, { dec, nKeys: keys.size });
    return dec;
  }
  quizOf(f, keys) {
    if (typeof f.quizKey !== "string" || !f.quizKey) return null;
    this._quiz = this._quiz || new Map();
    if (this._quiz.has(f.quizKey)) return this._quiz.get(f.quizKey);
    const k = keys.get(f.publicKey);
    if (!k) return null;
    let q = null;
    try { const txt = C.utf8Decode(C.eciesOpen(k, f.quizKey)); q = jsonTooDeep(txt, MAX_JSON_DEPTH) ? null : JSON.parse(txt); } catch { q = null; }
    if (!q || typeof q !== "object" || Array.isArray(q)) q = null;
    this._quiz.set(f.quizKey, q);
    return q;
  }
  // Module-layer extras per decrypted answer: receipt sent, private replies sent, quiz score.
  enrich(st, formId, list, keys) {
    const f = st.forms[formId]; if (!f) return list;
    const quiz = this.quizOf(f, keys);
    const replies = new Map();
    for (const r of f.replies || []) replies.set(r.to, (replies.get(r.to) || 0) + 1);   // by receipt id (older) or tag (ADR 0027)
    for (const r of list) {
      const cid = confirmIdOf(r, formId);
      r.confirmed = (f.confirmations || []).includes(cid);
      const v = cid && r.replyPub ? this.answerSecret(st, formId, cid, r.replyPub) : null;
      r.replies = cid ? (replies.get(cid) || 0) + (v ? replies.get(v.rtag) || 0 : 0) : 0;
      if (quiz) Object.assign(r, scoreAnswers(f.questions, quiz, r.answers));
    }
    return list;
  }
  // false = not sent: the reply key came from the respondent and may not be a curve point (WB-8)
  sendReply(formId, cid, replyPub, body) {
    let sealed;
    try { sealed = C.toHex(C.sealToCreator(null, replyPub, JSON.stringify(body))); } catch { return false; }
    // addressed by a tag from the answer's secret (ADR 0027): only the respondent can recognise it
    const v = this.answerSecret(this.state(), formId, cid, String(replyPub).toLowerCase());
    if (!v) return false;
    const to = v.rtag;
    return this.adopt(this.buildEvent(EventType.RESPONSE_REPLY, responseReplyId(formId, to, C.randomHex(6)), { formId, author: this.identity.address, to, sealed }, true));
  }
  /** Private reply to one answer (creator / co-owner): only that respondent can read it. */
  replyToResponse(formId, confirmationId, message) {
    formId = lc(formId);
    if (!String(message || "").trim()) return { ok: false, error: "write a message first" };
    const st = this.state(); const f = st.forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    if (f.creator !== this.identity.address && !this.isCoOwner(f)) return { ok: false, error: "not the creator or a co-owner" };
    const r = (this.decrypt(st).responses[formId] || []).find((x) => confirmIdOf(x, formId) === confirmationId);
    if (!r || !r.replyPub) return { ok: false, error: "that answer can't receive replies (sent by an older WhisperBox)" };
    if (!this.sendReply(formId, confirmationId, r.replyPub, { message: String(message).trim(), from: this.identity.address, at: this.now() }))
      return { ok: false, error: "that answer has an invalid reply key, so it can't receive replies" };
    return { ok: true };
  }
  /** Quiz: send each answer that hasn't had a reply yet its score (privately). */
  sendScores(formId) {
    formId = lc(formId);
    const st = this.state(); const f = st.forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    if (f.creator !== this.identity.address && !this.isCoOwner(f)) return { ok: false, error: "not the creator or a co-owner" };
    const keys = this.formKeys(st);
    if (!this.quizOf(f, keys)) return { ok: false, error: "this form isn't a quiz" };
    const list = this.enrich(st, formId, (this.decrypt(st).responses[formId] || []).map((r) => ({ ...r })), keys);
    let sent = 0, skipped = 0;
    for (const r of list) {
      if (r.replies > 0) continue;
      if (!r.replyPub) { skipped++; continue; }
      if (!this.sendReply(formId, confirmIdOf(r, formId), r.replyPub, { kind: "score", score: r.score, outOf: r.outOf, correct: r.correct, from: this.identity.address, at: this.now() })) { skipped++; continue; }
      sent++;
    }
    return { ok: true, sent, skipped };
  }
  /** Every receipt id this device answered a form with: the latest, then earlier ones (ADR 0022). */
  myCidsFor(fid) {
    const out = [];
    if (this.mySubs[fid]) out.push(this.mySubs[fid]);
    for (const e of this.myAnswers[fid]?.earlier || []) if (e && e.confirmationId) out.push(e.confirmationId);
    return out;
  }
  myRepliesFor(fid, f) {
    const cids = new Set(this.myCidsFor(fid));
    if (!cids.size || !(f.replies || []).length) return null;
    const st0 = { forms: { [fid]: f } };   // older replies name the receipt id, newer a tag from the answer's secret (ADR 0027)
    const byTo = new Map(); for (const c of cids) { byTo.set(c, c); const v = this.answerSecret(st0, fid, c, null); if (v) byTo.set(v.rtag, c); }
    this._replies = this._replies || new Map();
    const rks = new Map(); const out = [];
    for (const r of f.replies) {
      const cid = byTo.get(r.to);
      if (!cid) continue;
      if (!this._replies.has(r.sealed)) {
        if (!rks.has(cid)) rks.set(cid, C.deriveReplyKey(this.identity, fid, cid));
        const rk = rks.get(cid);
        let b = null; try { const txt = C.utf8Decode(C.eciesOpen(rk, r.sealed)); b = jsonTooDeep(txt, MAX_JSON_DEPTH) ? null : JSON.parse(txt); } catch { b = null; }
        this._replies.set(r.sealed, b && typeof b === "object" && !Array.isArray(b) ? b : null);
      }
      const b = this._replies.get(r.sealed); if (b) out.push(cids.size > 1 ? { ...b, to: cid } : b);   // several answers: which one (its receipt id)
    }
    return out.length ? out : null;
  }
  decrypt(st) {
    const keys = this.formKeys(st);
    return creatorView(st, {
      identity: this.identity.address,
      open: (hex) => this.openWith(keys, st, hex),
      alsoForms: this.coOwnedIds(st),
      verifyResponse: (pseudo) => C.verifyInner(pseudo.payload),
      netTime: (id) => this.netTimes?.[id] ?? null,
      localTime: (id) => this.firstSeen?.[id] ?? null,   // FR-3: first seen here, for answers with no network time
    });
  }
  snapshot() {
    const st = this.state();
    let cv = null;
    if (st.creator || this.coOwnedIds(st).length) {
      cv = this.decrypt(st);
      const keys = this.formKeys(st);
      for (const [fid, list] of Object.entries(cv.responses)) this.enrich(st, fid, list, keys);
    }
    const missing = new Set(this.formsMissingKeys(st));
    // Only the forms this device shows (mine, co-owned, answered, opened from a link, hidden, pinned):
    // every form anyone published on the topic used to go to the view (FR-5/FR-7, as the core).
    const allIds = Object.keys(st.forms);
    for (const fid of allIds) {
      const f = st.forms[fid];
      if (!(f.creator === this.identity.address || this.isCoOwner(f) || this.watched.has(fid) || fid in this.mySubs || this.hidden.has(fid) || this.pins[fid] || this.answerDrafts[fid])) delete st.forms[fid];
    }
    st.feed = (st.feed || []).filter((id) => id in st.forms);
    let seenDirty = false, newTotal = 0;
    for (const [fid, f] of Object.entries(st.forms)) {
      const mine = f.creator === this.identity.address;
      const submitted = fid in this.mySubs;
      const cid = submitted ? (this.mySubs[fid] || confirmIdLegacy(fid, this.identity.address)) : "";
      const wl = f.whitelist?.type || "none";
      const allowed = wl === "none" || (wl === "addresses" && whitelistAddresses(f.whitelist).includes(this.identity.address));
      const pin = this.pins[fid] || "";
      const linkMismatch = !!pin && pin !== f.creator;
      const contested = !!f.contested;
      // answers go only to a creator a link or QR named (open-review 2026-10-30, FR-3; same as the core)
      const needsLink = !pin && !mine;
      const trusted = !linkMismatch && !needsLink && (!contested || pin === f.creator);
      Object.assign(f, {
        contested, pinnedCreator: pin || null, linkMismatch, needsLink, mine, mySubmitted: submitted,
        myConfirmed: submitted && (f.confirmations || []).includes(cid), allowed,
        // ADR 0022: a several-answer form stays answerable until this person's cap (0 = none)
        ...(() => {
          const per = maxPerRespondentOf(f);
          const n = submitted ? 1 + ((this.myAnswers[fid]?.earlier || []).length) : 0;
          const room = per === 1 ? !submitted : (per === 0 || n < per);
          return { canRespond: trusted && !mine && room && allowed && f.status === "open" && !!f.publicKey,
            ...(per !== 1 ? { myAnswerCount: n, myReceipts: this.myCidsFor(fid).filter((c) => (f.confirmations || []).includes(c)).length } : {}) };
        })(),
        // mine, but no key here to open its answers (Keycard form on a new install): tap to restore
        keyMissing: missing.has(fid), keycard: this.cardKeys.has(fid),
        hidden: this.hidden.has(fid), ...(this.myAnswers[fid] ? { myAnswers: this.myAnswers[fid] } : {}),
        ...(submitted && f.allowEdits && this.myAnswers[fid] ? (() => {
          const until = (this.myAnswers[fid].firstSubmittedAt ?? this.myAnswers[fid].submittedAt) + (f.editWindowMinutes || 15) * 60000;
          const confirmedNow = submitted && (f.confirmations || []).includes(cid);
          return { editUntil: until, canEdit: !confirmedNow && f.status === "open" && this.now() < until };
        })() : {}),
        coOwner: this.isCoOwner(f),
        ...((mine || this.isCoOwner(f)) && f.quizKey ? (() => { const q = this.quizOf(f, this.formKeys(st)); return q ? { quiz: q } : {}; })() : {}),
        ...(submitted ? (() => { const r = this.myRepliesFor(fid, f); return r ? { myReplies: r } : {}; })() : {}),
        ...(mine || this.isCoOwner(f) ? (() => {   // "N new" since the creator / co-owner last looked
          const n = (cv?.responses?.[fid] || []).length;
          if (this.seen[fid] === undefined) { this.seen[fid] = n; seenDirty = true; }
          const nw = Math.max(0, n - this.seen[fid]); if (!this.hidden.has(fid)) newTotal += nw;
          return { newResponses: nw };
        })() : {}),
        autoReceipts: this.autoReceipts.has(fid), ...(this.answerDrafts[fid] ? { answerDraft: this.answerDrafts[fid] } : {}),
      });
    }
    if (seenDirty) this.store.set("wb-seen", JSON.stringify(this.seen));
    return {
      v: 1, identity: { address: this.identity.address, pubHex: this.identity.pubHex }, deviceId: this.deviceId, newResponses: newTotal,
      nodeReady: this.nodeReady,
      // the sealed answers are opaque to a view and grew the snapshot with every blob (FR-3): a count
      state: (({ responses, ...rest }) => ({ ...rest, responseCount: responses.length }))(st), creatorView: cv, watched: [...this.watched],
      pendingForms: (() => { const have = new Set(allIds); return [...this.watched].filter((id) => !have.has(id)); })(), mySubmissions: Object.keys(this.mySubs), hidden: [...this.hidden], coInvites: this.coInvites(), drafts: Object.values(this.drafts),
      diagnostics: { ...this.diag, logSize: this.log.length },
    };
  }
  exportCsv(formId) {
    // form and answer fields come from peers: a mistyped one fails the export, never the caller (FR-2)
    try { return this.exportCsvUnsafe(formId); } catch (e) { return { ok: false, error: "export failed: " + (e?.message || e) }; }
  }
  exportCsvUnsafe(formId) {
    formId = lc(formId);
    const st = this.state(); const f = st.forms[formId];
    if (!f) return { ok: false, error: "unknown form" };
    if (f.creator !== this.identity.address && !this.isCoOwner(f)) return { ok: false, error: "not the creator or a co-owner" };
    // Answers come from respondents: = + - @ (or tab/CR) first makes a spreadsheet formula
    // (=HYPERLINK(...) leaks other cells). Plain numbers stay numbers. Same rule as the C++ core.
    const neutral = (v) => (/^[=+\-@\t\r]/.test(v) && !/^[+-]?[0-9]+(\.[0-9]+)?$/.test(v) ? "'" + v : v);
    const cell = (v0) => { const v = neutral(v0); return /[",\r\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
    const opt = (q, x) => (typeof x === "number" && q.options && q.options[x] !== undefined ? String(q.options[x]) : x == null ? "" : typeof x === "boolean" ? (x ? "Yes" : "No") : typeof x === "string" ? x : typeof x === "number" ? String(x) : x && typeof x === "object" && "other" in x ? "Other: " + x.other : JSON.stringify(x));
    const val = (q, v) => (Array.isArray(v) ? v.map((x) => opt(q, x)).join("; ") : opt(q, v));
    const iso = (ms) => (typeof ms === "number" && ms > 0 && ms <= 1e14 ? new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z") : "");
    const qs = (Array.isArray(f.questions) ? f.questions : []).filter((q) => q && typeof q === "object" && !Array.isArray(q));
    const str = (v) => (typeof v === "string" ? v : "");
    const quiz = this.quizOf(f, this.formKeys(st));
    // verified: signed by the respondent it names; timeVerified: the network's time (open-review FR-5)
    const yn = (v) => (typeof v === "boolean" ? (v ? "yes" : "no") : "");
    const rows = [["respondent", "verified", "submittedAt", "timeVerified", "confirmed", ...(quiz ? ["score"] : []), ...qs.map((q) => str(q.text) || str(q.id))]];
    for (const r of this.decrypt(st).responses[formId] || []) {
      const byQ = new Map((Array.isArray(r.answers) ? r.answers : []).filter((a) => a && typeof a.questionId === "string").map((a) => [a.questionId, a.value]));
      const sc = quiz ? scoreAnswers(qs, quiz, r.answers) : null;
      rows.push([str(r.respondent), yn(r.verified), iso(r.submittedAt || 0), yn(r.timeVerified), (f.confirmations || []).includes(confirmIdOf(r, formId)) ? "yes" : "no",
        ...(sc ? [`${sc.score}/${sc.outOf}`] : []),
        ...qs.map((q) => (byQ.has(q.id) ? val(q, byQ.get(q.id)) : ""))]);
    }
    return { ok: true, csv: rows.map((r) => r.map((c) => cell(String(c))).join(",")).join("\n") + "\n" };
  }
}
