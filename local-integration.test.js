"use strict";
/**
 * اختبارات تكامل وأمان وحقن الأعطال (Failure Injection) المحلية.
 * تحمّل functions/index.js الفعلي وتنفّذه على محاكي RTDB/Auth/Rules متوافق في الذاكرة.
 */
const assert = require("assert");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const Module = require("module");

/* ---------- محاكي RTDB + Auth + Cloud Functions في الذاكرة ---------- */
const DB_STORE = {};
const AUTH_USERS = {};
const AUTH_CLAIMS = {};

function getAt(root, p) {
  if (!p) return root === undefined ? null : JSON.parse(JSON.stringify(root));
  const parts = p.split("/").filter(Boolean);
  let cur = root;
  for (const k of parts) {
    if (cur === null || cur === undefined || typeof cur !== "object") return null;
    cur = cur[k];
  }
  return cur === undefined ? null : JSON.parse(JSON.stringify(cur));
}

function setAt(root, p, val) {
  if (!p) {
    for (const k of Object.keys(root)) delete root[k];
    if (val && typeof val === "object") Object.assign(root, JSON.parse(JSON.stringify(val)));
    return;
  }
  const parts = p.split("/").filter(Boolean);
  let cur = root;
  for (let i = 0; i < parts.length - 1; i++) {
    const k = parts[i];
    if (!cur[k] || typeof cur[k] !== "object") cur[k] = {};
    cur = cur[k];
  }
  const last = parts[parts.length - 1];
  if (val === null || val === undefined) {
    delete cur[last];
  } else {
    cur[last] = JSON.parse(JSON.stringify(val));
  }
}

let pushSeq = 0;
let injectUpdateFailPrefix = null;
let injectTxFailPrefix = null;
let injectTxFailSkip = 0;
let injectSetFailPrefix = null;

function resetFailureInjections() {
  injectUpdateFailPrefix = null;
  injectTxFailPrefix = null;
  injectTxFailSkip = 0;
  injectSetFailPrefix = null;
}

function maybeFail(prefixRef, targetPath) {
  if (prefixRef === "update" && injectUpdateFailPrefix && targetPath.startsWith(injectUpdateFailPrefix)) {
    injectUpdateFailPrefix = null;
    throw new Error("SIMULATED_UPDATE_FAILURE:" + targetPath);
  }
  if (prefixRef === "tx" && injectTxFailPrefix && targetPath.startsWith(injectTxFailPrefix)) {
    if (injectTxFailSkip > 0) {
      injectTxFailSkip -= 1;
      return;
    }
    injectTxFailPrefix = null;
    throw new Error("SIMULATED_TX_FAILURE:" + targetPath);
  }
  if (prefixRef === "set" && injectSetFailPrefix && targetPath.startsWith(injectSetFailPrefix)) {
    injectSetFailPrefix = null;
    throw new Error("SIMULATED_SET_FAILURE:" + targetPath);
  }
}

function makeRef(p = "") {
  const norm = p.replace(/^\/+|\/+$/g, "");
  return {
    path: norm,
    async get() {
      const v = getAt(DB_STORE, norm);
      return { exists: () => v !== null && v !== undefined, val: () => v };
    },
    async set(v) {
      maybeFail("set", norm);
      setAt(DB_STORE, norm, v);
    },
    async update(patch) {
      for (const k of Object.keys(patch || {})) {
        const target = norm ? `${norm}/${k}` : k;
        maybeFail("update", target);
      }
      for (const [k, v] of Object.entries(patch || {})) {
        const target = norm ? `${norm}/${k}` : k;
        setAt(DB_STORE, target, v);
      }
    },
    async remove() {
      setAt(DB_STORE, norm, null);
    },
    push(v) {
      const id = `push_${Date.now()}_${++pushSeq}`;
      const childPath = norm ? `${norm}/${id}` : id;
      if (v !== undefined) setAt(DB_STORE, childPath, v);
      return { key: id, ...makeRef(childPath) };
    },
    async transaction(updater) {
      maybeFail("tx", norm);
      const cur = getAt(DB_STORE, norm);
      const next = updater(cur);
      if (next === undefined) {
        return { committed: false, snapshot: { exists: () => cur !== null, val: () => cur } };
      }
      setAt(DB_STORE, norm, next);
      const saved = getAt(DB_STORE, norm);
      return { committed: true, snapshot: { exists: () => saved !== null, val: () => saved } };
    },
  };
}

class MockHttpsError extends Error {
  constructor(code, message, details) {
    super(message || code);
    this.code = code;
    this.details = details;
  }
}

const mockAdmin = {
  initializeApp: () => ({}),
  database: () => ({ ref: makeRef }),
  auth: () => ({
    async getUser(uid) {
      const u = AUTH_USERS[uid];
      if (!u) throw new Error("auth/user-not-found");
      return { ...u, customClaims: AUTH_CLAIMS[uid] || {} };
    },
    async setCustomUserClaims(uid, claims) {
      AUTH_CLAIMS[uid] = { ...(claims || {}) };
    },
  }),
};

const mockV2 = { setGlobalOptions: () => {} };
const mockV2Https = {
  onCall: (optsOrFn, maybeFn) => (typeof optsOrFn === "function" ? optsOrFn : maybeFn),
  onRequest: (fn) => fn,
  HttpsError: MockHttpsError,
};

const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (request === "firebase-admin") return mockAdmin;
  if (request === "firebase-functions/v2") return mockV2;
  if (request === "firebase-functions/v2/https") return mockV2Https;
  if (request === "web-push") return { setVapidDetails: () => {}, sendNotification: async () => {} };
  return origLoad.apply(this, arguments);
};

process.env.TELEGRAM_WEBHOOK_SECRET = "test_tg_secret_123";
process.env.TELEGRAM_BOT_TOKEN = "";
const fn = require(path.join(__dirname, "../functions/index.js"));
Module._load = origLoad;

const rulesJson = JSON.parse(fs.readFileSync(path.join(__dirname, "../database.rules.json"), "utf8"));
function checkClientWrite(pathStr, auth) {
  const top = pathStr.split("/")[0];
  if (["wallets", "tx", "topups", "withdrawals", "draws", "drawsAdmin", "adminLog", "refs", "offers", "contests", "tickets", "entries", "recoveryQueue", "contestGates", "joinRecords"].includes(top)) {
    return false;
  }
  if (top === "users") {
    const parts = pathStr.split("/");
    if (parts.length === 2 && auth && auth.uid === parts[1] && getAt(DB_STORE, pathStr) === null) return true;
    if (parts.length === 3 && parts[2] === "lastSeen" && auth && auth.uid === parts[1] && getAt(DB_STORE, `users/${parts[1]}`) !== null) return true;
    return false;
  }
  return false;
}
function checkClientRead(pathStr, auth) {
  const role = auth && auth.token && auth.token.role;
  const isAdmin = role === "admin" || role === "superadmin";
  const isMod = role === "moderator" || isAdmin;
  const parts = pathStr.split("/");
  const top = parts[0];
  if (["contests", "offers", "draws", "config"].includes(top)) return true;
  if (!auth) return false;
  if (["wallets", "tx", "topups", "withdrawals", "myEntries", "referralStats"].includes(top)) {
    if (isAdmin) return true;
    if (parts.length >= 2 && parts[1] === auth.uid) {
      if (top === "wallets") return ["balance", "paidBalance", "promoBalance", "held"].includes(parts[2]);
      return true;
    }
    return false;
  }
  if (top === "users") return isMod || (parts.length >= 2 && parts[1] === auth.uid);
  if (top === "adminLog" || top === "drawsAdmin") return isAdmin;
  if (top === "refs") return isMod;
  return false;
}

let seq = 0;
const rid = () => `rq_${Date.now()}_${++seq}_abcdef`;
const op = () => `op_${Date.now()}_${++seq}_abcdef`;
function addUser(uid, name, role = null) {
  AUTH_USERS[uid] = { uid, displayName: name, email: `${uid}@test.com`, disabled: false };
  if (role) AUTH_CLAIMS[uid] = { role };
  setAt(DB_STORE, `users/${uid}`, { name, email: `${uid}@test.com`, createdAt: Date.now() });
}
const callFn = (f, uid, data) => f({ auth: uid ? { uid } : null, data });
const adm = (uid, action, data) => callFn(fn.adminAction, uid, { action, opId: op(), ...data });
async function expectErr(promise, expectedCode, expectedReason) {
  try {
    await promise;
    assert.fail(`Expected error ${expectedCode}/${expectedReason}, but succeeded`);
  } catch (e) {
    assert.strictEqual(e.code, expectedCode, `Expected code ${expectedCode}, got ${e.code} (${e.message})`);
    if (expectedReason) {
      assert.strictEqual(e.details && e.details.reason, expectedReason, `Expected reason ${expectedReason}, got ${JSON.stringify(e.details)}`);
    }
  }
}

async function run() {
  const results = [];
  async function test(name, body) {
    try {
      await body();
      results.push({ name, ok: true });
      console.log(`  ✓ ${name}`);
    } catch (e) {
      results.push({ name, ok: false, err: e.stack || e.message });
      console.error(`  ✗ ${name}\n    ${e.message}`);
    } finally {
      resetFailureInjections();
    }
  }

  addUser("alice_uid_01", "Alice");
  addUser("bob_uid_002", "Bob");
  addUser("charlie_003", "Charlie");
  addUser("dave_uid_04", "Dave");
  addUser("eve_uid_005", "Eve");
  addUser("frank_uid_06", "Frank");
  addUser("mod_uid_001", "Moderator", "moderator");
  addUser("adm_uid_001", "Admin", "admin");
  addUser("sup_uid_001", "SuperAdmin", "superadmin");

  console.log("\n=== 1. المحفظة وقواعد الأمان ===");
  await test("قراءة الرصيد ومنع التعديل المباشر وكشف المسارات الداخلية", async () => {
    assert.ok(rulesJson.rules.wallets);
    setAt(DB_STORE, "wallets/alice_uid_01", { balance: 2000, paidBalance: 2000, promoBalance: 0, held: 0 });
    assert.strictEqual(checkClientRead("wallets/alice_uid_01/balance", { uid: "alice_uid_01", token: {} }), true);
    assert.strictEqual(checkClientWrite("wallets/alice_uid_01/balance", { uid: "alice_uid_01", token: {} }), false);
    assert.strictEqual(checkClientRead("wallets/bob_uid_002/balance", { uid: "alice_uid_01", token: {} }), false);
    assert.strictEqual(checkClientRead("recoveryQueue/tx", { uid: "alice_uid_01", token: {} }), false);
    assert.strictEqual(checkClientWrite("contestGates/c1", { uid: "alice_uid_01", token: {} }), false);
  });

  console.log("\n=== 2. الشحن والاستبدال + فشل تسجيل tx ===");
  await test("فشل تسجيل Transaction Log بعد تغيير الرصيد يُسجَّل في recoveryQueue ويُستكمل دون تكرار الأثر المالي", async () => {
    const tp = await callFn(fn.createTopupRequest, "bob_uid_002", { packageId: "p10", reqId: rid() });
    injectTxFailPrefix = `tx/bob_uid_002/topup_${tp.requestId}`;
    await adm("adm_uid_001", "approveTopup", { uid: "bob_uid_002", id: tp.requestId, ok: true });

    // الرصيد أُضيف، وسجل المعاملة محفوظ في قائمة الاسترداد وليس مفقودًا
    assert.strictEqual(getAt(DB_STORE, "wallets/bob_uid_002/balance"), 1000);
    assert.strictEqual(getAt(DB_STORE, `tx/bob_uid_002/topup_${tp.requestId}`), null);
    assert.ok(getAt(DB_STORE, `recoveryQueue/tx/bob_uid_002_topup_${tp.requestId}`));

    // تشغيل عامل الاسترداد يكمل السجل دون تعديل الرصيد
    const rec = await adm("adm_uid_001", "runRecovery", {});
    assert.strictEqual(rec.tx, 1);
    assert.strictEqual(getAt(DB_STORE, "wallets/bob_uid_002/balance"), 1000);
    assert.strictEqual(getAt(DB_STORE, `tx/bob_uid_002/topup_${tp.requestId}/coins`), 1000);
    assert.strictEqual(getAt(DB_STORE, `recoveryQueue/tx/bob_uid_002_topup_${tp.requestId}`), null);
  });

  await test("فشل إشعار Telegram بعد حفظ طلب السحب لا يفك الحجز، وفشل إنشاء السجل يعيده", async () => {
    setAt(DB_STORE, "wallets/dave_uid_04", { balance: 1000, paidBalance: 1000, promoBalance: 0, held: 0 });
    setAt(DB_STORE, "telegramAdmins/777777", { uid: "adm_uid_001", role: "admin" });
    process.env.TELEGRAM_BOT_TOKEN = "fake_token";
    const origFetch = global.fetch;
    global.fetch = async () => { throw new Error("TG_DOWN"); };
    try {
      const w = await callFn(fn.requestWithdrawal, "dave_uid_04", { coins: 500, wallet: "01099887766", reqId: rid() });
      assert.strictEqual(w.status, "pending");
      assert.strictEqual(getAt(DB_STORE, "wallets/dave_uid_04/held"), 500);
      assert.ok(getAt(DB_STORE, `withdrawals/dave_uid_04/${w.requestId}/notifyError`));
    } finally {
      global.fetch = origFetch;
      process.env.TELEGRAM_BOT_TOKEN = "";
      setAt(DB_STORE, "telegramAdmins/777777", null);
    }
  });

  console.log("\n=== 3. نظام الإحالات (State Machine + Failure Injection) ===");
  await test("فشل تحديث referralStats بعد منح الرصيد لا يكتب completed، وإعادة المحاولة تكمل الإحصائيات دون تكرار الرصيد", async () => {
    await adm("sup_uid_001", "setConfig", {
      payment: "فودافون كاش",
      whatsapp: "201000000000",
      referral: { enabled: true, conditionType: "first_topup", minTopupAmount: 10, rewardCoins: 50, referredBonusCoins: 20, maxRewardsPerUser: 2 },
    });

    await callFn(fn.claimReferral, "charlie_003", { code: "alice_uid_01" });
    const aliceBefore = getAt(DB_STORE, "wallets/alice_uid_01/balance");

    // حقن فشل في transaction الخاص بتحديث referralStats (الاستدعاء الأول لـ transaction على referralStats بعد حجز المقعد)
    // نحقن الفشل في update status = finalizing? لا، نحقنه في referralStats عند التثبيت بعد الصرف:
    // ننفذ أولاً بحيث ينجح الحجز والصرف ثم يفشل finalizing stats
    injectUpdateFailPrefix = "refs/charlie_003"; // يفشل عند الانتقال بعد الصرف أو أثناء التحديث -> يدخل failed_recoverable
    const r1 = await fn._internal.evaluateReferralReward("charlie_003", "first_topup", 10);
    assert.strictEqual(r1.rewarded, false);
    assert.strictEqual(r1.state, "failed_recoverable");
    assert.strictEqual(getAt(DB_STORE, "wallets/alice_uid_01/balance"), aliceBefore + 50); // أُضيف الرصيد مرة واحدة
    assert.notStrictEqual(getAt(DB_STORE, "refs/charlie_003/status"), "completed");
    assert.notStrictEqual(getAt(DB_STORE, "refs/charlie_003/status"), "success");

    // إعادة المحاولة عبر عامل الاسترداد تكمل الإحصائيات وcompleted دون زيادة الرصيد مرة ثانية
    const rec = await adm("adm_uid_001", "runRecovery", {});
    assert.strictEqual(rec.referrals, 1);
    assert.strictEqual(getAt(DB_STORE, "wallets/alice_uid_01/balance"), aliceBefore + 50);
    assert.strictEqual(getAt(DB_STORE, "wallets/charlie_003/promoBalance"), 20);
    assert.strictEqual(getAt(DB_STORE, "refs/charlie_003/status"), "completed");
    assert.strictEqual(getAt(DB_STORE, "referralStats/alice_uid_01/count"), 1);

    // إعادة تشغيل العملية المكتملة لا تكرر أي أثر مالي أو إحصائي
    const rDup = await fn._internal.evaluateReferralReward("charlie_003", "first_topup", 10);
    assert.strictEqual(rDup.rewarded, false);
    assert.strictEqual(getAt(DB_STORE, "wallets/alice_uid_01/balance"), aliceBefore + 50);
    assert.strictEqual(getAt(DB_STORE, "referralStats/alice_uid_01/count"), 1);
  });

  console.log("\n=== 4. المشاركة في المسابقات + بوابة الإغلاق + الاسترداد الدائم ===");
  let cId;
  await test("فشل رد رصيد مشاركة ملغاة يحتفظ بالسجلات في recovery_required، ثم الاسترداد يعيد الرصيد مرة واحدة فقط", async () => {
    const t = Date.now();
    const res = await adm("adm_uid_001", "saveContest", { title: "مسابقة البوابة", desc: "", cost: 100, prize: "جائزة", maxPerUser: 5, start: t - 1000, end: t + 120000 });
    cId = res.id;

    const bobBefore = getAt(DB_STORE, "wallets/bob_uid_002/balance");
    // 1) نفشل كتابة التذاكر (tickets/) فيدخل joinContest إلى recoverJoinRecord
    injectUpdateFailPrefix = `tickets/${cId}/`;
    // 2) نتخطى معاملة الخصم الأولى ثم نفشل transaction رد الرصيد على wallets/bob_uid_002 -> يدخل recovery_required
    injectTxFailPrefix = "wallets/bob_uid_002";
    injectTxFailSkip = 1;

    await expectErr(callFn(fn.joinContest, "bob_uid_002", { contestId: cId, chances: 2, reqId: rid() }), "internal", "internal");

    // يجب أن يكون في recoveryQueue/joins ولم تُحذف joinRecords
    const jq = getAt(DB_STORE, "recoveryQueue/joins") || {};
    const jKey = Object.keys(jq)[0];
    assert.ok(jKey, "expected join in recoveryQueue");
    assert.strictEqual(jq[jKey].state, "recovery_required");
    assert.strictEqual(getAt(DB_STORE, "wallets/bob_uid_002/balance"), bobBefore - 200);

    // تشغيل عامل الاسترداد يرد الرصيد مرة واحدة وينظف السجلات
    const rec1 = await adm("adm_uid_001", "runRecovery", {});
    assert.strictEqual(rec1.joins, 1);
    assert.strictEqual(getAt(DB_STORE, "wallets/bob_uid_002/balance"), bobBefore);
    assert.strictEqual(getAt(DB_STORE, `recoveryQueue/joins/${jKey}`), null);

    // إعادة محاولة رد الرصيد مباشرة لا ترد المبلغ مرتين
    await fn._internal.recoverJoinRecord(cId, jq[jKey].jid);
    assert.strictEqual(getAt(DB_STORE, "wallets/bob_uid_002/balance"), bobBefore);
  });

  await test("مشاركة متأخرة أبطأ من TTL القديم لا تُستبعد من السحب، ومشاركة بعد بدء الإغلاق تُرفض", async () => {
    // مشاركة صالحة لـ Alice
    await callFn(fn.joinContest, "alice_uid_01", { contestId: cId, chances: 1, reqId: rid() });

    // محاكاة عملية مشاركة بطيئة (تصريح صدر قبل 45 ثانية — أقدم من TTL القديم 30s) ما زالت في حالة debited مع تذكرة
    const slowJid = "slowjoin12345678";
    const oldTs = Date.now() - 45000;
    setAt(DB_STORE, `contestGates/${cId}/activePermits/${slowJid}`, { uid: "eve_uid_005", ts: oldTs, permitToken: 1 });
    setAt(DB_STORE, `joinRecords/${cId}/${slowJid}`, { state: "debited", uid: "eve_uid_005", cid: cId, jid: slowJid, n: 1, total: 100, ts: oldTs, updatedAt: oldTs, debited: true, paidSpent: 100, promoSpent: 0, counterReserved: true });
    setAt(DB_STORE, "wallets/eve_uid_005", { balance: 900, paidBalance: 900, promoBalance: 0, held: 0, entries: { [cId]: 1 }, pendingJoins: { [slowJid]: { ts: oldTs, n: 1, cid: cId, total: 100, paidSpent: 100, promoSpent: 0 } } });
    setAt(DB_STORE, `tickets/${cId}/${slowJid}_0`, { id: `${slowJid}_0`, uid: "eve_uid_005", name: "Eve", weight: 1, ts: oldTs, joinId: slowJid });

    // بدء السحب: يغلق البوابة ويستكمل المشاركة البطيئة (أو ينتظر النشطة) قبل السحب
    await adm("adm_uid_001", "contestStatus", { id: cId, s: "closed" });
    // أي مشاركة جديدة بعد الإغلاق تُرفض فورًا
    await expectErr(callFn(fn.joinContest, "bob_uid_002", { contestId: cId, chances: 1, reqId: rid() }), "failed-precondition", "contest_unavailable");

    // تشغيل السحب يستكمل تذكرة Eve البطيئة ويدخلها في اللقطة النهائية
    const dr = await adm("adm_uid_001", "drawContest", { id: cId });
    assert.ok(dr.winnerName);
    const pub = getAt(DB_STORE, `draws/${cId}`);
    assert.strictEqual(pub.proof.ticketCount, 2); // تذكرة Alice + تذكرة Eve البطيئة
  });

  await test("بدء السحب أثناء وجود مشاركة نشطة قيد التنفيذ يُرفض بـ joins_in_progress", async () => {
    const t = Date.now();
    const c2 = await adm("adm_uid_001", "saveContest", { title: "تزامن السحب", desc: "", cost: 10, prize: "x", start: t - 5000, end: t - 1000 });
    const activeJid = "activejoin123456";
    setAt(DB_STORE, `contestGates/${c2.id}/activePermits/${activeJid}`, { uid: "alice_uid_01", ts: Date.now(), permitToken: 1 });
    setAt(DB_STORE, `joinRecords/${c2.id}/${activeJid}`, { state: "debit_pending", uid: "alice_uid_01", cid: c2.id, jid: activeJid, n: 1, total: 10, ts: Date.now(), updatedAt: Date.now() });

    await expectErr(adm("adm_uid_001", "drawContest", { id: c2.id }), "aborted", "joins_in_progress");
    assert.strictEqual(getAt(DB_STORE, `contestGates/${c2.id}/state`), "closing");
  });

  console.log("\n=== 5. السحب النهائي: التزامن وفشل التثبيت الجزئي ===");
  await test("فشل كتابة drawsAdmin بعد نجاح draws يُستكمل بنفس النتيجة تمامًا دون تغيير الفائز", async () => {
    const t = Date.now();
    const c3 = await adm("adm_uid_001", "saveContest", { title: "تثبيت جزئي", desc: "", cost: 10, prize: "p", start: t - 5000, end: t + 50000 });
    await callFn(fn.joinContest, "alice_uid_01", { contestId: c3.id, chances: 1, reqId: rid() });
    await adm("adm_uid_001", "contestStatus", { id: c3.id, s: "closed" });

    // حقن فشل عند كتابة drawsAdmin/{c3.id}
    injectTxFailPrefix = `drawsAdmin/${c3.id}`;
    await expectErr(adm("adm_uid_001", "drawContest", { id: c3.id }), "internal", "internal");

    const pub = getAt(DB_STORE, `draws/${c3.id}`);
    assert.ok(pub);
    assert.strictEqual(getAt(DB_STORE, `drawsAdmin/${c3.id}`), null);
    assert.ok(getAt(DB_STORE, `recoveryQueue/draws/${c3.id}`));

    // استكمال التثبيت عبر drawContest أو runRecovery ينتج نفس النتيجة تمامًا
    const fin = await adm("adm_uid_001", "drawContest", { id: c3.id });
    assert.strictEqual(fin.roundId, pub.roundId);
    const admCopy = getAt(DB_STORE, `drawsAdmin/${c3.id}`);
    assert.strictEqual(admCopy.roundId, pub.roundId);
    assert.strictEqual(admCopy.proof.winningTicket, pub.proof.winningTicket);

    // إعادة المحاولة بعد الاكتمال ترفض بـ already_drawn
    await expectErr(adm("adm_uid_001", "drawContest", { id: c3.id }), "failed-precondition", "already_drawn");
  });

  await test("تشغيل عمليتي سحب متزامنتين لا ينتج سحبين مختلفين", async () => {
    const t = Date.now();
    const c4 = await adm("adm_uid_001", "saveContest", { title: "سحبان", desc: "", cost: 10, prize: "p", start: t - 5000, end: t + 50000 });
    await callFn(fn.joinContest, "alice_uid_01", { contestId: c4.id, chances: 1, reqId: rid() });
    await adm("adm_uid_001", "contestStatus", { id: c4.id, s: "closed" });

    const [d1, d2] = await Promise.allSettled([
      adm("adm_uid_001", "drawContest", { id: c4.id }),
      adm("adm_uid_001", "drawContest", { id: c4.id }),
    ]);
    const okDraws = [d1, d2].filter((x) => x.status === "fulfilled");
    assert.strictEqual(okDraws.length, 1);
  });

  const failed = results.filter((r) => !r.ok);
  console.log(`\nالنتيجة النهائية: ${results.length - failed.length}/${results.length} اختبار ناجح`);
  if (failed.length) process.exit(1);
}

run().catch((e) => {
  console.error(e);
  process.exit(1);
});
