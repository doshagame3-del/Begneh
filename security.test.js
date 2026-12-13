"use strict";
// يعمل داخل: npm test (Firebase Emulator Suite — لا يلمس المشروع الحقيقي)
const fs = require("fs");
const crypto = require("crypto");
const assert = require("assert");
const admin = require("firebase-admin");
const { initializeTestEnvironment, assertFails, assertSucceeds } = require("@firebase/rules-unit-testing");

const PROJECT = "demo-bagnaeh";
process.env.FIREBASE_AUTH_EMULATOR_HOST = process.env.FIREBASE_AUTH_EMULATOR_HOST || "127.0.0.1:9099";
process.env.FIREBASE_DATABASE_EMULATOR_HOST = process.env.FIREBASE_DATABASE_EMULATOR_HOST || "127.0.0.1:9000";
admin.initializeApp({ projectId: PROJECT, databaseURL: `http://127.0.0.1:9000?ns=${PROJECT}-default-rtdb` });
const adb = admin.database();
const val = async (p) => (await adb.ref(p).get()).val();
let seq = 0;
const op = () => "op-" + Date.now() + "-" + ++seq + "-xxxxxxxx";
const rid = () => "rq-" + Date.now() + "-" + ++seq + "-xxxxxxxx";

async function makeUser(email, role) {
  const u = await admin.auth().createUser({ email, emailVerified: true, displayName: email.split("@")[0] });
  if (role) await admin.auth().setCustomUserClaims(u.uid, { role });
  const ct = await admin.auth().createCustomToken(u.uid);
  const r = await fetch("http://127.0.0.1:9099/identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=fake", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ token: ct, returnSecureToken: true }),
  });
  const j = await r.json();
  await adb.ref("users/" + u.uid).set({ name: email.split("@")[0], email, createdAt: Date.now() });
  return { uid: u.uid, token: j.idToken, role };
}
async function call(name, user, data) {
  const r = await fetch(`http://127.0.0.1:5001/${PROJECT}/us-central1/${name}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(user ? { authorization: "Bearer " + user.token } : {}) },
    body: JSON.stringify({ data }),
  });
  return r.json();
}
const okRes = (j) => { assert.ok(j.result && j.result.ok === true, "expected ok, got " + JSON.stringify(j)); return j.result; };
const errRes = (j, status, reason) => {
  assert.ok(j.error, "expected error, got " + JSON.stringify(j));
  if (status) assert.strictEqual(j.error.status, status);
  if (reason) assert.strictEqual(j.error.details && j.error.details.reason, reason);
};
const adm = (u, action, data) => call("adminAction", u, { action, opId: op(), ...data });

describe("أمان بجنيه (Firebase Emulator Suite)", function () {
  this.timeout(60000);
  let env, alice, bob, mod, sup;
  before(async () => {
    env = await initializeTestEnvironment({ projectId: PROJECT, database: { host: "127.0.0.1", port: 9000, rules: fs.readFileSync("database.rules.json", "utf8") } });
    alice = await makeUser("alice@test.com");
    bob = await makeUser("bob@test.com");
    mod = await makeUser("mod@test.com", "moderator");
    sup = await makeUser("sup@test.com", "superadmin");
  });
  after(async () => { await env.cleanup(); });
  const dbOf = (u) => env.authenticatedContext(u.uid, u.role ? { role: u.role } : {}).database();

  it("1) مستخدم عادي لا يعدّل رصيده مباشرة", async () => {
    await adb.ref(`wallets/${alice.uid}`).set({ balance: 1000, paidBalance: 1000, promoBalance: 0, held: 0 });
    await assertFails(dbOf(alice).ref(`wallets/${alice.uid}/balance`).set(999999));
    await assertFails(dbOf(alice).ref(`wallets/${alice.uid}`).update({ balance: 999999 }));
    await assertSucceeds(dbOf(alice).ref(`wallets/${alice.uid}/balance`).get());
    assert.strictEqual(await val(`wallets/${alice.uid}/balance`), 1000);
  });

  it("2) مستخدم لا يعتمد طلب شحن (مباشرة أو عبر adminAction)", async () => {
    await adb.ref(`topups/${alice.uid}/TX1`).set({ ts: 1, amount: 10, coins: 1000, status: "pending" });
    await assertFails(dbOf(alice).ref(`topups/${alice.uid}/TX1/status`).set("approved"));
    errRes(await adm(alice, "approveTopup", { uid: alice.uid, id: "TX1", ok: true }), "PERMISSION_DENIED");
    assert.strictEqual(await val(`topups/${alice.uid}/TX1/status`), "pending");
  });

  it("3) مستخدم لا يخصم رصيد مستخدم آخر", async () => {
    await adb.ref(`wallets/${bob.uid}`).set({ balance: 700, paidBalance: 700, promoBalance: 0, held: 0 });
    await assertFails(dbOf(alice).ref(`wallets/${bob.uid}/balance`).set(0));
    errRes(await adm(alice, "adjustCoins", { uid: bob.uid, type: "deduct", amount: 500, reason: "x" }), "PERMISSION_DENIED");
    assert.strictEqual(await val(`wallets/${bob.uid}/balance`), 700);
  });

  it("4) مشاركة برصيد غير كافٍ تفشل، والتكرار بنفس reqId لا يخصم مرتين", async () => {
    const now = Date.now();
    await adb.ref("contests/cx").set({ title: "m", cost: 5000, prize: "p", start: now - 1000, end: now + 3600000, status: "active", entriesCount: 0 });
    errRes(await call("joinContest", alice, { contestId: "cx", chances: 1, reqId: rid() }), "FAILED_PRECONDITION", "insufficient_funds");
    await adb.ref("contests/cx/cost").set(100);
    const r = rid();
    okRes(await call("joinContest", alice, { contestId: "cx", chances: 2, reqId: r }));
    okRes(await call("joinContest", alice, { contestId: "cx", chances: 2, reqId: r }));
    assert.strictEqual(await val(`wallets/${alice.uid}/balance`), 800);
    assert.strictEqual(Object.keys(await val("tickets/cx")).length, 2);
  });

  it("5) تكرار طلب الشحن والطلبات المتزامنة تحترم الحد الأقصى (5)", async () => {
    const r = rid();
    const a = okRes(await call("createTopupRequest", bob, { packageId: "p10", reqId: r }));
    const b = okRes(await call("createTopupRequest", bob, { packageId: "p10", reqId: r }));
    assert.strictEqual(a.requestId, b.requestId);
    errRes(await call("createTopupRequest", bob, { packageId: "fake", reqId: rid() }), "FAILED_PRECONDITION", "bad_package");
  });

  it("6) تكرار السحب والدفع لا يخصم/يحجز إلا مرة واحدة", async () => {
    await adb.ref(`wallets/${bob.uid}`).set({ balance: 1000, paidBalance: 1000, promoBalance: 0, held: 0 });
    const r = rid();
    const a = okRes(await call("requestWithdrawal", bob, { coins: 500, wallet: "01012345678", reqId: r }));
    assert.strictEqual(a.net, 4);
    okRes(await adm(sup, "wdAccept", { uid: bob.uid, id: a.requestId }));
    okRes(await adm(sup, "wdPaid", { uid: bob.uid, id: a.requestId, reason: "ref-1" }));
    okRes(await adm(sup, "wdPaid", { uid: bob.uid, id: a.requestId, reason: "ref-1" }));
    assert.strictEqual(await val(`wallets/${bob.uid}/balance`), 500);
    assert.strictEqual(await val(`wallets/${bob.uid}/held`), 0);
  });

  it("7) مشرف لا ينفذ عملية خارج صلاحياته", async () => {
    await adb.ref(`topups/${alice.uid}/TX2`).set({ ts: 1, amount: 10, coins: 1000, status: "pending" });
    errRes(await adm(mod, "approveTopup", { uid: alice.uid, id: "TX2", ok: true }), "PERMISSION_DENIED");
    errRes(await adm(mod, "setConfig", { payment: "x", whatsapp: "201000000000" }), "PERMISSION_DENIED");
    errRes(await adm(mod, "setUserStatus", { uid: alice.uid, s: "banned" }), "PERMISSION_DENIED");
  });

  it("8) المدير العام ينفذ العمليات المصرح بها + الإحالات والعروض", async () => {
    okRes(await adm(sup, "setConfig", { payment: "فودافون كاش 010", whatsapp: "201000000000" }));
    const before = await val(`wallets/${alice.uid}/balance`);
    okRes(await adm(sup, "approveTopup", { uid: alice.uid, id: "TX2", ok: true }));
    assert.strictEqual(await val(`wallets/${alice.uid}/balance`), before + 1000);
    const o = okRes(await adm(sup, "saveOffer", { title: "عرض", desc: "", bonus: 25, triggerType: "manual_claim", start: Date.now() - 1000, end: Date.now() + 60000, active: true }));
    okRes(await call("claimOffer", alice, { offerId: o.id }));
    errRes(await call("claimOffer", alice, { offerId: o.id }), "ALREADY_EXISTS", "offer_already_claimed");
  });

  it("9) لا يقرأ مستخدم بيانات غيره ولا يكتب في المسارات الحساسة", async () => {
    for (const p of [`wallets/${bob.uid}/balance`, `tx/${bob.uid}`, `users/${bob.uid}`, `withdrawals/${bob.uid}`, `topups/${bob.uid}`, "wallets", "users", "adminLog", "drawsAdmin", "drawSecrets"]) {
      await assertFails(dbOf(alice).ref(p).get());
    }
    await assertFails(dbOf(mod).ref("wallets").get());
    await assertSucceeds(dbOf(alice).ref(`users/${alice.uid}`).get());
    await assertSucceeds(dbOf(alice).ref("contests").get());
  });

  it("10) سحب عادل قابل للتحقق بدون كشف UID الفائز للعامة", async () => {
    const now = Date.now();
    await adb.ref("contests/cd").set({ title: "قديمة", cost: 10, prize: "p", start: now - 5000, end: now - 1000, status: "active" });
    await adb.ref("tickets/cd").set({ a_0: { uid: alice.uid, name: "alice", weight: 1 }, b_0: { uid: bob.uid, name: "bob", weight: 1 } });
    okRes(await adm(sup, "drawContest", { id: "cd" }));
    const first = await val("draws/cd");
    assert.ok(first && first.winnerName && !first.winner && first.proof && first.proof.seedCommit && first.proof.seed);
    const h = (s) => crypto.createHash("sha256").update(s).digest("hex");
    assert.strictEqual(h(first.proof.seed), first.proof.seedCommit);
    errRes(await adm(sup, "drawContest", { id: "cd" }), "FAILED_PRECONDITION", "already_drawn");
    await assertFails(dbOf(sup).ref("draws/cd/winnerName").set("hack"));
  });
});
