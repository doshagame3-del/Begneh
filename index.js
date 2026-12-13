"use strict";
/**
 * Backend لمشروع «كل حاجة بجنيه» (Bagnaeh).
 * كل العمليات المالية والحساسة تتم هنا عبر Firebase Admin SDK فقط.
 * Admin SDK يتجاوز Firebase Security Rules، لذلك تتحقق كل دالة من الهوية والصلاحية والحالة والمدخلات.
 */
const admin = require("firebase-admin");
const crypto = require("crypto");
const { setGlobalOptions } = require("firebase-functions/v2");
const { onCall, onRequest, HttpsError } = require("firebase-functions/v2/https");

let webpush = null;
try {
  webpush = require("web-push");
} catch (_) {
  webpush = null;
}

setGlobalOptions({ region: "us-central1", maxInstances: 20 });

admin.initializeApp({
  databaseURL: process.env.DATABASE_URL || "https://bagnaeh-47972-default-rtdb.firebaseio.com",
});

const db = admin.database();
const ref = (p) => db.ref(p);
const now = () => Date.now();

const ENFORCE_APP_CHECK = process.env.ENFORCE_APP_CHECK === "true";
const callOpts = (extra = {}) => ({ enforceAppCheck: ENFORCE_APP_CHECK, ...extra });

const ROLE = { moderator: 1, admin: 2, superadmin: 3 };
const MIN_WITHDRAW = 500;
const WITHDRAW_FEE = 1; // جنيه واحد لكل طلب استبدال
const MAX_PENDING_TOPUPS = 5;
const DEFAULT_MAX_CHANCES = 100;
const JOIN_STALE_MS = 30000;
const STALE_LOCK_TTL_MS = 60000;
const DEFAULT_PK = [10, 25, 50, 100, 200].map((a) => ({ id: "p" + a, amount: a, coins: a * 100 }));

/* ---------- أدوات مساعدة وتحقق ---------- */
const fail = (code, reason, msg) => {
  throw new HttpsError(code, msg || reason, { reason });
};
const h = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const clean = (o) => JSON.parse(JSON.stringify(o === undefined ? null : o));
const ID_RE = /^[A-Za-z0-9_-]{4,128}$/;

function maskUid(uid) {
  const s = String(uid || "");
  if (s.length <= 6) return "***";
  return s.slice(0, 3) + "***" + s.slice(-3);
}

function authUid(req) {
  if (!req.auth || !req.auth.uid) fail("unauthenticated", "unauthenticated");
  return req.auth.uid;
}

async function needActive(uid) {
  const s = (await ref(`users/${uid}/status`).get()).val();
  if (s === "banned" || s === "suspended") fail("permission-denied", "account_blocked");
}

function reqIdOf(d, name = "reqId") {
  const r = d && d[name];
  if (typeof r !== "string" || !/^[A-Za-z0-9_-]{8,64}$/.test(r)) fail("invalid-argument", "invalid-argument");
  return r;
}

function idParam(v) {
  if (typeof v !== "string" || !ID_RE.test(v)) fail("invalid-argument", "invalid-argument");
  return v;
}

function text(v, max, required = false) {
  if (v === undefined || v === null) v = "";
  if (typeof v !== "string") fail("invalid-argument", "invalid-argument");
  v = v.trim();
  if (required && !v) fail("invalid-argument", "invalid-argument");
  if (v.length > max) fail("invalid-argument", "invalid-argument");
  return v;
}

function intIn(v, min, max) {
  if (!Number.isInteger(v) || v < min || v > max) fail("invalid-argument", "invalid-argument");
  return v;
}

function intInOrZero(v, max) {
  const n = Number(v);
  return Number.isInteger(n) && n >= 0 && n <= max ? n : 0;
}

const optTime = (v) => (v === null || v === undefined || v === "" ? null : intIn(v, 1, 4102444800000));

/* ---------- Rate Limiting ---------- */
async function rateLimit(scope, key, maxCalls, windowMs) {
  const t = now();
  let blocked = false;
  await ref(`rateLimits/${scope}/${key}`).transaction((cur) => {
    if (!cur || typeof cur.resetAt !== "number" || t >= cur.resetAt) {
      blocked = false;
      return { count: 1, resetAt: t + windowMs };
    }
    if ((cur.count || 0) >= maxCalls) {
      blocked = true;
      return undefined;
    }
    blocked = false;
    return { count: (cur.count || 0) + 1, resetAt: cur.resetAt };
  });
  if (blocked) fail("resource-exhausted", "resource-exhausted");
}

/* ---------- عمليات ذرية على قاعدة البيانات ---------- */
async function createIfAbsent(path, value) {
  const r = await ref(path).transaction((cur) => (cur === null ? value : undefined));
  return r.committed;
}

async function transition(path, from, patch) {
  let seen;
  const r = await ref(path).transaction((c) => {
    if (c === null) {
      seen = null;
      return null;
    }
    seen = c.status;
    if (!from.includes(c.status)) return undefined;
    return { ...c, ...patch };
  });
  const exists = r.snapshot.exists();
  return { ok: r.committed && exists && seen !== null, status: seen, exists };
}

function normalizeWallet(cur) {
  const w = cur ? { ...cur } : {};
  w.balance = Number.isInteger(w.balance) && w.balance >= 0 ? w.balance : 0;
  w.held = Number.isInteger(w.held) && w.held >= 0 ? w.held : 0;
  w.promoBalance = Number.isInteger(w.promoBalance) && w.promoBalance >= 0 ? w.promoBalance : 0;
  if (Number.isInteger(w.paidBalance) && w.paidBalance >= 0) {
    // متسق مع الحقل المخزن
  } else {
    w.paidBalance = Math.max(0, w.balance - w.promoBalance);
  }
  w.balance = w.paidBalance + w.promoBalance;
  w.ops = { ...(w.ops || {}) };
  w.jn = { ...(w.jn || {}) };
  w.pendingJoins = { ...(w.pendingJoins || {}) };
  w.entries = { ...(w.entries || {}) };
  return w;
}

async function wallet(uid, fn) {
  let out;
  const r = await ref(`wallets/${uid}`).transaction((cur) => {
    const w = normalizeWallet(cur);
    out = fn(w);
    if (out === "ok") {
      w.balance = w.paidBalance + w.promoBalance;
      if (w.balance < 0 || w.paidBalance < 0 || w.promoBalance < 0 || w.held < 0 || w.balance < w.held) {
        out = "invalid_state";
        return undefined;
      }
      return w;
    }
    if (cur === null) return { balance: 0, paidBalance: 0, promoBalance: 0, held: 0 };
    return undefined;
  });
  return { out, w: normalizeWallet(r.snapshot.val()) };
}

/**
 * تسجيل سجل المعاملة المالية بصورة متينة وقابلة للاسترداد:
 * لا يُخفي الفشل أبدًا؛ عند فشل الكتابة في tx/{uid}/{txId} يُسجَّل في recoveryQueue/tx.
 */
async function recordTxDurable(uid, txId, data) {
  const rec = clean({ id: txId, ts: data.ts || now(), ...data });
  try {
    await createIfAbsent(`tx/${uid}/${txId}`, rec);
    return { ok: true, txId };
  } catch (err) {
    console.error("TX_LOG_FAILED", { uid, txId, error: err.message });
    await ref(`recoveryQueue/tx/${uid}_${txId}`).set(
      clean({
        type: "missing_tx",
        uid,
        txId,
        data: rec,
        state: "pending",
        attempts: 1,
        lastError: err.message || String(err),
        createdAt: now(),
        updatedAt: now(),
      })
    );
    return { ok: false, queued: true, txId, error: err.message };
  }
}

/* ---------- الإشعارات و Web Push (VAPID) ---------- */
function configureWebPush() {
  if (!webpush) return false;
  const pub = process.env.VAPID_PUBLIC_KEY;
  const priv = process.env.VAPID_PRIVATE_KEY;
  const sub = process.env.VAPID_SUBJECT || "mailto:admin@bagnaeh.example";
  if (!pub || !priv) return false;
  try {
    webpush.setVapidDetails(sub, pub, priv);
    return true;
  } catch (e) {
    console.warn("VAPID config error:", e.message);
    return false;
  }
}

async function sendWebPushToUser(uid, payload) {
  if (!configureWebPush()) return { sent: 0, configured: false };
  const subs = (await ref(`pushSubs/${uid}`).get()).val();
  if (!subs) return { sent: 0, configured: true };
  let sent = 0;
  for (const [subId, sub] of Object.entries(subs)) {
    try {
      await webpush.sendNotification(sub, JSON.stringify(payload));
      sent++;
    } catch (e) {
      if (e.statusCode === 404 || e.statusCode === 410) {
        await ref(`pushSubs/${uid}/${subId}`).remove().catch(() => {});
      }
    }
  }
  return { sent, configured: true };
}

async function notifyUser(uid, key, title, body, extra = {}) {
  const rec = clean({ ts: now(), title, body, read: false, ...extra });
  await createIfAbsent(`notifications/${uid}/${key}`, rec);
  await sendWebPushToUser(uid, { title, body, ...extra }).catch(() => {});
}

/* ---------- الباقات ---------- */
async function packages() {
  const v = (await ref("config/packages").get()).val();
  const l = Object.entries(v || {})
    .map(([id, p]) => ({ id, amount: p && p.amount, coins: p && p.coins }))
    .filter((p) => Number.isInteger(p.amount) && p.amount > 0 && Number.isInteger(p.coins) && p.coins > 0);
  return l.length ? l : DEFAULT_PK;
}

/* ---------- Telegram تنبيهات ---------- */
async function notifyTelegramAdmins(textMsg, replyMarkup = null) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token) return { sent: 0, skipped: true };
  const admins = (await ref("telegramAdmins").get()).val() || {};
  const chatIds = Object.keys(admins);
  if (!chatIds.length) return { sent: 0, skipped: true };
  let sent = 0;
  const errors = [];
  await Promise.all(
    chatIds.map(async (chatId) => {
      try {
        const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            chat_id: chatId,
            text: textMsg,
            ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
          }),
        });
        if (!res.ok) throw new Error(`HTTP_${res.status}`);
        sent++;
      } catch (e) {
        errors.push({ chatId, error: e.message || String(e) });
      }
    })
  );
  if (errors.length && sent === 0) {
    throw new Error("telegram_notify_failed: " + errors.map((x) => x.error).join(","));
  }
  return { sent, errors };
}

/* ---------- الإحالات: آلة حالات متكاملة وقابلة للاسترداد ---------- */
const REF_ACTIVE_STATES = ["pending", "failed_recoverable", "reward_reserved", "reward_applied", "finalizing"];

async function releaseReferralSlot(referrerUid, uid) {
  await ref(`referralStats/${referrerUid}`).transaction((s) => {
    if (!s || !s.reservedOps || !s.reservedOps[uid]) return s;
    const cur = { ...s, reservedOps: { ...s.reservedOps } };
    delete cur.reservedOps[uid];
    cur.reserved = Math.max(0, (cur.reserved || 0) - 1);
    return cur;
  });
}

async function evaluateReferralReward(uid, eventType, eventAmount = 0) {
  let referrerUid = null;
  try {
    const cfg = (await ref("config/referral").get()).val();
    if (!cfg || cfg.enabled !== true) return { rewarded: false, reason: "disabled" };
    const cond = cfg.conditionType || "first_topup";
    if (cond === "manual" || cond !== eventType) return { rewarded: false, reason: "condition_mismatch" };
    const minAmt = Number(cfg.minTopupAmount || 0);
    if (eventType === "first_topup" && eventAmount < minAmt) return { rewarded: false, reason: "below_min_amount" };

    const refNode = (await ref(`refs/${uid}`).get()).val();
    if (!refNode || refNode.flagged) return { rewarded: false, reason: "not_eligible" };
    if (refNode.status === "completed" || refNode.status === "success") {
      return { rewarded: false, reason: "already_completed" };
    }
    if (!REF_ACTIVE_STATES.includes(refNode.status)) return { rewarded: false, reason: "bad_state" };

    referrerUid = refNode.by;
    if (!referrerUid || referrerUid === uid) return { rewarded: false, reason: "invalid_referrer" };

    const rewardCoins = intInOrZero(cfg.rewardCoins, 100000);
    const referredBonus = intInOrZero(cfg.referredBonusCoins, 100000);
    const maxRewards = Number.isInteger(cfg.maxRewardsPerUser) && cfg.maxRewardsPerUser > 0 ? cfg.maxRewardsPerUser : 100;

    // 1) حجز مقعد ذري لحد maxRewardsPerUser (يدعم إعادة المحاولة لنفس uid)
    let slotResult = "ok";
    await ref(`referralStats/${referrerUid}`).transaction((s) => {
      const cur = s ? { ...s } : { count: 0, rewards: 0, reserved: 0 };
      cur.reservedOps = { ...(cur.reservedOps || {}) };
      cur.finalizedOps = { ...(cur.finalizedOps || {}) };
      if (cur.finalizedOps[uid]) {
        slotResult = "already_finalized";
        return cur;
      }
      if (cur.reservedOps[uid]) {
        slotResult = "ok";
        return cur;
      }
      const used = (cur.count || 0) + (cur.reserved || 0);
      if (used >= maxRewards) {
        slotResult = "limit_reached";
        return undefined;
      }
      cur.reservedOps[uid] = now();
      cur.reserved = (cur.reserved || 0) + 1;
      slotResult = "ok";
      return cur;
    });
    if (slotResult === "limit_reached") return { rewarded: false, reason: "limit_reached" };

    // 2) حجز الحالة (reward_reserved) مع استكمال المراحل السابقة إن وجدت
    const t = now();
    let lockState = "abort";
    let lockedRec = null;
    await ref(`refs/${uid}`).transaction((c) => {
      if (!c || c.flagged) { lockState = "abort"; return undefined; }
      if (c.status === "completed" || c.status === "success") { lockState = "already_completed"; return undefined; }
      const inProgressStale = t - (c.stepTs || c.rewardingAt || 0) >= JOIN_STALE_MS;
      if (c.status === "pending" || c.status === "failed_recoverable" || (["reward_reserved", "reward_applied", "finalizing"].includes(c.status) && inProgressStale)) {
        const nextStatus = c.referrerCredited && c.referredCredited ? "finalizing" : c.status === "reward_applied" ? "reward_applied" : "reward_reserved";
        lockedRec = {
          ...c,
          status: nextStatus,
          stepTs: t,
          triggerEvent: c.triggerEvent || eventType,
          rewardCoinsPlanned: rewardCoins,
          referredBonusPlanned: referredBonus,
        };
        lockState = "ok";
        return lockedRec;
      }
      lockState = "in_progress";
      return undefined;
    });

    if (lockState === "already_completed") {
      await releaseReferralSlot(referrerUid, uid).catch(() => {});
      return { rewarded: false, reason: "already_completed" };
    }
    if (lockState !== "ok" || !lockedRec) {
      if (lockState === "abort") await releaseReferralSlot(referrerUid, uid).catch(() => {});
      return { rewarded: false, reason: lockState };
    }

    const targetReward = Number.isInteger(lockedRec.rewardCoinsPlanned) ? lockedRec.rewardCoinsPlanned : rewardCoins;
    const targetWelcome = Number.isInteger(lockedRec.referredBonusPlanned) ? lockedRec.referredBonusPlanned : referredBonus;

    // 3) مرحلة صرف المكافآت في المحافظ (تُتخطى تلقائيًا إذا كانت مصروفة مسبقًا)
    let referrerCredited = Boolean(lockedRec.referrerCredited) || targetReward === 0;
    let referredCredited = Boolean(lockedRec.referredCredited) || targetWelcome === 0;

    if (!referrerCredited && targetReward > 0) {
      try {
        let beforeBal = 0;
        const cw = await wallet(referrerUid, (w) => {
          const k = "ref_" + uid;
          if (w.ops[k]) return "dup";
          beforeBal = w.balance;
          w.ops[k] = now();
          w.promoBalance += targetReward;
          return "ok";
        });
        if (cw.out === "ok" || cw.out === "dup") {
          referrerCredited = true;
          await ref(`refs/${uid}/referrerCredited`).set(true);
          if (cw.out === "ok") {
            const txRes = await recordTxDurable(referrerUid, `ref_${uid}`, {
              type: "referral_reward",
              coins: targetReward,
              balanceBefore: beforeBal,
              balanceAfter: cw.w.balance,
              note: "مكافأة إحالة مستخدم جديد",
              reason: `إحالة ${uid}`,
              actor: "system",
              refId: uid,
            });
            await ref(`refs/${uid}/txReferrerDone`).set(txRes.ok);
            try { await notifyUser(referrerUid, `ref_${uid}`, "🎁 مكافأة إحالة!", `حصلت على ${targetReward} عملة ترويجية من إحالة ناجحة.`); } catch (_) {}
          }
        }
      } catch (e) {
        console.error("evaluateReferralReward referrer credit failed:", e.message);
      }
    }

    if (referrerCredited && !referredCredited && targetWelcome > 0) {
      try {
        let beforeB = 0;
        const cu = await wallet(uid, (w) => {
          const k = "ref_welcome_" + uid;
          if (w.ops[k]) return "dup";
          beforeB = w.balance;
          w.ops[k] = now();
          w.promoBalance += targetWelcome;
          return "ok";
        });
        if (cu.out === "ok" || cu.out === "dup") {
          referredCredited = true;
          await ref(`refs/${uid}/referredCredited`).set(true);
          if (cu.out === "ok") {
            const txRes = await recordTxDurable(uid, `ref_welcome_${uid}`, {
              type: "referral_welcome",
              coins: targetWelcome,
              balanceBefore: beforeB,
              balanceAfter: cu.w.balance,
              note: "مكافأة ترحيب بالإحالة",
              reason: `إحالة من ${referrerUid}`,
              actor: "system",
              refId: referrerUid,
            });
            await ref(`refs/${uid}/txReferredDone`).set(txRes.ok);
            try { await notifyUser(uid, `ref_welcome_${uid}`, "🎁 مكافأة ترحيب!", `حصلت على ${targetWelcome} عملة ترويجية.`); } catch (_) {}
          }
        }
      } catch (e) {
        console.error("evaluateReferralReward referred credit failed:", e.message);
      }
    }

    if (!referrerCredited || !referredCredited) {
      await ref(`refs/${uid}`).update({ status: "failed_recoverable", stepTs: now(), lastError: "credit_incomplete" });
      await ref(`recoveryQueue/referrals/${uid}`).set({ type: "referral", uid, eventType, eventAmount, state: "pending", updatedAt: now() });
      return { rewarded: false, state: "failed_recoverable", retryable: true };
    }

    // 4) تم تطبيق المكافآت بنجاح -> الانتقال إلى reward_applied ثم finalizing
    await ref(`refs/${uid}`).update({ status: "reward_applied", stepTs: now() });
    await ref(`refs/${uid}`).update({ status: "finalizing", stepTs: now() });

    // 5) تثبيت إحصائيات الإحالة (idempotent عبر finalizedOps[uid])
    let statsOk = false;
    try {
      await ref(`referralStats/${referrerUid}`).transaction((s) => {
        const cur = s ? { ...s } : { count: 0, rewards: 0, reserved: 0 };
        cur.reservedOps = { ...(cur.reservedOps || {}) };
        cur.finalizedOps = { ...(cur.finalizedOps || {}) };
        if (cur.finalizedOps[uid]) {
          statsOk = true;
          return cur;
        }
        if (cur.reservedOps[uid]) {
          delete cur.reservedOps[uid];
          cur.reserved = Math.max(0, (cur.reserved || 0) - 1);
        }
        cur.finalizedOps[uid] = now();
        cur.count = (cur.count || 0) + 1;
        cur.rewards = (cur.rewards || 0) + targetReward;
        statsOk = true;
        return cur;
      });
    } catch (statsErr) {
      console.error("evaluateReferralReward stats update failed:", statsErr.message);
      statsOk = false;
    }

    if (!statsOk) {
      await ref(`refs/${uid}`).update({ status: "failed_recoverable", stepTs: now(), lastError: "stats_update_failed" });
      await ref(`recoveryQueue/referrals/${uid}`).set({ type: "referral", uid, eventType, eventAmount, state: "pending", updatedAt: now() });
      return { rewarded: false, state: "failed_recoverable", retryable: true };
    }

    // 6) اكتمال جميع المراحل فقط -> completed
    await ref(`refs/${uid}`).update({
      status: "completed",
      reward: targetReward,
      referredBonus: targetWelcome,
      rewardedAt: now(),
      completedAt: now(),
      lastError: null,
    });
    await ref(`recoveryQueue/referrals/${uid}`).remove().catch(() => {});

    return { rewarded: true, state: "completed", rewardCoins: targetReward, referredBonus: targetWelcome };
  } catch (e) {
    console.error("evaluateReferralReward error:", e);
    await ref(`refs/${uid}`).update({ status: "failed_recoverable", stepTs: now(), lastError: e.message }).catch(() => {});
    await ref(`recoveryQueue/referrals/${uid}`).set({ type: "referral", uid, eventType, eventAmount, state: "pending", updatedAt: now() }).catch(() => {});
    return { rewarded: false, state: "failed_recoverable", reason: "error", error: e.message };
  }
}

/* ---------- العروض التلقائية واليدوية ---------- */
async function executeOfferGrant(uid, oid, o, triggerType, amount) {
  const t = now();
  if (!o || o.active === false) return { granted: false, reason: "inactive" };
  if (o.start && o.start > t) return { granted: false, reason: "not_started" };
  if (o.end && o.end < t) return { granted: false, reason: "expired" };
  if (o.minAmount && Number(amount || 0) < Number(o.minAmount)) return { granted: false, reason: "below_min" };

  const rawBonus = Number(o.bonus);
  if (!Number.isFinite(rawBonus) || rawBonus <= 0) return { granted: false, reason: "invalid_bonus" };
  const coins = o.bonusType === "percent" ? Math.floor((Number(amount || 0) * rawBonus) / 100) : Math.floor(rawBonus);
  if (!Number.isInteger(coins) || coins <= 0) return { granted: false, reason: "zero_coins" };

  let claimStatus = "abort";
  await ref(`offerClaims/${oid}/${uid}`).transaction((cur) => {
    if (cur === null) {
      claimStatus = "ok";
      return { state: "claiming", ts: t, triggerType, amount, coins };
    }
    if (cur.state === "claimed" || (cur.state === undefined && cur.ts)) {
      claimStatus = "already_claimed";
      return undefined;
    }
    if (cur.state === "claiming" && t - (cur.ts || 0) < JOIN_STALE_MS) {
      claimStatus = "in_progress";
      return undefined;
    }
    claimStatus = "ok";
    return { state: "claiming", ts: t, triggerType, amount, coins };
  });
  if (claimStatus !== "ok") return { granted: false, reason: claimStatus };

  try {
    let beforeBal = 0, paidBefore = 0, promoBefore = 0;
    const cw = await wallet(uid, (w) => {
      const k = "offer_" + oid;
      if (w.ops[k]) return "dup";
      beforeBal = w.balance;
      paidBefore = w.paidBalance;
      promoBefore = w.promoBalance;
      w.ops[k] = t;
      w.promoBalance += coins;
      return "ok";
    });

    if (cw.out !== "ok" && cw.out !== "dup") {
      await ref(`offerClaims/${oid}/${uid}`).remove();
      return { granted: false, reason: "wallet_failed" };
    }

    await ref(`offerClaims/${oid}/${uid}`).set({ state: "claimed", ts: t, claimedAt: now(), triggerType, amount, coins });

    if (cw.out === "ok") {
      await recordTxDurable(uid, `offer_${oid}`, {
        type: "offer_bonus",
        coins,
        balanceBefore: beforeBal,
        balanceAfter: cw.w.balance,
        paidBefore,
        paidAfter: cw.w.paidBalance,
        promoBefore,
        promoAfter: cw.w.promoBalance,
        note: `بونص عرض: ${o.title || oid}`,
        reason: o.title || oid,
        actor: "system",
        refId: oid,
      });
      try { await notifyUser(uid, `offer_${oid}`, "🎉 مبروك البونص!", `حصلت على ${coins} عملة ترويجية من عرض «${o.title || ""}».`); } catch (_) {}
    }
    return { granted: true, coins, balance: cw.w.balance, duplicate: cw.out === "dup" };
  } catch (e) {
    const wVal = (await ref(`wallets/${uid}/ops/offer_${oid}`).get().catch(() => ({ val: () => null }))).val();
    if (!wVal) {
      await ref(`offerClaims/${oid}/${uid}`).remove().catch(() => {});
    } else {
      await ref(`offerClaims/${oid}/${uid}`).set({ state: "claimed", ts: t, claimedAt: now(), triggerType, amount, coins }).catch(() => {});
    }
    return { granted: false, reason: "error", error: e.message };
  }
}

async function applyAutoOffers(uid, triggerType, amount) {
  const results = [];
  try {
    const allOffers = (await ref("offers").get()).val() || {};
    for (const [oid, o] of Object.entries(allOffers)) {
      if (!o || o.triggerType !== triggerType) continue;
      const r = await executeOfferGrant(uid, oid, o, triggerType, amount);
      results.push({ oid, ...r });
    }
  } catch (e) {
    console.error("applyAutoOffers error:", e);
  }
  return results;
}

/* ---------- استرداد المشاركات المتوقفة/المرتدة (Join State Machine Recovery) ---------- */
async function recoverJoinRecord(cid, jid) {
  const recPath = `joinRecords/${cid}/${jid}`;
  const rec = (await ref(recPath).get()).val();
  if (!rec) {
    await ref(`contestGates/${cid}/activePermits/${jid}`).remove().catch(() => {});
    await ref(`recoveryQueue/joins/${cid}_${jid}`).remove().catch(() => {});
    return { state: "missing_cleaned" };
  }
  if (rec.state === "completed" || rec.state === "refunded") {
    await ref(`contestGates/${cid}/activePermits/${jid}`).remove().catch(() => {});
    await ref(`recoveryQueue/joins/${cid}_${jid}`).remove().catch(() => {});
    return { state: rec.state };
  }

  const uid = rec.uid;
  const n = rec.n;

  // محاولة استكمال رد الرصيد إذا كانت الحالة refund_pending أو recovery_required أو لم تُنشأ التذاكر
  const hasTickets = (await ref(`tickets/${cid}/${jid}_0`).get()).exists();
  if (["debited", "ticket_created"].includes(rec.state) && hasTickets) {
    // اكتملت التذاكر؛ نثبت المعاملة والعدادات وننهي completed
    const name = (await ref(`users/${uid}/name`).get()).val() || "";
    const wObj = normalizeWallet((await ref(`wallets/${uid}`).get()).val());
    const mine = wObj.entries[cid] || n;
    await recordTxDurable(uid, `join_${jid}`, {
      id: `join_${jid}`,
      ts: rec.ts || now(),
      type: "contest_entry",
      coins: -rec.total,
      balanceBefore: rec.balanceBefore ?? wObj.balance + rec.total,
      balanceAfter: rec.balanceAfter ?? wObj.balance,
      paidBefore: rec.paidBefore ?? 0,
      paidAfter: rec.paidAfter ?? wObj.paidBalance,
      promoBefore: rec.promoBefore ?? 0,
      promoAfter: rec.promoAfter ?? wObj.promoBalance,
      note: `مشاركة في ${cid} × ${n}`,
      reason: `مشاركة في مسابقة ${cid}`,
      actor: uid,
      refId: cid,
      contestId: cid,
      chances: n,
    });
    await ref(`myEntries/${uid}/${cid}`).transaction((x) => Math.max(x || 0, mine));
    await ref(`entries/${cid}/${uid}`).transaction((x) => ({ name, count: Math.max((x && x.count) || 0, mine) }));
    await wallet(uid, (x) => {
      if (x.jn[jid]) return "skip";
      const p = x.pendingJoins[jid];
      if (!p) return "skip";
      x.jn[jid] = p;
      delete x.pendingJoins[jid];
      return "ok";
    });
    await ref(recPath).update({ state: "completed", updatedAt: now() });
    await ref(`contestGates/${cid}/activePermits/${jid}`).remove();
    await ref(`recoveryQueue/joins/${cid}_${jid}`).remove().catch(() => {});
    return { state: "completed" };
  }

  // استرداد الرصيد بأمان (لا تُحذف التذاكر أو السجلات قبل تأكيد رد الرصيد)
  await ref(recPath).update({ state: "refund_pending", updatedAt: now() });
  let refundOut = "skip";
  let restoredMine = 0;
  let refundBalBefore = 0;
  let refundBalAfter = 0;

  try {
    const rw = await wallet(uid, (x) => {
      const rk = "refund_join_" + jid;
      if (x.ops[rk]) {
        refundOut = "dup";
        restoredMine = x.entries[cid] || 0;
        refundBalAfter = x.balance;
        return "skip";
      }
      const pending = x.pendingJoins[jid] || x.jn[jid];
      if (!pending && !rec.debited) {
        refundOut = "nothing_to_refund";
        return "skip";
      }
      const paidBack = pending ? pending.paidSpent || 0 : rec.paidSpent || 0;
      const promoBack = pending ? pending.promoSpent || 0 : rec.promoSpent || 0;
      refundBalBefore = x.balance;
      x.ops[rk] = now();
      x.paidBalance += paidBack;
      x.promoBalance += promoBack;
      x.entries[cid] = Math.max(0, (x.entries[cid] || 0) - n);
      restoredMine = x.entries[cid];
      delete x.pendingJoins[jid];
      delete x.jn[jid];
      refundOut = "ok";
      return "ok";
    });
    refundBalAfter = rw.w.balance;
  } catch (refundErr) {
    console.error("JOIN_REFUND_FAILED", { cid, jid, uid, error: refundErr.message });
    await ref(recPath).update({ state: "recovery_required", lastError: refundErr.message, updatedAt: now() }).catch(() => {});
    await ref(`recoveryQueue/joins/${cid}_${jid}`).set({
      type: "join_refund",
      cid,
      jid,
      uid,
      state: "recovery_required",
      lastError: refundErr.message,
      updatedAt: now(),
    });
    return { state: "recovery_required", error: refundErr.message };
  }

  if (refundOut === "ok") {
    await recordTxDurable(uid, `refund_join_${jid}`, {
      type: "contest_refund",
      coins: rec.total || 0,
      balanceBefore: refundBalBefore,
      balanceAfter: refundBalAfter,
      note: `استرداد تلقائي لمشاركة ملغاة في ${cid}`,
      reason: "فشل استكمال المشاركة",
      actor: "system",
      refId: cid,
    });
  }

  // فقط بعد تأكيد رد الرصيد (أو عدم وجود خصم)، ننظف العداد والتذاكر والسجلات
  if (rec.counterReserved) {
    const ccAfter = await ref(`contestCounters/${cid}`).transaction((x) => {
      if (!x || !x.ops || !x.ops[jid]) return x;
      const v = { ...x, ops: { ...x.ops } };
      const cnt = v.ops[jid] || 0;
      delete v.ops[jid];
      v.total = Math.max(0, (v.total || 0) - cnt);
      return v;
    }).catch(() => null);
    if (ccAfter && ccAfter.snapshot) {
      const newTot = (ccAfter.snapshot.val() || {}).total || 0;
      await ref(`contests/${cid}/entriesCount`).set(newTot).catch(() => {});
    }
  }

  const cleanUp = {};
  for (let i = 0; i < n; i++) cleanUp[`tickets/${cid}/${jid}_${i}`] = null;
  cleanUp[`tx/${uid}/join_${jid}`] = null;
  await ref().update(cleanUp);
  await ref(`myEntries/${uid}/${cid}`).set(restoredMine > 0 ? restoredMine : null);
  await ref(`entries/${cid}/${uid}`).transaction((x) => (restoredMine > 0 ? { ...(x || {}), count: restoredMine } : null));

  await ref(recPath).update({ state: "refunded", refundedAt: now(), updatedAt: now() });
  await ref(`contestGates/${cid}/activePermits/${jid}`).remove();
  await ref(`recoveryQueue/joins/${cid}_${jid}`).remove().catch(() => {});
  return { state: "refunded" };
}

/* ---------- استرداد تثبيت نتيجة السحب ---------- */
async function finalizeDrawResult(cid, expectedFenceToken = null) {
  const lock = (await ref(`drawLocks/${cid}`).get()).val();
  if (!lock || !lock.pendingResult) return { finalized: false, reason: "no_pending_result" };
  if (expectedFenceToken !== null && lock.fenceToken !== expectedFenceToken) {
    throw new HttpsError("aborted", "fencing_token_mismatch", { reason: "fencing_token_mismatch" });
  }

  const { publicDraw, adminDraw, drawId } = lock.pendingResult;

  // التحقق قبل الكتابة من عدم وجود اختلاف إن وُجدت إحدى النسختين
  const existingPub = (await ref(`draws/${cid}`).get()).val();
  const existingAdm = (await ref(`drawsAdmin/${cid}`).get()).val();
  if (existingPub && existingPub.roundId && existingPub.roundId !== publicDraw.roundId) {
    throw new HttpsError("internal", "draw_mismatch", { reason: "draw_mismatch" });
  }
  if (existingAdm && existingAdm.roundId && existingAdm.roundId !== adminDraw.roundId) {
    throw new HttpsError("internal", "draw_mismatch", { reason: "draw_mismatch" });
  }

  try {
    if (!existingPub) await createIfAbsent(`draws/${cid}`, publicDraw);
    if (!existingAdm) await createIfAbsent(`drawsAdmin/${cid}`, adminDraw);
  } catch (writeErr) {
    console.error("DRAW_FINALIZE_PARTIAL_FAILURE", { cid, drawId, error: writeErr.message });
    await ref(`drawLocks/${cid}`).update({ state: "finalizing", lastError: writeErr.message, updatedAt: now() }).catch(() => {});
    await ref(`recoveryQueue/draws/${cid}`).set({ type: "draw_finalize", cid, drawId, state: "pending", updatedAt: now() }).catch(() => {});
    throw writeErr;
  }

  await ref(`drawLocks/${cid}`).update({ state: "done", drawnAt: publicDraw.ts, updatedAt: now() });
  await ref(`contestGates/${cid}`).update({ state: "completed", completedAt: now() });
  await ref(`recoveryQueue/draws/${cid}`).remove().catch(() => {});
  try {
    await notifyUser(adminDraw.winner, `draw_${cid}`, "🎉 مبروك! أنت الفائز", `فزت في مسابقة «${publicDraw.title || ""}» بالجائزة: ${publicDraw.prize || ""}`);
  } catch (_) {}

  return { finalized: true, drawId, winnerName: publicDraw.winnerName, roundId: publicDraw.roundId };
}

/* ---------- عامل الاسترداد الشامل (Recovery Worker) ---------- */
async function runAllRecoveries() {
  const summary = { tx: 0, referrals: 0, joins: 0, draws: 0, errors: [] };

  const txQ = (await ref("recoveryQueue/tx").get()).val() || {};
  for (const [k, item] of Object.entries(txQ)) {
    try {
      await createIfAbsent(`tx/${item.uid}/${item.txId}`, item.data);
      await ref(`recoveryQueue/tx/${k}`).remove();
      summary.tx++;
    } catch (e) {
      summary.errors.push({ scope: "tx", k, error: e.message });
    }
  }

  const refQ = (await ref("recoveryQueue/referrals").get()).val() || {};
  for (const [k, item] of Object.entries(refQ)) {
    try {
      // تجاوز مهلة التوقف عند تشغيل الاسترداد اليدوي
      await ref(`refs/${item.uid}/stepTs`).set(0).catch(() => {});
      const r = await evaluateReferralReward(item.uid, item.eventType || "first_topup", item.eventAmount || 0);
      if (r.rewarded || r.reason === "already_completed") summary.referrals++;
    } catch (e) {
      summary.errors.push({ scope: "referrals", k, error: e.message });
    }
  }

  const joinQ = (await ref("recoveryQueue/joins").get()).val() || {};
  for (const [k, item] of Object.entries(joinQ)) {
    try {
      await recoverJoinRecord(item.cid, item.jid);
      summary.joins++;
    } catch (e) {
      summary.errors.push({ scope: "joins", k, error: e.message });
    }
  }

  const drawQ = (await ref("recoveryQueue/draws").get()).val() || {};
  for (const [k, item] of Object.entries(drawQ)) {
    try {
      await finalizeDrawResult(item.cid);
      summary.draws++;
    } catch (e) {
      summary.errors.push({ scope: "draws", k, error: e.message });
    }
  }

  return summary;
}

/* =====================================================================
 *  دوال الموقع (Callable Functions)
 * ===================================================================== */

exports.createTopupRequest = onCall(callOpts(), async (req) => {
  const uid = authUid(req);
  await needActive(uid);
  await rateLimit("topup", uid, 10, 60000);
  const d = req.data || {};
  const rid = reqIdOf(d);
  if (typeof d.packageId !== "string") fail("invalid-argument", "invalid-argument");
  const pk = (await packages()).find((p) => p.id === d.packageId);
  if (!pk) fail("failed-precondition", "bad_package");

  const id = "T" + h(uid + ":" + rid).slice(0, 12).toUpperCase();
  const path = `topups/${uid}/${id}`;
  let rec = (await ref(path).get()).val();
  let created = false;

  if (!rec) {
    let lockRes = "ok";
    await ref(`topupLocks/${uid}`).transaction((cur) => {
      const locks = cur ? { ...cur } : {};
      if (locks[id]) {
        lockRes = "dup";
        return locks;
      }
      if (Object.keys(locks).length >= MAX_PENDING_TOPUPS) {
        lockRes = "limit";
        return undefined;
      }
      locks[id] = now();
      lockRes = "ok";
      return locks;
    });
    if (lockRes === "limit") fail("resource-exhausted", "resource-exhausted");

    try {
      const ts = now();
      created = await createIfAbsent(path, {
        ts,
        amount: pk.amount,
        coins: pk.coins,
        status: "pending",
        packageId: pk.id,
        reqId: rid,
      });
      rec = (await ref(path).get()).val();
      if (!rec) throw new Error("topup_write_failed");
    } catch (createErr) {
      await ref(`topupLocks/${uid}/${id}`).remove().catch(() => {});
      fail("internal", "internal");
    }
  }

  if (created) {
    try {
      await notifyUser(uid, `tp_new_${id}`, "طلب شراء قيد المراجعة", `تم إنشاء طلب شراء ${pk.coins} عملة بقيمة ${pk.amount} جنيه (رقم ${id}).`);
    } catch (e) {
      console.error("createTopupRequest notifyUser error:", e.message);
    }
    try {
      await notifyTelegramAdmins(
        `💳 طلب شحن جديد\nرقم الطلب: ${id}\nالمستخدم: ${uid}\nالمبلغ: ${pk.amount} جنيه\nالعملات: ${pk.coins}`,
        {
          inline_keyboard: [[
            { text: "🔍 مراجعة واعتماد", callback_data: `review_topup:${uid}:${id}` },
            { text: "❌ رفض", callback_data: `reject_topup:${uid}:${id}` },
          ]],
        }
      );
    } catch (e) {
      console.error("createTopupRequest telegram error:", e.message);
      await ref(`${path}/notifyError`).set({ ts: now(), msg: e.message }).catch(() => {});
    }
  }
  return { ok: true, requestId: id, amount: rec.amount, coins: rec.coins, status: rec.status };
});

exports.requestWithdrawal = onCall(callOpts(), async (req) => {
  const uid = authUid(req);
  await needActive(uid);
  await rateLimit("withdraw", uid, 5, 60000);
  const d = req.data || {};
  const rid = reqIdOf(d);
  const coins = d.coins;
  if (!Number.isInteger(coins) || coins <= 0) fail("invalid-argument", "invalid-argument");
  if (coins < MIN_WITHDRAW) fail("failed-precondition", "below_min");
  if (coins % 100 !== 0) fail("invalid-argument", "invalid-argument");
  const wl = String(d.wallet || "").trim();
  if (!/^\d{10,15}$/.test(wl)) fail("invalid-argument", "bad_wallet");

  const wid = "W" + h(uid + ":" + rid).slice(0, 12).toUpperCase();
  const path = `withdrawals/${uid}/${wid}`;
  const reply = (r) => ({ ok: true, requestId: wid, status: r.status, coins: r.coins, gross: r.gross, fee: r.fee, net: r.net });

  const existing = (await ref(path).get()).val();
  if (existing) return reply(existing);

  const cfgRef = (await ref("config/referral/promoWithdrawable").get()).val();
  const promoWithdrawable = cfgRef === true;

  const { out, w } = await wallet(uid, (w) => {
    if (w.activeWd && w.activeWd.id === wid) return "dup";
    if (w.activeWd) return "active";
    if (w.balance - w.held < coins) return "insufficient";
    if (!promoWithdrawable && w.paidBalance - w.held < coins) return "insufficient_paid";
    w.held += coins;
    w.activeWd = { id: wid, coins, ts: now(), wallet: wl };
    return "ok";
  });

  if (out === "active") {
    const a = w.activeWd;
    const rec = (await ref(`withdrawals/${uid}/${a.id}`).get()).val();
    if (!rec && now() - a.ts > STALE_LOCK_TTL_MS) {
      await wallet(uid, (x) => {
        if (!x.activeWd || x.activeWd.id !== a.id) return "skip";
        x.held = Math.max(0, x.held - x.activeWd.coins);
        x.activeWd = null;
        return "ok";
      });
    }
    fail("failed-precondition", "pending_withdrawal");
  }
  if (out === "insufficient" || out === "insufficient_paid") fail("failed-precondition", "insufficient_funds");

  const a = w.activeWd;
  const gross = a.coins / 100;
  const net = gross - WITHDRAW_FEE;
  if (net <= 0) {
    await wallet(uid, (x) => {
      if (!x.activeWd || x.activeWd.id !== wid) return "skip";
      x.held = Math.max(0, x.held - x.activeWd.coins);
      x.activeWd = null;
      return "ok";
    }).catch(() => {});
    fail("failed-precondition", "below_min");
  }

  let saved = null;
  try {
    await createIfAbsent(path, { ts: a.ts, coins: a.coins, gross, fee: WITHDRAW_FEE, net, wallet: a.wallet, status: "pending", reqId: rid });
    saved = (await ref(path).get()).val();
    if (!saved) throw new Error("withdrawal_write_failed");
  } catch (createErr) {
    const stillExists = (await ref(path).get().catch(() => ({ val: () => null }))).val();
    if (!stillExists) {
      await wallet(uid, (x) => {
        if (!x.activeWd || x.activeWd.id !== wid) return "skip";
        x.held = Math.max(0, x.held - x.activeWd.coins);
        x.activeWd = null;
        return "ok";
      }).catch(() => {});
      fail("internal", "internal");
    }
    saved = stillExists;
  }

  try {
    await notifyUser(uid, `wd_new_${wid}`, "طلب استبدال قيد المراجعة", `تم حجز ${a.coins} عملة لطلب الاستبدال رقم ${wid} (الصافي ${net} جنيه).`);
  } catch (e) {
    console.error("requestWithdrawal notifyUser error:", e.message);
  }
  try {
    await notifyTelegramAdmins(`💸 طلب سحب جديد\nرقم الطلب: ${wid}\nالمستخدم: ${uid}\nالصافي: ${net} جنيه\nالمحفظة: ${a.wallet}`);
  } catch (e) {
    console.error("requestWithdrawal telegram error:", e.message);
    await ref(`${path}/notifyError`).set({ ts: now(), msg: e.message }).catch(() => {});
  }

  return reply(saved);
});

exports.joinContest = onCall(callOpts(), async (req) => {
  const uid = authUid(req);
  await needActive(uid);
  await rateLimit("join", uid, 20, 60000);
  const d = req.data || {};
  const rid = reqIdOf(d);
  const cid = idParam(d.contestId);
  const n = intIn(d.chances, 1, 100);
  const jid = h(uid + ":" + rid).slice(0, 16);
  const t = now();
  const recPath = `joinRecords/${cid}/${jid}`;

  // فحص سريع للطلب المكتمل مسبقًا
  const existingRec = (await ref(recPath).get()).val();
  if (existingRec && existingRec.state === "completed") {
    const wNow = normalizeWallet((await ref(`wallets/${uid}`).get()).val());
    return { ok: true, chances: existingRec.n, spent: existingRec.total, balance: wNow.balance, duplicate: true };
  }

  const c = (await ref(`contests/${cid}`).get()).val();
  if (!c || ["draft", "paused", "closed"].includes(c.status) || !c.start || !c.end || c.start > t || c.end < t) {
    fail("failed-precondition", "contest_unavailable");
  }
  if (!Number.isInteger(c.cost) || c.cost <= 0) fail("failed-precondition", "contest_unavailable");

  // 1) الحصول على تصريح ذري من بوابة المسابقة (contestGates) قبل أي خصم أو تذكرة
  let gateOutcome = "closed";
  let permitToken = 0;
  await ref(`contestGates/${cid}`).transaction((cur) => {
    const g = cur ? { ...cur } : { state: "open", fenceToken: 1, activePermits: {} };
    if (g.state !== "open") {
      gateOutcome = "closed";
      return undefined;
    }
    g.activePermits = { ...(g.activePermits || {}) };
    permitToken = g.fenceToken || 1;
    g.activePermits[jid] = { uid, ts: t, permitToken };
    gateOutcome = "ok";
    return g;
  });
  if (gateOutcome !== "ok") {
    fail("failed-precondition", "contest_unavailable");
  }

  const maxPerUser = Number.isInteger(c.maxPerUser) && c.maxPerUser > 0 ? c.maxPerUser : DEFAULT_MAX_CHANCES;
  const maxTotal = Number.isInteger(c.maxTotalEntries) && c.maxTotalEntries > 0 ? c.maxTotalEntries : null;
  const total = c.cost * n;
  let debitedWallet = false;

  try {
    // 2) إنشاء حالة المشاركة: reserved
    await createIfAbsent(recPath, { state: "reserved", uid, cid, jid, n, total, permitToken, ts: t, updatedAt: t });
    await ref(recPath).update({ state: "debit_pending", updatedAt: now() });

    // 3) حجز/خصم العملات ذريًا من المحفظة
    let balanceBefore = 0, paidBefore = 0, promoBefore = 0;
    const { out, w } = await wallet(uid, (w) => {
      if (w.jn[jid]) return "dup";
      if (w.pendingJoins[jid]) return "in_progress";
      const cur = w.entries[cid] || 0;
      if (cur + n > maxPerUser) return "max";
      if (w.balance - w.held < total) return "insufficient";

      balanceBefore = w.balance;
      paidBefore = w.paidBalance;
      promoBefore = w.promoBalance;

      const promoSpent = Math.min(w.promoBalance, total);
      const paidSpent = total - promoSpent;
      w.promoBalance -= promoSpent;
      w.paidBalance -= paidSpent;
      w.entries[cid] = cur + n;
      w.pendingJoins[jid] = { ts: t, n, cid, total, paidSpent, promoSpent };
      return "ok";
    });

    if (out === "insufficient") {
      await ref(recPath).update({ state: "refunded", updatedAt: now() });
      await ref(`contestGates/${cid}/activePermits/${jid}`).remove();
      fail("failed-precondition", "insufficient_funds");
    }
    if (out === "max") {
      await ref(recPath).update({ state: "refunded", updatedAt: now() });
      await ref(`contestGates/${cid}/activePermits/${jid}`).remove();
      fail("failed-precondition", "max_chances");
    }
    if (out === "in_progress") {
      fail("aborted", "op_in_progress");
    }
    if (out === "dup") {
      const j = w.jn[jid];
      await ref(`contestGates/${cid}/activePermits/${jid}`).remove().catch(() => {});
      return { ok: true, chances: j.n, spent: j.total, balance: w.balance, duplicate: true };
    }

    debitedWallet = true;
    const pj = w.pendingJoins[jid];
    await ref(recPath).update({
      state: "debited",
      debited: true,
      paidSpent: pj.paidSpent,
      promoSpent: pj.promoSpent,
      balanceBefore,
      balanceAfter: w.balance,
      paidBefore,
      paidAfter: w.paidBalance,
      promoBefore,
      promoAfter: w.promoBalance,
      updatedAt: now(),
    });

    // التحقق من عدم بدء السحب الفعلي (drawing/completed) قبل إنشاء التذاكر
    const gateNow = (await ref(`contestGates/${cid}`).get()).val();
    if (!gateNow || ["drawing", "completed"].includes(gateNow.state) || !gateNow.activePermits || !gateNow.activePermits[jid]) {
      fail("failed-precondition", "contest_unavailable");
    }

    // 4) حجز السقف الإجمالي للمسابقة ذريًا
    let counterExceeded = false;
    const cc = await ref(`contestCounters/${cid}`).transaction((x) => {
      const v = x ? { ...x } : { total: 0 };
      v.ops = { ...(v.ops || {}) };
      if (v.ops[jid]) return v;
      if (maxTotal !== null && (v.total || 0) + pj.n > maxTotal) {
        counterExceeded = true;
        return undefined;
      }
      v.ops[jid] = pj.n;
      v.total = (v.total || 0) + pj.n;
      return v;
    });
    if (counterExceeded || !cc.committed) {
      fail("failed-precondition", "contest_full");
    }
    await ref(recPath).update({ counterReserved: true, updatedAt: now() });

    // 5) إنشاء التذاكر (tickets)
    const name = (await ref(`users/${uid}/name`).get()).val() || "";
    const up = {};
    for (let i = 0; i < pj.n; i++) {
      up[`tickets/${cid}/${jid}_${i}`] = { id: `${jid}_${i}`, uid, name, weight: 1, ts: pj.ts, joinId: jid, permitToken };
    }
    await ref().update(up);
    await ref(recPath).update({ state: "ticket_created", updatedAt: now() });

    // 6) تسجيل المعاملة المالية بشكل دائم وقابل للاسترداد + تحديث العدادات
    await recordTxDurable(uid, `join_${jid}`, {
      id: `join_${jid}`,
      ts: pj.ts,
      type: "contest_entry",
      coins: -pj.total,
      balanceBefore,
      balanceAfter: w.balance,
      paidBefore,
      paidAfter: w.paidBalance,
      promoBefore,
      promoAfter: w.promoBalance,
      note: `مشاركة في ${c.title || cid} × ${pj.n}`,
      reason: `مشاركة في مسابقة ${cid}`,
      actor: uid,
      refId: cid,
      contestId: cid,
      chances: pj.n,
    });

    const mine = w.entries[cid];
    await ref(`myEntries/${uid}/${cid}`).transaction((x) => Math.max(x || 0, mine));
    await ref(`entries/${cid}/${uid}`).transaction((x) => ({ name, count: Math.max((x && x.count) || 0, mine) }));
    const tot = (cc.snapshot.val() || {}).total || 0;
    await ref(`contests/${cid}/entriesCount`).transaction((x) => Math.max(x || 0, tot));

    // 7) تثبيت العملية وإغلاق التصريح -> completed
    await wallet(uid, (x) => {
      if (x.jn[jid]) return "skip";
      const pending = x.pendingJoins[jid];
      if (!pending) return "skip";
      x.jn[jid] = pending;
      delete x.pendingJoins[jid];
      return "ok";
    });
    await ref(recPath).update({ state: "completed", completedAt: now(), updatedAt: now() });
    await ref(`contestGates/${cid}/activePermits/${jid}`).remove();
    debitedWallet = false;

    try { await notifyUser(uid, `join_${jid}`, "🎟️ تم تسجيل مشاركتك", `شاركت بـ ${pj.n} فرصة في مسابقة «${c.title || cid}».`); } catch (_) {}
    try { await evaluateReferralReward(uid, "first_contest", pj.total); } catch (_) {}
    try { await applyAutoOffers(uid, "contest", pj.total); } catch (_) {}

    return { ok: true, chances: pj.n, spent: pj.total, balance: w.balance };
  } catch (err) {
    if (debitedWallet) {
      const recRes = await recoverJoinRecord(cid, jid).catch((e) => ({ state: "recovery_required", error: e.message }));
      if (recRes.state === "recovery_required") {
        // نحتفظ بالتصريح والسجلات في recoveryQueue حتى يكتمل رد الرصيد
        console.error("joinContest deferred to recovery_required:", cid, jid);
      }
    } else {
      await ref(`contestGates/${cid}/activePermits/${jid}`).remove().catch(() => {});
    }
    if (err instanceof HttpsError) throw err;
    console.error("joinContest error:", err);
    fail("internal", "internal");
  }
});

exports.markAttendance = onCall(callOpts(), async (req) => {
  const uid = authUid(req);
  await needActive(uid);
  const d = req.data || {};
  const cid = idParam(d.contestId);
  const c = (await ref(`contests/${cid}`).get()).val();
  if (!c) fail("not-found", "not-found");
  const myCount = (await ref(`myEntries/${uid}/${cid}`).get()).val() || 0;
  if (myCount <= 0) fail("failed-precondition", "no_entries");
  const name = (await ref(`users/${uid}/name`).get()).val() || "";
  await ref(`attendees/${cid}/${uid}`).set({ ts: now(), name, entries: myCount });
  return { ok: true, contestId: cid };
});

exports.claimReferral = onCall(callOpts(), async (req) => {
  const uid = authUid(req);
  await needActive(uid);
  await rateLimit("referral", uid, 5, 60000);
  const d = req.data || {};
  const existing = (await ref(`refs/${uid}`).get()).val();
  if (existing) return { ok: true, status: existing.status, by: existing.by, duplicate: true };

  let code = typeof d.code === "string" ? d.code.trim() : "";
  if (!code) {
    const claim = (await ref(`refClaims/${uid}`).get()).val();
    code = claim && typeof claim.code === "string" ? claim.code.trim() : "";
  }
  if (!code) fail("invalid-argument", "invalid-argument");
  idParam(code);
  if (code === uid) fail("failed-precondition", "self_referral");

  const referrerUser = (await ref(`users/${code}`).get()).val();
  if (!referrerUser) fail("not-found", "invalid_referrer");

  let flagged = null;
  const recentRefs = (await ref(`referralStats/${code}/lastTs`).get()).val() || 0;
  if (now() - recentRefs < 5000) flagged = "rapid_signups";

  const created = await createIfAbsent(`refs/${uid}`, {
    by: code,
    ts: now(),
    status: "pending",
    reward: 0,
    flagged,
  });
  if (created) {
    await ref(`referralStats/${code}`).transaction((s) => {
      const cur = s || { count: 0, rewards: 0, pendingCount: 0 };
      return { ...cur, pendingCount: (cur.pendingCount || 0) + 1, lastTs: now() };
    });
  }
  return { ok: true, status: "pending", by: code, flagged };
});

exports.claimOffer = onCall(callOpts(), async (req) => {
  const uid = authUid(req);
  await needActive(uid);
  await rateLimit("offer", uid, 10, 60000);
  const d = req.data || {};
  const oid = idParam(d.offerId);
  const o = (await ref(`offers/${oid}`).get()).val();
  if (!o || o.active === false) fail("failed-precondition", "offer_unavailable");
  const t = now();
  if ((o.start && o.start > t) || (o.end && o.end < t)) fail("failed-precondition", "offer_unavailable");
  if (o.triggerType && o.triggerType !== "manual_claim") fail("failed-precondition", "offer_auto_only");

  let totalApproved = 0;
  if (o.minAmount && o.minAmount > 0) {
    const tps = (await ref(`topups/${uid}`).get()).val() || {};
    totalApproved = Object.values(tps).filter((x) => x.status === "approved").reduce((s, x) => s + (x.amount || 0), 0);
    if (totalApproved < o.minAmount) fail("failed-precondition", "offer_condition_not_met");
  }

  const res = await executeOfferGrant(uid, oid, o, "manual_claim", totalApproved);
  if (!res.granted) {
    if (res.reason === "already_claimed") fail("already-exists", "offer_already_claimed");
    if (res.reason === "in_progress") fail("aborted", "op_in_progress");
    if (["expired", "not_started", "inactive", "invalid_bonus", "zero_coins"].includes(res.reason)) {
      fail("failed-precondition", "offer_unavailable");
    }
    fail("internal", "internal");
  }
  return { ok: true, coins: res.coins, balance: res.balance };
});

exports.registerPushSubscription = onCall(callOpts(), async (req) => {
  const uid = authUid(req);
  await needActive(uid);
  const d = req.data || {};
  const sub = d.subscription;
  if (!sub || typeof sub.endpoint !== "string" || !sub.endpoint.startsWith("https://") || !sub.keys || !sub.keys.p256dh || !sub.keys.auth) {
    fail("invalid-argument", "invalid-argument");
  }
  const subId = h(sub.endpoint).slice(0, 16);
  await ref(`pushSubs/${uid}/${subId}`).set({
    endpoint: sub.endpoint,
    keys: { p256dh: String(sub.keys.p256dh), auth: String(sub.keys.auth) },
    ts: now(),
  });
  return { ok: true, id: subId };
});

/* =====================================================================
 *  لوحة الإدارة (adminAction)
 * ===================================================================== */
async function claimOp(opId, uid, action) {
  const r = await ref(`adminOps/${opId}`).transaction((cur) => {
    if (cur === null) return { by: uid, action, state: "started", ts: now() };
    if (cur.by !== uid || cur.action !== action) return undefined;
    if (cur.state === "started" && now() - cur.ts > 120000) return { ...cur, ts: now() };
    return undefined;
  });
  if (r.committed) return { claimed: true };
  const cur = r.snapshot.val();
  if (!cur || cur.by !== uid || cur.action !== action) fail("already-exists", "op_conflict");
  if (cur.state === "done") return { done: true, result: cur.result };
  fail("aborted", "op_in_progress");
}

async function adminLog(a, action, target, before, after, reason, opId, result = "ok", extra = {}) {
  await ref("adminLog").push(
    clean({ ts: now(), adminUid: a.uid, adminName: a.name, action, target, before, after, reason: reason || null, opId: opId || null, result, ...extra })
  );
}

async function sendTo(updates) {
  const keys = Object.keys(updates);
  for (let i = 0; i < keys.length; i += 400) {
    const part = {};
    keys.slice(i, i + 400).forEach((k) => (part[k] = updates[k]));
    await ref().update(part);
  }
}
const needReason = (d) => text(d.reason, 300, true);

const OPS = {
  approveTopup: {
    lv: 2,
    run: async ({ d, a }) => {
      const tu = idParam(d.uid), id = idParam(d.id);
      if (d.ok !== true) fail("invalid-argument", "ack_required");
      const p = `topups/${tu}/${id}`;
      const before = (await ref(p).get()).val();
      if (!before) fail("not-found", "not-found");
      if (before.status === "rejected") fail("failed-precondition", "bad_state");
      if (before.status === "pending") {
        const t = await transition(p, ["pending"], { status: "approved", approvedBy: a.uid, approvedAt: now(), note: text(d.reason, 300) });
        if (!t.ok && t.status !== "approved") fail("failed-precondition", "bad_state");
      }
      await ref(`topupLocks/${tu}/${id}`).remove().catch(() => {});
      const rec = (await ref(p).get()).val();
      if (!Number.isInteger(rec.coins) || rec.coins <= 0) fail("internal", "bad_record");

      let balBefore = 0, paidBefore = 0, promoBefore = 0;
      const c = await wallet(tu, (w) => {
        const k = "tp_" + id;
        if (w.ops[k]) return "dup";
        balBefore = w.balance;
        paidBefore = w.paidBalance;
        promoBefore = w.promoBalance;
        w.ops[k] = now();
        w.paidBalance += rec.coins;
        return "ok";
      });
      if (c.out === "ok") {
        await recordTxDurable(tu, `topup_${id}`, {
          type: "topup",
          coins: rec.coins,
          balanceBefore: balBefore,
          balanceAfter: c.w.balance,
          paidBefore,
          paidAfter: c.w.paidBalance,
          promoBefore,
          promoAfter: c.w.promoBalance,
          note: "شراء عملات — طلب " + id,
          reason: "اعتماد شحن",
          actor: a.uid,
          refId: id,
        });
        try { await notifyUser(tu, `tp_ok_${id}`, "✅ تم اعتماد الشحن", `تمت إضافة ${rec.coins} عملة لرصيدك (طلب ${id}).`); } catch (_) {}
        try { await evaluateReferralReward(tu, "first_topup", rec.amount); } catch (_) {}
        try { await applyAutoOffers(tu, "topup", rec.amount); } catch (_) {}
      }
      return {
        target: p,
        before: { status: before.status },
        after: { status: "approved", coins: rec.coins, credited: c.out === "ok", balance: c.w.balance },
        res: { duplicate: c.out === "dup" },
      };
    },
  },
  rejectTopup: {
    lv: 2,
    run: async ({ d, a }) => {
      const tu = idParam(d.uid), id = idParam(d.id), p = `topups/${tu}/${id}`;
      const t = await transition(p, ["pending"], { status: "rejected", rejectedBy: a.uid, rejectedAt: now(), note: text(d.reason, 300) });
      if (!t.exists) fail("not-found", "not-found");
      if (!t.ok && t.status !== "rejected") fail("failed-precondition", "bad_state");
      await ref(`topupLocks/${tu}/${id}`).remove().catch(() => {});
      try { await notifyUser(tu, `tp_rej_${id}`, "❌ تم رفض طلب الشحن", `تم رفض طلب الشحن رقم ${id}${d.reason ? ": " + text(d.reason, 200) : ""}.`); } catch (_) {}
      return { target: p, before: { status: t.ok ? "pending" : t.status }, after: { status: "rejected" }, res: {} };
    },
  },
  wdAccept: {
    lv: 2,
    run: async ({ d, a }) => {
      const tu = idParam(d.uid), id = idParam(d.id), p = `withdrawals/${tu}/${id}`;
      const t = await transition(p, ["pending"], { status: "accepted", acceptedBy: a.uid, acceptedAt: now() });
      if (!t.exists) fail("not-found", "not-found");
      if (!t.ok && t.status !== "accepted") fail("failed-precondition", "bad_state");
      try { await notifyUser(tu, `wd_acc_${id}`, "⏳ تم قبول طلب الاستبدال", `طلب الاستبدال رقم ${id} مقبول وجارٍ تنفيذ التحويل.`); } catch (_) {}
      return { target: p, before: { status: t.ok ? "pending" : t.status }, after: { status: "accepted" }, res: {} };
    },
  },
  wdReject: {
    lv: 2,
    run: async ({ d, a }) => {
      const tu = idParam(d.uid), id = idParam(d.id), p = `withdrawals/${tu}/${id}`;
      const t = await transition(p, ["pending", "accepted"], { status: "rejected", rejectedBy: a.uid, rejectedAt: now(), note: text(d.reason, 300) });
      if (!t.exists) fail("not-found", "not-found");
      if (!t.ok && t.status !== "rejected") fail("failed-precondition", "bad_state");
      const rec = (await ref(p).get()).val();
      const c = await wallet(tu, (w) => {
        const k = "wr_" + id;
        if (w.ops[k]) return "dup";
        w.ops[k] = now();
        if (w.activeWd && w.activeWd.id === id) {
          w.held = Math.max(0, w.held - rec.coins);
          w.activeWd = null;
        }
        return "ok";
      });
      if (c.out === "ok") {
        await recordTxDurable(tu, `wdrej_${id}`, {
          type: "withdraw_release",
          coins: 0,
          balanceBefore: c.w.balance,
          balanceAfter: c.w.balance,
          note: `فك حجز طلب استبدال مرفوض ${id} (${rec.coins} عملة)`,
          reason: text(d.reason, 300) || "رفض طلب الاستبدال",
          actor: a.uid,
          refId: id,
        });
        try { await notifyUser(tu, `wd_rej_${id}`, "❌ تم رفض طلب الاستبدال", `تم رفض طلب الاستبدال رقم ${id} وإعادة إتاحة ${rec.coins} عملة في رصيدك.`); } catch (_) {}
      }
      return { target: p, before: { status: t.ok ? t.status : "rejected" }, after: { status: "rejected", released: c.out === "ok", balance: c.w.balance, held: c.w.held }, res: {} };
    },
  },
  wdPaid: {
    lv: 2,
    run: async ({ d, a }) => {
      const tu = idParam(d.uid), id = idParam(d.id), p = `withdrawals/${tu}/${id}`;
      const ref_ = text(d.reason, 300, true);
      const t = await transition(p, ["accepted"], { status: "paid", paidBy: a.uid, paidAt: now(), paidRef: ref_ });
      if (!t.exists) fail("not-found", "not-found");
      if (!t.ok && t.status !== "paid") fail("failed-precondition", "bad_state");
      const rec = (await ref(p).get()).val();

      let balBefore = 0, paidBefore = 0, promoBefore = 0;
      const c = await wallet(tu, (w) => {
        const k = "wp_" + id;
        if (w.ops[k]) return "dup";
        if (w.balance < rec.coins) return "insufficient";
        balBefore = w.balance;
        paidBefore = w.paidBalance;
        promoBefore = w.promoBalance;
        w.ops[k] = now();
        const paidDeduct = Math.min(w.paidBalance, rec.coins);
        w.paidBalance -= paidDeduct;
        w.promoBalance -= rec.coins - paidDeduct;
        w.held = Math.max(0, w.held - rec.coins);
        if (w.activeWd && w.activeWd.id === id) w.activeWd = null;
        return "ok";
      });
      if (c.out === "insufficient") fail("internal", "ledger_mismatch");
      if (c.out === "ok") {
        await recordTxDurable(tu, `wdpaid_${id}`, {
          type: "withdraw",
          coins: -rec.coins,
          balanceBefore: balBefore,
          balanceAfter: c.w.balance,
          paidBefore,
          paidAfter: c.w.paidBalance,
          promoBefore,
          promoAfter: c.w.promoBalance,
          note: `استبدال عملات — طلب ${id} (مرجع: ${ref_})`,
          reason: ref_,
          actor: a.uid,
          refId: id,
        });
        try { await notifyUser(tu, `wd_paid_${id}`, "💸 تم تحويل مبلغ الاستبدال", `تم تحويل ${rec.net} جنيه لطلب الاستبدال رقم ${id} (مرجع: ${ref_}).`); } catch (_) {}
      }
      return { target: p, before: { status: t.ok ? "accepted" : "paid" }, after: { status: "paid", deducted: c.out === "ok", balance: c.w.balance }, res: { duplicate: c.out === "dup" } };
    },
  },
  wdNote: {
    lv: 2,
    run: async ({ d, a, opId }) => {
      const tu = idParam(d.uid), id = idParam(d.id), p = `withdrawals/${tu}/${id}`;
      const note = needReason(d);
      if (!(await ref(p).get()).exists()) fail("not-found", "not-found");
      await ref(`${p}/notes/${opId.replace(/[^A-Za-z0-9_-]/g, "")}`).set({ by: a.uid, text: note, ts: now() });
      return { target: p, before: null, after: { note }, res: {} };
    },
  },
  adjustCoins: {
    lv: 2,
    run: async ({ d, a, opId }) => {
      const tu = idParam(d.uid);
      if (tu === a.uid) fail("permission-denied", "self_adjust");
      if (!["add", "deduct"].includes(d.type)) fail("invalid-argument", "invalid-argument");
      const amount = intIn(d.amount, 1, 1000000), reason = needReason(d);
      const bucket = d.bucket === "promo" ? "promo" : "paid";
      if (!(await ref(`users/${tu}`).get()).exists()) fail("not-found", "not-found");

      let balBefore = 0, paidBefore = 0, promoBefore = 0;
      const c = await wallet(tu, (w) => {
        const k = "adj_" + opId;
        if (w.ops[k]) return "dup";
        if (d.type === "deduct" && w.balance - w.held < amount) return "insufficient";
        balBefore = w.balance;
        paidBefore = w.paidBalance;
        promoBefore = w.promoBalance;
        w.ops[k] = now();
        if (d.type === "add") {
          if (bucket === "promo") w.promoBalance += amount;
          else w.paidBalance += amount;
        } else {
          if (bucket === "promo") {
            const pDed = Math.min(w.promoBalance, amount);
            w.promoBalance -= pDed;
            w.paidBalance -= amount - pDed;
          } else {
            const paidDed = Math.min(w.paidBalance, amount);
            w.paidBalance -= paidDed;
            w.promoBalance -= amount - paidDed;
          }
        }
        return "ok";
      });
      if (c.out === "insufficient") fail("failed-precondition", "insufficient_funds");
      if (c.out === "ok") {
        await recordTxDurable(tu, `adj_${opId}`, {
          type: "admin_adjust",
          coins: d.type === "add" ? amount : -amount,
          balanceBefore: balBefore,
          balanceAfter: c.w.balance,
          paidBefore,
          paidAfter: c.w.paidBalance,
          promoBefore,
          promoAfter: c.w.promoBalance,
          note: reason,
          reason,
          actor: a.uid,
          refId: opId,
        });
      }
      const after = c.w.balance;
      const before = c.out === "ok" ? (d.type === "add" ? after - amount : after + amount) : after;
      return { target: `wallets/${tu}`, before: { balance: before }, after: { balance: after }, res: { balance: after } };
    },
  },
  saveContest: {
    lv: 2,
    run: async ({ d, a, opId }) => {
      const f = {
        title: text(d.title, 120, true),
        desc: text(d.desc, 1000),
        prize: text(d.prize, 200),
        cost: intIn(d.cost, 1, 100000),
        maxPerUser: d.maxPerUser ? intIn(Number(d.maxPerUser), 1, 10000) : DEFAULT_MAX_CHANCES,
        maxTotalEntries: d.maxTotalEntries ? intIn(Number(d.maxTotalEntries), 1, 1000000) : null,
        attendanceRequired: d.attendanceRequired === true,
        start: optTime(d.start),
        end: optTime(d.end),
      };
      if (!f.end) fail("invalid-argument", "invalid-argument");
      if (d.id) {
        const id = idParam(d.id), p = `contests/${id}`, before = (await ref(p).get()).val();
        if (!before) fail("not-found", "not-found");
        if ((await ref(`drawLocks/${id}`).get()).exists()) fail("failed-precondition", "already_drawn");
        if (f.cost !== before.cost && (before.entriesCount || 0) > 0) fail("failed-precondition", "cost_locked");
        f.start = f.start || before.start || now();
        if (f.end <= f.start) fail("invalid-argument", "invalid-argument");
        await ref(p).update({ ...f, updatedAt: now(), updatedBy: a.uid });
        return { target: p, before, after: f, res: { id } };
      }
      f.start = f.start || now();
      if (f.end <= f.start) fail("invalid-argument", "invalid-argument");
      const id = "c_" + h(opId).slice(0, 16), p = `contests/${id}`;
      const preSeed = crypto.randomBytes(32).toString("hex");
      const seedCommit = h(preSeed);
      await ref(`drawSecrets/${id}`).set({ seed: preSeed, seedCommit, createdAt: now() });
      const rec = { ...f, seedCommit, status: "active", entriesCount: 0, createdAt: now(), createdBy: a.uid };
      await createIfAbsent(p, rec);
      await createIfAbsent(`contestGates/${id}`, { state: "open", fenceToken: 1, activePermits: {} });
      return { target: p, before: null, after: rec, res: { id, seedCommit } };
    },
  },
  contestStatus: {
    lv: 2,
    run: async ({ d }) => {
      const id = idParam(d.id), s = d.s, p = `contests/${id}`;
      if (!["active", "paused", "closed"].includes(s)) fail("invalid-argument", "invalid-argument");
      const before = (await ref(p).get()).val();
      if (!before) fail("not-found", "not-found");
      if ((await ref(`drawLocks/${id}`).get()).exists()) fail("failed-precondition", "already_drawn");
      await ref(p).update({ status: s, updatedAt: now() });
      if (s === "closed") {
        await ref(`contestGates/${id}`).transaction((cur) => {
          const g = cur ? { ...cur } : { state: "closing", fenceToken: 1, activePermits: {} };
          if (g.state === "open") { g.state = "closing"; g.closedAt = now(); }
          return g;
        });
      } else if (s === "active") {
        await ref(`contestGates/${id}`).transaction((cur) => {
          const g = cur ? { ...cur } : { state: "open", fenceToken: 1, activePermits: {} };
          if (g.state === "closing") g.state = "open";
          return g;
        });
      }
      return { target: p, before: { status: before.status || null }, after: { status: s }, res: {} };
    },
  },
  extendContest: {
    lv: 2,
    run: async ({ d }) => {
      const id = idParam(d.id), p = `contests/${id}`, end = intIn(d.end, 1, 4102444800000);
      const before = (await ref(p).get()).val();
      if (!before) fail("not-found", "not-found");
      if ((await ref(`drawLocks/${id}`).get()).exists()) fail("failed-precondition", "already_drawn");
      if (end <= now() || end <= (before.end || 0)) fail("invalid-argument", "invalid-argument");
      await ref(p).update({ end, updatedAt: now() });
      return { target: p, before: { end: before.end }, after: { end }, res: {} };
    },
  },
  drawContest: {
    lv: 2,
    run: async ({ d, a }) => {
      const cid = idParam(d.id), p = `contests/${cid}`;
      const c = (await ref(p).get()).val();
      if (!c) fail("not-found", "not-found");

      const existingPub = (await ref(`draws/${cid}`).get()).val();
      const existingAdm = (await ref(`drawsAdmin/${cid}`).get()).val();
      const existingLock = (await ref(`drawLocks/${cid}`).get()).val();

      // إذا كانت نتيجة السحب معلقة في منتصف التثبيت (finalizing) -> استكمال نفس النتيجة دون سحب جديد
      if (existingLock && existingLock.pendingResult && (!existingPub || !existingAdm)) {
        const fin = await finalizeDrawResult(cid, existingLock.fenceToken);
        return { target: `draws/${cid}`, before: null, after: { recovered: true, roundId: fin.roundId }, res: { winnerName: fin.winnerName, roundId: fin.roundId } };
      }
      if (existingPub && existingAdm) fail("failed-precondition", "already_drawn");
      if (!(c.status === "closed" || (c.end && c.end <= now()))) fail("failed-precondition", "contest_not_ended");

      // 1) إغلاق البوابة ذريًا لمنع أي تصريح مشاركة جديد
      await ref(p).update({ status: "closed" });
      let gateRes = "ok";
      await ref(`contestGates/${cid}`).transaction((cur) => {
        const g = cur ? { ...cur } : { state: "open", fenceToken: 1, activePermits: {} };
        if (g.state === "completed") { gateRes = "already_drawn"; return undefined; }
        if (g.state === "drawing") { gateRes = "drawing"; return undefined; }
        g.state = "closing";
        g.closedAt = g.closedAt || now();
        gateRes = "ok";
        return g;
      });
      if (gateRes === "already_drawn") fail("failed-precondition", "already_drawn");
      if (gateRes === "drawing") {
        // تحقق مما إذا كان القفل منتهي الصلاحية فعلاً
        if (existingLock && existingLock.state === "done") fail("failed-precondition", "already_drawn");
        if (existingLock && now() - (existingLock.ts || 0) < STALE_LOCK_TTL_MS) {
          fail("aborted", "draw_in_progress");
        }
      }

      // 2) معالجة/تصريف جميع التصاريح الصادرة قبل الإغلاق (لا نتجاهل أي عملية لمجرد TTL)
      const gateSnap = (await ref(`contestGates/${cid}`).get()).val() || {};
      const activePermits = gateSnap.activePermits || {};
      for (const jid of Object.keys(activePermits)) {
        const jr = (await ref(`joinRecords/${cid}/${jid}`).get()).val();
        if (!jr) {
          await ref(`contestGates/${cid}/activePermits/${jid}`).remove();
          continue;
        }
        if (jr.state === "completed" || jr.state === "refunded") {
          await ref(`contestGates/${cid}/activePermits/${jid}`).remove();
          continue;
        }
        if (["refund_pending", "recovery_required"].includes(jr.state) || now() - (jr.updatedAt || jr.ts || 0) >= JOIN_STALE_MS) {
          const recOut = await recoverJoinRecord(cid, jid);
          if (recOut.state === "recovery_required") {
            fail("aborted", "joins_in_progress");
          }
        } else {
          // عملية مشاركة بدأت قبل الإغلاق وما زالت تعمل بنشاط -> ننتظرها ولا نستبعدها
          fail("aborted", "joins_in_progress");
        }
      }

      // إعادة الفحص بعد التصريف: يجب أن تكون activePermits فارغة تمامًا
      const remainingPermits = (await ref(`contestGates/${cid}/activePermits`).get()).val() || {};
      if (Object.keys(remainingPermits).length > 0) {
        fail("aborted", "joins_in_progress");
      }

      // 3) الانتقال الذري للبوابة إلى drawing وإصدار Fencing Token جديد
      let myFenceToken = 0;
      let enterDrawing = false;
      await ref(`contestGates/${cid}`).transaction((cur) => {
        if (!cur || cur.state === "completed") return undefined;
        if (cur.activePermits && Object.keys(cur.activePermits).length > 0) return undefined;
        if (cur.state === "drawing") {
          if (existingLock && now() - (existingLock.ts || 0) < STALE_LOCK_TTL_MS) return undefined;
        }
        myFenceToken = (cur.fenceToken || 1) + 1;
        enterDrawing = true;
        return { ...cur, state: "drawing", fenceToken: myFenceToken, drawingAt: now() };
      });
      if (!enterDrawing) fail("aborted", "draw_in_progress");

      // 4) الاستحواذ على قفل السحب بـ Fencing Token
      let lockAcquired = false;
      await ref(`drawLocks/${cid}`).transaction((cur) => {
        if (cur === null) {
          lockAcquired = true;
          return { by: a.uid, ts: now(), state: "drawing", fenceToken: myFenceToken };
        }
        if (cur.state === "done" || cur.pendingResult) {
          lockAcquired = false;
          return undefined;
        }
        if (now() - (cur.ts || 0) >= STALE_LOCK_TTL_MS) {
          lockAcquired = true;
          return { by: a.uid, ts: now(), state: "drawing", fenceToken: myFenceToken };
        }
        lockAcquired = false;
        return undefined;
      });
      if (!lockAcquired) fail("aborted", "draw_in_progress");

      let resultStoredInLock = false;
      try {
        let secret = (await ref(`drawSecrets/${cid}`).get()).val();
        let commitMode = "pre_committed";
        if (!secret || !secret.seed) {
          const s = crypto.randomBytes(32).toString("hex");
          secret = { seed: s, seedCommit: h(s), createdAt: now() };
          commitMode = "draw_time";
          await ref(`drawSecrets/${cid}`).set(secret);
          await ref(`${p}/seedCommit`).set(secret.seedCommit);
        }

        const roundId = "R_" + h(cid + ":" + secret.seedCommit).slice(0, 12).toUpperCase();
        const drawId = "D_" + h(cid + ":" + secret.seedCommit).slice(0, 12).toUpperCase();

        // لقطة المشاركين الثابتة بعد إغلاق البوابة
        const tk = (await ref(`tickets/${cid}`).get()).val() || {};
        let list = Object.entries(tk)
          .map(([id, t]) => ({ id, uid: t.uid, name: t.name, weight: Number.isInteger(t.weight) && t.weight > 0 ? t.weight : 0 }))
          .filter((t) => t.weight > 0)
          .sort((x, y) => (x.id < y.id ? -1 : 1));

        if (!list.length) fail("failed-precondition", "no_entries");

        let attendanceOverride = false;
        let overrideReason = null;
        if (c.attendanceRequired === true) {
          const att = (await ref(`attendees/${cid}`).get()).val() || {};
          const attendingList = list.filter((t) => Boolean(att[t.uid]));
          if (attendingList.length > 0) {
            list = attendingList;
          } else if (d.overrideAttendance === true) {
            overrideReason = needReason(d);
            attendanceOverride = true;
          } else {
            fail("failed-precondition", "no_attending_entries");
          }
        }

        const totalW = list.reduce((s, t) => s + t.weight, 0);
        const ticketsHash = h(JSON.stringify(list.map((t) => [t.id, t.uid, t.weight])));
        const finalSeed = h(`${secret.seed}:${ticketsHash}:${cid}`);
        const r = BigInt("0x" + finalSeed) % BigInt(totalW);

        let acc = 0n;
        let win = list[list.length - 1];
        for (const t of list) {
          acc += BigInt(t.weight);
          if (r < acc) {
            win = t;
            break;
          }
        }

        const winnerName = win.name || (await ref(`users/${win.uid}/name`).get()).val() || "";
        const drawnAt = now();
        const proof = clean({
          algorithm: "seedCommit=sha256(seed); finalSeed=sha256(seed+':'+ticketsHash+':'+contestId); index=BigInt('0x'+finalSeed)%totalWeight",
          commitMode,
          seedCommit: secret.seedCommit,
          seed: secret.seed,
          finalSeed,
          ticketsHash,
          contestId: cid,
          roundId,
          drawId,
          ticketCount: list.length,
          totalWeight: totalW,
          randomIndex: r.toString(),
          winningTicket: win.id,
          drawnAt,
          drawnBy: a.uid,
          attendanceOverride,
          overrideReason,
        });

        const publicDraw = { title: c.title || "", prize: c.prize || "", winnerName, winnerMask: maskUid(win.uid), roundId, drawId, ts: drawnAt, proof };
        const adminDraw = { ...publicDraw, winner: win.uid };

        // التحقق من Fencing Token قبل حفظ النتيجة الموحدة في القفل
        let fenceOk = false;
        await ref(`drawLocks/${cid}`).transaction((cur) => {
          if (!cur || cur.fenceToken !== myFenceToken) return undefined;
          fenceOk = true;
          return { ...cur, state: "finalizing", seedCommit: secret.seedCommit, roundId, drawId, pendingResult: { publicDraw, adminDraw, drawId, fenceToken: myFenceToken } };
        });
        if (!fenceOk) fail("aborted", "fencing_token_mismatch");
        resultStoredInLock = true;

        const fin = await finalizeDrawResult(cid, myFenceToken);
        return { target: `draws/${cid}`, before: null, after: { winner: win.uid, roundId, drawId, proof }, res: { winnerName: fin.winnerName, roundId: fin.roundId } };
      } catch (err) {
        if (!resultStoredInLock) {
          await ref(`drawLocks/${cid}`).remove().catch(() => {});
          await ref(`contestGates/${cid}`).transaction((cur) => (cur && cur.fenceToken === myFenceToken ? { ...cur, state: "closing" } : cur)).catch(() => {});
        }
        throw err;
      }
    },
  },
  runRecovery: {
    lv: 2,
    run: async () => {
      const summary = await runAllRecoveries();
      return { target: "recoveryQueue", before: null, after: summary, res: summary };
    },
  },
  saveOffer: {
    lv: 2,
    run: async ({ d, opId }) => {
      const f = {
        title: text(d.title, 100, true),
        desc: text(d.desc, 500),
        cond: text(d.cond, 200),
        bonus: intIn(Number(d.bonus) || 0, 0, 1000000),
        bonusType: d.bonusType === "percent" ? "percent" : "fixed",
        triggerType: ["topup", "contest", "manual_claim"].includes(d.triggerType) ? d.triggerType : "manual_claim",
        minAmount: intIn(Number(d.minAmount) || 0, 0, 1000000),
        start: optTime(d.start),
        end: optTime(d.end),
        active: d.active !== false,
      };
      const edit = !!d.id;
      const id = edit ? idParam(d.id) : "o_" + h(opId).slice(0, 16);
      const p = `offers/${id}`;
      const before = (await ref(p).get()).val();
      if (edit && !before) fail("not-found", "not-found");
      if (edit) await ref(p).update(f);
      else await createIfAbsent(p, f);
      return { target: p, before, after: f, res: { id } };
    },
  },
  deleteOffer: {
    lv: 2,
    run: async ({ d }) => {
      const id = idParam(d.id), p = `offers/${id}`, before = (await ref(p).get()).val();
      if (!before) fail("not-found", "not-found");
      await ref(p).remove();
      return { target: p, before, after: null, res: {} };
    },
  },
  approveReferral: {
    lv: 2,
    run: async ({ d, a }) => {
      const tu = idParam(d.uid);
      const p = `refs/${tu}`;
      const before = (await ref(p).get()).val();
      if (!before) fail("not-found", "not-found");
      if (before.status === "completed" || before.status === "success") fail("failed-precondition", "bad_state");
      const cfg = (await ref("config/referral").get()).val() || {};
      const rewardCoins = d.reward !== undefined ? intIn(Number(d.reward), 0, 100000) : intInOrZero(cfg.rewardCoins, 100000);
      const t = await transition(p, ["pending", "rejected", "failed_recoverable", "reward_reserved", "reward_applied", "finalizing"], {
        status: "reward_reserved",
        stepTs: now(),
        flagged: null,
      });
      if (!t.ok) fail("failed-precondition", "bad_state");

      if (rewardCoins > 0 && before.by && before.by !== tu && !before.referrerCredited) {
        let balBefore = 0;
        const cw = await wallet(before.by, (w) => {
          const k = "ref_" + tu;
          if (w.ops[k]) return "dup";
          balBefore = w.balance;
          w.ops[k] = now();
          w.promoBalance += rewardCoins;
          return "ok";
        });
        if (cw.out !== "ok" && cw.out !== "dup") fail("internal", "wallet_failed");
        await ref(p).update({ referrerCredited: true, status: "reward_applied", stepTs: now() });
        if (cw.out === "ok") {
          await recordTxDurable(before.by, `ref_${tu}`, {
            type: "referral_reward",
            coins: rewardCoins,
            balanceBefore: balBefore,
            balanceAfter: cw.w.balance,
            note: `مكافأة إحالة معتمدة (${tu})`,
            reason: text(d.reason, 300) || "اعتماد إحالة",
            actor: a.uid,
            refId: tu,
          });
          await ref(`referralStats/${before.by}`).transaction((s) => {
            const cur = s ? { ...s } : { count: 0, rewards: 0 };
            cur.finalizedOps = { ...(cur.finalizedOps || {}) };
            if (cur.finalizedOps[tu]) return cur;
            cur.finalizedOps[tu] = now();
            cur.count = (cur.count || 0) + 1;
            cur.rewards = (cur.rewards || 0) + rewardCoins;
            return cur;
          });
          try { await notifyUser(before.by, `ref_${tu}`, "🎁 مكافأة إحالة!", `تم اعتماد إحالتك وإضافة ${rewardCoins} عملة ترويجية.`); } catch (_) {}
        }
      }
      await ref(p).update({ status: "completed", reward: rewardCoins, approvedBy: a.uid, rewardedAt: now(), completedAt: now() });
      return { target: p, before, after: { status: "completed", reward: rewardCoins }, res: {} };
    },
  },
  rejectReferral: {
    lv: 2,
    run: async ({ d, a }) => {
      const tu = idParam(d.uid), p = `refs/${tu}`;
      const reason = needReason(d);
      const t = await transition(p, ["pending", "failed_recoverable", "reward_reserved"], { status: "rejected", rejectedBy: a.uid, rejectedAt: now(), flagged: reason });
      if (!t.exists) fail("not-found", "not-found");
      if (!t.ok) fail("failed-precondition", "bad_state");
      return { target: p, before: { status: "pending" }, after: { status: "rejected", flagged: reason }, res: {} };
    },
  },
  sendNotification: {
    lv: 1,
    run: async ({ d, a, opId }) => {
      const title = text(d.title, 100, true), body = text(d.body, 1000, true), tg = d.target;
      const val = typeof d.value === "string" ? d.value.trim() : "";
      let uids = null;
      if (tg === "user") {
        idParam(val);
        if (!(await ref(`users/${val}`).get()).exists()) fail("not-found", "not-found");
        uids = [val];
      } else if (tg === "contest") {
        idParam(val);
        uids = Object.keys((await ref(`entries/${val}`).get()).val() || {});
      } else if (tg === "withdrawals" || tg === "topups") {
        uids = Object.keys((await ref(tg).get()).val() || {});
      } else if (tg !== "all") {
        fail("invalid-argument", "invalid-argument");
      }

      const key = "n_" + opId.replace(/[^A-Za-z0-9_-]/g, "");
      const rec = { ts: now(), title, body, by: a.uid };
      const up = {};
      if (tg === "all") up[`notifications/all/${key}`] = rec;
      else uids.forEach((u) => (up[`notifications/${u}/${key}`] = rec));
      if (Object.keys(up).length > 5000) fail("invalid-argument", "too_many_recipients");
      await sendTo(up);

      if (tg !== "all" && uids && uids.length <= 50) {
        await Promise.all(uids.map((u) => sendWebPushToUser(u, { title, body }).catch(() => {})));
      }
      return { target: "notifications/" + tg, before: null, after: { title, recipients: tg === "all" ? "all" : uids.length }, res: { recipients: tg === "all" ? null : uids.length } };
    },
  },
  setConfig: {
    lv: 3,
    run: async ({ d }) => {
      const payment = text(d.payment, 500);
      const whatsapp = text(d.whatsapp, 20);
      if (whatsapp && !/^\d{8,15}$/.test(whatsapp)) fail("invalid-argument", "invalid-argument");
      const before = (await ref("config").get()).val() || {};
      const patch = { payment, whatsapp };

      if (d.packages && typeof d.packages === "object") {
        const cleanPk = {};
        for (const [pkId, pk] of Object.entries(d.packages)) {
          if (!ID_RE.test(pkId) && !/^p\d+$/.test(pkId)) continue;
          if (pk && Number.isInteger(Number(pk.amount)) && Number(pk.amount) > 0 && Number.isInteger(Number(pk.coins)) && Number(pk.coins) > 0) {
            cleanPk[pkId] = { amount: Number(pk.amount), coins: Number(pk.coins) };
          }
        }
        patch.packages = cleanPk;
      }

      if (d.referral && typeof d.referral === "object") {
        patch.referral = {
          enabled: d.referral.enabled === true,
          conditionType: ["first_topup", "first_contest", "manual"].includes(d.referral.conditionType) ? d.referral.conditionType : "first_topup",
          minTopupAmount: intInOrZero(d.referral.minTopupAmount, 100000),
          rewardCoins: intInOrZero(d.referral.rewardCoins, 100000),
          referredBonusCoins: intInOrZero(d.referral.referredBonusCoins, 100000),
          maxRewardsPerUser: Number.isInteger(Number(d.referral.maxRewardsPerUser)) && Number(d.referral.maxRewardsPerUser) > 0 ? Number(d.referral.maxRewardsPerUser) : 100,
          promoWithdrawable: d.referral.promoWithdrawable === true,
        };
      }

      if (typeof d.vapidPublicKey === "string") {
        patch.vapidPublicKey = text(d.vapidPublicKey, 200);
      }

      await ref("config").update(clean(patch));
      return { target: "config", before: { payment: before.payment || null, whatsapp: before.whatsapp || null }, after: patch, res: {} };
    },
  },
  setTelegramAdmin: {
    lv: 3,
    run: async ({ d, a }) => {
      const tgId = text(d.telegramId, 32, true);
      if (!/^\d{5,20}$/.test(tgId)) fail("invalid-argument", "invalid-argument");
      if (d.remove === true) {
        await ref(`telegramAdmins/${tgId}`).remove();
        return { target: `telegramAdmins/${tgId}`, before: { active: true }, after: null, res: {} };
      }
      const tu = idParam(d.uid);
      const rec = await admin.auth().getUser(tu).catch(() => null);
      const role = rec && (rec.customClaims || {}).role;
      if (!rec || !ROLE[role] || ROLE[role] < 2) fail("failed-precondition", "target_not_admin");
      const val = { uid: tu, role, linkedBy: a.uid, linkedAt: now() };
      await ref(`telegramAdmins/${tgId}`).set(val);
      return { target: `telegramAdmins/${tgId}`, before: null, after: val, res: {} };
    },
  },
  setUserStatus: {
    lv: (d) => (d.s === "suspended" ? 1 : 2),
    run: async ({ d, a }) => {
      const tu = idParam(d.uid), s = d.s;
      if (!["active", "suspended", "banned"].includes(s)) fail("invalid-argument", "invalid-argument");
      if (tu === a.uid) fail("permission-denied", "self_status");
      let tr;
      try {
        tr = await admin.auth().getUser(tu);
      } catch (e) {
        fail("not-found", "not-found");
      }
      const tl = ROLE[(tr.customClaims || {}).role] || 0;
      if (tl >= a.lv) fail("permission-denied", "higher_role");
      const p = `users/${tu}/status`, before = (await ref(p).get()).val();
      await ref(p).set(s === "active" ? null : s);
      return { target: `users/${tu}`, before: { status: before || "active" }, after: { status: s }, res: {} };
    },
  },
};

async function logDenied(req) {
  const uid = authUid(req);
  const rec = await admin.auth().getUser(uid).catch(() => null);
  if (rec && ROLE[(rec.customClaims || {}).role]) return { ok: true };
  const r = await ref(`rateLimits/denied/${uid}`).transaction((cur) => (cur === null || now() - cur > 60000 ? now() : undefined));
  if (r.committed) {
    await adminLog({ uid, name: (rec && (rec.displayName || rec.email)) || "" }, "denied_login", "admin.html", null, null, "محاولة دخول لوحة الإدارة بحساب غير مصرح", null, "denied");
  }
  return { ok: true };
}

exports.adminAction = onCall(callOpts(), async (req) => {
  const uid = authUid(req);
  const d = req.data || {};
  const action = d.action;
  if (action === "logDenied") return logDenied(req);
  const op = typeof action === "string" && Object.prototype.hasOwnProperty.call(OPS, action) ? OPS[action] : null;
  if (!op) fail("invalid-argument", "invalid-argument");

  await rateLimit("admin", uid, 60, 60000);
  const rec = await admin.auth().getUser(uid).catch(() => null);
  const lv = rec && !rec.disabled ? ROLE[(rec.customClaims || {}).role] || 0 : 0;
  const a = { uid, lv, name: (rec && (rec.displayName || rec.email)) || uid };
  const need = typeof op.lv === "function" ? op.lv(d) : op.lv;
  if (lv < need) {
    if (lv > 0) await adminLog(a, action, null, null, null, "صلاحية غير كافية", d.opId, "denied").catch(() => {});
    fail("permission-denied", "permission-denied");
  }

  const opId = reqIdOf(d, "opId");
  const claim = await claimOp(opId, uid, action);
  if (claim.done) return { ok: true, ...(claim.result || {}), duplicate: true };
  try {
    const o = await op.run({ d, a, opId });
    const result = clean({ ok: true, ...(o.res || {}) });
    await adminLog(a, action, o.target, o.before, o.after, d.reason, opId);
    await ref(`adminOps/${opId}`).update({ state: "done", result, doneAt: now() });
    return result;
  } catch (e) {
    await ref(`adminOps/${opId}`).remove().catch(() => {});
    if (e instanceof HttpsError) throw e;
    console.error(action, e);
    throw new HttpsError("internal", "internal", { reason: "internal" });
  }
});

/* =====================================================================
 *  دمج بوت Telegram (Webhook آمن)
 * ===================================================================== */
function safeEqualStr(a, b) {
  const ba = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  if (ba.length !== bb.length || ba.length === 0) return false;
  return crypto.timingSafeEqual(ba, bb);
}

async function tgReply(chatId, textMsg, replyMarkup = null) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token) return;
  await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      chat_id: chatId,
      text: textMsg,
      ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
    }),
  }).catch(() => {});
}

exports.telegramWebhook = onRequest(async (req, res) => {
  if (req.method !== "POST") return res.status(405).send("Method Not Allowed");
  const expectedSecret = process.env.TELEGRAM_WEBHOOK_SECRET;
  const providedSecret = req.get("x-telegram-bot-api-secret-token") || "";
  if (!expectedSecret || !safeEqualStr(providedSecret, expectedSecret)) {
    return res.status(403).json({ ok: false, error: "unauthorized" });
  }

  const update = req.body || {};
  const cb = update.callback_query;
  const msg = update.message;
  const from = cb ? cb.from : msg ? msg.from : null;
  const chatId = cb && cb.message ? cb.message.chat.id : msg ? msg.chat.id : null;
  if (!from || !chatId) return res.status(200).json({ ok: true });

  const tgId = String(from.id);
  const link = (await ref(`telegramAdmins/${tgId}`).get()).val();
  if (!link || !link.uid) {
    await adminLog({ uid: `tg:${tgId}`, name: from.username || tgId }, "denied_telegram", "telegramWebhook", null, null, "محاولة استخدام بوت Telegram بدون صلاحية", null, "denied").catch(() => {});
    await tgReply(chatId, "⛔ حساب Telegram هذا غير مرتبط بحساب إدارة مصرح به.");
    return res.status(200).json({ ok: true });
  }

  const authUser = await admin.auth().getUser(link.uid).catch(() => null);
  const lv = authUser && !authUser.disabled ? ROLE[(authUser.customClaims || {}).role] || 0 : 0;
  if (lv < 2) {
    await tgReply(chatId, "⛔ صلاحيات حسابك الإداري غير كافية.");
    return res.status(200).json({ ok: true });
  }
  const adminObj = { uid: link.uid, lv, name: authUser.displayName || authUser.email || link.uid };

  if (cb && cb.data) {
    const [act, tu, tid] = String(cb.data).split(":");
    const opId = `tg_${h(cb.id).slice(0, 20)}`;
    if (act === "review_topup") {
      const rec = (await ref(`topups/${tu}/${tid}`).get()).val();
      if (!rec) {
        await tgReply(chatId, "الطلب غير موجود.");
      } else {
        await tgReply(
          chatId,
          `📋 مراجعة طلب الشحن ${tid}\nالمستخدم: ${tu}\nالمبلغ: ${rec.amount} ج\nالعملات: ${rec.coins}\nالحالة: ${rec.status}`,
          rec.status === "pending"
            ? {
                inline_keyboard: [[
                  { text: "✅ تأكيد وصول المبلغ واعتماد", callback_data: `confirm_approve_topup:${tu}:${tid}` },
                  { text: "❌ رفض الطلب", callback_data: `reject_topup:${tu}:${tid}` },
                ]],
              }
            : null
        );
      }
      return res.status(200).json({ ok: true });
    }

    if (act === "confirm_approve_topup" || act === "reject_topup") {
      const actionName = act === "confirm_approve_topup" ? "approveTopup" : "rejectTopup";
      const claim = await claimOp(opId, adminObj.uid, actionName).catch((e) => ({ err: e }));
      if (claim.err || claim.done) {
        await tgReply(chatId, "⚠️ تم تنفيذ هذا الأمر مسبقًا.");
        return res.status(200).json({ ok: true });
      }
      try {
        const d = actionName === "approveTopup" ? { uid: tu, id: tid, ok: true, reason: `اعتماد عبر Telegram (${tgId})` } : { uid: tu, id: tid, reason: `رفض عبر Telegram (${tgId})` };
        const o = await OPS[actionName].run({ d, a: adminObj, opId });
        const result = clean({ ok: true, ...(o.res || {}) });
        await adminLog(adminObj, actionName, o.target, o.before, o.after, d.reason, opId, "ok", { channel: "telegram", tgId });
        await ref(`adminOps/${opId}`).update({ state: "done", result, doneAt: now() });
        await tgReply(chatId, actionName === "approveTopup" ? `✅ تم اعتماد الطلب ${tid} وإضافة العملات بنجاح.` : `❌ تم رفض الطلب ${tid}.`);
      } catch (e) {
        await ref(`adminOps/${opId}`).remove().catch(() => {});
        await tgReply(chatId, `⚠️ تعذر التنفيذ: ${e.message || "خطأ"}`);
      }
      return res.status(200).json({ ok: true });
    }
  }

  if (msg) {
    const txt = (msg.text || "").trim();
    if (msg.photo || msg.document) {
      await tgReply(chatId, "ℹ️ لا يتم اعتماد أي عملية بمجرد وصول صورة أو رسالة. استخدم /pending لمراجعة الطلبات وتأكيد وصول المبلغ فعليًا.");
      return res.status(200).json({ ok: true });
    }
    if (txt === "/pending") {
      const allTp = (await ref("topups").get()).val() || {};
      const pend = [];
      for (const [u, map] of Object.entries(allTp)) {
        for (const [id, v] of Object.entries(map || {})) {
          if (v.status === "pending") pend.push({ u, id, ...v });
        }
      }
      if (!pend.length) {
        await tgReply(chatId, "لا توجد طلبات شحن معلقة حاليًا.");
      } else {
        const lines = pend.slice(0, 10).map((x) => `• ${x.id} — ${x.amount}ج (${x.coins} عملة) — ${x.u}`).join("\n");
        await tgReply(chatId, `⏳ طلبات الشحن المعلقة (${pend.length}):\n${lines}`);
      }
      return res.status(200).json({ ok: true });
    }
    await tgReply(chatId, "أوامر الإدارة المتاحة:\n/pending — عرض طلبات الشحن المعلقة\n(تأكيد الشحن يتم عبر أزرار المراجعة فقط بعد التحقق من وصول المبلغ).");
  }
  return res.status(200).json({ ok: true });
});

exports._internal = {
  OPS,
  rateLimit,
  evaluateReferralReward,
  applyAutoOffers,
  executeOfferGrant,
  recoverJoinRecord,
  finalizeDrawResult,
  runAllRecoveries,
  recordTxDurable,
  normalizeWallet,
};
