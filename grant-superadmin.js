#!/usr/bin/env node
"use strict";
/**
 * منح (أو سحب) دور إداري عبر Firebase Custom Claims.
 * يُشغَّل من جهازك الموثوق فقط — ليس جزءًا من الموقع ولا يُرفع على GitHub.
 *
 * الاستخدام:
 *   export GOOGLE_APPLICATION_CREDENTIALS=/مسار/آمن/خارج/المشروع/serviceAccount.json
 *   node scripts/grant-superadmin.js <UID> [superadmin|admin|moderator|none]
 *
 * بعد التنفيذ يجب على صاحب الحساب تسجيل الخروج ثم الدخول مجددًا ليصله التوكن الجديد.
 */
const readline = require("readline");
const admin = require("firebase-admin");

const [uid, roleArg = "superadmin"] = process.argv.slice(2);
const ROLES = ["superadmin", "admin", "moderator", "none"];
if (!uid || !ROLES.includes(roleArg)) {
  console.error("الاستخدام: node scripts/grant-superadmin.js <UID> [superadmin|admin|moderator|none]");
  process.exit(1);
}
if (!process.env.GOOGLE_APPLICATION_CREDENTIALS && !process.env.FIREBASE_AUTH_EMULATOR_HOST) {
  console.error("اضبط GOOGLE_APPLICATION_CREDENTIALS على ملف Service Account محفوظ خارج المشروع (أو استخدم الـ Emulator).");
  process.exit(1);
}
admin.initializeApp({ projectId: process.env.GCLOUD_PROJECT || "bagnaeh-47972" });

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const ask = (q) => new Promise((r) => rl.question(q, r));

(async () => {
  const user = await admin.auth().getUser(uid);
  console.log(`\nالحساب: ${user.displayName || "-"} <${user.email || "-"}>\nالدور الحالي: ${(user.customClaims || {}).role || "لا يوجد"}\nالدور الجديد: ${roleArg}\n`);
  const again = await ask("أعد كتابة الـ UID للتأكيد: ");
  if (again.trim() !== uid) { console.error("الـ UID غير مطابق. تم الإلغاء."); process.exit(1); }
  const claims = { ...(user.customClaims || {}) };
  if (roleArg === "none") delete claims.role; else claims.role = roleArg;
  await admin.auth().setCustomUserClaims(uid, claims);
  console.log("تم. اطلب من صاحب الحساب تسجيل الخروج والدخول من جديد.");
  rl.close();
})().catch((e) => { console.error("فشل:", e.message); process.exit(1); });
