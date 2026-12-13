# مشروع «كل حاجة بجنيه» (Bagnaeh)

منصة مسابقات وسحوبات بالعملات (كل 100 عملة = 1 جنيه مصري) مبنية على Firebase Realtime Database وCloud Functions v2 وFirebase Hosting.

## هيكل المشروع
- `index_1.html`: واجهة المستخدم الرئيسية (شراء العملات، الاستبدال، المسابقات، المحفظة، الإحالات، العروض، الإشعارات، التحقق التشفيري من السحوبات).
- `admin.html`: لوحة الإدارة (ثلاث مستويات: `moderator` / `admin` / `superadmin`).
- `functions/index.js`: الخادم (Cloud Functions v2 + Admin SDK).
- `database.rules.json`: قواعد أمان Realtime Database.
- `firebase.json`: إعدادات Hosting وFunctions وRules وEmulators.
- `sw.js`: Service Worker لإشعارات Web Push (VAPID).
- `404.html`: صفحة الخطأ لموقع Hosting.
- `scripts/grant-superadmin.js`: سكربت منح أو سحب صلاحيات الإدارة.
- `scripts/backup-rtdb.sh`: سكربت النسخ الاحتياطي لقاعدة البيانات.
- `tests/local-integration.test.js`: اختبارات تكامل وأمان شاملة تعمل محليًا بـ Node.js.
- `tests/security.test.js`: اختبارات Firebase Emulator Suite.

## التثبيت والتشغيل المحلي
1. تثبيت الاعتماديات (يتطلب Node.js 20 وJava 17+ للـ Emulator):
   ```bash
   npm run install:all
   ```
2. تشغيل اختبارات التكامل المحلية:
   ```bash
   npm run test:local
   ```
3. تشغيل اختبارات Firebase Emulator Suite الكاملة:
   ```bash
   npm test
   ```

## إعداد المتغيرات والأسرار قبل النشر
1. انسخ `.env.example` إلى `functions/.env` واملأ القيم المطلوبة (أو استخدم Google Cloud Secret Manager للإنتاج):
   - `VAPID_PUBLIC_KEY` و`VAPID_PRIVATE_KEY` (توليد: `npx web-push generate-vapid-keys`).
   - `TELEGRAM_BOT_TOKEN` و`TELEGRAM_WEBHOOK_SECRET` (إذا كنت ستستخدم بوت Telegram).
   - `ENFORCE_APP_CHECK=true` (فقط بعد تفعيل App Check في Console وتمرير `window.BAGNAEH_APP_CHECK_KEY` في الواجهة).
2. منح صلاحية `superadmin` لأول حساب مدير:
   ```bash
   export GOOGLE_APPLICATION_CREDENTIALS=/path/to/outside/serviceAccount.json
   node scripts/grant-superadmin.js <ADMIN_UID> superadmin
   ```

## النشر على Firebase (يتطلب خطة Blaze)
```bash
firebase deploy --only database,functions,hosting --project bagnaeh-47972
```
> راجع `BACKUP_AND_RECOVERY.md` لإعداد النسخ الاحتياطي الدوري و`FINAL_REPORT.md` لتفاصيل التغييرات ونتائج الاختبارات.
