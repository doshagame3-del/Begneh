# خطة النسخ الاحتياطي والاسترداد — مشروع «كل حاجة بجنيه»

## 1. النسخ الاحتياطي الدوري لقاعدة البيانات
1. **النسخ التلقائي من Firebase (خطة Blaze):**
   - من Firebase Console → Realtime Database → **Backups** → فعّل النسخ اليومي التلقائي إلى Google Cloud Storage Bucket (يُحتفظ به 30 يومًا).
2. **النسخ اليدوي/المجدول عبر `scripts/backup-rtdb.sh`:**
   ```bash
   chmod +x scripts/backup-rtdb.sh
   ./scripts/backup-rtdb.sh bagnaeh-47972 /secure/backups/bagnaeh
   ```
   - يُنتج ملفًا مضغوطًا `.json.gz` مع ملف بصمة `.sha256`.
   - يُنصح بجدولته عبر `cron` يوميًا خارج مجلد المشروع ورفعه إلى Cloud Storage مقفل الصلاحيات.

## 2. آلية استعادة نسخة احتياطية
1. تحقّق أولًا من سلامة الملف:
   ```bash
   sha256sum -c rtdb_bagnaeh-47972_YYYYMMDD_HHMMSS.json.gz.sha256
   ```
2. **اختبار الاستعادة على الـ Emulator أولًا (إلزامي قبل لمس الإنتاج):**
   ```bash
   gunzip -c rtdb_bagnaeh-47972_YYYYMMDD_HHMMSS.json.gz > /tmp/restore_test.json
   firebase emulators:start --only database --import=/tmp/restore_dir
   # أو استيراد مباشر في المحاكي:
   npx firebase-tools database:set / /tmp/restore_test.json --project demo-bagnaeh --confirm
   ```
3. **الاستعادة في الإنتاج (عند الطوارئ القصوى فقط):**
   - أوقف المسابقات والعمليات الحساسة مؤقتًا (`status: paused`).
   - استعد المسار المتأثر فقط (وليس `/` بالكامل إلا للضرورة) لتفادي فقدان معاملات أحدث:
     ```bash
     npx firebase-tools database:set /<path> /tmp/partial.json --project bagnaeh-47972
     ```

## 3. حماية سجل المعاملات (`tx`) وسجل الإدارة (`adminLog`)
- قواعد `database.rules.json` تمنع أي كتابة أو تعديل أو حذف من المتصفح على `tx` و`adminLog`.
- داخل `functions/index.js`، تُكتب سجلات `tx` عبر `createIfAbsent` فقط (لا تعديل ولا حذف).

## 4. التعامل مع فشل العمليات الجزئية
- **المشاركة في المسابقات (`joinContest`):** تعتمد آلية حجز (`pendingJoins`) → تسجيل التذاكر → تثبيت (`jn`). عند أي فشل بين الخصم وتسجيل التذاكر، ينفّذ الخادم استردادًا تلقائيًا ويعيد `paidBalance` و`promoBalance` كما كانا.
- **طلبات السحب (`requestWithdrawal`):** إذا انقطع الاتصال بين حجز `held` وإنشاء سجل `withdrawals/{uid}/{wid}`، يتحرر الحجز اليتيم تلقائيًا بعد 60 ثانية عند المحاولة التالية، كما يتم فك الحجز فورًا عند فشل الإنشاء.

## 5. سجلات المراقبة والأخطاء
- راجع Cloud Functions Logs في Google Cloud Console (`Logging → Logs Explorer`) مع تفعيل تنبيهات (Alerting Policies) عند ارتفاع نسبة أخطاء `5xx` أو `internal` أو `ledger_mismatch`.
- راجع تبويب **سجل الإدارة** في `admin.html` دوريًا لمتابعة أي محاولات دخول غير مصرح بها (`denied_login` / `denied_telegram`).
