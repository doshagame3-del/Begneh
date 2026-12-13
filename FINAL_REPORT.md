# التقرير النهائي — معالجة الثغرات المالية والتزامن في مشروع «كل حاجة بجنيه» (Bagnaeh)

## 1. ملخص التعديلات والإصلاحات المعمارية
تمت مراجعة المشروع وتنفيذ الإصلاحات الجذرية على `functions/index.js` و`admin.html` و`tests/local-integration.test.js` مع الحفاظ التام على تصميم الموقع ولوحة الإدارة وتوافق المسارات والدوال دون حذف أي ميزة.

### أ) الإصلاحات الخمسة في `functions/index.js`
1. **إصلاح نظام الإحالات (`evaluateReferralReward` و`approveReferral`)**:
   - تطبيق آلة حالات صريحة: `pending` → `reward_reserved` → `reward_applied` → `finalizing` → `completed` (أو `failed_recoverable` عند التعثر).
   - فصل صرف المكافآت (`ref_{uid}` للمحيل و`ref_welcome_{uid}` للمحال) عن تثبيت `referralStats/{referrerUid}` وإغلاق الحالة إلى `completed`.
   - استخدام علامات تثبيت مستقلة (`statsCounted` و`finalizedOps[uid]`) بحيث لا تتكرر زيادة الإحصائيات أو صرف الرصيد عند إعادة المحاولة أو الاسترداد.
2. **آلة حالات المشاركة في المسابقات واسترداد الفشل (`joinContest` و`recoverJoinRecord`)**:
   - حفظ سجل كل مشاركة في `joinRecords/{cid}/{jid}` عبر مراحل: `reserved` → `debit_pending` → `debited` → `ticket_created` → `completed`، أو `refund_pending` → `refunded` / `recovery_required`.
   - عدم حذف أي تذكرة أو سجل مشاركة قبل تأكيد نجاح رد الرصيد إلى المحفظة ذريًا بمفتاح منع التكرار `ops["refund_join_" + jid]`.
   - عند فشل الاسترداد الفوري، يُرحَّل السجل إلى `recoveryQueue/joins` بحالة `recovery_required` ليتولى عامل الاسترداد (`runRecovery`) معالجته بأمان دون تكرار.
3. **إلغاء الاعتماد على المهلة الزمنية ومنع سباق `joinContest` مع `drawContest`**:
   - استبدال الاعتماد على `INFLIGHT_JOIN_TTL_MS` ببوابة إغلاق ذرية لكل مسابقة في `contestGates/{cid}` بحالات (`open` → `closing` → `drawing` → `completed`) و`fenceToken` و`activePermits`.
   - فور بدء الإغلاق أو السحب، تُرفض أي مشاركة جديدة مباشرةً؛ ويُمنع الانتقال إلى لقطة التذاكر النهائية (`drawing`) طالما توجد تصاريح مشاركة نشطة قيد التنفيذ (`joins_in_progress`)، مع استكمال المشاركات البطيئة التي أُنشئت تذاكرها قبل أخذ اللقطة النهائية.
4. **إزالة التجاهل الصامت لفشل سجلات المعاملات (`recordTxDurable`)**:
   - إزالة نمط `.catch(() => {})` عن كتابة `tx/{uid}/{txId}` في جميع العمليات المالية.
   - في حال نجاح تغيير الرصيد وفشل كتابة سجل المعاملة، يُسجَّل الفشل في `TX_LOG_FAILED` وتُحفظ البيانات الكاملة في `recoveryQueue/tx` ليُستكمل السجل لاحقًا عبر عامل الاسترداد دون تكرار الأثر المالي.
5. **تأمين السحب النهائي ورموز العزل (`drawContest` و`finalizeDrawResult`)**:
   - استخدام `fenceToken` في `drawLocks/{cid}` مع حفظ النتيجة القانونية الموحدة `pendingResult` (`publicDraw`, `adminDraw`, `drawId`, `fenceToken`) قبل التثبيت النهائي.
   - عدم تجاوز أي قفل سحب نشط غير منتهي الصلاحية، وإذا نجحت كتابة `draws/{cid}` وفشلت `drawsAdmin/{cid}` (أو العكس)، تُضاف المهمة إلى `recoveryQueue/draws` لإتمام التثبيت بنفس النتيجة والفائز تمامًا دون إعادة السحب.
6. **عامل الاسترداد الإداري (`runAllRecoveries` / `OPS.runRecovery`)**:
   - استرداد قوائم الانتظار (`recoveryQueue/tx`, `recoveryQueue/joins`, `recoveryQueue/draws`, `recoveryQueue/referrals`) وإتاحة تشغيله من لوحة الإدارة.

### ب) تحديث `admin.html`
- تحديث خريطة الحالات `ST` وفلاتر وأزرار جدول الإحالات `refs()` لدعم الحالات الجديدة (`completed`, `reward_reserved`, `reward_applied`, `finalizing`, `failed_recoverable`) مع التوافق مع `success` القديمة.

---

## 2. توافق المشروع مع خطة Firebase المجانية (Spark)
- **ما يعمل مجانًا على Spark**: استضافة الواجهات (`Hosting`)، مصادقة المستخدمين (`Authentication`)، قاعدة البيانات (`Realtime Database`) وقواعد الأمان (`database.rules.json`)، والاختبار المحلي عبر `Firebase Emulator Suite`.
- **ما يتطلب خطة Blaze**: نشر `Cloud Functions v2` (`functions/index.js`) والاتصال الخارجي من الخادم (Telegram Bot API وWeb Push) يتطلبان ترقية المشروع إلى خطة **Blaze** وفق قيود منصة Firebase الرسمية.
- **الالتزام الأمني**: لم تُنقل أي عملية مالية إلى المتصفح ولم تُضعف قواعد الأمان للالتفاف على قيود Spark.

---

## 3. نتائج الاختبارات الفعلية والتحقق
1. **فحص صياغة JavaScript (`node --check`)**: نجح للملفات `functions/index.js` و`tests/local-integration.test.js` و`tests/security.test.js`.
2. **فحص صحة JSON (`json.load`)**: نجح للملفات `database.rules.json` و`firebase.json` و`package.json` و`functions/package.json` و`.firebaserc`.
3. **اختبارات التكامل وحقن الفشل والتزامن المحلية (`node tests/local-integration.test.js`)**:
   - **النتيجة الفعلية**: **9 / 9 اختبار ناجح** على محاكي RTDB/Auth في الذاكرة داخل الصندوق الرملي، وشملت:
     - قراءة المحفظة ومنع التعديل المباشر.
     - فشل تسجيل `tx` بعد الشحن وإعادة استكماله عبر `recoveryQueue/tx` دون تكرار الأثر المالي.
     - فشل إشعار Telegram بعد حفظ طلب السحب دون فك الحجز، واسترداد الرصيد عند فشل إنشاء الطلب نفسه.
     - فشل تحديث `referralStats` بعد صرف الإحالة وإعادة المحاولة لإكماله دون تكرار الرصيد.
     - فشل رد رصيد مشاركة ملغاة واحتجازه في `recovery_required` ثم استرداده مرة واحدة فقط عبر `runRecovery`.
     - شمول مشاركة بطيئة (> 45 ثانية) في السحب عبر بوابة الإغلاق، ورفض المشاركات الجديدة بعد بدء الإغلاق.
     - رفض بدء السحب أثناء وجود تصريح مشاركة نشط (`joins_in_progress`).
     - استكمال التثبيت الجزئي للسحب عند فشل `drawsAdmin` بعد نجاح `draws` بنفس النتيجة تمامًا.
     - تشغيل عمليتي سحب متزامنتين دون إنتاج سحبين مختلفين.
4. **اختبارات Firebase Emulator Suite (`npm test`)**:
   - لم تُنفَّذ داخل بيئة الصندوق الرملي لأن الاتصال بالإنترنت وتثبيت حزم `npm` معطلان هنا؛ يجب تشغيل `npm run install:all && npm test` على جهازك قبل أي نشر فعلي.
