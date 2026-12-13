# تقرير تسليم المرحلة: Backend + تأمين Firebase

> **حالة الاختبار بصراحة:** الكود والاختبارات مكتوبة ومفحوصة صياغيًا فقط (`node --check`). **لم أشغّل Emulator ولم أنفذ أي اختبار** لأن بيئة التنفيذ عندي لا تسمح بتثبيت الحزم. لذلك **لا أدّعي أن أي عملية آمنة قبل أن يمر `npm test`**. لم أنشر شيئًا ولم أنفذ أي عملية مالية.

## 1) الملفات الجديدة
| الملف | الغرض |
|---|---|
| `functions/index.js`, `functions/package.json` | الـ Backend (Cloud Functions v2 + Admin SDK) |
| `functions/.env.demo-bagnaeh` | رابط قاعدة بيانات الـ Emulator فقط (لا يؤثر على الإنتاج) |
| `database.rules.json` | قواعد Realtime Database |
| `firebase.json`, `.firebaserc` | ربط functions والقواعد (لم يكن لديك firebase.json في الملفات المرسلة؛ لو عندك واحد فيه Hosting ادمجه ولا تستبدله) |
| `scripts/grant-superadmin.js` | منح/سحب دور إداري |
| `tests/security.test.js`, `package.json` | الاختبارات العشرة على Emulator |
| `PROMPT_FOR_ASSISTANT.md` | برومبت للمساعد الشخصي لإكمال ما يحتاج حساب Google/Cloud |

## 2) الملفات المعدّلة
`admin.html`: تعديلان بسيطان فقط (لا تغيير في التصميم أو الميزات): قراءات لوحة التحكم وتفاصيل المستخدم صارت تتحمل رفض الصلاحية (`.catch(()=>null)`) حتى لا تنهار صفحتا «لوحة التحكم» و«تفاصيل المستخدم» للمشرف (moderator) الذي لا يملك قراءة البيانات المالية. `index_1.html` لم يتغير.

## 3) الدوال
**للموقع** (تتوافق مع استدعاءات `index_1.html`: ترسل `reqId` وترجع `ok:true` وسبب الخطأ في `details.reason` بنفس أسماء `ERR`):
- `createTopupRequest({packageId})` → ينشئ `topups/{uid}/{T…}` بحالة pending فقط، لا يلمس الرصيد. الباقات من `config/packages` (وإن لم تُضبط تُستخدم نفس الباقات الافتراضية للموقع p10…p200). حد 5 طلبات معلقة. رقم الطلب مشتق من reqId فالتكرار يرجع نفس الطلب.
- `requestWithdrawal({coins,wallet})` → تحقق من الحساب والحد الأدنى 500 ومضاعفات 100 والمحفظة (10–15 رقم). يحسب الإجمالي والرسوم (1 ج) والصافي على الخادم. **يحجز** `held` ولا يخصم `balance`. طلب نشط واحد فقط (`activeWd`) داخل نفس transaction.
- `joinContest({contestId,chances})` → يتحقق من الحالة والموعد وعدم وجود سحب، السعر من قاعدة البيانات، الرصيد المتاح (`balance-held`)، وسقف الفرص (`contest.maxPerUser` أو 100). الخصم + عدّاد الفرص + علامة التكرار في transaction واحدة على المحفظة، ثم يكتب تذكرة مستقلة لكل فرصة في `tickets/{contestId}` (weight=1).
- `adminAction({action, opId, …})` → كل العمليات الـ17 (انظر الجدول).

**دورة الشحن:** `pending → approved|rejected`. الاعتماد: انتقال الحالة ذريًا ثم إضافة العملات بعلامة `tp_{id}` داخل المحفظة (لا إضافة مرتين مهما تكرر الاستدعاء، ولا اعتماد بعد الرفض).
**دورة السحب:** `pending → accepted → paid`؛ الرفض من pending/accepted يفك الحجز؛ `wdPaid` فقط يخصم نهائيًا (مرة واحدة بعلامة `wp_{id}`) ويكتب سجل `tx`.
**السحب العشوائي:** `crypto.randomBytes(32)` على الخادم، أوزان التذاكر، البذرة تُحفظ في `drawLocks` فالنتيجة ثابتة عند الاستئناف، وتُنشر `draws/{id}` بدليل تحقق (seed, ticketsHash, randomIndex, winningTicket). `createIfAbsent` + القفل يمنعان السحب مرتين، والقواعد تمنع أي كتابة عميل في `draws`.

| العملية | أقل دور |
|---|---|
| sendNotification, setUserStatus(suspended) | moderator |
| approveTopup, rejectTopup, wdAccept, wdReject, wdPaid, wdNote, adjustCoins, saveContest, contestStatus, extendContest, drawContest, saveOffer, deleteOffer, setUserStatus(banned/active) | admin |
| setConfig | superadmin |
| logDenied | أي مستخدم مسجل (محدود بمرة/دقيقة) |

الدور يُقرأ من سجل المستخدم في Auth لحظة التنفيذ (فسحب الدور يسري فورًا على الدوال). لا يمكن لأحد إعطاء نفسه دورًا (لا توجد دالة لذلك). المدير لا يعدّل رصيد نفسه ولا يحظر من هو بدرجته أو أعلى. كل عملية تُسجَّل في `adminLog` (مسؤول، عملية، قبل، بعد، وقت، سبب، opId) ويُمنع تكرارها بـ `opId`.

## 4) قواعد Firebase (ملخص `database.rules.json`)
الافتراضي `.read:false/.write:false` ولا كتابة من العملاء إلا: إنشاء ملفك الشخصي مرة واحدة، تحديث `lastSeen`، وإنشاء `refClaims/{uid}` مرة واحدة (كما يفعل الموقع). القراءة: بيانات المستخدم لنفسه فقط (`wallets/balance`, `tx`, `topups`, `withdrawals`, `myEntries`, `notifications`, `referralStats`)؛ العام: `contests, offers, draws, config`؛ المشرف: `users, refs`؛ المدير: كل البيانات المالية و`entries, tickets, adminLog`. كل ما عدا ذلك (`adminOps, drawLocks, contestCounters, rateLimits`) مغلق للعملاء تمامًا.

## 5) إعداد حساب المدير
```
export GOOGLE_APPLICATION_CREDENTIALS=/مسار/خارج/المشروع/serviceAccount.json
node scripts/grant-superadmin.js <UID> superadmin
```
الـ UID تأخذه من صفحة «حسابي» في الموقع (زر نسخ UID) بعد دخول حساب جوجل المطلوب. يسحب الدور: `… <UID> none`. ثم تسجيل خروج/دخول.

## 6) الأوامر
```
npm run install:all        # تثبيت الحزم (الجذر + functions)
npm test                   # Emulator: 10 اختبارات
firebase deploy --only database,functions --project bagnaeh-47972   # النشر (يتطلب Blaze)
```

## 7) قرارات وتعارضات ونقاط مفتوحة
- **حدود موجودة في الواجهة:** `config.packages` غير قابلة للتعديل من لوحة الإدارة (setConfig يحفظ `payment` و`whatsapp` فقط)، اضبطها من Console. لا تضع أسرارًا في `config` فهو عام.
- **`draws/{id}` عام** والواجهة تقرأ منه `winner` (UID) و`proof`؛ لذلك UID الفائز عام. لو لا تريد ذلك لازم تعديل واجهة الإدارة.
- **الإحالات:** الموقع يكتب `refClaims` فقط، ولم يُطلب إنشاء دالة معالجة الإحالات (`refs`, `referralStats`)؛ لا يوجد تنفيذ لها بعد. كذلك `offers.bonus` للعرض فقط.
- **المشرف (moderator)** لا يقرأ البيانات المالية؛ لوحة التحكم تعرض له أصفارًا لها.
- **مراحل مفتوحة:** (أ) توكن الدخول يحتفظ بالدور القديم حتى ساعة في **قواعد القراءة** (الدوال لا تتأثر). (ب) لم تُفعَّل App Check ولا حد معدل عام للدوال. (ج) جدول `ops` في المحفظة ينمو ببطء (مفتاح لكل عملية). (د) السحب العشوائي: مشاركة جارية لحظة الإغلاق قد تتأخر تذكرتها عن لقطة السحب؛ ثبّت ذلك بإغلاق المسابقة قبل السحب بدقيقة. (هـ) طلب سحب بحجز بلا سجل يتحرر تلقائيًا بعد دقيقة عند المحاولة التالية.
- **لم يُعدّ بعد:** كل ما في `PROMPT_FOR_ASSISTANT.md` (Blaze، النشر، UID المدير، الباقات، ملف Service Account، تشغيل الاختبارات).
