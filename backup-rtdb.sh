#!/usr/bin/env bash
# نسخ احتياطي آمن لقاعدة بيانات Firebase Realtime Database
# الاستخدام: ./scripts/backup-rtdb.sh [PROJECT_ID] [BACKUP_DIR]
set -euo pipefail

PROJECT_ID="${1:-bagnaeh-47972}"
BACKUP_DIR="${2:-./backups}"
TS="$(date +%Y%m%d_%H%M%S)"
OUT_FILE="${BACKUP_DIR}/rtdb_${PROJECT_ID}_${TS}.json.gz"

mkdir -p "${BACKUP_DIR}"
echo "بدء النسخ الاحتياطي للمشروع ${PROJECT_ID}..."
npx firebase-tools database:get / --project "${PROJECT_ID}" | gzip -9 > "${OUT_FILE}"
sha256sum "${OUT_FILE}" > "${OUT_FILE}.sha256"
echo "تم حفظ النسخة الاحتياطية: ${OUT_FILE}"
echo "بصمة التحقق: $(cat "${OUT_FILE}.sha256")"
