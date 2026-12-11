// =============================================================================
// وحدة إدارة الوسائط ومخزن R2 — الجسر السحابي لمنظومة حجرية برس
// فحص بصمة SHA-256، الرفع المنظم، الاستبدال التلقائي (replaceKey)، والحذف الآمن
// =============================================================================

import {
  deleteMediaIndex,
  findMediaIndexByKey,
  getMediaIndexByHash,
  hasStaffPermission,
  isStaffAdmin,
  upsertMediaIndex,
} from './firestore-rest.js';

const DEFAULT_MAX_UPLOAD_BYTES = 15 * 1024 * 1024; // 15 ميجابايت
const SHA256_REGEX = /^[a-f0-9]{64}$/i;

// المجلدات المسموح بالرفع إليها داخل مخزن R2
const ALLOWED_FOLDERS = new Set([
  'posts',
  'covers',
  'dossiers',
  'live',
  'staff',
  'branding',
  'templates',
  'frames',
  'fonts',
  'chat',
  'support',
  'ads',
  'general',
]);

// مجلدات محصورة بالإدارة فقط (المطور أو مدير التحرير)
const ADMIN_ONLY_FOLDERS = new Set(['branding', 'fonts']);

// خريطة الأنواع المسموحة وامتداداتها المعتمدة
const ALLOWED_MIME_TYPES = {
  'image/webp': { ext: 'webp', group: 'image', adminOnly: false },
  'image/jpeg': { ext: 'jpg', group: 'image', adminOnly: false },
  'image/jpg': { ext: 'jpg', group: 'image', adminOnly: false },
  'image/png': { ext: 'png', group: 'image', adminOnly: false },
  'image/gif': { ext: 'gif', group: 'image', adminOnly: false },
  'image/avif': { ext: 'avif', group: 'image', adminOnly: false },
  'image/svg+xml': { ext: 'svg', group: 'image', adminOnly: true },
  'video/mp4': { ext: 'mp4', group: 'video', adminOnly: false },
  'video/webm': { ext: 'webm', group: 'video', adminOnly: false },
  'audio/mpeg': { ext: 'mp3', group: 'audio', adminOnly: false },
  'audio/mp4': { ext: 'm4a', group: 'audio', adminOnly: false },
  'audio/ogg': { ext: 'ogg', group: 'audio', adminOnly: false },
  'audio/webm': { ext: 'weba', group: 'audio', adminOnly: false },
  'audio/wav': { ext: 'wav', group: 'audio', adminOnly: false },
  'application/pdf': { ext: 'pdf', group: 'document', adminOnly: false },
  'font/woff2': { ext: 'woff2', group: 'font', adminOnly: true },
  'font/woff': { ext: 'woff', group: 'font', adminOnly: true },
  'font/ttf': { ext: 'ttf', group: 'font', adminOnly: true },
  'font/otf': { ext: 'otf', group: 'font', adminOnly: true },
  'application/font-woff2': { ext: 'woff2', group: 'font', adminOnly: true },
  'application/font-woff': { ext: 'woff', group: 'font', adminOnly: true },
  'application/x-font-ttf': { ext: 'ttf', group: 'font', adminOnly: true },
  'application/x-font-otf': { ext: 'otf', group: 'font', adminOnly: true },
};

// احتياطي لتحديد النوع من الامتداد لبعض متصفحات الهواتف عند رفع الخطوط
const EXTENSION_TO_MIME = {
  webp: 'image/webp',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  png: 'image/png',
  gif: 'image/gif',
  avif: 'image/avif',
  svg: 'image/svg+xml',
  mp4: 'video/mp4',
  webm: 'video/webm',
  mp3: 'audio/mpeg',
  m4a: 'audio/mp4',
  ogg: 'audio/ogg',
  wav: 'audio/wav',
  pdf: 'application/pdf',
  woff2: 'font/woff2',
  woff: 'font/woff',
  ttf: 'font/ttf',
  otf: 'font/otf',
};

/**
 * خطأ وسائط منضبط يحمل رمز HTTP ورمز خطأ واضح.
 */
export class MediaError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'MediaError';
    this.status = status;
    this.code = code;
  }
}

/**
 * التحقق من ربط مخزن R2 داخل Worker.
 */
function ensureBucket(env) {
  if (!env || !env.MEDIA_BUCKET) {
    throw new MediaError(
      500,
      'R2_BUCKET_NOT_BOUND',
      'مخزن الوسائط MEDIA_BUCKET غير مربوط في إعدادات Worker.'
    );
  }
  return env.MEDIA_BUCKET;
}

/**
 * بناء الرابط العام لملف مخزّن في R2.
 */
export function buildPublicMediaUrl(env, key) {
  const base = String(env?.R2_PUBLIC_URL || '').trim().replace(/\/+$/g, '');
  const cleanKey = String(key || '').replace(/^\/+/g, '');
  if (!base) {
    return `/${cleanKey}`;
  }
  const encodedKey = cleanKey
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/');
  return `${base}/${encodedKey}`;
}

/**
 * التحقق من سلامة مفتاح R2 ومنع محاولات اختراق المسار.
 */
export function sanitizeR2Key(rawKey) {
  if (typeof rawKey !== 'string') return '';
  const trimmed = rawKey.trim().replace(/^\/+/g, '');
  if (!trimmed || trimmed.length > 512) return '';
  if (trimmed.includes('..') || trimmed.includes('\\') || /[\u0000-\u001f\u007f]/.test(trimmed)) {
    return '';
  }
  return trimmed;
}

/**
 * استخراج اسم ملف آمن للرابط من الاسم الأصلي.
 */
function buildSafeSlug(originalName) {
  const baseName = String(originalName || 'file')
    .replace(/\.[^.]+$/, '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 36);

  return baseName || 'media';
}

/**
 * استخراج امتداد الملف بحروف صغيرة.
 */
function extractExtension(filename) {
  const name = String(filename || '').trim();
  const idx = name.lastIndexOf('.');
  if (idx < 0 || idx === name.length - 1) return '';
  return name.slice(idx + 1).toLowerCase().replace(/[^a-z0-9]/g, '');
}

/**
 * تحديد نوع MIME الفعلي والتحقق من اعتماده.
 */
function resolveAllowedMime(file, originalName) {
  const rawType = String(file?.type || '').split(';')[0].trim().toLowerCase();
  if (rawType && ALLOWED_MIME_TYPES[rawType]) {
    return { mime: rawType, meta: ALLOWED_MIME_TYPES[rawType] };
  }

  const ext = extractExtension(originalName || file?.name || '');
  const fallbackMime = EXTENSION_TO_MIME[ext];
  if (fallbackMime && ALLOWED_MIME_TYPES[fallbackMime]) {
    return { mime: fallbackMime, meta: ALLOWED_MIME_TYPES[fallbackMime] };
  }

  throw new MediaError(
    415,
    'UNSUPPORTED_MEDIA_TYPE',
    'صيغة الملف غير مدعومة في منظومة حجرية برس.'
  );
}

/**
 * حساب بصمة SHA-256 لبيانات الملف الثنائية.
 */
async function computeSha256Hex(arrayBuffer) {
  const hashBuffer = await crypto.subtle.digest('SHA-256', arrayBuffer);
  const bytes = new Uint8Array(hashBuffer);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * التحقق من صلاحية العضو في حذف أو استبدال مفتاح R2 محدد.
 */
async function assertCanDeleteKey(env, bucket, staff, key, preloadedIndexDocs = null) {
  if (isStaffAdmin(staff) || hasStaffPermission(staff, 'canDeleteContent')) {
    return true;
  }

  const indexDocs = preloadedIndexDocs ?? (await findMediaIndexByKey(env, key));
  if (indexDocs.some((doc) => doc?.data?.uploadedBy === staff.uid)) {
    return true;
  }

  const head = await bucket.head(key);
  if (head && head.customMetadata && head.customMetadata.uploadedBy === staff.uid) {
    return true;
  }

  throw new MediaError(
    403,
    'MEDIA_DELETE_FORBIDDEN',
    'لا تملك صلاحية حذف أو استبدال هذا الملف.'
  );
}

/**
 * حذف مفتاح قديم من R2 وتنظيف سجلاته من فهرس media_index.
 */
async function purgeR2KeyAndIndex(env, bucket, staff, targetKey, { ignoreMissing = true } = {}) {
  const cleanKey = sanitizeR2Key(targetKey);
  if (!cleanKey) {
    throw new MediaError(400, 'INVALID_MEDIA_KEY', 'مسار الملف المطلوب حذفه غير صالح.');
  }

  const indexDocs = await findMediaIndexByKey(env, cleanKey);
  const head = await bucket.head(cleanKey);

  if (!head && indexDocs.length === 0) {
    if (ignoreMissing) {
      return { deleted: false, key: cleanKey, deletedHashes: [] };
    }
    throw new MediaError(404, 'MEDIA_NOT_FOUND', 'الملف المطلوب غير موجود في المخزن.');
  }

  await assertCanDeleteKey(env, bucket, staff, cleanKey, indexDocs);

  if (head) {
    await bucket.delete(cleanKey);
  }

  const deletedHashes = [];
  for (const doc of indexDocs) {
    await deleteMediaIndex(env, doc.id);
    deletedHashes.push(doc.id);
  }

  return { deleted: true, key: cleanKey, deletedHashes };
}

/**
 * قراءة رقم صحيح موجب اختياري (مثل العرض والارتفاع للصور).
 */
function parseOptionalDimension(raw) {
  if (raw === null || raw === undefined || raw === '') return null;
  const num = Number.parseInt(String(raw), 10);
  if (!Number.isFinite(num) || num <= 0 || num > 20000) return null;
  return num;
}

/**
 * بناء كائن استجابة موحّد لبيانات الوسائط.
 */
function formatMediaRecord(env, sha256, data) {
  const key = data.key || '';
  return {
    sha256,
    key,
    url: buildPublicMediaUrl(env, key),
    contentType: data.contentType || 'application/octet-stream',
    mimeGroup: data.mimeGroup || 'general',
    size: Number(data.size) || 0,
    folder: data.folder || 'general',
    originalName: data.originalName || '',
    width: data.width ?? null,
    height: data.height ?? null,
    uploadedBy: data.uploadedBy || '',
    uploadedByName: data.uploadedByName || '',
    createdAt: data.createdAt || null,
  };
}

// =============================================================================
// 1. نقطة فحص بصمة SHA-256 لمنع التكرار: POST /api/media/check-hash
// =============================================================================
export async function handleCheckMediaHash(request, env, _staff) {
  const bucket = ensureBucket(env);

  let body;
  try {
    body = await request.json();
  } catch {
    throw new MediaError(400, 'INVALID_JSON', 'بيانات طلب فحص البصمة غير صالحة.');
  }

  const sha256 = String(body?.sha256 || '').trim().toLowerCase();
  if (!SHA256_REGEX.test(sha256)) {
    throw new MediaError(400, 'INVALID_SHA256', 'صيغة بصمة SHA-256 غير صالحة.');
  }

  const existing = await getMediaIndexByHash(env, sha256);
  if (!existing || !existing.data || !existing.data.key) {
    return {
      status: 200,
      body: { ok: true, exists: false, media: null },
    };
  }

  // التحقق من وجود الملف فعلياً في R2؛ وإن كان محذوفاً ننظّف السجل اليتيم
  const head = await bucket.head(existing.data.key);
  if (!head) {
    await deleteMediaIndex(env, sha256).catch(() => {});
    return {
      status: 200,
      body: { ok: true, exists: false, media: null },
    };
  }

  return {
    status: 200,
    body: {
      ok: true,
      exists: true,
      media: formatMediaRecord(env, sha256, existing.data),
    },
  };
}

// =============================================================================
// 2. نقطة رفع الوسائط إلى R2 مع الاستبدال التلقائي: POST /api/media/upload
// =============================================================================
export async function handleUploadMedia(request, env, staff) {
  const bucket = ensureBucket(env);

  const contentTypeHeader = (request.headers.get('content-type') || '').toLowerCase();
  if (!contentTypeHeader.includes('multipart/form-data')) {
    throw new MediaError(
      400,
      'MULTIPART_REQUIRED',
      'يجب إرسال الملفات بصيغة multipart/form-data.'
    );
  }

  let formData;
  try {
    formData = await request.formData();
  } catch {
    throw new MediaError(400, 'INVALID_FORM_DATA', 'تعذّر قراءة بيانات الملف المرفوع.');
  }

  const file = formData.get('file');
  if (!file || typeof file === 'string' || typeof file.arrayBuffer !== 'function') {
    throw new MediaError(400, 'FILE_REQUIRED', 'لم يتم إرفاق ملف في الحقل file.');
  }

  const maxUploadBytes = Number.parseInt(String(env?.MAX_UPLOAD_BYTES || ''), 10) || DEFAULT_MAX_UPLOAD_BYTES;
  if (file.size <= 0) {
    throw new MediaError(400, 'EMPTY_FILE', 'الملف المرفوع فارغ.');
  }
  if (file.size > maxUploadBytes) {
    const maxMb = Math.round((maxUploadBytes / (1024 * 1024)) * 10) / 10;
    throw new MediaError(
      413,
      'FILE_TOO_LARGE',
      `حجم الملف يتجاوز الحد المسموح (${maxMb} ميجابايت).`
    );
  }

  const requestedFolder = String(formData.get('folder') || 'general').trim().toLowerCase();
  const folder = ALLOWED_FOLDERS.has(requestedFolder) ? requestedFolder : 'general';
  if (ADMIN_ONLY_FOLDERS.has(folder) && !isStaffAdmin(staff)) {
    throw new MediaError(
      403,
      'ADMIN_FOLDER_FORBIDDEN',
      'الرفع إلى هذا المجلد محصور بإدارة المنصة فقط.'
    );
  }

  const originalName = String(formData.get('originalName') || file.name || 'media').trim().slice(0, 180);
  const { mime, meta } = resolveAllowedMime(file, originalName);

  if (meta.adminOnly && !isStaffAdmin(staff)) {
    throw new MediaError(
      403,
      'ADMIN_MEDIA_TYPE_FORBIDDEN',
      'رفع هذا النوع من الملفات محصور بإدارة المنصة فقط.'
    );
  }

  const replaceKeyRaw = String(formData.get('replaceKey') || '').trim();
  const replaceKey = replaceKeyRaw ? sanitizeR2Key(replaceKeyRaw) : '';
  if (replaceKeyRaw && !replaceKey) {
    throw new MediaError(400, 'INVALID_REPLACE_KEY', 'مسار النسخة المستبدلة replaceKey غير صالح.');
  }

  const skipDedupe = String(formData.get('skipDedupe') || '').toLowerCase() === 'true';
  const width = parseOptionalDimension(formData.get('width'));
  const height = parseOptionalDimension(formData.get('height'));

  const arrayBuffer = await file.arrayBuffer();
  const sha256 = await computeSha256Hex(arrayBuffer);

  // 1) التحقق من منع التكرار عبر بصمة SHA-256
  if (!skipDedupe) {
    const existing = await getMediaIndexByHash(env, sha256);
    if (existing && existing.data && existing.data.key) {
      const head = await bucket.head(existing.data.key);
      if (head) {
        let replacedOld = null;
        if (replaceKey && replaceKey !== existing.data.key) {
          replacedOld = await purgeR2KeyAndIndex(env, bucket, staff, replaceKey, {
            ignoreMissing: true,
          });
        }

        return {
          status: 200,
          body: {
            ok: true,
            deduplicated: true,
            replacedOld,
            media: formatMediaRecord(env, sha256, existing.data),
          },
        };
      }
      // تنظيف السجل القديم إذا كان الملف مفقوداً من R2
      await deleteMediaIndex(env, sha256).catch(() => {});
    }
  }

  // 2) توليد مسار منظم داخل R2
  const now = new Date();
  const year = String(now.getUTCFullYear());
  const month = String(now.getUTCMonth() + 1).padStart(2, '0');
  const stamp = String(now.getTime());
  const shortHash = sha256.slice(0, 12);
  const safeSlug = buildSafeSlug(originalName);
  const newKey = `${folder}/${year}/${month}/${stamp}-${shortHash}-${safeSlug}.${meta.ext}`;

  // 3) تخزين الملف في R2 مع ترويسات الكاش والبيانات الوصفية
  const cacheControl =
    meta.group === 'font'
      ? 'public, max-age=31536000, immutable'
      : 'public, max-age=31536000, immutable';

  await bucket.put(newKey, arrayBuffer, {
    httpMetadata: {
      contentType: mime,
      cacheControl,
    },
    customMetadata: {
      sha256,
      folder,
      mimeGroup: meta.group,
      uploadedBy: staff.uid,
      originalName: safeSlug,
    },
  });

  const nowIso = now.toISOString();
  const record = {
    sha256,
    key: newKey,
    url: buildPublicMediaUrl(env, newKey),
    contentType: mime,
    mimeGroup: meta.group,
    size: arrayBuffer.byteLength,
    folder,
    originalName,
    width,
    height,
    uploadedBy: staff.uid,
    uploadedByName: staff.displayName || '',
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  // 4) حفظ السجل في فهرس البصمات media_index
  await upsertMediaIndex(env, sha256, record);

  // 5) حذف النسخة القديمة تلقائياً في حال تمرير replaceKey
  let replacedOld = null;
  if (replaceKey && replaceKey !== newKey) {
    replacedOld = await purgeR2KeyAndIndex(env, bucket, staff, replaceKey, {
      ignoreMissing: true,
    });
  }

  return {
    status: 201,
    body: {
      ok: true,
      deduplicated: false,
      replacedOld,
      media: formatMediaRecord(env, sha256, record),
    },
  };
}

// =============================================================================
// 3. نقطة حذف وسائط من R2 والفهرس: POST /api/media/delete
// =============================================================================
export async function handleDeleteMedia(request, env, staff) {
  const bucket = ensureBucket(env);

  let body;
  try {
    body = await request.json();
  } catch {
    throw new MediaError(400, 'INVALID_JSON', 'بيانات طلب الحذف غير صالحة.');
  }

  const rawKey = typeof body?.key === 'string' ? body.key.trim() : '';
  const rawSha = typeof body?.sha256 === 'string' ? body.sha256.trim().toLowerCase() : '';

  if (!rawKey && !rawSha) {
    throw new MediaError(400, 'KEY_OR_SHA_REQUIRED', 'يجب تحديد مفتاح الملف key أو بصمته sha256.');
  }

  let targetKey = rawKey ? sanitizeR2Key(rawKey) : '';
  if (rawKey && !targetKey) {
    throw new MediaError(400, 'INVALID_MEDIA_KEY', 'مسار الملف key غير صالح.');
  }

  if (!targetKey && rawSha) {
    if (!SHA256_REGEX.test(rawSha)) {
      throw new MediaError(400, 'INVALID_SHA256', 'صيغة بصمة SHA-256 غير صالحة.');
    }
    const doc = await getMediaIndexByHash(env, rawSha);
    if (!doc || !doc.data || !doc.data.key) {
      return {
        status: 200,
        body: { ok: true, deleted: false, key: null, deletedHashes: [] },
      };
    }
    targetKey = sanitizeR2Key(doc.data.key);
  }

  const result = await purgeR2KeyAndIndex(env, bucket, staff, targetKey, {
    ignoreMissing: true,
  });

  if (rawSha && SHA256_REGEX.test(rawSha) && !result.deletedHashes.includes(rawSha)) {
    await deleteMediaIndex(env, rawSha).catch(() => {});
    result.deletedHashes.push(rawSha);
  }

  return {
    status: 200,
    body: {
      ok: true,
      deleted: result.deleted,
      key: result.key,
      deletedHashes: result.deletedHashes,
    },
  };
}

// =============================================================================
// 4. نقطة سرد خزنة الوسائط في R2 (لمركز المطور): GET /api/media/list
// =============================================================================
export async function handleListMedia(request, env, staff) {
  if (!isStaffAdmin(staff) && !hasStaffPermission(staff, 'canDeleteContent')) {
    throw new MediaError(403, 'MEDIA_LIST_FORBIDDEN', 'لا تملك صلاحية استعراض خزنة الوسائط الكاملة.');
  }

  const bucket = ensureBucket(env);
  const url = new URL(request.url);
  const prefixRaw = (url.searchParams.get('prefix') || '').trim();
  const prefix = prefixRaw ? sanitizeR2Key(prefixRaw) : '';
  const cursor = (url.searchParams.get('cursor') || '').trim() || undefined;
  const requestedLimit = Number.parseInt(url.searchParams.get('limit') || '50', 10);
  const limit = Number.isFinite(requestedLimit)
    ? Math.min(Math.max(requestedLimit, 1), 200)
    : 50;

  const listed = await bucket.list({
    prefix: prefix || undefined,
    cursor,
    limit,
    include: ['httpMetadata', 'customMetadata'],
  });

  const items = (listed.objects || []).map((obj) => ({
    key: obj.key,
    url: buildPublicMediaUrl(env, obj.key),
    size: obj.size,
    etag: obj.etag,
    uploaded: obj.uploaded ? obj.uploaded.toISOString() : null,
    contentType: obj.httpMetadata?.contentType || 'application/octet-stream',
    sha256: obj.customMetadata?.sha256 || null,
    folder: obj.customMetadata?.folder || obj.key.split('/')[0] || 'general',
    uploadedBy: obj.customMetadata?.uploadedBy || null,
  }));

  return {
    status: 200,
    body: {
      ok: true,
      items,
      truncated: Boolean(listed.truncated),
      cursor: listed.truncated ? listed.cursor : null,
    },
  };
}

// === END OF src/media.js ===
