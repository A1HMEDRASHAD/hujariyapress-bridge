// =============================================================================
// وحدة الاتصال بقاعدة بيانات Firestore عبر REST API — الجسر السحابي لحجرية برس
// تعتمد على رمز OAuth2 من src/auth.js لقراءة النطاقات والتحقق من الحوكمة والوسائط
// =============================================================================

import { AuthError, getServiceAccountAccessToken, isRootAdminEmail } from './auth.js';

const FIRESTORE_API_ORIGIN = 'https://firestore.googleapis.com/v1';

/**
 * بناء الرابط الأساسي لوثائق Firestore لمشروع Firebase المعتمد.
 */
function getDocumentsBaseUrl(env) {
  const projectId = (env?.FIREBASE_PROJECT_ID || '').trim();
  if (!projectId) {
    throw new AuthError(500, 'MISSING_PROJECT_ID', 'متغير FIREBASE_PROJECT_ID غير مضبوط.');
  }
  return `${FIRESTORE_API_ORIGIN}/projects/${encodeURIComponent(projectId)}/databases/(default)/documents`;
}

/**
 * ترميز مسار وثيقة أو مجموعة في Firestore مع الحفاظ على الفواصل /.
 */
function encodeFirestorePath(path) {
  return String(path || '')
    .split('/')
    .map((segment) => segment.trim())
    .filter(Boolean)
    .map((segment) => encodeURIComponent(segment))
    .join('/');
}

/**
 * استخراج المسار النسبي ومعرّف الوثيقة من حقل name الكامل العائد من Firestore.
 */
function extractPathMeta(fullName) {
  const marker = '/documents/';
  const idx = typeof fullName === 'string' ? fullName.indexOf(marker) : -1;
  const relativePath = idx >= 0 ? fullName.slice(idx + marker.length) : String(fullName || '');
  const segments = relativePath.split('/').filter(Boolean);
  const id = segments.length > 0 ? segments[segments.length - 1] : '';
  return { id, path: relativePath };
}

/**
 * تحويل قيمة JavaScript إلى بنية Firestore REST Value.
 */
export function toFirestoreValue(value) {
  if (value === null || value === undefined) {
    return { nullValue: null };
  }
  if (typeof value === 'boolean') {
    return { booleanValue: value };
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      return { nullValue: null };
    }
    if (Number.isInteger(value)) {
      return { integerValue: String(value) };
    }
    return { doubleValue: value };
  }
  if (value instanceof Date) {
    return { timestampValue: value.toISOString() };
  }
  if (typeof value === 'string') {
    return { stringValue: value };
  }
  if (Array.isArray(value)) {
    return {
      arrayValue: {
        values: value.map((item) => toFirestoreValue(item)),
      },
    };
  }
  if (typeof value === 'object') {
    if (typeof value.__timestamp === 'string') {
      return { timestampValue: value.__timestamp };
    }
    return {
      mapValue: {
        fields: toFirestoreFields(value),
      },
    };
  }
  return { stringValue: String(value) };
}

/**
 * تحويل كائن JavaScript مسطح أو متداخل إلى خريطة حقول Firestore REST.
 */
export function toFirestoreFields(obj) {
  const fields = {};
  if (!obj || typeof obj !== 'object') return fields;

  for (const [key, value] of Object.entries(obj)) {
    if (value === undefined) continue;
    fields[key] = toFirestoreValue(value);
  }
  return fields;
}

/**
 * تحويل بنية Firestore REST Value إلى قيمة JavaScript أصلية.
 */
export function fromFirestoreValue(rawValue) {
  if (!rawValue || typeof rawValue !== 'object') return null;

  if ('nullValue' in rawValue) return null;
  if ('booleanValue' in rawValue) return Boolean(rawValue.booleanValue);
  if ('integerValue' in rawValue) return Number(rawValue.integerValue);
  if ('doubleValue' in rawValue) return Number(rawValue.doubleValue);
  if ('timestampValue' in rawValue) return rawValue.timestampValue;
  if ('stringValue' in rawValue) return rawValue.stringValue;
  if ('bytesValue' in rawValue) return rawValue.bytesValue;
  if ('referenceValue' in rawValue) return rawValue.referenceValue;
  if ('geoPointValue' in rawValue) return rawValue.geoPointValue;

  if ('arrayValue' in rawValue) {
    const values = rawValue.arrayValue?.values;
    return Array.isArray(values) ? values.map((item) => fromFirestoreValue(item)) : [];
  }

  if ('mapValue' in rawValue) {
    return fromFirestoreFields(rawValue.mapValue?.fields);
  }

  return null;
}

/**
 * تحويل خريطة حقول Firestore REST إلى كائن JavaScript.
 */
export function fromFirestoreFields(fields) {
  const result = {};
  if (!fields || typeof fields !== 'object') return result;

  for (const [key, value] of Object.entries(fields)) {
    result[key] = fromFirestoreValue(value);
  }
  return result;
}

/**
 * تحويل وثيقة Firestore كاملة إلى كائن منظم يحتوي على id و path و data.
 */
export function fromFirestoreDocument(doc) {
  if (!doc || !doc.name) return null;
  const meta = extractPathMeta(doc.name);
  return {
    id: meta.id,
    path: meta.path,
    data: fromFirestoreFields(doc.fields),
    createTime: doc.createTime || null,
    updateTime: doc.updateTime || null,
  };
}

/**
 * تنفيذ طلب موثّق ضد Firestore REST API.
 */
async function firestoreFetch(env, url, options = {}) {
  const accessToken = await getServiceAccountAccessToken(env);
  const headers = new Headers(options.headers || {});
  headers.set('Authorization', `Bearer ${accessToken}`);
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const response = await fetch(url, {
    ...options,
    headers,
  });

  if (response.status === 404 && options.allowNotFound) {
    return null;
  }

  if (!response.ok) {
    const errorText = await response.text().catch(() => '');
    throw new AuthError(
      502,
      'FIRESTORE_REST_ERROR',
      `تعذّر تنفيذ عملية Firestore (${response.status}): ${errorText.slice(0, 180)}`
    );
  }

  if (response.status === 204) {
    return null;
  }

  return response.json();
}

/**
 * قراءة وثيقة واحدة من Firestore. تُرجع null إذا لم تكن موجودة.
 */
export async function getDocument(env, documentPath) {
  const encodedPath = encodeFirestorePath(documentPath);
  const url = `${getDocumentsBaseUrl(env)}/${encodedPath}`;
  const doc = await firestoreFetch(env, url, { method: 'GET', allowNotFound: true });
  return fromFirestoreDocument(doc);
}

/**
 * إنشاء أو تحديث وثيقة في Firestore مع دعم الدمج الجزئي (merge).
 */
export async function setDocument(env, documentPath, data, { merge = false } = {}) {
  const encodedPath = encodeFirestorePath(documentPath);
  const url = new URL(`${getDocumentsBaseUrl(env)}/${encodedPath}`);

  if (merge && data && typeof data === 'object') {
    for (const key of Object.keys(data)) {
      if (data[key] !== undefined) {
        url.searchParams.append('updateMask.fieldPaths', key);
      }
    }
  }

  const doc = await firestoreFetch(env, url.toString(), {
    method: 'PATCH',
    body: JSON.stringify({ fields: toFirestoreFields(data) }),
  });

  return fromFirestoreDocument(doc);
}

/**
 * حذف وثيقة من Firestore (يتجاهل خطأ 404 إن كانت محذوفة مسبقاً).
 */
export async function deleteDocument(env, documentPath) {
  const encodedPath = encodeFirestorePath(documentPath);
  const url = `${getDocumentsBaseUrl(env)}/${encodedPath}`;
  await firestoreFetch(env, url, { method: 'DELETE', allowNotFound: true });
  return true;
}

/**
 * سرد الوثائق داخل مجموعة أو مجموعة فرعية مع دعم تعدد الصفحات.
 */
export async function listDocuments(env, collectionPath, { pageSize = 200, maxPages = 10 } = {}) {
  const encodedPath = encodeFirestorePath(collectionPath);
  const baseUrl = `${getDocumentsBaseUrl(env)}/${encodedPath}`;
  const results = [];
  let pageToken = '';
  let pageCount = 0;

  while (pageCount < maxPages) {
    const url = new URL(baseUrl);
    url.searchParams.set('pageSize', String(pageSize));
    if (pageToken) {
      url.searchParams.set('pageToken', pageToken);
    }

    const payload = await firestoreFetch(env, url.toString(), { method: 'GET', allowNotFound: true });
    if (!payload) break;

    if (Array.isArray(payload.documents)) {
      for (const doc of payload.documents) {
        const parsed = fromFirestoreDocument(doc);
        if (parsed) results.push(parsed);
      }
    }

    pageCount += 1;
    if (!payload.nextPageToken) break;
    pageToken = payload.nextPageToken;
  }

  return results;
}

/**
 * تنفيذ استعلام هيكلي (runQuery) على مستوى قاعدة البيانات أو مجموعة فرعية.
 */
export async function runStructuredQuery(env, structuredQuery, parentPath = '') {
  const baseUrl = getDocumentsBaseUrl(env);
  const encodedParent = parentPath ? `/${encodeFirestorePath(parentPath)}` : '';
  const url = `${baseUrl}${encodedParent}:runQuery`;

  const rows = await firestoreFetch(env, url, {
    method: 'POST',
    body: JSON.stringify({ structuredQuery }),
  });

  if (!Array.isArray(rows)) return [];

  const documents = [];
  for (const row of rows) {
    if (row && row.document) {
      const parsed = fromFirestoreDocument(row.document);
      if (parsed) documents.push(parsed);
    }
  }
  return documents;
}

// =============================================================================
// وظائف الحوكمة والكادر (RBAC + حصانة المؤسس الجذري)
// =============================================================================

/**
 * قراءة ملف عضو الكادر من مجموعة staff.
 */
export async function getStaffProfile(env, uid) {
  if (!uid) return null;
  return getDocument(env, `staff/${uid}`);
}

/**
 * مطابقة المستخدم المصادق عليه مع سجل الكادر النشط في Firestore.
 * يرفض الحسابات غير المسجلة أو المجمّدة فوراً مع استثناء حصانة المؤسس الجذري.
 */
export async function resolveAuthenticatedStaff(env, authUser) {
  if (!authUser || !authUser.uid) {
    throw new AuthError(401, 'INVALID_AUTH_CONTEXT', 'بيانات المصادقة غير مكتملة.');
  }

  const isRoot = authUser.isRoot === true || isRootAdminEmail(authUser.email, env);
  const staffDoc = await getStaffProfile(env, authUser.uid);

  if (isRoot) {
    const data = staffDoc?.data || {};
    return {
      uid: authUser.uid,
      email: authUser.email,
      isRoot: true,
      role: 'developer',
      status: 'active',
      displayName: data.displayName || authUser.name || 'المؤسس الجذري',
      permissions: data.permissions && typeof data.permissions === 'object' ? data.permissions : {},
      raw: data,
    };
  }

  if (!staffDoc || !staffDoc.data) {
    throw new AuthError(403, 'STAFF_NOT_REGISTERED', 'هذا الحساب غير مصرح له بالوصول إلى استوديو حجرية برس.');
  }

  const data = staffDoc.data;
  if (data.status !== 'active') {
    throw new AuthError(403, 'STAFF_FROZEN', 'الحساب مجمّد أو موقوف عن العمل حالياً.');
  }

  return {
    uid: authUser.uid,
    email: authUser.email || data.email || '',
    isRoot: false,
    role: data.role || 'correspondent',
    status: data.status,
    displayName: data.displayName || authUser.name || '',
    permissions: data.permissions && typeof data.permissions === 'object' ? data.permissions : {},
    raw: data,
  };
}

/**
 * التحقق من امتلاك العضو لصلاحية فردية محددة أو دور مطور/مؤسس.
 */
export function hasStaffPermission(staff, permKey) {
  if (!staff) return false;
  if (staff.isRoot || staff.role === 'developer') return true;
  if (staff.status !== 'active') return false;
  return Boolean(staff.permissions && staff.permissions[permKey] === true);
}

/**
 * التحقق مما إذا كان العضو إدارياً (مطور أو مدير تحرير).
 */
export function isStaffAdmin(staff) {
  if (!staff) return false;
  if (staff.isRoot) return true;
  return staff.status === 'active' && (staff.role === 'developer' || staff.role === 'managing_editor');
}

// =============================================================================
// وظائف CORS الديناميكي (النطاقات الرسمية المعتمدة)
// =============================================================================

/**
 * تنقية وتوحيد صيغة النطاق (Origin) إلى scheme://host[:port].
 */
export function normalizeOrigin(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;

  try {
    const withProtocol = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const parsed = new URL(withProtocol);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * استخراج قائمة النطاقات التأسيسية من متغير BOOTSTRAP_ORIGINS.
 */
export function parseBootstrapOrigins(env) {
  const raw = env?.BOOTSTRAP_ORIGINS || '';
  const origins = new Set();

  for (const entry of String(raw).split(/[\s,;]+/)) {
    const normalized = normalizeOrigin(entry);
    if (normalized) origins.add(normalized);
  }

  return Array.from(origins);
}

/**
 * جلب النطاقات الرسمية المعتمدة من Firestore (system_settings/domains) ودمجها مع التأسيسية.
 */
export async function fetchAllowedOriginsFromFirestore(env) {
  const merged = new Set(parseBootstrapOrigins(env));

  try {
    const domainsDoc = await getDocument(env, 'system_settings/domains');
    const data = domainsDoc?.data;

    if (data && typeof data === 'object') {
      const singleKeys = ['studioOrigin', 'publicOrigin', 'primaryStudioUrl', 'primaryPublicUrl'];
      for (const key of singleKeys) {
        const normalized = normalizeOrigin(data[key]);
        if (normalized) merged.add(normalized);
      }

      const listKeys = ['allowedOrigins', 'extraOrigins', 'studioOrigins', 'publicOrigins'];
      for (const key of listKeys) {
        if (!Array.isArray(data[key])) continue;
        for (const item of data[key]) {
          const normalized = normalizeOrigin(item);
          if (normalized) merged.add(normalized);
        }
      }
    }
  } catch {
    // في حال عدم تهيئة سر حساب الخدمة بعد أو عدم وجود الوثيقة، نعود بأمان للنطاقات التأسيسية
  }

  return Array.from(merged);
}

// =============================================================================
// وظائف فهرس الوسائط وبصمة SHA-256 (media_index)
// =============================================================================

export async function getMediaIndexByHash(env, sha256) {
  if (!sha256) return null;
  return getDocument(env, `media_index/${sha256}`);
}

export async function upsertMediaIndex(env, sha256, record) {
  if (!sha256) return null;
  return setDocument(env, `media_index/${sha256}`, record, { merge: true });
}

export async function deleteMediaIndex(env, sha256) {
  if (!sha256) return false;
  return deleteDocument(env, `media_index/${sha256}`);
}

/**
 * البحث عن سجل وسائط في media_index عبر مفتاح الملف داخل R2 لتنظيف الفهرس عند الحذف أو الاستبدال.
 */
export async function findMediaIndexByKey(env, r2Key) {
  if (!r2Key) return [];
  return runStructuredQuery(env, {
    from: [{ collectionId: 'media_index' }],
    where: {
      fieldFilter: {
        field: { fieldPath: 'key' },
        op: 'EQUAL',
        value: { stringValue: r2Key },
      },
    },
    limit: 20,
  });
}

// =============================================================================
// وظائف اشتراكات إشعارات الهاتف الخارجية (Web Push — الكادر والقراء)
// =============================================================================

export async function saveStaffPushSubscription(env, uid, subId, payload) {
  return setDocument(env, `staff/${uid}/push_subscriptions/${subId}`, payload, { merge: true });
}

export async function deleteStaffPushSubscription(env, uid, subId) {
  return deleteDocument(env, `staff/${uid}/push_subscriptions/${subId}`);
}

/**
 * جلب اشتراكات إشعارات الهاتف للكادر (لأعضاء محددين أو لكافة الكادر).
 */
export async function listStaffPushSubscriptions(env, targetUids = null) {
  if (Array.isArray(targetUids) && targetUids.length > 0) {
    const uniqueUids = Array.from(new Set(targetUids.filter((id) => typeof id === 'string' && id.trim())));
    const batches = await Promise.all(
      uniqueUids.map((uid) => listDocuments(env, `staff/${uid}/push_subscriptions`, { pageSize: 50, maxPages: 2 }))
    );
    return batches.flat();
  }

  const allSubs = await runStructuredQuery(env, {
    from: [{ collectionId: 'push_subscriptions', allDescendants: true }],
    limit: 500,
  });

  return allSubs.filter((doc) => doc.path.startsWith('staff/'));
}

export async function savePublicPushSubscription(env, subId, payload) {
  return setDocument(env, `public_push_subscriptions/${subId}`, payload, { merge: true });
}

export async function deletePublicPushSubscription(env, subId) {
  return deleteDocument(env, `public_push_subscriptions/${subId}`);
}

export async function listPublicPushSubscriptions(env, { maxPages = 10 } = {}) {
  return listDocuments(env, 'public_push_subscriptions', { pageSize: 200, maxPages });
}

// === END OF src/firestore-rest.js ===
