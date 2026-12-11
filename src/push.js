// =============================================================================
// وحدة إشعارات الهاتف الخارجية (Web Push) — الجسر السحابي لمنظومة حجرية برس
// توقيع VAPID (ES256) وتشفير RFC 8291 / aes128gcm عبر Web Crypto API الخالص
// =============================================================================

import { base64UrlToBytes, bytesToBase64Url } from './auth.js';
import {
  deletePublicPushSubscription,
  deleteStaffPushSubscription,
  hasStaffPermission,
  isStaffAdmin,
  listPublicPushSubscriptions,
  listStaffPushSubscriptions,
  savePublicPushSubscription,
  saveStaffPushSubscription,
} from './firestore-rest.js';

const textEncoder = new TextEncoder();
const PUSH_BATCH_CONCURRENCY = 20;
const RECORD_SIZE_BYTES = 4096;
const DEFAULT_TTL_SECONDS = 86400;

// ذاكرة مؤقتة داخل مثيل Worker لمفتاح VAPID الخاص بعد استيراده
let cachedVapidSigner = {
  fingerprint: '',
  cryptoKey: null,
};

/**
 * خطأ إشعارات منضبط يحمل رمز HTTP ورمز خطأ واضح.
 */
export class PushError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'PushError';
    this.status = status;
    this.code = code;
  }
}

/**
 * دمج عدة مصفوفات Uint8Array في مصفوفة واحدة.
 */
function concatBytes(...arrays) {
  let totalLength = 0;
  for (const arr of arrays) {
    totalLength += arr.byteLength;
  }
  const merged = new Uint8Array(totalLength);
  let offset = 0;
  for (const arr of arrays) {
    merged.set(arr, offset);
    offset += arr.byteLength;
  }
  return merged;
}

/**
 * اشتقاق مفتاح عبر HMAC-SHA256 (HKDF-Extract / HKDF-Expand).
 */
async function hmacSha256(keyBytes, dataBytes) {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, dataBytes);
  return new Uint8Array(sig);
}

/**
 * تنفيذ خطوة واحدة من HKDF-Expand بطول لا يتجاوز 32 بايت.
 */
async function hkdfExtractAndExpand(saltBytes, ikmBytes, infoBytes, length) {
  const prk = await hmacSha256(saltBytes, ikmBytes);
  const infoWithCounter = concatBytes(infoBytes, new Uint8Array([1]));
  const okm = await hmacSha256(prk, infoWithCounter);
  return okm.subarray(0, length);
}

/**
 * حساب معرّف مستقر للاشتراك عبر بصمة SHA-256 لرابط endpoint.
 */
async function computeSubscriptionId(endpoint) {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(endpoint));
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < 16; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return `sub_${hex}`;
}

/**
 * التحقق من صحة كائن اشتراك PushSubscription القادم من المتصفح.
 */
function validatePushSubscription(sub) {
  if (!sub || typeof sub !== 'object') {
    throw new PushError(400, 'INVALID_SUBSCRIPTION', 'بيانات اشتراك الإشعارات غير صالحة.');
  }

  const endpoint = typeof sub.endpoint === 'string' ? sub.endpoint.trim() : '';
  let parsedEndpoint;
  try {
    parsedEndpoint = new URL(endpoint);
  } catch {
    throw new PushError(400, 'INVALID_ENDPOINT', 'رابط خادم الإشعارات endpoint غير صالح.');
  }

  if (parsedEndpoint.protocol !== 'https:') {
    throw new PushError(400, 'INSECURE_ENDPOINT', 'يجب أن يكون رابط خادم الإشعارات عبر HTTPS.');
  }

  const p256dh = typeof sub.keys?.p256dh === 'string' ? sub.keys.p256dh.trim() : '';
  const auth = typeof sub.keys?.auth === 'string' ? sub.keys.auth.trim() : '';

  if (!p256dh || !auth) {
    throw new PushError(400, 'MISSING_PUSH_KEYS', 'مفاتيح التشفير p256dh و auth مطلوبة.');
  }

  let p256dhBytes;
  let authBytes;
  try {
    p256dhBytes = base64UrlToBytes(p256dh);
    authBytes = base64UrlToBytes(auth);
  } catch {
    throw new PushError(400, 'INVALID_PUSH_KEYS', 'تنسيق مفاتيح تشفير الإشعار غير صالح.');
  }

  if (p256dhBytes.length !== 65 || p256dhBytes[0] !== 0x04) {
    throw new PushError(400, 'INVALID_P256DH', 'مفتاح p256dh يجب أن يكون مفتاح P-256 غير مضغوط (65 بايت).');
  }

  if (authBytes.length !== 16) {
    throw new PushError(400, 'INVALID_AUTH_SECRET', 'مفتاح auth يجب أن يكون بطول 16 بايت.');
  }

  return {
    endpoint,
    keys: { p256dh, auth },
  };
}

/**
 * استيراد مفتاح VAPID الخاص (ES256 / P-256) من متغيرات البيئة والأسرار.
 */
async function getVapidSigningKey(env) {
  const publicKeyB64 = String(env?.VAPID_PUBLIC_KEY || '').trim();
  const privateKeyB64 = String(env?.VAPID_PRIVATE_KEY || '').trim();

  if (!publicKeyB64 || publicKeyB64.includes('REPLACE-WITH') || !privateKeyB64) {
    throw new PushError(
      503,
      'VAPID_NOT_CONFIGURED',
      'مفاتيح إشعارات Web Push (VAPID_PUBLIC_KEY و VAPID_PRIVATE_KEY) غير مكتملة في إعدادات Worker.'
    );
  }

  const fingerprint = `${publicKeyB64.slice(0, 12)}:${privateKeyB64.slice(0, 8)}:${privateKeyB64.length}`;
  if (cachedVapidSigner.fingerprint === fingerprint && cachedVapidSigner.cryptoKey) {
    return {
      publicKeyB64,
      cryptoKey: cachedVapidSigner.cryptoKey,
    };
  }

  let pubBytes;
  let privBytes;
  try {
    pubBytes = base64UrlToBytes(publicKeyB64);
    privBytes = base64UrlToBytes(privateKeyB64);
  } catch {
    throw new PushError(500, 'INVALID_VAPID_FORMAT', 'صيغة مفاتيح VAPID غير صالحة.');
  }

  if (pubBytes.length !== 65 || pubBytes[0] !== 0x04 || privBytes.length !== 32) {
    throw new PushError(
      500,
      'INVALID_VAPID_LENGTH',
      'طول مفتاح VAPID العام (65 بايت) أو الخاص (32 بايت) غير مطابق للمعيار.'
    );
  }

  const x = bytesToBase64Url(pubBytes.subarray(1, 33));
  const y = bytesToBase64Url(pubBytes.subarray(33, 65));
  const d = bytesToBase64Url(privBytes);

  const cryptoKey = await crypto.subtle.importKey(
    'jwk',
    {
      kty: 'EC',
      crv: 'P-256',
      x,
      y,
      d,
      ext: false,
    },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );

  cachedVapidSigner = { fingerprint, cryptoKey };
  return { publicKeyB64, cryptoKey };
}

/**
 * بناء ترويسة Authorization لتوقيع VAPID وفق معيار RFC 8292.
 */
async function buildVapidAuthHeader(endpoint, env) {
  const { publicKeyB64, cryptoKey } = await getVapidSigningKey(env);
  const audience = new URL(endpoint).origin;
  const subject = String(env?.VAPID_SUBJECT || 'mailto:contact@rawi-ye.com').trim();
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;

  const headerPart = bytesToBase64Url(textEncoder.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const payloadPart = bytesToBase64Url(
    textEncoder.encode(JSON.stringify({ aud: audience, exp, sub: subject }))
  );

  const unsignedToken = `${headerPart}.${payloadPart}`;
  const signatureBuffer = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    cryptoKey,
    textEncoder.encode(unsignedToken)
  );

  const jwt = `${unsignedToken}.${bytesToBase64Url(new Uint8Array(signatureBuffer))}`;
  return `vapid t=${jwt}, k=${publicKeyB64}`;
}

/**
 * تشفير حمولة إشعار Web Push بصيغة aes128gcm (RFC 8291 + RFC 8188).
 */
async function encryptWebPushPayload(payloadJsonString, subscription) {
  const uaPublicBytes = base64UrlToBytes(subscription.keys.p256dh);
  const authSecretBytes = base64UrlToBytes(subscription.keys.auth);

  // 1) استيراد المفتاح العام لجهاز المشترك
  const uaPublicKey = await crypto.subtle.importKey(
    'raw',
    uaPublicBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  // 2) توليد زوج مفاتيح مؤقت للخادم (Application Server Ephemeral Key)
  const asKeyPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );

  const asPublicBytes = new Uint8Array(await crypto.subtle.exportKey('raw', asKeyPair.publicKey));

  // 3) اشتقاق السر المشترك عبر ECDH
  const sharedSecretBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: uaPublicKey },
    asKeyPair.privateKey,
    256
  );
  const sharedSecretBytes = new Uint8Array(sharedSecretBits);

  // 4) اشتقاق مفتاح الإدخال IKM (RFC 8291 Section 3.3)
  const keyInfo = concatBytes(
    textEncoder.encode('WebPush: info\0'),
    uaPublicBytes,
    asPublicBytes
  );
  const ikm = await hkdfExtractAndExpand(authSecretBytes, sharedSecretBytes, keyInfo, 32);

  // 5) توليد ملح عشوائي (16 بايت) واشتقاق مفتاح التشفير CEK و NONCE
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdfExtractAndExpand(
    salt,
    ikm,
    textEncoder.encode('Content-Encoding: aes128gcm\0'),
    16
  );
  const nonce = await hkdfExtractAndExpand(
    salt,
    ikm,
    textEncoder.encode('Content-Encoding: nonce\0'),
    12
  );

  // 6) تجهيز النص الواضح مع فاصل نهاية السجل 0x02 (RFC 8188)
  const plaintextBytes = textEncoder.encode(payloadJsonString);
  const paddedPlaintext = concatBytes(plaintextBytes, new Uint8Array([0x02]));

  // 7) التشفير عبر AES-128-GCM
  const aesKey = await crypto.subtle.importKey(
    'raw',
    cek,
    { name: 'AES-GCM' },
    false,
    ['encrypt']
  );
  const ciphertextBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, tagLength: 128 },
    aesKey,
    paddedPlaintext
  );
  const ciphertextBytes = new Uint8Array(ciphertextBuffer);

  // 8) بناء ترويسة RFC 8188: salt(16) || rs(4) || idlen(1) || keyid(65) || ciphertext
  const header = new Uint8Array(16 + 4 + 1 + asPublicBytes.length);
  header.set(salt, 0);
  const headerView = new DataView(header.buffer);
  headerView.setUint32(16, RECORD_SIZE_BYTES, false);
  header[20] = asPublicBytes.length;
  header.set(asPublicBytes, 21);

  return concatBytes(header, ciphertextBytes);
}

/**
 * إرسال إشعار مشفّر واحد إلى خادم الدفع الخاص بجهاز المشترك.
 */
async function deliverWebPushMessage(subscription, payloadObject, env, { ttl = DEFAULT_TTL_SECONDS, urgency = 'normal', topic = '' } = {}) {
  const payloadString = JSON.stringify(payloadObject);
  const encryptedBody = await encryptWebPushPayload(payloadString, subscription);
  const authorization = await buildVapidAuthHeader(subscription.endpoint, env);

  const headers = {
    Authorization: authorization,
    'Content-Encoding': 'aes128gcm',
    'Content-Type': 'application/octet-stream',
    TTL: String(Math.max(60, Math.min(Number(ttl) || DEFAULT_TTL_SECONDS, 2419200))),
    Urgency: urgency,
  };

  if (topic && /^[a-zA-Z0-9_-]{1,32}$/.test(topic)) {
    headers.Topic = topic;
  }

  const response = await fetch(subscription.endpoint, {
    method: 'POST',
    headers,
    body: encryptedBody,
  });

  if (response.status === 201 || response.status === 200 || response.status === 202) {
    return { delivered: true, expired: false, status: response.status };
  }

  if (response.status === 404 || response.status === 410) {
    return { delivered: false, expired: true, status: response.status };
  }

  const errorText = await response.text().catch(() => '');
  return {
    delivered: false,
    expired: false,
    status: response.status,
    error: errorText.slice(0, 160),
  };
}

/**
 * تنفيذ الإرسال على دفعات متوازية مضبوطة لحماية موارد Worker.
 */
async function sendPushBatches(subscriptions, buildPayloadForSub, onExpired, env, options = {}) {
  let sent = 0;
  let failed = 0;
  let expiredCleaned = 0;

  for (let i = 0; i < subscriptions.length; i += PUSH_BATCH_CONCURRENCY) {
    const batch = subscriptions.slice(i, i + PUSH_BATCH_CONCURRENCY);
    const results = await Promise.all(
      batch.map(async (subDoc) => {
        const data = subDoc?.data;
        if (!data || !data.endpoint || !data.keys?.p256dh || !data.keys?.auth) {
          return { delivered: false, expired: true, subDoc };
        }

        const payload = buildPayloadForSub(subDoc);
        try {
          const outcome = await deliverWebPushMessage(
            { endpoint: data.endpoint, keys: data.keys },
            payload,
            env,
            options
          );
          return { ...outcome, subDoc };
        } catch (err) {
          return {
            delivered: false,
            expired: false,
            error: err?.message || 'PUSH_SEND_ERROR',
            subDoc,
          };
        }
      })
    );

    for (const res of results) {
      if (res.delivered) {
        sent += 1;
      } else if (res.expired) {
        expiredCleaned += 1;
        await onExpired(res.subDoc).catch(() => {});
      } else {
        failed += 1;
      }
    }
  }

  return {
    total: subscriptions.length,
    sent,
    failed,
    expiredCleaned,
  };
}

/**
 * استخراج uid من مسار وثيقة اشتراك الكادر: staff/{uid}/push_subscriptions/{subId}
 */
function extractStaffUidFromSubPath(path) {
  const parts = String(path || '').split('/');
  if (parts.length >= 4 && parts[0] === 'staff') {
    return parts[1];
  }
  return '';
}

/**
 * تنقية نص إشعار قصير ومنع أي إيموجي غير مرغوب.
 */
function sanitizeNotificationText(value, maxLen = 220) {
  return String(value || '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

// =============================================================================
// 1. اشتراك هاتف عضو الكادر: POST /api/staff-push/subscribe
// =============================================================================
export async function handleStaffPushSubscribe(request, env, staff) {
  let body;
  try {
    body = await request.json();
  } catch {
    throw new PushError(400, 'INVALID_JSON', 'بيانات طلب الاشتراك غير صالحة.');
  }

  const subscription = validatePushSubscription(body?.subscription || body);
  const subId = await computeSubscriptionId(subscription.endpoint);
  const hideSecretPreview = body?.hideSecretPreview !== false; // مغلق/مخفي افتراضياً للخصوصية
  const deviceLabel = sanitizeNotificationText(body?.deviceLabel || '', 120);
  const nowIso = new Date().toISOString();

  await saveStaffPushSubscription(env, staff.uid, subId, {
    uid: staff.uid,
    endpoint: subscription.endpoint,
    keys: subscription.keys,
    hideSecretPreview,
    deviceLabel,
    userAgent: sanitizeNotificationText(request.headers.get('user-agent') || '', 180),
    updatedAt: nowIso,
    createdAt: nowIso,
  });

  return {
    status: 200,
    body: {
      ok: true,
      subId,
      hideSecretPreview,
    },
  };
}

// =============================================================================
// 2. إلغاء اشتراك هاتف عضو الكادر: POST /api/staff-push/unsubscribe
// =============================================================================
export async function handleStaffPushUnsubscribe(request, env, staff) {
  let body;
  try {
    body = await request.json();
  } catch {
    throw new PushError(400, 'INVALID_JSON', 'بيانات طلب إلغاء الاشتراك غير صالحة.');
  }

  let subId = typeof body?.subId === 'string' ? body.subId.trim() : '';
  const endpoint = typeof body?.endpoint === 'string' ? body.endpoint.trim() : '';

  if (!subId && endpoint) {
    subId = await computeSubscriptionId(endpoint);
  }
  if (!subId) {
    throw new PushError(400, 'SUBSCRIPTION_ID_REQUIRED', 'يجب تحديد endpoint أو subId لإلغاء الاشتراك.');
  }

  await deleteStaffPushSubscription(env, staff.uid, subId);

  return {
    status: 200,
    body: { ok: true, subId, unsubscribed: true },
  };
}

// =============================================================================
// 3. بث إشعار هاتف خارجي للكادر: POST /api/staff-push/send
// =============================================================================
export async function handleStaffPushSend(request, env, staff) {
  let body;
  try {
    body = await request.json();
  } catch {
    throw new PushError(400, 'INVALID_JSON', 'بيانات طلب إرسال الإشعار غير صالحة.');
  }

  const category = String(body?.category || 'announcement').trim().toLowerCase();
  const allowedCategories = new Set([
    'announcement',
    'secret_chat',
    'emergency',
    'dossier_invite',
    'review',
    'support',
    'system',
  ]);
  const safeCategory = allowedCategories.has(category) ? category : 'announcement';

  // التحقق من الصلاحيات حسب نوع الإشعار
  const targetUids = Array.isArray(body?.targetUids)
    ? body.targetUids.filter((id) => typeof id === 'string' && id.trim())
    : [];

  if (safeCategory === 'emergency' || safeCategory === 'announcement') {
    if (!isStaffAdmin(staff) && !hasStaffPermission(staff, 'canManageBreaking')) {
      throw new PushError(403, 'PUSH_FORBIDDEN', 'لا تملك صلاحية إرسال تعاميم أو تنبيهات الطوارئ للكادر.');
    }
  } else if (safeCategory === 'secret_chat') {
    if (!isStaffAdmin(staff) && !hasStaffPermission(staff, 'canUseSecretChat')) {
      throw new PushError(403, 'SECRET_CHAT_FORBIDDEN', 'صلاحية المراسلات السرية غير مفعّلة لحسابك.');
    }
    if (targetUids.length === 0) {
      throw new PushError(400, 'TARGETS_REQUIRED', 'يجب تحديد المستلمين في إشعارات المراسلات السرية.');
    }
  } else if (safeCategory === 'dossier_invite') {
    if (!isStaffAdmin(staff) && !hasStaffPermission(staff, 'canManageDossiers')) {
      throw new PushError(403, 'DOSSIER_PUSH_FORBIDDEN', 'لا تملك صلاحية إرسال دعوات القضايا.');
    }
    if (targetUids.length === 0) {
      throw new PushError(400, 'TARGETS_REQUIRED', 'يجب تحديد الأعضاء المدعوين للقضية.');
    }
  } else if (targetUids.length === 0 && !isStaffAdmin(staff)) {
    throw new PushError(403, 'BROADCAST_FORBIDDEN', 'البث الجماعي لكافة الكادر محصور بالإدارة فقط.');
  }

  const title = sanitizeNotificationText(body?.title || 'استوديو حجرية برس', 100);
  const message = sanitizeNotificationText(body?.body || '', 240);
  const route = typeof body?.url === 'string' && body.url.trim() ? body.url.trim().slice(0, 240) : '/';
  const tag = sanitizeNotificationText(body?.tag || `hujariya-${safeCategory}`, 64);

  if (!message) {
    throw new PushError(400, 'MESSAGE_REQUIRED', 'نص الإشعار مطلوب.');
  }

  // جلب اشتراكات المستهدفين مع استثناء المرسل نفسه افتراضياً لمنع الإزعاج
  const excludeSelf = body?.includeSelf !== true;
  const rawSubs = await listStaffPushSubscriptions(env, targetUids.length > 0 ? targetUids : null);
  const subscriptions = rawSubs.filter((subDoc) => {
    const ownerUid = subDoc?.data?.uid || extractStaffUidFromSubPath(subDoc.path);
    if (excludeSelf && ownerUid === staff.uid) return false;
    return true;
  });

  if (subscriptions.length === 0) {
    return {
      status: 200,
      body: {
        ok: true,
        summary: { total: 0, sent: 0, failed: 0, expiredCleaned: 0 },
      },
    };
  }

  const urgency = safeCategory === 'emergency' ? 'high' : 'normal';
  const summary = await sendPushBatches(
    subscriptions,
    (subDoc) => {
      const hidePreview = subDoc?.data?.hideSecretPreview !== false;
      const isSecret = safeCategory === 'secret_chat';

      return {
        title: isSecret && hidePreview ? 'استوديو حجرية برس — مراسلة سرية' : title,
        body:
          isSecret && hidePreview
            ? 'لديك رسالة سرية جديدة. افتح الاستوديو للاطلاع عليها.'
            : message,
        url: route,
        tag,
        category: safeCategory,
        requireInteraction: safeCategory === 'emergency',
        sentAt: Date.now(),
      };
    },
    async (subDoc) => {
      const ownerUid = subDoc?.data?.uid || extractStaffUidFromSubPath(subDoc.path);
      if (ownerUid && subDoc?.id) {
        await deleteStaffPushSubscription(env, ownerUid, subDoc.id);
      }
    },
    env,
    {
      ttl: safeCategory === 'emergency' ? 3600 : DEFAULT_TTL_SECONDS,
      urgency,
      topic: safeCategory === 'emergency' ? 'hujariya-emergency' : '',
    }
  );

  return {
    status: 200,
    body: {
      ok: true,
      summary,
    },
  };
}

// =============================================================================
// 4. اشتراك القراء وإلغاء الاشتراك (للموقع العام):
//    POST /api/push/subscribe  |  POST /api/push/unsubscribe
// =============================================================================
export async function handlePublicPushSubscribe(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    throw new PushError(400, 'INVALID_JSON', 'بيانات اشتراك القارئ غير صالحة.');
  }

  const subscription = validatePushSubscription(body?.subscription || body);
  const subId = await computeSubscriptionId(subscription.endpoint);
  const topics = Array.isArray(body?.topics)
    ? body.topics.filter((t) => typeof t === 'string' && t.trim()).slice(0, 15)
    : ['breaking', 'all'];
  const nowIso = new Date().toISOString();

  await savePublicPushSubscription(env, subId, {
    endpoint: subscription.endpoint,
    keys: subscription.keys,
    topics,
    updatedAt: nowIso,
    createdAt: nowIso,
  });

  return {
    status: 200,
    body: { ok: true, subId },
  };
}

export async function handlePublicPushUnsubscribe(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    throw new PushError(400, 'INVALID_JSON', 'بيانات إلغاء اشتراك القارئ غير صالحة.');
  }

  let subId = typeof body?.subId === 'string' ? body.subId.trim() : '';
  const endpoint = typeof body?.endpoint === 'string' ? body.endpoint.trim() : '';

  if (!subId && endpoint) {
    subId = await computeSubscriptionId(endpoint);
  }
  if (!subId) {
    throw new PushError(400, 'SUBSCRIPTION_ID_REQUIRED', 'يجب تحديد endpoint أو subId.');
  }

  await deletePublicPushSubscription(env, subId);

  return {
    status: 200,
    body: { ok: true, subId, unsubscribed: true },
  };
}

// =============================================================================
// 5. بث إشعار للجمهور والقراء: POST /api/push/send
// =============================================================================
export async function handlePublicPushSend(request, env, staff) {
  if (
    !isStaffAdmin(staff) &&
    !hasStaffPermission(staff, 'canSendPublicPush') &&
    !hasStaffPermission(staff, 'canManageBreaking')
  ) {
    throw new PushError(403, 'PUBLIC_PUSH_FORBIDDEN', 'لا تملك صلاحية بث الإشعارات للجمهور.');
  }

  let body;
  try {
    body = await request.json();
  } catch {
    throw new PushError(400, 'INVALID_JSON', 'بيانات إشعار الجمهور غير صالحة.');
  }

  const title = sanitizeNotificationText(body?.title || 'حجرية برس', 100);
  const message = sanitizeNotificationText(body?.body || '', 240);
  const url =
    typeof body?.url === 'string' && body.url.trim()
      ? body.url.trim().slice(0, 320)
      : 'https://hujariyapress.rawi-ye.com';
  const image = typeof body?.image === 'string' ? body.image.trim().slice(0, 400) : '';
  const tag = sanitizeNotificationText(body?.tag || 'hujariya-news', 64);
  const isBreaking = body?.isBreaking === true;

  if (!message) {
    throw new PushError(400, 'MESSAGE_REQUIRED', 'نص الإشعار للجمهور مطلوب.');
  }

  const subscriptions = await listPublicPushSubscriptions(env, { maxPages: 15 });
  if (subscriptions.length === 0) {
    return {
      status: 200,
      body: {
        ok: true,
        summary: { total: 0, sent: 0, failed: 0, expiredCleaned: 0 },
      },
    };
  }

  const summary = await sendPushBatches(
    subscriptions,
    () => ({
      title,
      body: message,
      url,
      image: image || undefined,
      tag,
      isBreaking,
      sentAt: Date.now(),
    }),
    async (subDoc) => {
      if (subDoc?.id) {
        await deletePublicPushSubscription(env, subDoc.id);
      }
    },
    env,
    {
      ttl: isBreaking ? 7200 : DEFAULT_TTL_SECONDS,
      urgency: isBreaking ? 'high' : 'normal',
    }
  );

  return {
    status: 200,
    body: {
      ok: true,
      summary,
    },
  };
}

// =============================================================================
// 6. توليد زوج مفاتيح VAPID جديد عبر Web Crypto (للمطور الأعلى فقط):
//    POST /api/push/generate-vapid
// =============================================================================
export async function handleGenerateVapidKeys(_request, _env, staff) {
  if (!staff?.isRoot && staff?.role !== 'developer') {
    throw new PushError(403, 'DEVELOPER_ONLY', 'توليد مفاتيح VAPID محصور بمطور المنصة فقط.');
  }

  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );

  const rawPublic = new Uint8Array(await crypto.subtle.exportKey('raw', keyPair.publicKey));
  const jwkPrivate = await crypto.subtle.exportKey('jwk', keyPair.privateKey);

  return {
    status: 200,
    body: {
      ok: true,
      vapidPublicKey: bytesToBase64Url(rawPublic),
      vapidPrivateKey: jwkPrivate.d,
      generatedAt: new Date().toISOString(),
    },
  };
}

// === END OF src/push.js ===
