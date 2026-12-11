// =============================================================================
// نقطة الدخول والموجه الرئيسي — الجسر السحابي لمنظومة حجرية برس
// إدارة CORS الديناميكي، المصادقة، الوسائط، إشعارات Web Push، والبيانات الحية
// =============================================================================

import { AuthError, requireFirebaseAuth } from './auth.js';
import { FeedError, handleMarketsFeed, handleWeatherFeed } from './feeds.js';
import {
  fetchAllowedOriginsFromFirestore,
  isStaffAdmin,
  normalizeOrigin,
  parseBootstrapOrigins,
  resolveAuthenticatedStaff,
} from './firestore-rest.js';
import {
  MediaError,
  handleCheckMediaHash,
  handleDeleteMedia,
  handleListMedia,
  handleUploadMedia,
} from './media.js';
import {
  PushError,
  handleGenerateVapidKeys,
  handlePublicPushSend,
  handlePublicPushSubscribe,
  handlePublicPushUnsubscribe,
  handleStaffPushSend,
  handleStaffPushSubscribe,
  handleStaffPushUnsubscribe,
} from './push.js';

const SERVICE_NAME = 'hujariya-press-bridge';
const SERVICE_VERSION = '1.0.0';
const DEFAULT_CORS_TTL_SECONDS = 300;
const ALLOWED_CORS_METHODS = 'GET, POST, OPTIONS';
const ALLOWED_CORS_HEADERS = 'Authorization, Content-Type, X-Requested-With';

// ذاكرة مؤقتة داخل مثيل Worker لنطاقات CORS المعتمدة
let corsOriginsCache = {
  origins: [],
  expiresAt: 0,
  lastSyncedAt: null,
  source: 'bootstrap',
};

/**
 * قراءة مدة الكاش المحددة لنطاقات CORS بالثواني.
 */
function getCorsCacheTtlSeconds(env) {
  const parsed = Number.parseInt(String(env?.CORS_CACHE_TTL_SECONDS || ''), 10);
  if (!Number.isFinite(parsed) || parsed < 30) {
    return DEFAULT_CORS_TTL_SECONDS;
  }
  return Math.min(parsed, 3600);
}

/**
 * تحميل وتحديث قائمة النطاقات المسموحة لـ CORS من Firestore ودمجها مع التأسيسية.
 */
async function getAllowedOrigins(env, { forceRefresh = false } = {}) {
  const now = Date.now();
  if (!forceRefresh && corsOriginsCache.expiresAt > now && corsOriginsCache.origins.length > 0) {
    return corsOriginsCache;
  }

  const ttlSeconds = getCorsCacheTtlSeconds(env);
  const hasServiceAccount = Boolean(
    env?.FIREBASE_SERVICE_ACCOUNT_JSON && String(env.FIREBASE_SERVICE_ACCOUNT_JSON).trim()
  );

  let origins;
  let source = 'bootstrap';

  if (hasServiceAccount) {
    origins = await fetchAllowedOriginsFromFirestore(env);
    source = 'firestore+bootstrap';
  } else {
    origins = parseBootstrapOrigins(env);
    source = 'bootstrap';
  }

  corsOriginsCache = {
    origins,
    expiresAt: now + ttlSeconds * 1000,
    lastSyncedAt: new Date(now).toISOString(),
    source,
  };

  return corsOriginsCache;
}

/**
 * التحقق مما إذا كان نطاق الطلب (Origin) معتمداً ضمن القائمة الديناميكية.
 */
async function evaluateRequestOrigin(request, env) {
  const rawOrigin = request.headers.get('Origin');
  if (!rawOrigin) {
    return { hasOrigin: false, origin: null, allowed: true };
  }

  const normalized = normalizeOrigin(rawOrigin);
  if (!normalized) {
    return { hasOrigin: true, origin: rawOrigin, allowed: false };
  }

  let cache = await getAllowedOrigins(env, { forceRefresh: false });
  if (cache.origins.includes(normalized)) {
    return { hasOrigin: true, origin: normalized, allowed: true };
  }

  // محاولة تحديث فوري مرة واحدة إذا مرّ أكثر من 15 ثانية على آخر مزامنة
  const lastSyncMs = cache.lastSyncedAt ? Date.parse(cache.lastSyncedAt) : 0;
  if (Date.now() - lastSyncMs > 15000) {
    cache = await getAllowedOrigins(env, { forceRefresh: true });
    if (cache.origins.includes(normalized)) {
      return { hasOrigin: true, origin: normalized, allowed: true };
    }
  }

  return { hasOrigin: true, origin: normalized, allowed: false };
}

/**
 * بناء الترويسات الأمنية وترويسات CORS لكل استجابة.
 */
function buildResponseHeaders(originCheck, extraHeaders = {}, { allowAnyOrigin = false } = {}) {
  const headers = new Headers(extraHeaders);

  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Referrer-Policy', 'no-referrer');

  if (!headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json; charset=utf-8');
  }

  if (allowAnyOrigin) {
    headers.set('Access-Control-Allow-Origin', originCheck?.hasOrigin && originCheck.origin ? originCheck.origin : '*');
    headers.set('Vary', 'Origin');
    headers.set('Access-Control-Allow-Methods', ALLOWED_CORS_METHODS);
    headers.set('Access-Control-Allow-Headers', ALLOWED_CORS_HEADERS);
    headers.set('Access-Control-Max-Age', '86400');
  } else if (originCheck?.hasOrigin && originCheck.allowed && originCheck.origin) {
    headers.set('Access-Control-Allow-Origin', originCheck.origin);
    headers.set('Vary', 'Origin');
    headers.set('Access-Control-Allow-Methods', ALLOWED_CORS_METHODS);
    headers.set('Access-Control-Allow-Headers', ALLOWED_CORS_HEADERS);
    headers.set('Access-Control-Max-Age', '86400');
  }

  return headers;
}

/**
 * إنشاء استجابة JSON موحّدة.
 */
function jsonResponse(status, body, originCheck, extraHeaders = {}, options = {}) {
  const headers = buildResponseHeaders(originCheck, extraHeaders, options);
  return new Response(JSON.stringify(body), { status, headers });
}

/**
 * التحقق من صحة المصادقة وملف عضو الكادر النشط في خطوة واحدة.
 */
async function authenticateStaffRequest(request, env) {
  const authUser = await requireFirebaseAuth(request, env);
  const staff = await resolveAuthenticatedStaff(env, authUser);
  return { authUser, staff };
}

/**
 * فحص جاهزية مفاتيح VAPID دون كشف المفتاح الخاص.
 */
function getVapidStatus(env) {
  const publicKey = String(env?.VAPID_PUBLIC_KEY || '').trim();
  const privateKey = String(env?.VAPID_PRIVATE_KEY || '').trim();
  const hasPublic = Boolean(publicKey && !publicKey.includes('REPLACE-WITH'));
  const hasPrivate = Boolean(privateKey);
  return {
    configured: hasPublic && hasPrivate,
    hasPublicKey: hasPublic,
    hasPrivateKey: hasPrivate,
    publicKey: hasPublic ? publicKey : null,
  };
}

/**
 * معالج نقطة فحص صحة الجسر السحابي: GET / أو GET /api/health
 */
async function handleHealth(env) {
  const corsState = await getAllowedOrigins(env, { forceRefresh: false });
  const vapid = getVapidStatus(env);
  const r2PublicUrl = String(env?.R2_PUBLIC_URL || '').trim();
  const r2UrlConfigured = Boolean(r2PublicUrl && !r2PublicUrl.includes('REPLACE-ME'));

  return {
    status: 200,
    headers: { 'Cache-Control': 'no-store' },
    body: {
      ok: true,
      service: SERVICE_NAME,
      version: SERVICE_VERSION,
      timestamp: new Date().toISOString(),
      checks: {
        firebaseProjectId: Boolean(env?.FIREBASE_PROJECT_ID),
        serviceAccountConfigured: Boolean(
          env?.FIREBASE_SERVICE_ACCOUNT_JSON && String(env.FIREBASE_SERVICE_ACCOUNT_JSON).trim()
        ),
        r2BucketBound: Boolean(env?.MEDIA_BUCKET),
        r2PublicUrlConfigured: r2UrlConfigured,
        vapidConfigured: vapid.configured,
        corsOriginsCount: corsState.origins.length,
        corsSource: corsState.source,
        corsLastSyncedAt: corsState.lastSyncedAt,
      },
    },
  };
}

/**
 * معالج نقطة تحديث نطاقات CORS فوراً من Firestore: POST /api/cors/refresh
 */
async function handleCorsRefresh(request, env) {
  const { staff } = await authenticateStaffRequest(request, env);
  if (!isStaffAdmin(staff)) {
    throw new AuthError(403, 'ADMIN_REQUIRED', 'مزامنة نطاقات CORS محصورة بإدارة المنصة فقط.');
  }

  const refreshed = await getAllowedOrigins(env, { forceRefresh: true });
  return {
    status: 200,
    headers: { 'Cache-Control': 'no-store' },
    body: {
      ok: true,
      count: refreshed.origins.length,
      origins: refreshed.origins,
      source: refreshed.source,
      refreshedAt: refreshed.lastSyncedAt,
    },
  };
}

/**
 * معالج قراءة مفتاح VAPID العام للاستوديو والموقع العام: GET /api/push/vapid-public-key
 */
function handleGetVapidPublicKey(env) {
  const vapid = getVapidStatus(env);
  return {
    status: 200,
    headers: { 'Cache-Control': 'public, max-age=300' },
    body: {
      ok: true,
      configured: vapid.configured,
      vapidPublicKey: vapid.publicKey,
    },
  };
}

/**
 * تنقية المسار وإزالة الشرطة المائلة الزائدة في نهايته.
 */
function normalizePathname(pathname) {
  if (!pathname || pathname === '/') return '/';
  return pathname.replace(/\/+$/g, '') || '/';
}

/**
 * جدول المسارات الرسمية للتحقق من أخطاء 405 Method Not Allowed بدقة.
 */
const ROUTE_METHODS = {
  '/': ['GET'],
  '/api/health': ['GET'],
  '/api/cors/refresh': ['POST'],
  '/api/push/vapid-public-key': ['GET'],
  '/api/media/check-hash': ['POST'],
  '/api/media/upload': ['POST'],
  '/api/media/delete': ['POST'],
  '/api/media/list': ['GET'],
  '/api/staff-push/subscribe': ['POST'],
  '/api/staff-push/unsubscribe': ['POST'],
  '/api/staff-push/send': ['POST'],
  '/api/push/subscribe': ['POST'],
  '/api/push/unsubscribe': ['POST'],
  '/api/push/send': ['POST'],
  '/api/push/generate-vapid': ['POST'],
  '/api/feeds/weather': ['GET'],
  '/api/feeds/markets': ['GET'],
};

/**
 * تحويل أي خطأ ملتقط إلى استجابة JSON آمنة وموحّدة.
 */
function formatErrorResponse(err, originCheck, allowAnyOrigin = false) {
  if (
    err instanceof AuthError ||
    err instanceof MediaError ||
    err instanceof PushError ||
    err instanceof FeedError
  ) {
    return jsonResponse(
      err.status || 400,
      {
        ok: false,
        error: {
          code: err.code || 'REQUEST_ERROR',
          message: err.message || 'تعذّر إتمام الطلب.',
        },
      },
      originCheck,
      { 'Cache-Control': 'no-store' },
      { allowAnyOrigin }
    );
  }

  return jsonResponse(
    500,
    {
      ok: false,
      error: {
        code: 'INTERNAL_SERVER_ERROR',
        message: 'حدث خطأ داخلي غير متوقع في الجسر السحابي.',
      },
    },
    originCheck,
    { 'Cache-Control': 'no-store' },
    { allowAnyOrigin }
  );
}

// =============================================================================
// الموجه الرئيسي لـ Cloudflare Workers
// =============================================================================
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const pathname = normalizePathname(url.pathname);
    const method = request.method.toUpperCase();
    const isHealthEndpoint = pathname === '/' || pathname === '/api/health';

    let originCheck = { hasOrigin: false, origin: null, allowed: true };

    try {
      originCheck = await evaluateRequestOrigin(request, env);

      // معالجة طلبات Preflight (OPTIONS)
      if (method === 'OPTIONS') {
        if (isHealthEndpoint || originCheck.allowed) {
          return new Response(null, {
            status: 204,
            headers: buildResponseHeaders(originCheck, {}, { allowAnyOrigin: isHealthEndpoint }),
          });
        }
        return jsonResponse(
          403,
          {
            ok: false,
            error: {
              code: 'CORS_ORIGIN_FORBIDDEN',
              message: 'هذا النطاق غير مدرج ضمن النطاقات الرسمية المعتمدة في الجسر السحابي.',
            },
          },
          originCheck,
          { 'Cache-Control': 'no-store' }
        );
      }

      // منع النطاقات غير المعتمدة في الطلبات الفعلية (مع استثناء نقطة فحص الصحة للتشخيص)
      if (!isHealthEndpoint && originCheck.hasOrigin && !originCheck.allowed) {
        return jsonResponse(
          403,
          {
            ok: false,
            error: {
              code: 'CORS_ORIGIN_FORBIDDEN',
              message: 'هذا النطاق غير مدرج ضمن النطاقات الرسمية المعتمدة في الجسر السحابي.',
            },
          },
          originCheck,
          { 'Cache-Control': 'no-store' }
        );
      }

      // التحقق من وجود المسار والطريقة المسموحة
      const allowedMethods = ROUTE_METHODS[pathname];
      if (!allowedMethods) {
        return jsonResponse(
          404,
          {
            ok: false,
            error: {
              code: 'NOT_FOUND',
              message: 'نقطة النهاية المطلوبة غير موجودة في الجسر السحابي.',
            },
          },
          originCheck,
          { 'Cache-Control': 'no-store' }
        );
      }

      if (!allowedMethods.includes(method)) {
        return jsonResponse(
          405,
          {
            ok: false,
            error: {
              code: 'METHOD_NOT_ALLOWED',
              message: `طريقة الطلب ${method} غير مسموحة لهذا المسار.`,
            },
          },
          originCheck,
          {
            Allow: allowedMethods.join(', '),
            'Cache-Control': 'no-store',
          }
        );
      }

      // -----------------------------------------------------------------------
      // المسارات العامة (بدون رمز مصادقة Firebase)
      // -----------------------------------------------------------------------
      if (isHealthEndpoint) {
        const res = await handleHealth(env);
        return jsonResponse(res.status, res.body, originCheck, res.headers, {
          allowAnyOrigin: true,
        });
      }

      if (pathname === '/api/push/vapid-public-key') {
        const res = handleGetVapidPublicKey(env);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      if (pathname === '/api/feeds/weather') {
        const res = await handleWeatherFeed(request, env, ctx);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      if (pathname === '/api/feeds/markets') {
        const res = await handleMarketsFeed(request, env, ctx);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      if (pathname === '/api/push/subscribe') {
        const res = await handlePublicPushSubscribe(request, env);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      if (pathname === '/api/push/unsubscribe') {
        const res = await handlePublicPushUnsubscribe(request, env);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      // -----------------------------------------------------------------------
      // المسارات المحمية (تتطلب رمز Firebase ID Token صالح + عضو كادر نشط)
      // -----------------------------------------------------------------------
      if (pathname === '/api/cors/refresh') {
        const res = await handleCorsRefresh(request, env);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      const { staff } = await authenticateStaffRequest(request, env);

      if (pathname === '/api/media/check-hash') {
        const res = await handleCheckMediaHash(request, env, staff);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      if (pathname === '/api/media/upload') {
        const res = await handleUploadMedia(request, env, staff);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      if (pathname === '/api/media/delete') {
        const res = await handleDeleteMedia(request, env, staff);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      if (pathname === '/api/media/list') {
        const res = await handleListMedia(request, env, staff);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      if (pathname === '/api/staff-push/subscribe') {
        const res = await handleStaffPushSubscribe(request, env, staff);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      if (pathname === '/api/staff-push/unsubscribe') {
        const res = await handleStaffPushUnsubscribe(request, env, staff);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      if (pathname === '/api/staff-push/send') {
        const res = await handleStaffPushSend(request, env, staff);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      if (pathname === '/api/push/send') {
        const res = await handlePublicPushSend(request, env, staff);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      if (pathname === '/api/push/generate-vapid') {
        const res = await handleGenerateVapidKeys(request, env, staff);
        return jsonResponse(res.status, res.body, originCheck, res.headers);
      }

      return jsonResponse(
        404,
        {
          ok: false,
          error: {
            code: 'NOT_FOUND',
            message: 'المسار غير مدعوم.',
          },
        },
        originCheck,
        { 'Cache-Control': 'no-store' }
      );
    } catch (err) {
      return formatErrorResponse(err, originCheck, isHealthEndpoint);
    }
  },
};

// === END OF src/index.js ===
