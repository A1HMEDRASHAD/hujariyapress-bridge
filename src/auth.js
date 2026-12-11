// =============================================================================
// وحدة المصادقة والتوقيع التشفيري — الجسر السحابي لمنظومة حجرية برس
// تتحقق من رموز Firebase ID Token وتولّد رموز OAuth2 لحساب الخدمة عبر Web Crypto
// =============================================================================

const FIREBASE_JWKS_URL =
  'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const GOOGLE_OAUTH_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const FIRESTORE_OAUTH_SCOPE = 'https://www.googleapis.com/auth/datastore';
const DEFAULT_ROOT_EMAIL = 'rawialshamal@gmail.com';
const CLOCK_SKEW_SECONDS = 300;
const TOKEN_REFRESH_BUFFER_SECONDS = 120;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

// ذاكرة مؤقتة داخل مثيل Worker لمفاتيح التحقق ورموز حساب الخدمة
let jwksCache = {
  keysByKid: new Map(),
  expiresAt: 0,
  lastFetchedAt: 0,
};

let serviceAccountTokenCache = {
  clientEmail: '',
  accessToken: '',
  expiresAt: 0,
};

let importedServiceKeyCache = {
  fingerprint: '',
  cryptoKey: null,
};

/**
 * خطأ مصادقة منضبط يحمل رمز حالة HTTP ورمز خطأ برمجي واضح.
 */
export class AuthError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'AuthError';
    this.status = status;
    this.code = code;
  }
}

/**
 * تحويل مصفوفة بايتات إلى نص Base64URL آمن دون تضخم في مكدس الاستدعاء.
 */
export function bytesToBase64Url(bytes) {
  const uint8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const chunkSize = 0x8000;
  let binary = '';

  for (let i = 0; i < uint8.length; i += chunkSize) {
    const slice = uint8.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, slice);
  }

  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * تحويل نص Base64URL إلى مصفوفة بايتات Uint8Array.
 */
export function base64UrlToBytes(base64Url) {
  if (typeof base64Url !== 'string' || !base64Url.length) {
    throw new AuthError(401, 'INVALID_BASE64URL', 'بيانات التشفير غير صالحة.');
  }

  let base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
  const padding = base64.length % 4;
  if (padding === 2) {
    base64 += '==';
  } else if (padding === 3) {
    base64 += '=';
  } else if (padding === 1) {
    throw new AuthError(401, 'INVALID_BASE64URL', 'طول ترميز Base64URL غير صالح.');
  }

  let binary;
  try {
    binary = atob(base64);
  } catch {
    throw new AuthError(401, 'INVALID_BASE64URL', 'تعذّر فك ترميز التوقيع.');
  }

  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * فك ترميز جزء JSON من رمز JWT.
 */
function decodeJwtJsonPart(part) {
  const bytes = base64UrlToBytes(part);
  try {
    return JSON.parse(textDecoder.decode(bytes));
  } catch {
    throw new AuthError(401, 'MALFORMED_JWT', 'بنية رمز المصادقة غير صالحة.');
  }
}

/**
 * ترميز كائن JSON إلى Base64URL.
 */
function encodeJwtJsonPart(obj) {
  return bytesToBase64Url(textEncoder.encode(JSON.stringify(obj)));
}

/**
 * استخراج قيمة max-age من ترويسة Cache-Control.
 */
function parseMaxAgeSeconds(cacheControlHeader, fallbackSeconds = 3600) {
  if (!cacheControlHeader) return fallbackSeconds;
  const match = cacheControlHeader.match(/max-age=(\d+)/i);
  if (!match) return fallbackSeconds;
  const parsed = Number.parseInt(match[1], 10);
  if (!Number.isFinite(parsed) || parsed < 60) return fallbackSeconds;
  return parsed;
}

/**
 * جلب وتخزين مفاتيح التحقق العامة لرموز Firebase (JWKS).
 */
async function getFirebasePublicKey(kid, forceRefresh = false) {
  const now = Date.now();
  const isCacheValid = !forceRefresh && jwksCache.expiresAt > now && jwksCache.keysByKid.size > 0;

  if (isCacheValid && jwksCache.keysByKid.has(kid)) {
    return jwksCache.keysByKid.get(kid);
  }

  // منع تكرار الجلب القسري خلال أقل من 15 ثانية لحماية الأداء
  if (forceRefresh && now - jwksCache.lastFetchedAt < 15000 && jwksCache.keysByKid.has(kid)) {
    return jwksCache.keysByKid.get(kid);
  }

  const response = await fetch(FIREBASE_JWKS_URL, {
    cf: { cacheTtl: 300, cacheEverything: true },
  });

  if (!response.ok) {
    throw new AuthError(503, 'JWKS_FETCH_FAILED', 'تعذّر جلب مفاتيح التحقق من خوادم المصادقة.');
  }

  const data = await response.json();
  if (!data || !Array.isArray(data.keys)) {
    throw new AuthError(503, 'JWKS_INVALID', 'استجابة مفاتيح المصادقة غير صالحة.');
  }

  const nextMap = new Map();
  for (const jwk of data.keys) {
    if (!jwk || !jwk.kid) continue;
    const cryptoKey = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
    nextMap.set(jwk.kid, cryptoKey);
  }

  const maxAgeSeconds = parseMaxAgeSeconds(response.headers.get('cache-control'), 3600);
  jwksCache = {
    keysByKid: nextMap,
    expiresAt: now + maxAgeSeconds * 1000,
    lastFetchedAt: now,
  };

  return jwksCache.keysByKid.get(kid) || null;
}

/**
 * التحقق مما إذا كان البريد الإلكتروني يعود للمؤسس الجذري.
 */
export function isRootAdminEmail(email, env) {
  if (!email || typeof email !== 'string') return false;
  const rootEmail = (env?.ROOT_ADMIN_EMAIL || DEFAULT_ROOT_EMAIL).trim().toLowerCase();
  return email.trim().toLowerCase() === rootEmail;
}

/**
 * استخراج رمز Bearer من ترويسة Authorization.
 */
export function extractBearerToken(request) {
  const header = request.headers.get('Authorization') || request.headers.get('authorization');
  if (!header) return null;

  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;

  const token = match[1].trim();
  return token.length > 0 ? token : null;
}

/**
 * التحقق التشفيري الكامل من رمز Firebase ID Token ومطابقة كافة مطالباته.
 */
export async function verifyFirebaseIdToken(idToken, env) {
  if (!idToken || typeof idToken !== 'string') {
    throw new AuthError(401, 'MISSING_TOKEN', 'رمز المصادقة مفقود.');
  }

  const projectId = (env?.FIREBASE_PROJECT_ID || '').trim();
  if (!projectId) {
    throw new AuthError(500, 'MISSING_PROJECT_ID', 'متغير FIREBASE_PROJECT_ID غير مضبوط في الجسر.');
  }

  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new AuthError(401, 'MALFORMED_JWT', 'تنسيق رمز المصادقة غير مكتمل.');
  }

  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  const header = decodeJwtJsonPart(encodedHeader);
  const payload = decodeJwtJsonPart(encodedPayload);

  if (header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid) {
    throw new AuthError(401, 'UNSUPPORTED_JWT_ALG', 'خوارزمية توقيع رمز المصادقة غير معتمدة.');
  }

  let publicKey = await getFirebasePublicKey(header.kid, false);
  if (!publicKey) {
    publicKey = await getFirebasePublicKey(header.kid, true);
  }
  if (!publicKey) {
    throw new AuthError(401, 'UNKNOWN_KEY_ID', 'مفتاح التوقيع غير معروف أو منتهي الصلاحية.');
  }

  const signingInput = textEncoder.encode(`${encodedHeader}.${encodedPayload}`);
  const signatureBytes = base64UrlToBytes(encodedSignature);

  const isSignatureValid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    publicKey,
    signatureBytes,
    signingInput
  );

  if (!isSignatureValid) {
    throw new AuthError(401, 'INVALID_SIGNATURE', 'فشل التحقق التشفيري من توقيع الجلسة.');
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  const expectedIssuer = `https://securetoken.google.com/${projectId}`;

  if (payload.aud !== projectId) {
    throw new AuthError(401, 'INVALID_AUDIENCE', 'رمز المصادقة لا يخص هذا المشروع.');
  }
  if (payload.iss !== expectedIssuer) {
    throw new AuthError(401, 'INVALID_ISSUER', 'جهة إصدار رمز المصادقة غير مطابقة.');
  }
  if (typeof payload.sub !== 'string' || !payload.sub.trim() || payload.sub.length > 128) {
    throw new AuthError(401, 'INVALID_SUBJECT', 'معرّف المستخدم في الرمز غير صالح.');
  }
  if (typeof payload.exp !== 'number' || payload.exp <= nowSeconds) {
    throw new AuthError(401, 'TOKEN_EXPIRED', 'انتهت صلاحية رمز المصادقة؛ يرجى تحديث الجلسة.');
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSeconds + CLOCK_SKEW_SECONDS) {
    throw new AuthError(401, 'INVALID_IAT', 'توقيت إصدار رمز المصادقة غير صالح.');
  }
  if (
    typeof payload.auth_time === 'number' &&
    payload.auth_time > nowSeconds + CLOCK_SKEW_SECONDS
  ) {
    throw new AuthError(401, 'INVALID_AUTH_TIME', 'توقيت تسجيل الدخول غير صالح.');
  }

  const email = typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : '';

  return {
    uid: payload.sub,
    email,
    emailVerified: payload.email_verified === true,
    name: typeof payload.name === 'string' ? payload.name : '',
    picture: typeof payload.picture === 'string' ? payload.picture : '',
    isRoot: isRootAdminEmail(email, env),
    rawClaims: payload,
  };
}

/**
 * التحقق الإلزامي من وجود وصحة رمز Firebase في الطلب الوارد.
 */
export async function requireFirebaseAuth(request, env) {
  const token = extractBearerToken(request);
  if (!token) {
    throw new AuthError(401, 'AUTH_HEADER_REQUIRED', 'التصريح مطلوب للوصول إلى هذه النقطة.');
  }
  return verifyFirebaseIdToken(token, env);
}

/**
 * تحويل مفتاح PEM (PKCS#8) الخاص بحساب الخدمة إلى CryptoKey قابل للتوقيع.
 */
async function importServiceAccountPrivateKey(privateKeyPem) {
  const cleanedPem = privateKeyPem
    .replace(/\\n/g, '\n')
    .replace(/-----BEGIN PRIVATE KEY-----/g, '')
    .replace(/-----END PRIVATE KEY-----/g, '')
    .replace(/\s+/g, '');

  if (!cleanedPem) {
    throw new AuthError(500, 'INVALID_SERVICE_KEY', 'المفتاح الخاص لحساب الخدمة فارغ أو تالف.');
  }

  const fingerprint = `${cleanedPem.slice(0, 16)}:${cleanedPem.length}:${cleanedPem.slice(-16)}`;
  if (importedServiceKeyCache.fingerprint === fingerprint && importedServiceKeyCache.cryptoKey) {
    return importedServiceKeyCache.cryptoKey;
  }

  let binary;
  try {
    binary = atob(cleanedPem);
  } catch {
    throw new AuthError(500, 'INVALID_SERVICE_KEY', 'تنسيق المفتاح الخاص لحساب الخدمة غير صالح.');
  }

  const keyBytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    keyBytes[i] = binary.charCodeAt(i);
  }

  const cryptoKey = await crypto.subtle.importKey(
    'pkcs8',
    keyBytes.buffer,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );

  importedServiceKeyCache = { fingerprint, cryptoKey };
  return cryptoKey;
}

/**
 * قراءة والتحقق من سرّ حساب الخدمة FIREBASE_SERVICE_ACCOUNT_JSON.
 */
function parseServiceAccountSecret(env) {
  const raw = env?.FIREBASE_SERVICE_ACCOUNT_JSON;
  if (!raw || typeof raw !== 'string') {
    throw new AuthError(
      500,
      'SERVICE_ACCOUNT_MISSING',
      'السر المشفّر FIREBASE_SERVICE_ACCOUNT_JSON غير مضبوط في إعدادات Worker.'
    );
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new AuthError(
      500,
      'SERVICE_ACCOUNT_INVALID_JSON',
      'محتوى FIREBASE_SERVICE_ACCOUNT_JSON ليس ملف JSON صالحاً.'
    );
  }

  if (!parsed.client_email || !parsed.private_key) {
    throw new AuthError(
      500,
      'SERVICE_ACCOUNT_INCOMPLETE',
      'ملف حساب الخدمة يفتقد client_email أو private_key.'
    );
  }

  return parsed;
}

/**
 * توليد وتخزين رمز وصول Google OAuth2 للاتصال الآمن بواجهة Firestore REST.
 */
export async function getServiceAccountAccessToken(env) {
  const serviceAccount = parseServiceAccountSecret(env);
  const nowSeconds = Math.floor(Date.now() / 1000);

  if (
    serviceAccountTokenCache.accessToken &&
    serviceAccountTokenCache.clientEmail === serviceAccount.client_email &&
    serviceAccountTokenCache.expiresAt > nowSeconds + TOKEN_REFRESH_BUFFER_SECONDS
  ) {
    return serviceAccountTokenCache.accessToken;
  }

  const headerPart = encodeJwtJsonPart({ alg: 'RS256', typ: 'JWT' });
  const claimSetPart = encodeJwtJsonPart({
    iss: serviceAccount.client_email,
    scope: FIRESTORE_OAUTH_SCOPE,
    aud: GOOGLE_OAUTH_TOKEN_URL,
    iat: nowSeconds,
    exp: nowSeconds + 3600,
  });

  const signingInput = `${headerPart}.${claimSetPart}`;
  const privateKey = await importServiceAccountPrivateKey(serviceAccount.private_key);
  const signatureBuffer = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    privateKey,
    textEncoder.encode(signingInput)
  );

  const assertion = `${signingInput}.${bytesToBase64Url(new Uint8Array(signatureBuffer))}`;

  const body = new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
    assertion,
  });

  const response = await fetch(GOOGLE_OAUTH_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });

  if (!response.ok) {
    const errText = await response.text().catch(() => '');
    throw new AuthError(
      502,
      'OAUTH_TOKEN_EXCHANGE_FAILED',
      `فشل استبدال رمز حساب الخدمة (${response.status}): ${errText.slice(0, 160)}`
    );
  }

  const tokenData = await response.json();
  if (!tokenData || !tokenData.access_token) {
    throw new AuthError(502, 'OAUTH_TOKEN_EMPTY', 'لم يرجع خادم المصادقة رمز وصول صالحاً.');
  }

  const expiresIn = Number(tokenData.expires_in) || 3600;
  serviceAccountTokenCache = {
    clientEmail: serviceAccount.client_email,
    accessToken: tokenData.access_token,
    expiresAt: nowSeconds + expiresIn,
  };

  return tokenData.access_token;
}

// === END OF src/auth.js ===
