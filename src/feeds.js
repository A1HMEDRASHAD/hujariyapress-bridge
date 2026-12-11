// =============================================================================
// وحدة البيانات الحية (الطقس والأسواق) — الجسر السحابي لمنظومة حجرية برس
// طقس 30 مدينة في طلب واحد + أسعار العملات والأسواق مع تخزين مؤقت عبر Cache API
// =============================================================================

import { getDocument } from './firestore-rest.js';

const OPEN_METEO_API_URL = 'https://api.open-meteo.com/v1/forecast';
const GLOBAL_FX_API_URL = 'https://open.er-api.com/v6/latest/USD';

const WEATHER_CACHE_TTL_SECONDS = 900; // 15 دقيقة
const MARKETS_CACHE_TTL_SECONDS = 1200; // 20 دقيقة

/**
 * خطأ بيانات حية منضبط يحمل رمز HTTP ورمز خطأ واضح.
 */
export class FeedError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'FeedError';
    this.status = status;
    this.code = code;
  }
}

/**
 * قائمة الـ 30 مدينة المعتمدة لشريط الطقس في حجرية برس
 * (الحجرية والمحافظات اليمنية الـ 22 + أبرز مدن الجالية والمنطقة)
 */
export const WEATHER_CITIES = [
  { id: 'turbah', name: 'التربة - الحجرية', region: 'تعز', lat: 13.2146, lon: 44.1277 },
  { id: 'taiz', name: 'تعز', region: 'اليمن', lat: 13.5795, lon: 44.0209 },
  { id: 'mokha', name: 'المخا', region: 'تعز', lat: 13.3167, lon: 43.25 },
  { id: 'aden', name: 'عدن', region: 'اليمن', lat: 12.7855, lon: 45.0187 },
  { id: 'sanaa', name: 'صنعاء', region: 'اليمن', lat: 15.3694, lon: 44.191 },
  { id: 'ibb', name: 'إب', region: 'اليمن', lat: 13.9667, lon: 44.1833 },
  { id: 'hudaydah', name: 'الحديدة', region: 'اليمن', lat: 14.7978, lon: 42.9545 },
  { id: 'mukalla', name: 'المكلا', region: 'حضرموت', lat: 14.5425, lon: 49.1242 },
  { id: 'sayun', name: 'سيئون', region: 'حضرموت', lat: 15.9432, lon: 48.7873 },
  { id: 'marib', name: 'مأرب', region: 'اليمن', lat: 15.4625, lon: 45.3258 },
  { id: 'ataq', name: 'عتق', region: 'شبوة', lat: 14.5377, lon: 46.8319 },
  { id: 'lahj', name: 'الحوطة', region: 'لحج', lat: 13.0622, lon: 44.8819 },
  { id: 'abyan', name: 'زنجبار', region: 'أبين', lat: 13.1287, lon: 45.3807 },
  { id: 'dhale', name: 'الضالع', region: 'اليمن', lat: 13.6957, lon: 44.7314 },
  { id: 'bayda', name: 'البيضاء', region: 'اليمن', lat: 13.9852, lon: 45.5727 },
  { id: 'dhamar', name: 'ذمار', region: 'اليمن', lat: 14.5426, lon: 44.4051 },
  { id: 'hajjah', name: 'حجة', region: 'اليمن', lat: 15.6943, lon: 43.6058 },
  { id: 'amran', name: 'عمران', region: 'اليمن', lat: 15.6594, lon: 43.9439 },
  { id: 'saada', name: 'صعدة', region: 'اليمن', lat: 16.9402, lon: 43.7639 },
  { id: 'jawf', name: 'الحزم', region: 'الجوف', lat: 16.1641, lon: 44.7769 },
  { id: 'mahwit', name: 'المحويت', region: 'اليمن', lat: 15.4701, lon: 43.5448 },
  { id: 'raymah', name: 'الجبين', region: 'ريمة', lat: 14.6853, lon: 43.6194 },
  { id: 'mahrah', name: 'الغيضة', region: 'المهرة', lat: 16.2079, lon: 52.176 },
  { id: 'socotra', name: 'حديبو', region: 'سقطرى', lat: 12.6488, lon: 54.019 },
  { id: 'riyadh', name: 'الرياض', region: 'السعودية', lat: 24.7136, lon: 46.6753 },
  { id: 'jeddah', name: 'جدة', region: 'السعودية', lat: 21.4858, lon: 39.1925 },
  { id: 'makkah', name: 'مكة المكرمة', region: 'السعودية', lat: 21.3891, lon: 39.8579 },
  { id: 'cairo', name: 'القاهرة', region: 'مصر', lat: 30.0444, lon: 31.2357 },
  { id: 'amman', name: 'عمّان', region: 'الأردن', lat: 31.9454, lon: 35.9284 },
  { id: 'istanbul', name: 'إسطنبول', region: 'تركيا', lat: 41.0082, lon: 28.9784 },
];

/**
 * ترجمة رموز حالة الطقس القياسية (WMO) إلى وصف عربي وأيقونة Lucide مناسبة.
 */
function describeWmoCode(code, isDay = 1) {
  const numericCode = Number(code);
  const daytime = Number(isDay) !== 0;

  if (numericCode === 0) {
    return { label: 'صافٍ', icon: daytime ? 'sun' : 'moon' };
  }
  if (numericCode === 1) {
    return { label: 'صافٍ غالباً', icon: daytime ? 'sun' : 'moon' };
  }
  if (numericCode === 2) {
    return { label: 'غائم جزئياً', icon: daytime ? 'cloud-sun' : 'cloud-moon' };
  }
  if (numericCode === 3) {
    return { label: 'غائم', icon: 'cloud' };
  }
  if (numericCode === 45 || numericCode === 48) {
    return { label: 'ضبابي', icon: 'cloud-fog' };
  }
  if ([51, 53, 55, 56, 57].includes(numericCode)) {
    return { label: 'رذاذ خفيف', icon: 'cloud-drizzle' };
  }
  if ([61, 63, 65, 66, 67, 80, 81, 82].includes(numericCode)) {
    return { label: 'ماطر', icon: 'cloud-rain' };
  }
  if ([71, 73, 75, 77, 85, 86].includes(numericCode)) {
    return { label: 'ثلجي', icon: 'cloud-snow' };
  }
  if ([95, 96, 99].includes(numericCode)) {
    return { label: 'عاصفة رعدية', icon: 'cloud-lightning' };
  }

  return { label: 'معتدل', icon: 'cloud' };
}

/**
 * قراءة استجابة JSON مخزنة في Cloudflare Cache API.
 */
async function readCachedJson(cacheKeyUrl) {
  try {
    const cache = caches.default;
    if (!cache) return null;
    const match = await cache.match(new Request(cacheKeyUrl, { method: 'GET' }));
    if (!match) return null;
    return await match.json();
  } catch {
    return null;
  }
}

/**
 * حفظ استجابة JSON في Cloudflare Cache API دون تعطيل رد المستخدم.
 */
function writeCachedJson(cacheKeyUrl, payload, ttlSeconds, ctx) {
  try {
    const cache = caches.default;
    if (!cache) return;
    const response = new Response(JSON.stringify(payload), {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': `public, max-age=${ttlSeconds}`,
      },
    });
    const putPromise = cache.put(new Request(cacheKeyUrl, { method: 'GET' }), response);
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(putPromise);
    }
  } catch {
    // تجاهل أخطاء التخزين المؤقت غير الحرجة
  }
}

// =============================================================================
// 1. نقطة الطقس الحية لـ 30 مدينة: GET /api/feeds/weather
//    دعم فلتر اختياري: ?city=turbah أو ?city=taiz
// =============================================================================
export async function handleWeatherFeed(request, _env, ctx) {
  const url = new URL(request.url);
  const cityFilter = String(url.searchParams.get('city') || '').trim().toLowerCase();

  let targetCities = WEATHER_CITIES;
  if (cityFilter) {
    const found = WEATHER_CITIES.find((c) => c.id === cityFilter);
    if (!found) {
      throw new FeedError(404, 'CITY_NOT_FOUND', 'المدينة المطلوبة غير مدرجة في قائمة الطقس.');
    }
    targetCities = [found];
  }

  const cacheKeyUrl = cityFilter
    ? `https://cache.hujariya-bridge.internal/feeds/weather?city=${encodeURIComponent(cityFilter)}`
    : 'https://cache.hujariya-bridge.internal/feeds/weather?all=30';

  const cached = await readCachedJson(cacheKeyUrl);
  if (cached) {
    return {
      status: 200,
      headers: { 'Cache-Control': `public, max-age=${WEATHER_CACHE_TTL_SECONDS}` },
      body: { ...cached, cached: true },
    };
  }

  const latitudes = targetCities.map((c) => c.lat).join(',');
  const longitudes = targetCities.map((c) => c.lon).join(',');

  const apiUrl = new URL(OPEN_METEO_API_URL);
  apiUrl.searchParams.set('latitude', latitudes);
  apiUrl.searchParams.set('longitude', longitudes);
  apiUrl.searchParams.set(
    'current',
    'temperature_2m,relative_humidity_2m,weather_code,wind_speed_10m,is_day'
  );
  apiUrl.searchParams.set('timezone', 'Asia/Aden');

  const upstream = await fetch(apiUrl.toString(), {
    headers: { Accept: 'application/json' },
  });

  if (!upstream.ok) {
    throw new FeedError(
      502,
      'WEATHER_UPSTREAM_ERROR',
      `تعذّر جلب بيانات الطقس من المزود (${upstream.status}).`
    );
  }

  const rawData = await upstream.json();
  const entries = Array.isArray(rawData) ? rawData : [rawData];

  const cities = targetCities.map((city, index) => {
    const entry = entries[index] || {};
    const current = entry.current || {};
    const wmo = describeWmoCode(current.weather_code, current.is_day);

    return {
      id: city.id,
      name: city.name,
      region: city.region,
      tempC: typeof current.temperature_2m === 'number' ? Math.round(current.temperature_2m) : null,
      humidity:
        typeof current.relative_humidity_2m === 'number'
          ? Math.round(current.relative_humidity_2m)
          : null,
      windKmh:
        typeof current.wind_speed_10m === 'number' ? Math.round(current.wind_speed_10m) : null,
      isDay: Number(current.is_day) !== 0,
      weatherCode: typeof current.weather_code === 'number' ? current.weather_code : null,
      condition: wmo.label,
      icon: wmo.icon,
      observedAt: current.time || null,
    };
  });

  const payload = {
    ok: true,
    count: cities.length,
    updatedAt: new Date().toISOString(),
    source: 'open-meteo',
    cities,
  };

  writeCachedJson(cacheKeyUrl, payload, WEATHER_CACHE_TTL_SECONDS, ctx);

  return {
    status: 200,
    headers: { 'Cache-Control': `public, max-age=${WEATHER_CACHE_TTL_SECONDS}` },
    body: { ...payload, cached: false },
  };
}

// =============================================================================
// 2. نقطة الأسواق والعملات الحية: GET /api/feeds/markets
//    تدمج أسعار الصرف العالمية الحية مع النشرة المحلية الموثقة من Firestore
// =============================================================================
export async function handleMarketsFeed(_request, env, ctx) {
  const cacheKeyUrl = 'https://cache.hujariya-bridge.internal/feeds/markets/v1';

  const cached = await readCachedJson(cacheKeyUrl);
  if (cached) {
    return {
      status: 200,
      headers: { 'Cache-Control': `public, max-age=${MARKETS_CACHE_TTL_SECONDS}` },
      body: { ...cached, cached: true },
    };
  }

  // جلب الأسعار العالمية وأسعار النشرة المحلية من Firestore بالتوازي
  const [fxResult, localMarketsResult] = await Promise.allSettled([
    fetch(GLOBAL_FX_API_URL, { headers: { Accept: 'application/json' } }).then(async (res) => {
      if (!res.ok) throw new Error(`FX HTTP ${res.status}`);
      return res.json();
    }),
    getDocument(env, 'system_settings/markets').catch(() => null),
  ]);

  let globalRates = null;
  let fxUpdatedAt = null;
  if (fxResult.status === 'fulfilled' && fxResult.value?.rates) {
    const r = fxResult.value.rates;
    const pick = (code) => (typeof r[code] === 'number' ? Number(r[code].toFixed(4)) : null);
    globalRates = {
      base: 'USD',
      SAR: pick('SAR'),
      AED: pick('AED'),
      EUR: pick('EUR'),
      GBP: pick('GBP'),
      OMR: pick('OMR'),
      KWD: pick('KWD'),
      QAR: pick('QAR'),
      JOD: pick('JOD'),
      EGP: pick('EGP'),
      TRY: pick('TRY'),
      YER_OFFICIAL: pick('YER'),
    };
    fxUpdatedAt = fxResult.value.time_last_update_utc || null;
  }

  const localData =
    localMarketsResult.status === 'fulfilled' && localMarketsResult.value?.data
      ? localMarketsResult.value.data
      : null;

  if (!globalRates && !localData) {
    throw new FeedError(
      502,
      'MARKETS_UNAVAILABLE',
      'تعذّر تحديث بيانات الأسواق والعملات حالياً.'
    );
  }

  const payload = {
    ok: true,
    updatedAt: new Date().toISOString(),
    fxUpdatedAt,
    globalRates,
    localMarkets: localData
      ? {
          aden: localData.aden || null,
          sanaa: localData.sanaa || null,
          taiz: localData.taiz || null,
          gold: localData.gold || null,
          fuel: localData.fuel || null,
          note: localData.note || '',
          updatedAt: localData.updatedAt || null,
        }
      : null,
  };

  writeCachedJson(cacheKeyUrl, payload, MARKETS_CACHE_TTL_SECONDS, ctx);

  return {
    status: 200,
    headers: { 'Cache-Control': `public, max-age=${MARKETS_CACHE_TTL_SECONDS}` },
    body: { ...payload, cached: false },
  };
}

// === END OF src/feeds.js ===
