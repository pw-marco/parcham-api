/**
 * 🚀 SECURE HEROKU NODE.JS SERVER — API 4 (Heroku Resolver + Direct Media Proxy)
 * - Zero external dependencies (Node 18/20+ built-in http, fetch, crypto, stream)
 * - Fetches Heroku resolver API with NO Origin and NO Referer
 * - Fetches media directly with rarestudy.testuk.org headers (or via process.env.TUNNEL_BASE if set)
 * - Forces video/mp4 & application/vnd.apple.mpegurl; returns 415 on .mpd
 * - Converts HEAD probes into 1KB GET (Range: bytes=0-1023)
 * - Caches stream URL until signatureExpireAt, refreshes AFTER expiry (or on 401/403/410)
 */

const http = require("node:http");
const crypto = require("node:crypto");
const { Readable } = require("node:stream");

const PORT = process.env.PORT || 3000;
const TUNNEL_BASE = (process.env.TUNNEL_BASE || "").replace(/\/+$/, "");

const MOBILE_UA =
  "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Mobile Safari/537.36";

// Clean headers for Heroku resolver API (NO Origin, NO Referer)
const API_HEADERS = {
  Accept: "application/json, */*",
  "User-Agent": MOBILE_UA,
};

// Direct media headers (same as server.cjs)
const MEDIA_HEADERS = {
  Accept: "*/*",
  Origin: "https://rarestudy.testuk.org",
  Referer: "https://rarestudy.testuk.org/",
  "User-Agent": MOBILE_UA,
};

const SEG_SIGN_SECRET = "SP_VIDEO4_HMAC_GUARD_2026_k8M3pQ9vR2xL7nW4";
const SEG_TTL_SECONDS = 4 * 60 * 60;

const ALLOWED_HOSTS = new Set([
  "pw.studyparcham.in",
  "studyparcham.in",
  "pwnew.pages.dev",
  "rarestudy.in",
  "www.rarestudy.in",
  "rarestudy.testuk.org",
]);

const BLOCKED_UA_REGEX =
  /(curl|wget|python|httpie|postman|insomnia|ffmpeg|vlc|yt-dlp|youtube-dl|aria2|okhttp|go-http-client|scrapy|axios|node-fetch|libwww)/i;

// In-memory cache: `${batchId}|${subjectId}|${childId}` -> { streamUrl, expireAt }
const streamCache = new Map();

function isAllowedHost(hostname) {
  if (!hostname) return false;
  const h = hostname.toLowerCase();
  return (
    ALLOWED_HOSTS.has(h) ||
    h.endsWith(".studyparcham.in") ||
    h.endsWith(".rarestudy.in")
  );
}

function getCors(req) {
  const origin = req.headers.origin;
  const headers = {
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "Range, Content-Type",
    "Access-Control-Expose-Headers":
      "Content-Length, Content-Range, Accept-Ranges, X-V4-Reason",
    Vary: "Origin",
  };
  if (origin) {
    try {
      if (isAllowedHost(new URL(origin).hostname)) {
        headers["Access-Control-Allow-Origin"] = origin;
      }
    } catch {}
  }
  return headers;
}

function validateSecurity(req) {
  if (!["GET", "HEAD", "OPTIONS"].includes(req.method)) {
    return { ok: false, status: 405, reason: "bad_method" };
  }
  const ua = req.headers["user-agent"] || "";
  if (!ua || ua.length < 15 || BLOCKED_UA_REGEX.test(ua)) {
    return { ok: false, status: 403, reason: "blocked_ua" };
  }

  const mode = (req.headers["sec-fetch-mode"] || "").toLowerCase();
  const dest = (req.headers["sec-fetch-dest"] || "").toLowerCase();
  if (mode === "navigate" || dest === "document") {
    return { ok: false, status: 403, reason: "direct_nav" };
  }

  const origin = req.headers.origin;
  const referer = req.headers.referer;
  if (origin && origin !== "null") {
    try {
      if (!isAllowedHost(new URL(origin).hostname)) {
        return { ok: false, status: 403, reason: "bad_origin" };
      }
    } catch {
      return { ok: false, status: 403, reason: "invalid_origin" };
    }
  }
  if (referer) {
    try {
      if (!isAllowedHost(new URL(referer).hostname)) {
        return { ok: false, status: 403, reason: "bad_referer" };
      }
    } catch {
      return { ok: false, status: 403, reason: "invalid_referer" };
    }
  }
  return { ok: true };
}

function signSeg(enc, exp, ua) {
  return crypto
    .createHmac("sha256", SEG_SIGN_SECRET)
    .update(`${enc}|${exp}|${ua}`)
    .digest("hex")
    .slice(0, 32);
}

function verifySeg(enc, expStr, sig, ua) {
  const exp = Number(expStr);
  if (!enc || !sig || !Number.isFinite(exp) || Date.now() / 1000 > exp) {
    return false;
  }
  const expected = signSeg(enc, exp, ua);
  if (expected.length !== sig.length) return false;
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(sig));
}

function encodeUrl(str) {
  return Buffer.from(str, "utf8").toString("base64url");
}

function decodeUrl(str) {
  return Buffer.from(str, "base64url").toString("utf8");
}

function isValidHttpUrl(raw) {
  try {
    const u = new URL(raw);
    return (
      (u.protocol === "https:" || u.protocol === "http:") &&
      !u.username &&
      !u.password
    );
  } catch {
    return false;
  }
}

function rewriteHlsManifest(text, baseUrl, proxyBaseUrl, clientUa) {
  const exp = Math.floor(Date.now() / 1000) + SEG_TTL_SECONDS;
  return text
    .split(/\r?\n/)
    .map((line) => {
      const trimmed = line.trim();
      if (!trimmed) return line;
      if (trimmed.startsWith("#")) {
        const m = /URI="([^"]+)"/.exec(line);
        if (!m) return line;
        try {
          const enc = encodeUrl(new URL(m[1], baseUrl).href);
          const sig = signSeg(enc, exp, clientUa);
          return line.replace(
            /URI="([^"]+)"/,
            `URI="${proxyBaseUrl}?seg=${enc}&exp=${exp}&sig=${sig}"`
          );
        } catch {
          return line;
        }
      }
      try {
        const enc = encodeUrl(new URL(trimmed, baseUrl).href);
        const sig = signSeg(enc, exp, clientUa);
        return `${proxyBaseUrl}?seg=${enc}&exp=${exp}&sig=${sig}`;
      } catch {
        return line;
      }
    })
    .join("\n");
}

function parseExpiryMs(data) {
  const p = data?.data || data || {};
  const expNum = Number(p.signatureExpireAt || data?.signatureExpireAt || 0);
  if (expNum > Date.now()) return expNum;

  const expIso = p.expiresAt || data?.expiresAt;
  if (expIso) {
    const parsed = Date.parse(expIso);
    if (!isNaN(parsed) && parsed > Date.now()) return parsed;
  }
  return Date.now() + 5 * 60 * 1000;
}

// Fetch Heroku resolver API — NO Origin, NO Referer, NO Timeout
async function resolveHerokuStream(batchId, subjectId, childId, forceRefresh = false) {
  const cacheKey = `${batchId}|${subjectId}|${childId}`;
  const cached = streamCache.get(cacheKey);
  if (!forceRefresh && cached && Date.now() < cached.expireAt) {
    return cached;
  }

  const apiUrl = `https://api-stream-2b7a23de4123.herokuapp.com/?batchId=${encodeURIComponent(batchId)}&subjectId=${encodeURIComponent(subjectId)}&childId=${encodeURIComponent(childId)}&_t=${Date.now()}`;
  const apiRes = await fetch(apiUrl, { method: "GET", headers: API_HEADERS });
  if (!apiRes.ok) throw new Error(`Resolver HTTP ${apiRes.status}`);

  const data = await apiRes.json();
  const streamUrl = String(
    data?.streamUrl ||
      data?.directUrl ||
      data?.url ||
      data?.data?.streamUrl ||
      data?.data?.directUrl ||
      data?.data?.url ||
      ""
  ).trim();

  if (!isValidHttpUrl(streamUrl)) throw new Error("Stream URL not found");

  const entry = { streamUrl, expireAt: parseExpiryMs(data) };
  if (streamCache.size > 200) {
    streamCache.delete(streamCache.keys().next().value);
  }
  streamCache.set(cacheKey, entry);
  return entry;
}

// Fetch media directly (or via TUNNEL_BASE if set)
async function fetchMedia(targetUrl, req, signal) {
  const isHead = req.method === "HEAD";
  const urlToFetch = TUNNEL_BASE
    ? `${TUNNEL_BASE}/seg?u=${encodeURIComponent(targetUrl)}`
    : targetUrl;

  const headers = TUNNEL_BASE ? { Accept: "*/*" } : { ...MEDIA_HEADERS };

  if (isHead) {
    headers.Range = "bytes=0-1023";
  } else if (req.headers.range) {
    headers.Range = req.headers.range;
  }

  return await fetch(urlToFetch, {
    method: "GET",
    headers,
    signal,
    redirect: "follow",
  });
}

async function sendMediaResponse(upstream, targetUrl, req, res, proxyBaseUrl, clientUa, cors) {
  const isHead = req.method === "HEAD";
  const ct = (upstream.headers.get("content-type") || "").toLowerCase();
  const lowerUrl = targetUrl.toLowerCase();

  // 1. DASH (.mpd) -> return 415 so check.js falls back cleanly
  if (ct.includes("dash+xml") || /\.mpd($|\?)/i.test(lowerUrl)) {
    try { await upstream.body?.cancel(); } catch {}
    res.writeHead(415, {
      ...cors,
      "Content-Type": "text/plain",
      "X-V4-Reason": "mpd_skip_to_fallback",
    });
    return res.end("MPD unsupported");
  }

  // 2. HLS manifest (.m3u8)
  if (ct.includes("mpegurl") || /\.m3u8($|\?)/i.test(lowerUrl)) {
    if (isHead) {
      try { await upstream.body?.cancel(); } catch {}
      res.writeHead(200, {
        ...cors,
        "Content-Type": "application/vnd.apple.mpegurl",
        "Cache-Control": "no-store",
      });
      return res.end();
    }
    const text = await upstream.text();
    if (text.includes("#EXTM3U")) {
      const rewritten = rewriteHlsManifest(text, targetUrl, proxyBaseUrl, clientUa);
      res.writeHead(200, {
        ...cors,
        "Content-Type": "application/vnd.apple.mpegurl",
        "Cache-Control": "no-store",
      });
      return res.end(rewritten);
    }
  }

  // 3. MP4 / binary segment -> force video/mp4 when upstream sends octet-stream
  const outHeaders = {
    ...cors,
    "Accept-Ranges": "bytes",
    "Cache-Control": "no-store",
    "Content-Type": !ct || ct.includes("octet-stream") ? "video/mp4" : ct,
  };

  if (isHead) {
    const cr = upstream.headers.get("content-range") || "";
    const totalMatch = /\/(\d+)$/.exec(cr);
    if (totalMatch) {
      outHeaders["Content-Length"] = totalMatch[1];
    } else if (upstream.headers.get("content-length")) {
      outHeaders["Content-Length"] = upstream.headers.get("content-length");
    }
    try { await upstream.body?.cancel(); } catch {}
    res.writeHead(200, outHeaders);
    return res.end();
  }

  for (const k of ["content-length", "content-range"]) {
    const val = upstream.headers.get(k);
    if (val) outHeaders[k] = val;
  }

  res.writeHead(upstream.status, outHeaders);
  if (upstream.body) {
    Readable.fromWeb(upstream.body)
      .on("error", () => {
        if (!res.writableEnded) res.end();
      })
      .pipe(res);
  } else {
    res.end();
  }
}

const server = http.createServer(async (req, res) => {
  const cors = getCors(req);

  if (req.method === "OPTIONS") {
    res.writeHead(204, cors);
    return res.end();
  }

  const sec = validateSecurity(req);
  if (!sec.ok) {
    res.writeHead(sec.status, {
      ...cors,
      "Content-Type": "text/plain",
      "X-V4-Reason": sec.reason,
    });
    return res.end("Forbidden");
  }

  const ac = new AbortController();
  res.on("close", () => {
    if (!res.writableEnded) ac.abort();
  });

  const proto = req.headers["x-forwarded-proto"] || "https";
  const host = req.headers.host || "localhost";
  const reqUrl = new URL(req.url, `${proto}://${host}`);
  const proxyBaseUrl = `${reqUrl.origin}${reqUrl.pathname}`;
  const clientUa = req.headers["user-agent"] || "";
  const seg = reqUrl.searchParams.get("seg");

  // 1. Proxy signed HLS segments
  if (seg) {
    const valid = verifySeg(
      seg,
      reqUrl.searchParams.get("exp"),
      reqUrl.searchParams.get("sig"),
      clientUa
    );
    if (!valid) {
      res.writeHead(403, { ...cors, "X-V4-Reason": "invalid_seg_token" });
      return res.end("Invalid token");
    }
    try {
      const targetUrl = decodeUrl(seg);
      if (!isValidHttpUrl(targetUrl)) {
        res.writeHead(400, { ...cors, "X-V4-Reason": "bad_seg_url" });
        return res.end("Bad URL");
      }

      const upstream = await fetchMedia(targetUrl, req, ac.signal);
      if (!upstream.ok && upstream.status !== 206) {
        res.writeHead(upstream.status, {
          ...cors,
          "X-V4-Reason": `seg_upstream_${upstream.status}`,
        });
        return res.end("Upstream Error");
      }
      return await sendMediaResponse(
        upstream,
        targetUrl,
        req,
        res,
        proxyBaseUrl,
        clientUa,
        cors
      );
    } catch {
      if (ac.signal.aborted) return;
      if (!res.headersSent) {
        res.writeHead(502, { ...cors, "X-V4-Reason": "seg_fetch_exception" });
        res.end("Stream error");
      } else {
        res.end();
      }
    }
    return;
  }

  // 2. Resolve Heroku URL & stream media
  const batchId =
    reqUrl.searchParams.get("batchId") || reqUrl.searchParams.get("batch_id") || "";
  const subjectId =
    reqUrl.searchParams.get("subjectId") || reqUrl.searchParams.get("subject_id") || "ABC";
  const childId =
    reqUrl.searchParams.get("childId") ||
    reqUrl.searchParams.get("videoId") ||
    reqUrl.searchParams.get("contentId") ||
    "";

  if (!batchId || !childId) {
    res.writeHead(400, { ...cors, "X-V4-Reason": "missing_params" });
    return res.end("Missing parameters");
  }

  try {
    let resolved = await resolveHerokuStream(batchId, subjectId, childId, false);

    if (/\.mpd($|\?)/i.test(resolved.streamUrl)) {
      res.writeHead(415, { ...cors, "X-V4-Reason": "mpd_skip_to_fallback" });
      return res.end("MPD unsupported");
    }

    let upstream = await fetchMedia(resolved.streamUrl, req, ac.signal);

    // Refresh once on 401/403/410
    if (upstream.status === 401 || upstream.status === 403 || upstream.status === 410) {
      try { await upstream.body?.cancel(); } catch {}
      resolved = await resolveHerokuStream(batchId, subjectId, childId, true);
      upstream = await fetchMedia(resolved.streamUrl, req, ac.signal);
    }

    if (!upstream.ok && upstream.status !== 206) {
      res.writeHead(upstream.status, {
        ...cors,
        "X-V4-Reason": `upstream_${upstream.status}`,
      });
      return res.end("Upstream Error");
    }

    return await sendMediaResponse(
      upstream,
      resolved.streamUrl,
      req,
      res,
      proxyBaseUrl,
      clientUa,
      cors
    );
  } catch {
    if (ac.signal.aborted) return;
    if (!res.headersSent) {
      res.writeHead(502, { ...cors, "X-V4-Reason": "resolver_exception" });
      res.end("Gateway Error");
    } else {
      res.end();
    }
  }
});

server.listen(PORT, () => {
  console.log(`video4 Heroku proxy listening on port ${PORT}`);
});
