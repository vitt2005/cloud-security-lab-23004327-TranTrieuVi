import { authorize } from "./admin/_middleware.js";

export function canonicalPath(raw) {
  // Decode to a fixed point. Refuse malformed input and excessive nesting.
  let path = raw;
  for (let depth = 0; path.includes("%"); depth++) {
    if (depth >= 12) return null;
    try {
      const decoded = decodeURIComponent(path);
      if (decoded === path) break;
      path = decoded;
    } catch {
      return null;
    }
  }
  if (/[\x00-\x1f\x7f?#]/.test(path)) return null;
  const stack = [];
  for (const part of path.replaceAll("\\", "/").split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") stack.pop();
    else stack.push(part);
  }
  return "/" + stack.join("/");
}

const securityHeaders = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Content-Security-Policy": "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https://avatars.githubusercontent.com; frame-ancestors 'none';",
  "Cache-Control": "no-store"
};

function protect(response) {
  const result = new Response(response.body, response);
  for (const [key, value] of Object.entries(securityHeaders)) result.headers.set(key, value);
  return result;
}

export async function onRequest(context) {
  const raw = new URL(context.request.url).pathname;
  const path = canonicalPath(raw)?.toLowerCase();
  if (!path) return protect(new Response(null, { status: 400 }));
  if (path === "/admin" || path.startsWith("/admin/")) {
    try {
      return protect(await authorize(context, path));
    } catch {
      return protect(new Response(null, { status: 500 }));
    }
  }
  // Never forward an ambiguous public path to a different asset parser.
  if (raw.toLowerCase() !== path && raw.toLowerCase() !== path + "/") {
    return protect(new Response(null, { status: 400 }));
  }
  return context.next();
}
