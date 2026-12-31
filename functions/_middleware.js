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

export function onRequest(context) {
  const raw = new URL(context.request.url).pathname;
  const path = canonicalPath(raw)?.toLowerCase();
  if (!path) return new Response(null, { status: 400 });
  if (path === "/admin" || path.startsWith("/admin/")) {
    return authorize(context, path);
  }
  // Never forward an ambiguous public path to a different asset parser.
  if (raw.toLowerCase() !== path && raw.toLowerCase() !== path + "/") {
    return new Response(null, { status: 400 });
  }
  return context.next();
}
