const utf8 = new TextEncoder();
const ttl = 3600;

export function encode(bytes) {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function decode(str) {
  if (!/^[A-Za-z0-9_-]+$/.test(str)) throw Error("encoding");
  const bytes = Uint8Array.from(atob(str.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
  if (encode(bytes) !== str) throw Error("encoding");
  return bytes;
}

function key(secret) {
  if (!secret || secret.trim().length < 32) throw Error("configuration");
  return crypto.subtle.importKey("raw", utf8.encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

export function validLogin(value) {
  return typeof value === "string" && /^[a-z0-9][a-z0-9-]{0,38}$/i.test(value);
}

export async function issue(username, secret) {
  if (!validLogin(username)) throw Error("username");
  const iat = Math.floor(Date.now() / 1000);
  const json = value => encode(utf8.encode(JSON.stringify(value)));
  const header = json({ alg: "HS256", typ: "JWT" });
  const payload = json({ username, provider: "github", iat, exp: iat + ttl });
  const data = header + "." + payload;
  const sig = await crypto.subtle.sign("HMAC", await key(secret), utf8.encode(data));
  return data + "." + encode(new Uint8Array(sig));
}

export async function verify(token, secret) {
  try {
    if (token.length > 4096) return null;
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const [h, p, s] = parts;
    const sig = decode(s);
    if (sig.length !== 32 || !await crypto.subtle.verify("HMAC", await key(secret),
      sig, utf8.encode(h + "." + p))) return null;
    const json = str => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(decode(str)));
    const header = json(h);
    if (header.alg !== "HS256" || header.typ !== "JWT") return null;
    const { username, provider, iat, exp } = json(p);
    const now = Math.floor(Date.now() / 1000);
    if (provider !== "github" || !validLogin(username) || !Number.isSafeInteger(iat) ||
        !Number.isSafeInteger(exp) || iat > now || exp <= now || exp <= iat || exp - iat > ttl) return null;
    return username;
  } catch {
    return null;
  }
}

export function cookie(request, name) {
  const prefix = name + "=";
  const values = (request.headers.get("Cookie") || "").split(";")
    .map(item => item.trim()).filter(item => item.startsWith(prefix));
  return values.length === 1 ? values[0].slice(prefix.length) : null;
}

export function sessionCookie(token = "") {
  return "cf_lab_session=" + token + "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=" + (token ? ttl : 0);
}

export function redirect(location, ...cookies) {
  const headers = new Headers({ Location: location, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
  for (const value of cookies) headers.append("Set-Cookie", value);
  return new Response(null, { status: 302, headers });
}

export function stateCookie(value = "") {
  return "cf_lab_state=" + value + "; HttpOnly; Secure; SameSite=Lax; Path=/api/callback; Max-Age=" + (value ? 300 : 0);
}
