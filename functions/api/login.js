import { redirect, encode, stateCookie } from "../lib/session.js";

export function onRequestGet({ request, env }) {
  if (!env.GITHUB_CLIENT_ID?.trim()) return redirect("/login.html?reason=token_failed");
  const url = new URL("https://github.com/login/oauth/authorize");
  url.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
  url.searchParams.set("redirect_uri", new URL(request.url).origin + "/api/callback");
  url.searchParams.set("scope", "read:user");
  const state = encode(crypto.getRandomValues(new Uint8Array(32)));
  url.searchParams.set("state", state);
  return redirect(url.href, stateCookie(state));
}
