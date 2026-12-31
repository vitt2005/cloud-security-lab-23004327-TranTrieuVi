import { cookie, issue, redirect, sessionCookie, stateCookie } from "../lib/session.js";

function matches(actual, expected) {
  if (!actual || !expected || actual.length !== 43 || expected.length !== 43) return false;
  let diff = 0;
  for (let i = 0; i < 43; i++) diff |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

export async function onRequestGet({ request, env }) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const finish = (location, ...cookies) => redirect(location, stateCookie(), ...cookies);
  const states = url.searchParams.getAll("state");
  if (states.length !== 1 || !matches(states[0], cookie(request, "cf_lab_state"))) {
    return finish("/login.html?reason=invalid_state");
  }
  if (!code) return finish("/login.html?reason=oauth_cancelled");
  const failed = () => finish("/login.html?reason=token_failed");
  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET || !env.SESSION_SECRET) return failed();
  try {
    const exchange = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST", redirect: "error",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: env.GITHUB_CLIENT_ID, client_secret: env.GITHUB_CLIENT_SECRET,
        code, redirect_uri: url.origin + "/api/callback"
      })
    });
    if (!exchange.ok) return failed();
    const { access_token } = await exchange.json();
    if (typeof access_token !== "string" || !access_token) return failed();
    const profile = await fetch("https://api.github.com/user", {
      redirect: "error",
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: "Bearer " + access_token,
        "User-Agent": "Cloud-Security-Lab-23004327"
      }
    });
    if (!profile.ok) return failed();
    const { login } = await profile.json();
    const token = await issue(login, env.SESSION_SECRET);
    return finish("/admin/", sessionCookie(token));
  } catch {
    return failed();
  }
}
