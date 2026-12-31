import { issue, redirect, sessionCookie } from "../lib/session.js";

export async function onRequestGet({ request, env }) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  if (!code) return redirect("/login.html?reason=oauth_cancelled");
  const failed = () => redirect("/login.html?reason=token_failed");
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
    return redirect("/admin/", sessionCookie(token));
  } catch {
    return failed();
  }
}
