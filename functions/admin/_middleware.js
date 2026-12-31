import { cookie, redirect, verify } from "../lib/session.js";

function users(list = "") {
  return list.split(",").map(name => name.trim().toLowerCase()).filter(Boolean);
}

function deny(username = "") {
  // Only a validated GitHub login can reach this template.
  const page = `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>403 · Từ chối truy cập</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body class="portal">
  <main class="panel">
    <p class="kicker">AN TOÀN ĐIỆN TOÁN ĐÁM MÂY &nbsp; / &nbsp; LAB 02</p>
    <h1>403 · Không đủ quyền</h1>
    <p>${username ? 'Tài khoản GitHub ' + username + ' không có quyền truy cập.' : 'Không thể cấp quyền truy cập.'}</p>
    <nav><a href="/api/logout">Đăng xuất</a><a href="/">Trang chủ</a></nav>
  </main>
  <footer>Trần Triệu Vĩ - MSSV: 23004327</footer>
</body>
</html>
`;
  return new Response(page, { status: 403, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

export function onRequest(context) {
  if (context.data.authorized) return context.next();
  return authorize(context, new URL(context.request.url).pathname.toLowerCase());
}

export async function authorize(context, path) {
  const { request, env } = context;
  const allowed = users(env.ALLOWED_USERS);
  if (!env.SESSION_SECRET || env.SESSION_SECRET.trim().length < 32 || !allowed.length) return deny();
  const token = cookie(request, "cf_lab_session");
  if (!token) return redirect("/login.html?reason=unauthenticated");
  const username = await verify(token, env.SESSION_SECRET);
  if (!username) return redirect("/login.html?reason=invalid_token");
  if (!allowed.includes(username.toLowerCase())) return deny(username);
  const restricted = path === "/admin/quan-tri" || path.startsWith("/admin/quan-tri/");
  if (restricted && !users(env.ADMIN_USERS).includes(username.toLowerCase())) return deny(username);
  const required = (env.ALLOWED_COUNTRY || "").trim().toUpperCase();
  const country = request.cf?.country;
  if (!/^[A-Z]{2}$/.test(required) || !country || country === "XX" || country !== required) {
    return deny();
  }
  context.data.authorized = true;
  return context.next();
}
