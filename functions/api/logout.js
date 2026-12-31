import { redirect, sessionCookie } from "../lib/session.js";

export function onRequestGet() {
  return redirect("/", sessionCookie());
}
