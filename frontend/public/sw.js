// Service worker: installable Authenticator, app-shell cache, and sign-in push notifications.
const CACHE = "openmfa-shell-v2";
self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(["/authenticator", "/icon.svg", "/manifest.webmanifest"])));
  self.skipWaiting();
});
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (url.pathname.startsWith("/api/") || e.request.method !== "GET") return;
  e.respondWith(fetch(e.request).catch(() => caches.match(e.request).then((r) => r || caches.match("/authenticator"))));
});
self.addEventListener("push", (e) => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (_) {}
  e.waitUntil(self.registration.showNotification(d.title || "Sign-in request", {
    body: d.body || "Tap to review",
    icon: "/icon.svg",
    badge: "/icon.svg",
    tag: d.push_id || "openmfa",
    requireInteraction: true,
    data: { url: d.url || "/authenticator" },
  }));
});
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || "/authenticator";
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((wins) => {
    for (const w of wins) if (new URL(w.url).pathname === "/authenticator") return w.focus();
    return self.clients.openWindow(url);
  }));
});
