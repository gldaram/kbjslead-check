/* 오프라인 저장: 화면 파일과 암호화된 일정 자료를 기기에 보관한다.
   일정 자료는 온라인이면 새로 받고(네트워크 우선), 끊기면 저장본을 쓴다. */
const CACHE = "patrol-d85efe4594ef";
const FILES = ["./", "index.html", "app.js", "app.css", "manifest.webmanifest", "icon.svg", "icon-192.png", "icon-512.png", "leaflet.js", "leaflet.css", "allmap.html", "allmap.js", "data.enc.json"];
self.addEventListener("install", (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES)).then(() => self.skipWaiting())); });
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin) return;
  if (u.pathname.endsWith("data.enc.json")) {
    e.respondWith(fetch(e.request).then((r) => { const c = r.clone(); caches.open(CACHE).then((x) => x.put("data.enc.json", c)); return r; })
      .catch(() => caches.match("data.enc.json")));
    return;
  }
  e.respondWith(caches.match(e.request, { ignoreSearch: true }).then((r) => r || fetch(e.request)));
});
