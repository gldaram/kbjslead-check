/* 순회점검 일정 – 휴대폰 화면
   - 일정 자료(data.enc.json)는 비밀번호로 암호화되어 있고 이 화면에서만 풉니다(PBKDF2-SHA256 + AES-GCM).
   - 점검기록은 이 기기(IndexedDB)에만 저장되며, [PC로 보내기]로 만든 파일로 PC 프로그램에 옮깁니다.
   - 점검 사진은 줄여서 이 기기의 따로 둔 저장소(patrol-photos)에 두고, 보낼 때 휴대폰 비밀번호로 암호화합니다. 깃허브에는 올리지 않습니다.
   - 길찾기는 네이버지도 앱 URL Scheme(nmap://)을 사용합니다. 경유지는 최대 5곳.
   - 일정 수정(2026-12-12): 순서 바꾸기·다른 날로 옮기기는 이 기기에만 저장하고, [일정 보내기]로 암호화 파일을 만들어
     PC 프로그램 [휴대폰 파일 받기]로 옮깁니다. PC에서 확정하고 다시 올려야 일정이 바뀝니다. */
(() => {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const NMAP_PKG = "com.nhn.android.nmap";
  const APPSTORE = "http://itunes.apple.com/app/id311867728?mt=8";
  const MAX_WAY = 5;
  let DATA = null, CUR = null, RECORDS = [], envelope = null, KEY = null, DAYS = [], EDIT = null, EDITING = false;

  // ---------- 저장소(IndexedDB, 실패하면 localStorage) ----------
  const idb = (() => {
    let dbp = null;
    function open() {
      if (dbp) return dbp;
      dbp = new Promise((res, rej) => {
        if (!("indexedDB" in window)) return rej(new Error("no idb"));
        const r = indexedDB.open("patrol", 1);
        r.onupgradeneeded = () => { r.result.createObjectStore("kv"); r.result.createObjectStore("records", { keyPath: "id" }); };
        r.onsuccess = () => res(r.result);
        r.onerror = () => rej(r.error);
      });
      return dbp;
    }
    async function tx(store, mode, fn) {
      const db = await open();
      return new Promise((res, rej) => {
        const t = db.transaction(store, mode); const s = t.objectStore(store); const out = fn(s);
        t.oncomplete = () => res(out && "result" in out ? out.result : undefined);
        t.onerror = () => rej(t.error);
      });
    }
    const ls = {
      get: (k) => { try { return JSON.parse(localStorage.getItem("patrol:" + k)); } catch { return null; } },
      set: (k, v) => localStorage.setItem("patrol:" + k, JSON.stringify(v)),
    };
    return {
      get: (k) => tx("kv", "readonly", (s) => s.get(k)).catch(() => (typeof k === "string" && k !== "key" ? ls.get(k) : null)),
      set: (k, v) => tx("kv", "readwrite", (s) => s.put(v, k)).catch(() => { if (k !== "key") ls.set(k, v); }),
      del: (k) => tx("kv", "readwrite", (s) => s.delete(k)).catch(() => {}),
      allRecords: () => tx("records", "readonly", (s) => s.getAll()).catch(() => ls.get("records") || []),
      putRecord: (r) => tx("records", "readwrite", (s) => s.put(r)).catch(() => {
        const a = (ls.get("records") || []).filter((x) => x.id !== r.id); a.push(r); ls.set("records", a);
      }),
    };
  })();

  // ---------- 점검 사진 저장소 ----------
  // 기록 저장소(patrol)는 전체 지도 화면도 함께 열기 때문에 버전을 올리지 않고 따로 둔다. 한 장 = { id, rid(기록ID), blob, sent, draft }
  const pics = (() => {
    let dbp = null;
    const open = () => dbp || (dbp = new Promise((res, rej) => {
      const q = indexedDB.open("patrol-photos", 1);
      q.onupgradeneeded = () => q.result.createObjectStore("photos", { keyPath: "id" });
      q.onsuccess = () => res(q.result); q.onerror = () => { dbp = null; rej(q.error); };
    }));
    async function tx(mode, fn) {
      const db = await open();
      return new Promise((res, rej) => {
        const t = db.transaction("photos", mode), out = fn(t.objectStore("photos"));
        t.oncomplete = () => res(out && out.result); t.onerror = t.onabort = () => rej(t.error || new Error("저장 공간이 부족합니다."));
      });
    }
    return { all: () => tx("readonly", (s) => s.getAll()), put: (x) => tx("readwrite", (s) => s.put(x)),
      del: (ids) => tx("readwrite", (s) => { ids.forEach((i) => s.delete(i)); }) };
  })();
  let PHOTOS = [];
  const urls = new Map();
  const urlOf = (p) => urls.get(p.id) || urls.set(p.id, URL.createObjectURL(p.blob)).get(p.id);
  const photosOf = (rid) => PHOTOS.filter((p) => p.rid === rid);
  async function dropPhotos(list) {
    const ids = list.map((p) => p.id);
    await pics.del(ids);
    PHOTOS = PHOTOS.filter((p) => !ids.includes(p.id));
    ids.forEach((i) => { if (urls.has(i)) { URL.revokeObjectURL(urls.get(i)); urls.delete(i); } });
  }
  async function shrink(file) {   // 긴 쪽 1600점 JPEG. 다시 그리므로 찍은 위치 같은 사진 속 정보는 빠진다
    const url = URL.createObjectURL(file);
    try {
      const img = new Image(); img.src = url; await img.decode();
      const k = Math.min(1, 1600 / Math.max(img.naturalWidth, img.naturalHeight));
      const c = document.createElement("canvas"); c.width = Math.round(img.naturalWidth * k); c.height = Math.round(img.naturalHeight * k);
      c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
      return await new Promise((res, rej) => c.toBlob((b) => (b ? res(b) : rej(new Error("사진을 줄이지 못했습니다."))), "image/jpeg", 0.8));
    } finally { URL.revokeObjectURL(url); }
  }
  async function addPhotos(rid, files, draft) {
    let bad = 0;
    for (const f of files) {
      try {
        const p = { id: rid + "_" + Date.now().toString(36) + Math.random().toString(36).slice(2, 5), rid, blob: await shrink(f), sent: false, draft };
        await pics.put(p); PHOTOS.push(p);
      } catch (err) { bad++; }
    }
    if (bad) toast(`사진 ${bad}장을 저장하지 못했습니다. 저장 공간을 확인하거나 다른 사진을 골라 주세요.`, 5000);
  }

  // ---------- 암호 ----------
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  async function deriveKey(pw, env) {
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: b64(env.salt), iterations: env.iter },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function decryptWith(key, env) {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(env.iv) }, key, b64(env.ct));
    return JSON.parse(new TextDecoder().decode(pt));
  }
  const b64e = (u8) => { let t = ""; for (let i = 0; i < u8.length; i += 0x8000) t += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(t); };
  async function encryptWith(key, obj) {   // 같은 비밀번호·소금값, 새 IV. PC(import_mobile_edit.py)가 풉니다.
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(JSON.stringify(obj))));
    return { v: 1, kind: "patrol-plan-edit", kdf: "PBKDF2-SHA256", iter: envelope.iter, salt: envelope.salt, iv: b64e(iv), ct: b64e(ct) };
  }
  async function loadEnvelope() {
    const emb = document.getElementById("embedded-data");
    if (emb) return JSON.parse(emb.textContent);
    const r = await fetch("data.enc.json", { cache: "no-cache" });
    if (!r.ok) throw new Error("자료 파일을 받지 못했습니다(" + r.status + ")");
    return r.json();
  }

  // ---------- 공통 ----------
  function toast(msg, ms = 2600) { const t = $("#toast"); t.textContent = msg; t.hidden = false; clearTimeout(t._h); t._h = setTimeout(() => (t.hidden = true), ms); }
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const today = () => { const d = new Date(); return new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10); };
  const nowHM = () => new Date().toTimeString().slice(0, 5);
  const WD = ["일", "월", "화", "수", "목", "금", "토"];
  const fmtDate = (s) => { const d = new Date(s + "T00:00:00"); return `${d.getMonth() + 1}/${d.getDate()}(${WD[d.getDay()]})`; };
  function netState() { $("#net").textContent = navigator.onLine ? "" : "오프라인: 저장된 일정·기록만 볼 수 있습니다. 길찾기는 네이버지도 앱에서 인터넷이 필요합니다."; }
  async function copy(text) {
    try { await navigator.clipboard.writeText(text); toast("복사했습니다: " + text); }
    catch { window.prompt("길게 눌러 복사하세요", text); }
  }

  // ---------- 네이버지도 앱 연결(URL Scheme) ----------
  function appName() { return /^https?:/.test(location.protocol) ? location.origin + location.pathname : "kr.patrol.mobile"; }
  function q(params) {
    return Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== "")
      .map(([k, v]) => k + "=" + encodeURIComponent(v)).join("&");
  }
  function platform() {
    const ua = navigator.userAgent;
    if (/Android/i.test(ua)) return "android";
    if (/iPhone|iPad|iPod/i.test(ua) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1)) return "ios";
    return "pc";
  }
  // 공식 가이드 형식: Android 모바일 웹은 intent URL(앱이 없으면 Play 스토어로), iOS 는 nmap:// 후 앱이 없으면 App Store
  function navUrl(path, params, pf = platform()) {
    const query = q({ ...params, appname: appName() });
    if (pf === "android") return `intent://${path}?${query}#Intent;scheme=nmap;action=android.intent.action.VIEW;category=android.intent.category.BROWSABLE;package=${NMAP_PKG};end`;
    return `nmap://${path}?${query}`;
  }
  function openNmap(path, params) {
    const pf = platform();
    if (pf === "pc") return toast("네이버지도 앱 연결은 휴대폰에서 동작합니다. 주소 복사를 이용하세요.");
    const t0 = Date.now();
    location.href = navUrl(path, params, pf);
    if (pf === "ios") setTimeout(() => { if (!document.hidden && Date.now() - t0 < 2000) location.href = APPSTORE; }, 1500);
  }
  const okLL = (p) => p && typeof p.lat === "number" && typeof p.lng === "number";
  function routeTo(stop) {   // 현재 위치 → 이 지점
    if (!okLL(stop)) return toast("좌표가 없는 지점입니다. 주소를 복사해 검색하세요.");
    openNmap("route/car", { dlat: stop.lat, dlng: stop.lng, dname: stop.name });
  }
  function showPlace(stop) {
    if (!okLL(stop)) return toast("좌표가 없는 지점입니다.");
    openNmap("place", { lat: stop.lat, lng: stop.lng, name: stop.name });
  }
  // 하루 경로: 출발지 → 방문지들 → 도착지. 경유지 5곳을 넘으면 구간으로 나눈다.
  function daySegments(day) {
    const pts = [day.from, ...day.stops];
    if (!day.lodging && okLL(day.to)) pts.push(day.to);
    const segs = [];
    let i = 0;
    while (i < pts.length - 1) {
      const end = Math.min(i + MAX_WAY + 1, pts.length - 1);
      segs.push(pts.slice(i, end + 1));
      i = end;
    }
    return segs;
  }
  function segParams(seg) {
    const s = seg[0], d = seg[seg.length - 1], p = { slat: s.lat, slng: s.lng, sname: s.name, dlat: d.lat, dlng: d.lng, dname: d.name };
    seg.slice(1, -1).forEach((v, k) => { p[`v${k + 1}lat`] = v.lat; p[`v${k + 1}lng`] = v.lng; p[`v${k + 1}name`] = v.name; });
    return p;
  }
  function openSegment(seg) {
    if (!seg.every(okLL)) return toast("좌표가 없는 지점이 있어 한 번에 열 수 없습니다. 지점별 길찾기를 이용하세요.");
    openNmap("route/car", segParams(seg));
  }
  // 점검·시험용: 화면 동작에는 쓰지 않음
  window.PatrolNav = { navUrl, segParams, daySegments: (date) => daySegments(DAYS.find((d) => d.date === date)) };

  // ---------- 완료 여부 ----------
  function doneOn(id, date) {
    return RECORDS.some((r) => r.vid === id && r.result !== "점검 못 함" && (!date || r.date === date)) || ((DATA.done[id] || []).some((d) => !date || d === date));
  }

  // ---------- 구간 이동시간·거리(PC 프로그램에 저장된 이동시간의 저장값만, 2026-12-12) ----------
  const fmtMin = (m) => (m >= 60 ? `${Math.floor(m / 60)}시간 ${Math.round(m % 60)}분` : `${Math.round(m)}분`);
  const fmtKm = (k) => (k == null ? "" : ` · ${k.toFixed(1)}km`);
  function seg(a, b, fallback) {   // a·b = 코드. 저장값이 없으면 (수정 안 한 날만) 일정표 값, 그래도 없으면 null
    const t = (DATA.travel || {})[a + ">" + b];
    if (t) return { min: t[0], km: t[1] };
    if (fallback && fallback.min !== "" && fallback.min != null && !isNaN(+fallback.min)) return { min: +fallback.min, km: fallback.km === "" || fallback.km == null || isNaN(+fallback.km) ? null : +fallback.km };
    return null;
  }
  function dayLegs(day) {
    const st = day.stops, L = { first: null, mid: [], last: null, sum: 0, km: 0, missing: 0, hasKm: true };
    const add = (x) => { if (!x) { L.missing++; return x; } L.sum += x.min; if (x.km == null) L.hasKm = false; else L.km += x.km; return x; };
    if (!st.length) return L;
    L.first = day.from && day.from.code ? { label: day.from.name, v: add(seg(day.from.code, st[0].id)) } : { lodge: true };
    for (let i = 0; i < st.length - 1; i++) L.mid.push(add(seg(st[i].id, st[i + 1].id, day.edited ? null : { min: st[i].next_min, km: st[i].next_km })));
    L.last = day.lodging ? { lodge: true } : (day.to && day.to.code ? { label: day.to.name, v: add(seg(st[st.length - 1].id, day.to.code)) } : { label: (day.to || {}).name || "도착지", v: add(null) });
    return L;
  }
  const legHtml = (v) => (v ? `${fmtMin(v.min)}${fmtKm(v.km)}` : '<span class="nov">이동시간 없음(PC에서 조회)</span>');
  function legsSummary(L) {
    if (!L.first) return "";
    return `<br>하루 이동 합계 약 <b>${fmtMin(L.sum)}${L.hasKm ? ` · ${L.km.toFixed(1)}km` : ""}</b>${L.missing ? ` <span class="nov">(값 없는 구간 ${L.missing}개 제외)</span>` : ""}
      <br><span class="small">저장된 조회값 기준 · 이동 여유 제외 · 실제 교통과 다를 수 있음</span>`;
  }

  // ---------- 화면 ----------
  function renderDates() {
    const t = today();
    $("#dates").innerHTML = DAYS.map((d) => {
      const n = d.stops.filter((s) => doneOn(s.id, d.date)).length;
      return `<button data-d="${d.date}" class="${d.date === CUR ? "on" : ""} ${d.date < t ? "past" : ""} ${d.edited ? "edited" : ""}">${d.edited ? "✎" : ""}${fmtDate(d.date)} ${n}/${d.stops.length}</button>`;
    }).join("");
    $("#dates").querySelectorAll("button").forEach((b) => (b.onclick = () => { CUR = b.dataset.d; renderDay(); renderDates(); }));
    const on = $("#dates .on"); if (on) on.scrollIntoView({ inline: "center", block: "nearest" });
  }
  // 네이버지도 구간 버튼 이름: ① 출발 ~ 5번, ② 5번 ~ 도착 (daySegments 와 같은 나눔)
  function segLabels(day) {
    const n = day.stops.length, hasTo = !day.lodging && okLL(day.to), last = n + (hasTo ? 1 : 0), out = [];
    const nm = (j) => (j === 0 ? "출발" : j > n ? "도착" : j + "번");
    let i = 0;
    while (i < last) { const e = Math.min(i + MAX_WAY + 1, last); out.push(`${nm(i)} ~ ${nm(e)}`); i = e; }
    return out;
  }

  // ---------- 하루 전체 동선 지도(2026-12-12) ----------
  // 바탕: 오픈스트리트맵(키 없음, 인터넷 필요). 인터넷이 없거나 바탕을 못 받으면 좌표만으로 그린 그림.
  // 선: PC가 넣어 준 실제 도로 모양(paths). 없는 구간(휴대폰에서 새로 생긴 순서 등)은 점선 직선.
  const OSM_URL = "https://tile.openstreetmap.org/{z}/{x}/{y}.png";
  // 전체 일정 동선 지도는 별도 페이지(2026-12-13): 게시 주소는 allmap.html, 파일 하나짜리는 같은 폴더의 순회점검_전체동선지도.html
  const ALLMAP_URL = document.getElementById("embedded-data") ? "순회점검_전체동선지도.html" : "allmap.html";
  let LMAP = null;
  function mapPoints(day) {
    const P = [];
    if (day.from && day.from.code && okLL(day.from)) P.push({ kind: "start", code: day.from.code, name: day.from.name, lat: day.from.lat, lng: day.from.lng });
    day.stops.forEach((s, i) => { if (okLL(s)) P.push({ kind: "stop", n: i + 1, i, code: s.id, name: s.name, lat: s.lat, lng: s.lng, s }); });
    if (!day.lodging && day.to && day.to.code && okLL(day.to)) P.push({ kind: "end", code: day.to.code, name: day.to.name, lat: day.to.lat, lng: day.to.lng });
    return P;
  }
  function mapLines(P) {
    const out = [];
    for (let k = 0; k < P.length - 1; k++) {
      const a = P[k], b = P[k + 1], road = (DATA.paths || {})[a.code + ">" + b.code];
      out.push(road ? { road: true, pts: road } : { road: false, pts: [[a.lat, a.lng], [b.lat, b.lng]] });
    }
    return out;
  }
  function openDayMap(date, focus) {
    const day = DAYS.find((d) => d.date === date);
    if (!day) return;
    $("#view-day").hidden = true; $("#view-map").hidden = false; $(".tabs").hidden = true;
    const L = dayLegs(day), P = mapPoints(day), lines = mapLines(P), nStraight = lines.filter((x) => !x.road).length;
    const od = day.edited ? DATA.days.find((d) => d.date === day.date) : null;   // 수정 전(받은 일정) 동선
    const before = od ? mapLines(mapPoints(od)) : [];
    $("#mapTitle").textContent = `${fmtDate(day.date)} · ${day.edited ? "수정한 동선" : "전체 동선"}`;
    $("#mapChip").innerHTML = `${day.stops.length}곳${L.first ? ` · 약 ${fmtMin(L.sum)}${L.hasKm ? ` · ${L.km.toFixed(1)}km` : ""}` : ""}`;
    $("#mapLegend").innerHTML = `<span><i class="lg-road"></i>실제 도로 경로</span>${nStraight ? `<span><i class="lg-str"></i>경로 없음(직선 ${nStraight}구간)</span>` : ""}${before.length ? '<span><i class="lg-old"></i>수정 전</span>' : ""}<span>번호 = ${day.edited ? "수정 후 " : ""}방문 순서</span>`;
    let h = "";
    day.stops.forEach((s, i) => {
      const v = i === 0 ? (L.first && L.first.v) : L.mid[i - 1];
      h += `<div class="li" data-i="${i}"><span class="seq">${i + 1}</span><span class="nm">${esc(s.name)}</span><span class="m">${i === 0 ? (day.edited ? "" : esc(s.arrive ? s.arrive + " 도착" : "")) : (v ? "↑ " + fmtMin(v.min) + fmtKm(v.km) : "")}</span></div>`;
    });
    $("#mapList").innerHTML = h;
    $("#mapList").querySelectorAll(".li").forEach((x) => (x.onclick = () => focusStop(+x.dataset.i)));
    drawMap(P, lines, day, before);
    if (focus != null) focusStop(focus);
    window.scrollTo(0, 0);
  }
  function closeDayMap() {
    if (LMAP) { LMAP.remove(); LMAP = null; }
    $("#view-map").hidden = true; $("#view-day").hidden = false; $(".tabs").hidden = false; window.scrollTo(0, 0);
  }
  let FOCUS = null;
  function focusStop(i) { if (FOCUS) FOCUS(i); }
  function popupHtml(p) {
    if (p.kind !== "stop") return `<b>${p.kind === "start" ? "출발" : "도착"}</b> ${esc(p.name)}`;
    return `<b>${p.n}. ${esc(p.name)}</b><br><span class="small">${esc(p.s.address || "")}</span><br><button class="btn bn pop" data-route="${p.i}">N 이 지점 길찾기</button>`;
  }
  function drawMap(P, lines, day, before = []) {
    const box = $("#mapbox");
    $("#view-map").dataset.date = day.date;
    if (LMAP) { LMAP.remove(); LMAP = null; }
    box.innerHTML = "";
    const bindPop = (root) => root.querySelectorAll("[data-route]").forEach((b) => (b.onclick = () => routeTo(day.stops[+b.dataset.route])));
    if (!P.length) { box.innerHTML = '<p class="empty">좌표가 있는 지점이 없습니다.</p>'; FOCUS = null; return; }
    if (window.L && navigator.onLine) {
      try {
        const m = window.L.map(box, { zoomControl: true, attributionControl: true });
        let tileErr = 0, tileOk = 0;
        const t = window.L.tileLayer(OSM_URL, { maxZoom: 19, attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> 기여자' }).addTo(m);
        t.on("tileload", () => tileOk++);
        t.on("tileerror", () => { if (++tileErr >= 6 && !tileOk) { closeLeaflet(); drawSvg(box, P, lines, bindPop, "바탕 지도를 받지 못해 그림으로 표시합니다.", before); } });
        before.forEach((ln) => window.L.polyline(ln.pts, { color: "#8a8f98", weight: 4, opacity: 0.55, dashArray: ln.road ? null : "4 6" }).addTo(m));
        lines.forEach((ln) => window.L.polyline(ln.pts, ln.road ? { color: "#5b3fb5", weight: 5, opacity: 0.75 } : { color: "#5b3fb5", weight: 3, opacity: 0.7, dashArray: "6 8" }).addTo(m));
        const mk = P.map((p) => {
          const lab = p.kind === "start" ? "출" : p.kind === "end" ? "도" : p.n;
          const icon = window.L.divIcon({ className: "", html: `<div class="pin ${p.kind}">${lab}</div>`, iconSize: [28, 28], iconAnchor: [14, 14] });
          const x = window.L.marker([p.lat, p.lng], { icon, zIndexOffset: p.kind === "stop" ? 100 : 0 }).addTo(m).bindPopup(popupHtml(p));
          x.on("popupopen", (e) => bindPop(e.popup.getElement()));
          return x;
        });
        const all = lines.concat(before).flatMap((x) => x.pts).concat(P.map((p) => [p.lat, p.lng]));
        m.fitBounds(all, { padding: [24, 24] });
        LMAP = m;
        FOCUS = (i) => { const k = P.findIndex((p) => p.kind === "stop" && p.i === i); if (k >= 0) { m.setView([P[k].lat, P[k].lng], Math.max(m.getZoom(), 14)); mk[k].openPopup(); } };
        function closeLeaflet() { if (LMAP) { LMAP.remove(); LMAP = null; } }
        return;
      } catch (e) { /* 아래 그림으로 */ }
    }
    drawSvg(box, P, lines, bindPop, navigator.onLine ? "" : "오프라인: 바탕 지도 없이 그림으로 표시합니다.", before);
  }
  // 좌표만으로 그린 그림(바탕 지도 없음, 인터넷 불필요)
  function drawSvg(box, P, lines, bindPop, msg, before = []) {
    const all = lines.concat(before).flatMap((x) => x.pts).concat(P.map((p) => [p.lat, p.lng]));
    const la = all.map((q) => q[0]), ln = all.map((q) => q[1]);
    const c = Math.cos(((Math.min(...la) + Math.max(...la)) / 2) * Math.PI / 180);
    const W = box.clientWidth || 360, H = box.clientHeight || 330, pad = 28;
    const w = Math.max((Math.max(...ln) - Math.min(...ln)) * c, 1e-4), h = Math.max(Math.max(...la) - Math.min(...la), 1e-4);
    const k = Math.min((W - 2 * pad) / w, (H - 2 * pad) / h), ox = (W - w * k) / 2, oy = (H - h * k) / 2;
    const X = (q) => (ox + (q[1] - Math.min(...ln)) * c * k).toFixed(1), Y = (q) => (H - oy - (q[0] - Math.min(...la)) * k).toFixed(1);
    let s = `<svg width="100%" height="100%" viewBox="0 0 ${W} ${H}">`;
    before.forEach((x) => (s += `<polyline fill="none" stroke="#8a8f98" stroke-opacity=".55" stroke-width="3.5" points="${x.pts.map((q) => X(q) + "," + Y(q)).join(" ")}"/>`));
    lines.forEach((x) => (s += `<polyline fill="none" stroke="#5b3fb5" stroke-opacity=".75" stroke-width="${x.road ? 4 : 2.5}" ${x.road ? "" : 'stroke-dasharray="6 8"'} points="${x.pts.map((q) => X(q) + "," + Y(q)).join(" ")}"/>`));
    P.forEach((p, i) => {
      const lab = p.kind === "start" ? "출" : p.kind === "end" ? "도" : p.n, q = [p.lat, p.lng];
      s += `<g data-k="${i}" class="svgpin"><circle cx="${X(q)}" cy="${Y(q)}" r="12" fill="${p.kind === "stop" ? "#5b3fb5" : "#333"}" stroke="#fff" stroke-width="2"/><text x="${X(q)}" y="${(+Y(q) + 4).toFixed(1)}" text-anchor="middle" font-size="12" font-weight="700" fill="#fff">${lab}</text></g>`;
    });
    s += "</svg>";
    box.innerHTML = s + (msg ? `<div class="mapmsg">${esc(msg)}</div>` : "") + '<div class="svgpop" hidden></div>';
    const pop = box.querySelector(".svgpop");
    const show = (k) => { pop.innerHTML = popupHtml(P[k]); pop.hidden = false; bindPop(pop); };
    box.querySelectorAll(".svgpin").forEach((g) => (g.onclick = () => show(+g.dataset.k)));
    FOCUS = (i) => { const k = P.findIndex((p) => p.kind === "stop" && p.i === i); if (k >= 0) show(k); };
  }
  window.PatrolNav.mapLines = (date) => mapLines(mapPoints(DAYS.find((d) => d.date === date)));

  function firstLegHtml(L) {
    if (!L.first) return "";
    return L.first.lodge ? '<div class="leg">숙박지에서 출발(숙박지 이동은 계산 안 함)</div>' : `<div class="leg">${esc(L.first.label)} 출발 ↓ ${legHtml(L.first.v)}</div>`;
  }
  function lastLegHtml(L) {
    if (!L.last) return "";
    return L.last.lodge ? '<div class="leg">↓ 숙박(숙박지 이동은 계산 안 함)</div>' : `<div class="leg">↓ ${legHtml(L.last.v)} → ${esc(L.last.label)} 도착</div>`;
  }
  function renderDay() {
    renderEditBar();
    const day = DAYS.find((d) => d.date === CUR);
    if (!day) { $("#day").innerHTML = '<p class="empty">일정이 없습니다.</p>'; return; }
    if (EDITING) return renderDayEdit(day);
    const segs = daySegments(day), L = dayLegs(day);
    let h = `<div class="dayhead"><h2>${fmtDate(day.date)} · ${esc(day.kind)}</h2>
      <div class="meta">출발: ${esc(day.from.name)} → ${day.lodging ? "숙박: " + esc(day.to.name) : "도착: " + esc(day.to.name)}
      ${day.return ? `<br>안동 복귀 예정 <b>${esc(day.return)}</b>` : ""}${legsSummary(L)}
      ${day.status && day.status !== "확정" ? `<br><span class="badge warn">${esc(day.status)}</span>` : ""}
      ${day.edited ? '<br><span class="badge warn">휴대폰에서 수정함 · 시각은 PC에서 다시 계산</span>' : ""}</div></div>`;
    // 메뉴(2026-12-12): 보라 = 이 앱 안의 지도, 초록 = 네이버지도 앱(실시간 길찾기)
    h += `<div class="sec">지도 보기</div>
      <button class="big mapc" id="openDayMap"><span class="ic">◎</span><span>하루 전체 동선 지도<small>${day.stops.length}곳 전부 한 화면에 · 번호·선 표시 · 경유지 제한 없음</small></span></button>
      <a class="big allc" href="${ALLMAP_URL}"><span class="ic">▦</span><span>전체 일정 동선 지도 (별도 화면)<small>${DAYS.length}일 전부 한 지도에 · 날짜별 색 · PC에서도 같은 화면</small></span></a>
      <div class="sec">네이버지도 앱 길찾기 (실시간 경로, 경유지 ${MAX_WAY}곳씩)</div>`;
    if (segs.length === 1) h += `<button class="big navc" data-seg="0"><span class="ic">N</span><span>하루 경로 네이버지도로 열기<small>출발부터 도착까지 한 번에</small></span></button>`;
    else {
      const lab = segLabels(day);
      h += `<div class="big navc static"><span class="ic">N</span><span>하루 경로 네이버지도로 열기<small>경유지 제한으로 ${segs.length}번에 나눠 엽니다</small></span></div>
        <div class="segs">${segs.map((x, k) => `<button data-seg="${k}">${"①②③④⑤⑥⑦⑧⑨"[k] || k + 1} ${esc(lab[k])}</button>`).join("")}</div>`;
    }
    h += firstLegHtml(L);
    day.stops.forEach((s, i) => {
      const dn = doneOn(s.id, day.date);
      h += `<div class="card ${dn ? "done" : ""}">
        <h3><span class="seq">${s.seq}</span>${esc(s.name)}${dn ? '<span class="badge">완료</span>' : ""}</h3>
        <div>${day.edited ? '<span class="meta">예정 시각 없음(PC에서 다시 계산)</span>' : `<span class="time">${esc(s.start)}~${esc(s.end)}</span> 점검 · 도착 ${esc(s.arrive)}`}</div>
        <div class="addr">${esc(s.address)}</div>
        <div class="row">
          <button class="btn bn" data-act="route" data-i="${i}">N 길찾기</button>
          <button class="btn bm" data-act="place" data-i="${i}">◎ 지도</button>
          <button class="btn bc" data-act="copy" data-i="${i}">주소 복사</button>
          <button class="btn br" data-act="rec" data-i="${i}">✓ ${dn ? "기록 추가" : "완료·기록"}</button>
        </div></div>`;
      if (i < day.stops.length - 1) h += `<div class="leg">↓ ${legHtml(L.mid[i])}</div>`;
    });
    h += lastLegHtml(L);
    $("#day").innerHTML = h;
    $("#day").querySelectorAll("[data-seg]").forEach((b) => (b.onclick = () => openSegment(segs[+b.dataset.seg])));
    $("#openDayMap").onclick = () => openDayMap(day.date);
    $("#day").querySelectorAll("[data-act]").forEach((b) => (b.onclick = () => {
      const s = day.stops[+b.dataset.i];
      ({ route: () => routeTo(s), place: () => openDayMap(day.date, +b.dataset.i), copy: () => copy(s.address), rec: () => openRecord(s, day.date) })[b.dataset.act]();
    }));
  }
  function renderAll() {
    const k = ($("#q").value || "").trim();
    const list = DATA.visits.filter((v) => v.active && (!k || (v.name + v.address).includes(k)));
    const when = {};
    DAYS.forEach((d) => d.stops.forEach((s) => (when[s.id] = d.date)));
    $("#all").innerHTML = list.map((v) => `<div class="card ${doneOn(v.id) ? "done" : ""}">
      <h3>${esc(v.name)}${doneOn(v.id) ? '<span class="badge">기록 있음</span>' : ""}</h3>
      <div class="meta">${when[v.id] ? "예정 " + fmtDate(when[v.id]) : "일정 없음"}</div>
      <div class="addr">${esc(v.address)}</div>
      <div class="row"><button class="btn" data-id="${v.id}" data-a="route">길찾기</button><button class="btn" data-id="${v.id}" data-a="place">지도</button><button class="btn" data-id="${v.id}" data-a="copy">주소 복사</button></div></div>`).join("") || '<p class="empty">없습니다.</p>';
    $("#all").querySelectorAll("[data-a]").forEach((b) => (b.onclick = () => {
      const v = DATA.visits.find((x) => x.id === b.dataset.id);
      ({ route: () => routeTo(v), place: () => showPlace(v), copy: () => copy(v.address) })[b.dataset.a]();
    }));
  }
  function renderRecs() {
    const a = [...RECORDS].sort((x, y) => (y.created > x.created ? 1 : -1));
    $("#recs").innerHTML = a.map((r) => {
      const mine = photosOf(r.id), left = !r.exported || mine.some((p) => !p.sent);
      return `<div class="card"><h3>${esc(r.name)}</h3>
      <div class="meta">${esc(r.date)} ${esc(r.start)}~${esc(r.end)} · ${esc(r.result)} ${left ? '<span class="badge warn">미전송</span>' : '<span class="badge">내보냄</span>'}</div>
      <div class="addr">${esc(r.memo)}</div>
      <div class="shots">${mine.map((p) => `<img src="${urlOf(p)}" data-p="${p.id}" alt="점검 사진" loading="lazy">`).join("")}</div>
      <div class="row"><button class="btn bc" data-add="${esc(r.id)}">＋ 사진 추가</button></div></div>`;
    }).join("") || '<p class="empty">아직 기록이 없습니다.</p>';
    $("#recs").querySelectorAll("[data-add]").forEach((b) => (b.onclick = () => { addTo = b.dataset.add; $("#moreIn").click(); }));
    $("#recs").querySelectorAll("img").forEach((x) => (x.onclick = () => showPhoto(x.dataset.p)));
    const recs = RECORDS.filter((r) => !r.exported).length, shots = PHOTOS.filter((p) => !p.sent && !p.draft).length, sent = PHOTOS.filter((p) => p.sent).length;
    $("#left").textContent = recs || shots ? `아직 보내지 않은 기록 ${recs}건, 사진 ${shots}장` : RECORDS.length ? "모두 보냈습니다. 파일을 못 받았으면 다시 보낼 수 있습니다." : "";
    $("#sendWhat").textContent = shots ? "기록과 사진 함께 보내기" : "기록 보내기";
    $("#sentPhotos").hidden = !sent;
    $("#sentCount").textContent = `보낸 사진 ${sent}장이 휴대폰에 남아 있습니다.`;
  }
  let addTo = null;
  $("#moreIn").onchange = async (e) => {
    const files = [...e.target.files]; e.target.value = "";
    if (files.length) { toast("사진을 저장하는 중입니다."); await addPhotos(addTo, files, false); renderRecs(); }
  };
  let shown = null;
  function showPhoto(id) { shown = PHOTOS.find((p) => p.id === id); $("#photoBig").src = urlOf(shown); $("#photoDlg").showModal(); }
  $("#photoDrop").onclick = async () => {
    if (!confirm("이 사진을 휴대폰에서 지울까요?" + (shown.sent ? " PC로 보낸 사진은 PC에 남습니다." : " 아직 PC로 보내지 않은 사진이라 되살릴 수 없습니다."))) return;
    await dropPhotos([shown]); $("#photoDlg").close(); renderRecs(); renderShots();
  };
  $("#dropSent").onclick = async () => {
    const list = PHOTOS.filter((p) => p.sent);
    if (!confirm(`보낸 사진 ${list.length}장을 휴대폰에서 지울까요? PC의 점검 기록에서 사진이 보이는지 먼저 확인해 주세요. 지운 뒤에는 다시 보낼 수 없습니다.`)) return;
    await dropPhotos(list); renderRecs();
  };
  $("#resend").onclick = async () => {
    for (const p of PHOTOS.filter((x) => x.sent)) { p.sent = false; await pics.put(p); }
    renderRecs(); toast("[기록과 사진 함께 보내기]를 다시 눌러 주세요.");
  };
  function renderAllViews() { DAYS = viewDays(); renderDates(); renderDay(); renderAll(); renderRecs(); }

  // ---------- 일정 수정(순서 바꾸기·다른 날로 옮기기) ----------
  // EDIT = { build, base, orig: {날짜: [관리번호…]}, cur: {날짜: [관리번호…]}, sent, sentAt, changedAt }
  // orig 는 처음 손댄 날의 원래 순서. 새 일정이 올라와도 보내지 않은 수정은 그대로 남아 보낼 수 있습니다.
  const buildId = () => envelope.iv;
  const sameArr = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  function stopIndex() { const m = {}; DATA.days.forEach((d) => d.stops.forEach((s) => (m[s.id] = { ...s, from: d.date }))); return m; }
  function editChanges() {
    if (!EDIT) return [];
    return Object.keys(EDIT.cur).sort().filter((d) => !sameArr(EDIT.orig[d] || [], EDIT.cur[d]))
      .map((d) => ({ date: d, before: EDIT.orig[d] || [], after: EDIT.cur[d] }));
  }
  function viewDays() {
    if (!EDIT || EDIT.build !== buildId()) return DATA.days.map((d) => ({ ...d }));
    const idx = stopIndex(), home = DATA.home;
    const out = DATA.days.filter((d) => !(d.date in EDIT.cur)).map((d) => ({ ...d }));
    for (const [date, ids] of Object.entries(EDIT.cur)) {
      if (!ids.length) continue;
      const base = DATA.days.find((d) => d.date === date);
      const edited = !sameArr(EDIT.orig[date] || [], ids);
      const stops = ids.filter((id) => idx[id]).map((id, i) => ({ ...idx[id], seq: i + 1 }));
      out.push(base ? { ...base, stops, edited } : { date, kind: "", stops, lodging: false, from: { ...home, code: "HOME" }, to: { ...home, code: "HOME" }, return: "", travel: "", status: "새 날짜", edited: true });
    }
    return out.sort((a, b) => (a.date < b.date ? -1 : 1));
  }
  async function saveEdit() { if (EDIT) { EDIT.changedAt = new Date().toISOString(); EDIT.sent = false; } await idb.set("edit", EDIT); }
  function ensureEdit() {
    if (EDIT && EDIT.build === buildId()) return true;
    if (EDIT && editChanges().length && !EDIT.sent) { toast("예전 일정에서 보내지 않은 수정이 있습니다. 먼저 보내거나 버리세요."); return false; }
    EDIT = { build: buildId(), base: { label: DATA.label, version: DATA.version ?? "", generated_at: DATA.generated_at }, orig: {}, cur: {}, sent: false };
    return true;
  }
  function touch(date) {
    if (!(date in EDIT.cur)) {
      const d = DATA.days.find((x) => x.date === date);
      EDIT.orig[date] = d ? d.stops.map((s) => s.id) : [];
      EDIT.cur[date] = [...EDIT.orig[date]];
    }
    return EDIT.cur[date];
  }
  // 방문 완료 지점(이 일정 기간 안에 기록이 있는 곳)은 옮기지 않음. PC(import_mobile_edit.py)도 같은 기준으로 다시 막습니다.
  function isLocked(s) {
    const lo = DATA.days[0].date, hi = DATA.days[DATA.days.length - 1].date, inR = (d) => d >= lo && d <= hi;
    return RECORDS.some((r) => r.vid === s.id && r.result !== "점검 못 함" && inR(r.date)) || (DATA.done[s.id] || []).some(inR);
  }
  async function moveInDay(date, i, dir) {
    if (!ensureEdit()) return;
    const ids = touch(date), j = i + dir;
    if (j < 0 || j >= ids.length) return;
    [ids[i], ids[j]] = [ids[j], ids[i]];
    await saveEdit(); renderAllViews();
  }
  async function moveToDay(id, from, to) {
    if (!to || to === from) return;
    if (!ensureEdit()) return;
    const a = touch(from), b = touch(to);
    a.splice(a.indexOf(id), 1); b.push(id);
    await saveEdit(); renderAllViews(); toast(`${fmtDate(to)} 맨 끝으로 옮겼습니다.`);
  }
  // 수정 흐름(2026-12-12 사용자 요청): 여러 날을 다 고친 뒤 [수정 끝내기] → 고친 날 전체를 한 번에 PC로 보내기
  function changeLine(c, idx) {
    const inn = c.after.filter((v) => !c.before.includes(v)).length, out = c.before.filter((v) => !c.after.includes(v)).length;
    const parts = [];
    if (inn) parts.push(`${inn}곳 들어옴`);
    if (out) parts.push(`${out}곳 나감`);
    const sameSet = c.after.filter((v) => c.before.includes(v)), oldOrder = c.before.filter((v) => c.after.includes(v));
    if (!sameArr(sameSet, oldOrder)) parts.push("순서 변경");
    return `<li><b>${fmtDate(c.date)}</b> ${c.before.length}곳 → ${c.after.length}곳 · ${parts.join(", ") || "변경"} <button class="btn bm mini" data-mapd="${c.date}">◎ 지도</button></li>`;
  }
  function renderEditBar() {
    const ch = editChanges(), old = EDIT && EDIT.build !== buildId();
    const bar = $("#editbar");
    let h;
    if (EDITING) {
      h = `<div class="editing"><b>✎ 수정 중</b> · 고친 날 ${ch.length}일<br><span class="small">날짜를 바꿔 가며 모두 고친 뒤 [수정 끝내기]를 누르면 한 번에 보낼 수 있습니다.</span></div>
        <button class="btn primary" id="editToggle">수정 끝내기</button>`;
    } else if (ch.length) {
      h = `<div class="sendbox"><div class="sbt">PC로 보낼 수정 ${ch.length}일 ${EDIT.sent ? `<span class="badge">보냄 ${esc(EDIT.sentAt || "")}</span>` : '<span class="badge warn">아직 안 보냄</span>'}</div>
        ${old ? '<div class="small warnc">예전 일정에서 고친 내용입니다.</div>' : ""}
        <ul>${ch.map(changeLine).join("")}</ul>
        ${EDIT.sent ? `<div class="sentok"><b>✓ ${esc(EDIT.sentAt || "")} 보냄 · 휴대폰에서 할 일은 끝났습니다</b>
          <ol><li>PC 프로그램 [점검 기록] → [휴대폰 파일 받기]</li><li>바뀐 일정 확인 → 월간 일정에서 [일정 확정]</li><li>[점검 기록] → [휴대폰에 올리기]</li></ol>
          <span class="small">새 일정이 올라오면 이 상자는 자동으로 사라집니다. 그 전에는 휴대폰 화면이 '고친 일정'으로 보입니다.</span></div>
          <button class="btn" id="sendEdit">⇪ 다시 보내기(파일을 못 받았을 때)</button>`
        : `<button class="big sendc" id="sendEdit"><span class="ic">⇪</span><span>수정한 ${ch.length}일 한 번에 PC로 보내기<small>공유 창에서 'Drive에 저장'(내 드라이브) → PC 프로그램 [휴대폰 파일 받기]가 자동으로 찾습니다</small></span></button>`}
        <div class="row"><button class="btn" id="editToggle">계속 수정</button><button class="btn" id="dropEdit">수정 취소</button></div></div>`;
    } else {
      h = `<button class="btn" id="editToggle">✎ 일정 수정</button>`;
    }
    bar.innerHTML = h;
    $("#editToggle").onclick = () => { EDITING = !EDITING; renderDay(); };
    if (!EDITING && ch.length) { $("#sendEdit").onclick = sendEdit; $("#dropEdit").onclick = dropEdit; }
    bar.querySelectorAll("[data-mapd]").forEach((b) => (b.onclick = () => openDayMap(b.dataset.mapd)));
  }
  function renderDayEdit(day) {
    const others = DAYS.filter((d) => d.date !== day.date), L = dayLegs(day);
    let h = `<div class="dayhead"><h2>${fmtDate(day.date)} · 수정 중</h2>
      <div class="meta">▲▼ 로 순서를 바꾸고, [다른 날로]로 옮깁니다. 방문 완료 지점은 바꿀 수 없습니다. 예정 시각은 PC에서 다시 계산합니다.${legsSummary(L)}</div></div>
      <button class="big mapc" id="editMap"><span class="ic">◎</span><span>고친 동선 지도로 보기<small>수정 후 순서대로 번호·선 표시${day.edited ? " · 회색 = 수정 전" : ""}</small></span></button>`;
    h += firstLegHtml(L);
    day.stops.forEach((s, i) => {
      const lk = isLocked(s);
      h += `<div class="card edit ${lk ? "done" : ""}"><h3><span class="seq">${i + 1}</span>${esc(s.name)}${lk ? '<span class="badge">완료 · 수정 불가</span>' : ""}</h3>
        <div class="addr">${esc(s.address)}</div>
        ${lk ? "" : `<div class="row">
          <button class="btn" data-up="${i}" ${i === 0 ? "disabled" : ""}>▲ 위로</button>
          <button class="btn" data-dn="${i}" ${i === day.stops.length - 1 ? "disabled" : ""}>▼ 아래로</button>
          <button class="btn" data-mv="${i}">다른 날로</button></div>`}</div>`;
      if (i < day.stops.length - 1) h += `<div class="leg">↓ ${legHtml(L.mid[i])}</div>`;
    });
    h += lastLegHtml(L);
    $("#day").innerHTML = h;
    $("#editMap").onclick = () => openDayMap(day.date);
    $("#day").querySelectorAll("[data-up]").forEach((b) => (b.onclick = () => moveInDay(day.date, +b.dataset.up, -1)));
    $("#day").querySelectorAll("[data-dn]").forEach((b) => (b.onclick = () => moveInDay(day.date, +b.dataset.dn, 1)));
    $("#day").querySelectorAll("[data-mv]").forEach((b) => (b.onclick = () => {
      const s = day.stops[+b.dataset.mv];
      $("#mvTitle").textContent = s.name + " → 옮길 날";
      $("#mvSel").innerHTML = '<option value="">날짜 선택</option>' + others.map((d) => `<option value="${d.date}">${fmtDate(d.date)} (${d.stops.length}곳)</option>`).join("");
      $("#mvNew").value = "";
      $("#mvForm").onsubmit = (e) => {
        if (e.submitter && e.submitter.value !== "ok") return;
        const to = $("#mvNew").value || $("#mvSel").value;
        if (!to) { e.preventDefault(); return toast("날짜를 고르세요."); }
        moveToDay(s.id, day.date, to);
      };
      $("#mvDlg").showModal();
    }));
  }
  async function getEncKey() {   // 예전에 '기억하기'로 저장한 키는 풀기 전용이라 비밀번호를 한 번 더 받습니다
    if (KEY && KEY.usages && KEY.usages.includes("encrypt")) return KEY;
    const pw = await new Promise((res) => {
      $("#pw2").value = ""; $("#pw2Err").textContent = "";
      $("#pwForm").onsubmit = (e) => res(e.submitter && e.submitter.value === "ok" ? $("#pw2").value : null);
      $("#pwDlg").showModal();
    });
    if (!pw) return null;
    const key = await deriveKey(pw, envelope);
    try { await decryptWith(key, envelope); } catch { toast("비밀번호가 맞지 않습니다."); return null; }
    KEY = key;
    if (await idb.get("key")) await idb.set("key", { key, salt: envelope.salt });
    return key;
  }
  function localStamp() { const d = new Date(); return new Date(d - d.getTimezoneOffset() * 60000).toISOString().replace("T", " ").slice(0, 16); }
  // 보내기(2026-12-12 수정): 안드로이드 공유 창은 JSON 형식을 받지 않거나, 계산이 길어 '누른 직후'가 지나면 거절함.
  //  → 파일 형식을 text/plain(.json 이름 유지)으로, 거절되면 [공유 창 열기]/[파일로 저장] 선택 창을 띄움(새로 누르면 다시 허용됨)
  let PENDING = null;
  async function editSent(stamp) { EDIT.sent = true; EDIT.sentAt = stamp; await idb.set("edit", EDIT); renderDay(); }
  async function trySend(how) {
    const { file, name, done } = PENDING;
    if (how === "save") {
      saveFile(file, name); await done();
      return toast(`${name} 을(를) 휴대폰 '다운로드' 폴더에 저장했습니다. 구글 드라이브 앱에서 '업로드'로 내 드라이브에 올리세요(카카오톡 첨부도 됨).`, 6000);
    }
    await navigator.share({ files: [file], title: name });
    await done();
    toast(name + " 을(를) 보냈습니다. PC 프로그램 [휴대폰 파일 받기]를 누르세요.", 5000);
  }
  async function sendFile(file, name, done) {
    PENDING = { file, name, done };
    if (!(navigator.canShare && navigator.canShare({ files: [file] }))) return trySend("save");
    try { await trySend("share"); }
    catch (err) {
      if (err && err.name === "AbortError") return;   // 사용자가 공유 창을 닫음
      $("#shareMsg").textContent = `파일(${name})은 준비됐습니다. 아래에서 보낼 방법을 골라 주세요.` + (err && err.message ? ` (참고: ${err.message})` : "");
      $("#shareDlg").showModal();
    }
  }
  async function sendEdit() {
    const changes = editChanges();
    if (!changes.length) return toast("보낼 수정이 없습니다.");
    try {
      const key = await getEncKey();
      if (!key) return;
      const stamp = localStamp();
      const payload = { format: "patrol-plan-edit", v: 1, base: EDIT.base, sent_at: stamp, device: platform(), changes };
      const env = await encryptWith(key, payload);
      const name = `patrol_edit_${stamp.replace(/[-: ]/g, "").slice(0, 12)}.json`;   // 영문 파일명: 일부 브라우저가 한글 이름을 "download" 로 바꿈
      const file = new File([JSON.stringify(env)], name, { type: "text/plain" });
      await sendFile(file, name, () => editSent(stamp));
    } catch (err) { if (err && err.name !== "AbortError") toast("보내기 실패: " + (err.message || err)); }
  }
  $("#shareOpen").onclick = async () => {
    $("#shareDlg").close();
    try { await trySend("share"); } catch (err) { if (err && err.name !== "AbortError") { toast("공유 창을 열지 못해 파일로 저장합니다."); await trySend("save"); } }
  };
  $("#shareSave").onclick = async () => { $("#shareDlg").close(); await trySend("save"); };
  window.PatrolNav.editChanges = editChanges;
  window.PatrolNav.dayLegs = (date) => dayLegs(DAYS.find((d) => d.date === date));
  async function dropEdit() {
    if (!confirm(EDIT.sent ? "수정 내용을 지우고 받은 일정으로 되돌릴까요?" : "아직 보내지 않은 수정입니다. 지우고 받은 일정으로 되돌릴까요?")) return;
    EDIT = null; await idb.del("edit"); EDITING = false; renderAllViews();
  }

  // ---------- 점검기록 ----------
  let recTarget = null, recId = null;
  const FORM = ["date", "start", "end", "result", "memo"];
  function newId() { return "M" + new Date().toISOString().replace(/\D/g, "").slice(0, 14) + "-" + Math.random().toString(36).slice(2, 6); }
  function openRecord(stop, date) {
    recTarget = stop; recId = newId();
    const f = $("#recForm");
    $("#dlgTitle").textContent = stop.name;
    f.date.value = date || today(); f.start.value = stop.start || ""; f.end.value = stop.end || nowHM(); f.result.value = "이상 없음"; f.memo.value = "";
    renderShots(); $("#dlg").showModal();
  }
  function renderShots() {
    const mine = photosOf(recId);
    $("#shotCount").textContent = mine.length ? `사진 ${mine.length}장` : "사진";
    $("#shots").innerHTML = mine.map((p) => `<img src="${urlOf(p)}" data-p="${p.id}" alt="점검 사진" loading="lazy">`).join("");
    $("#shots").querySelectorAll("img").forEach((x) => (x.onclick = () => showPhoto(x.dataset.p)));
  }
  // 카메라를 여는 동안 안드로이드가 화면을 닫는 일이 있어, 적던 내용을 먼저 저장해 두었다가 다시 열 때 이어서 적는다.
  async function keepDraft() {
    const f = $("#recForm");
    await idb.set("recDraft", { id: recId, target: { id: recTarget.id, name: recTarget.name }, v: Object.fromEntries(FORM.map((k) => [k, f[k].value])) });
  }
  async function endDraft() { await idb.del("recDraft"); }
  async function resumeDraft() {
    const d = await idb.get("recDraft").catch(() => null);
    const lost = PHOTOS.filter((p) => p.draft && !(d && p.rid === d.id));
    if (lost.length) await dropPhotos(lost);
    if (!d) return;
    recTarget = d.target; recId = d.id;
    const f = $("#recForm");
    $("#dlgTitle").textContent = d.target.name; FORM.forEach((k) => (f[k].value = d.v[k]));
    renderShots(); $("#dlg").showModal(); toast("적던 기록을 이어서 엽니다.");
  }
  $("#shoot").onclick = () => { keepDraft(); $("#shootIn").click(); };
  $("#album").onclick = () => { keepDraft(); $("#albumIn").click(); };
  for (const x of ["#shootIn", "#albumIn"]) $(x).onchange = async (e) => {
    const files = [...e.target.files], rid = recId; e.target.value = "";
    if (!files.length) return;
    $("#saveRec").disabled = true; $("#shotCount").textContent = "사진을 줄이는 중";
    try { await addPhotos(rid, files, true); } finally { $("#saveRec").disabled = false; renderShots(); }
  };
  async function cancelRecord() { const mine = photosOf(recId).filter((p) => p.draft); if (mine.length) await dropPhotos(mine); await endDraft(); }
  $("#dlg").addEventListener("cancel", (e) => {   // 뒤로 가기
    if (photosOf(recId).length && !confirm("적던 기록과 찍은 사진을 버릴까요?")) return e.preventDefault();
    cancelRecord();
  });
  $("#recForm").addEventListener("submit", async (e) => {
    if (e.submitter && e.submitter.value !== "save") {
      if (photosOf(recId).length && !confirm("적던 기록과 찍은 사진을 버릴까요?")) return e.preventDefault();
      return cancelRecord();
    }
    const f = e.target;
    const r = { id: recId, vid: recTarget.id, name: recTarget.name, date: f.date.value, start: f.start.value, end: f.end.value,
      result: f.result.value, memo: f.memo.value.trim(), version: DATA.version ?? "", created: new Date().toISOString(), exported: false };
    await idb.putRecord(r); RECORDS.push(r);
    for (const p of photosOf(r.id)) { p.draft = false; await pics.put(p); }
    await endDraft();
    toast("저장했습니다. PC로 옮기려면 [점검기록 → 보내기]"); renderAllViews();
  });
  function saveFile(file, name) {   // 공유 창이 없는 브라우저: 다운로드 폴더에 저장
    const a = document.createElement("a"); a.href = URL.createObjectURL(file); a.download = name; a.style.display = "none";
    document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 5000);
  }
  function csvCell(s) { s = String(s ?? ""); return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; }
  function recordsCsv() {
    const head = ["기록ID", "관리번호", "표시명(원문)", "방문일", "점검시작", "점검종료", "점검결과", "특이사항", "일정버전", "입력일시", "입력경로"];
    const loc = (iso) => { const d = new Date(iso); return new Date(d - d.getTimezoneOffset() * 60000).toISOString().replace("T", " ").slice(0, 19); };
    const rows = RECORDS.map((r) => [r.id, r.vid, r.name, r.date, r.start, r.end, r.result, r.memo, r.version, loc(r.created), "모바일"]);
    return "\ufeff" + [head, ...rows].map((a) => a.map(csvCell).join(",")).join("\r\n") + "\r\n";
  }
  window.PatrolNav.recordsCsv = recordsCsv;
  const MOST = 24 * 1024 * 1024;   // 한 번에 보낼 사진. 공유 창은 50MB가 넘는 파일을 받지 않는다
  async function photoFile(key, list) {
    const seal = async (data) => {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      return { iv: b64e(iv), ct: b64e(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data))) };
    };
    const about = await seal(new TextEncoder().encode(JSON.stringify({ records: recordsCsv(), photos: list.map((p) => ({ id: p.id, rid: p.rid })) })));
    const photos = [];
    for (const p of list) photos.push(await seal(await p.blob.arrayBuffer()));
    return JSON.stringify({ format: "patrol-photos", v: 1, iter: envelope.iter, salt: envelope.salt, about, photos });
  }
  $("#exportRec").onclick = async () => {
    if (!RECORDS.length) return toast("보낼 기록이 없습니다.");
    const sending = [...RECORDS], waiting = PHOTOS.filter((p) => !p.sent && !p.draft), list = [];
    let size = 0;
    for (const p of waiting) { if (list.length && size + p.blob.size > MOST) break; list.push(p); size += p.blob.size; }
    const done = async () => {
      for (const r of sending) { r.exported = true; await idb.putRecord(r); }
      for (const p of list) { p.sent = true; await pics.put(p); }
      renderRecs();
      if (list.length < waiting.length) setTimeout(() => alert(`사진이 많아 ${list.length}장만 먼저 보냈습니다. 보내기를 한 번 더 눌러 남은 ${waiting.length - list.length}장을 보내 주세요.`), 300);
    };
    const stamp = today().replace(/-/g, "") + nowHM().replace(":", "") + String(new Date().getSeconds()).padStart(2, "0");
    try {
      if (!list.length) return await sendFile(new File([recordsCsv()], `patrol_record_${stamp}.csv`, { type: "text/csv" }), `patrol_record_${stamp}.csv`, done);
      const key = await getEncKey();
      if (!key) return;
      const name = `patrol_photo_${stamp}.json`;   // 형식은 일정 보내기와 같이 text/plain 이어야 안드로이드 공유 창이 받는다
      await sendFile(new File([await photoFile(key, list)], name, { type: "text/plain" }), name, done);
    } catch (err) { if (err && err.name !== "AbortError") toast("보내기 실패: " + (err.message || err)); }
  };

  // ---------- 시작 ----------
  function start(data) {
    DATA = data;
    DAYS = viewDays();
    $("#lock").hidden = true; $("#app").hidden = false;
    $("#sub").textContent = `${data.label} · ${data.days.length}일 · 만든 시각 ${data.generated_at}`;
    const t = today();
    CUR = (DAYS.find((d) => d.date >= t) || DAYS[DAYS.length - 1] || {}).date;
    renderAllViews();
    resumeDraft();
  }
  async function tryRemembered() {
    const saved = await idb.get("key");
    if (!saved || saved.salt !== envelope.salt) return false;
    try { const d = await decryptWith(saved.key, envelope); KEY = saved.key; start(d); return true; } catch { await idb.del("key"); return false; }
  }
  $("#unlock").onclick = async () => {
    $("#lockErr").textContent = ""; $("#unlock").disabled = true;
    try {
      const key = await deriveKey($("#pw").value, envelope);
      const data = await decryptWith(key, envelope);
      KEY = key;
      if ($("#remember").checked) await idb.set("key", { key, salt: envelope.salt });
      $("#pw").value = ""; $("#pw").classList.add("masked"); $("#pwShow").textContent = "보기"; start(data);
    } catch { $("#lockErr").textContent = "비밀번호가 맞지 않거나 자료가 손상되었습니다."; }
    finally { $("#unlock").disabled = false; }
  };
  $("#pw").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#unlock").click(); });
  // 입력칸은 계정 로그인으로 오인되지 않도록 type=password 대신 글자 가림(CSS)을 쓴다. 가림을 지원하지 않는 브라우저에서는 글자가 보인다.
  $("#pwShow").onclick = () => { const m = $("#pw").classList.toggle("masked"); $("#pwShow").textContent = m ? "보기" : "가리기"; };
  $("#lockNow").onclick = async () => { await idb.del("key"); location.reload(); };
  document.querySelectorAll(".tabs button").forEach((b) => (b.onclick = () => {
    document.querySelectorAll(".tabs button").forEach((x) => x.classList.toggle("on", x === b));
    ["day", "all", "rec"].forEach((v) => ($("#view-" + v).hidden = v !== b.dataset.view));
  }));
  $("#q").addEventListener("input", renderAll);
  $("#mapBack").onclick = closeDayMap;
  $("#mapBack2").onclick = closeDayMap;
  addEventListener("online", netState); addEventListener("offline", netState);

  (async () => {
    netState();
    if (!window.crypto || !crypto.subtle) { $("#sub").textContent = "이 브라우저(또는 주소)에서는 암호 해제를 지원하지 않습니다. https 주소나 최신 Chrome/Safari로 여세요."; return; }
    if ("serviceWorker" in navigator && !document.getElementById("embedded-data") && /^https:|^http:\/\/(localhost|127\.0\.0\.1)/.test(location.href)) {
      navigator.serviceWorker.register("sw.js").catch(() => {});
    }
    try { envelope = await loadEnvelope(); } catch (e) { $("#sub").textContent = e.message + " – 처음 한 번은 인터넷 연결이 필요합니다."; return; }
    RECORDS = (await idb.allRecords()) || [];
    PHOTOS = (await pics.all().catch(() => [])) || [];
    EDIT = (await idb.get("edit")) || null;
    // 이미 보낸 수정은 새 일정이 올라오면 자동으로 정리(PC에서 반영된 새 일정이 기준이 됨)
    if (EDIT && envelope && EDIT.build !== envelope.iv && EDIT.sent) { EDIT = null; await idb.del("edit"); }
    if (!(await tryRemembered())) { $("#lock").hidden = false; $("#sub").textContent = "잠김"; $("#pw").focus(); }
  })();
})();
