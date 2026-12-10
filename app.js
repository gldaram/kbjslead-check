/* 순회점검 일정 – 휴대폰 화면
   - 일정 자료(data.enc.json)는 비밀번호로 암호화되어 있고 이 화면에서만 풉니다(PBKDF2-SHA256 + AES-GCM).
   - 점검기록은 이 기기(IndexedDB)에만 저장되며, [기록 내보내기] CSV 로 엑셀에 옮깁니다.
   - 길찾기는 네이버지도 앱 URL Scheme(nmap://)을 사용합니다. 경유지는 최대 5곳. */
(() => {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const NMAP_PKG = "com.nhn.android.nmap";
  const APPSTORE = "http://itunes.apple.com/app/id311867728?mt=8";
  const MAX_WAY = 5;
  let DATA = null, CUR = null, RECORDS = [], envelope = null;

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

  // ---------- 암호 ----------
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  async function deriveKey(pw, env) {
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: b64(env.salt), iterations: env.iter },
      base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  }
  async function decryptWith(key, env) {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(env.iv) }, key, b64(env.ct));
    return JSON.parse(new TextDecoder().decode(pt));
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
  window.PatrolNav = { navUrl, segParams, daySegments: (date) => daySegments(DATA.days.find((d) => d.date === date)) };

  // ---------- 완료 여부 ----------
  function doneOn(id, date) {
    return RECORDS.some((r) => r.vid === id && r.result !== "점검 못 함" && (!date || r.date === date)) || ((DATA.done[id] || []).some((d) => !date || d === date));
  }

  // ---------- 화면 ----------
  function renderDates() {
    const t = today();
    $("#dates").innerHTML = DATA.days.map((d) => {
      const n = d.stops.filter((s) => doneOn(s.id, d.date)).length;
      return `<button data-d="${d.date}" class="${d.date === CUR ? "on" : ""} ${d.date < t ? "past" : ""}">${fmtDate(d.date)} ${n}/${d.stops.length}</button>`;
    }).join("");
    $("#dates").querySelectorAll("button").forEach((b) => (b.onclick = () => { CUR = b.dataset.d; renderDay(); renderDates(); }));
    const on = $("#dates .on"); if (on) on.scrollIntoView({ inline: "center", block: "nearest" });
  }
  function renderDay() {
    const day = DATA.days.find((d) => d.date === CUR);
    if (!day) { $("#day").innerHTML = '<p class="empty">일정이 없습니다.</p>'; return; }
    const segs = daySegments(day);
    let h = `<div class="dayhead"><h2>${fmtDate(day.date)} · ${esc(day.kind)}</h2>
      <div class="meta">출발: ${esc(day.from.name)} → ${day.lodging ? "숙박: " + esc(day.to.name) : "도착: " + esc(day.to.name)}
      ${day.return ? `<br>안동 복귀 예정 <b>${esc(day.return)}</b>` : ""}${day.travel ? `<br>하루 이동 약 ${esc(day.travel)}분` : ""}
      ${day.status && day.status !== "확정" ? `<br><span class="badge warn">${esc(day.status)}</span>` : ""}</div></div>`;
    h += segs.map((s, k) => `<button class="btn primary wide" data-seg="${k}">하루 경로 네이버지도로 열기${segs.length > 1 ? ` (${k + 1}/${segs.length})` : ""}</button>`).join("");
    day.stops.forEach((s, i) => {
      const dn = doneOn(s.id, day.date);
      h += `<div class="card ${dn ? "done" : ""}">
        <h3><span class="seq">${s.seq}</span>${esc(s.name)}${dn ? '<span class="badge">완료</span>' : ""}</h3>
        <div><span class="time">${esc(s.start)}~${esc(s.end)}</span> 점검 · 도착 ${esc(s.arrive)}</div>
        <div class="addr">${esc(s.address)}</div>
        <div class="row">
          <button class="btn" data-act="route" data-i="${i}">길찾기</button>
          <button class="btn" data-act="place" data-i="${i}">지도</button>
          <button class="btn" data-act="copy" data-i="${i}">주소 복사</button>
          <button class="btn primary" data-act="rec" data-i="${i}">${dn ? "기록 추가" : "완료·기록"}</button>
        </div></div>`;
      if (s.next_min && i < day.stops.length - 1) h += `<div class="leg">↓ 이동 약 ${esc(s.next_min)}분</div>`;
    });
    $("#day").innerHTML = h;
    $("#day").querySelectorAll("[data-seg]").forEach((b) => (b.onclick = () => openSegment(segs[+b.dataset.seg])));
    $("#day").querySelectorAll("[data-act]").forEach((b) => (b.onclick = () => {
      const s = day.stops[+b.dataset.i];
      ({ route: () => routeTo(s), place: () => showPlace(s), copy: () => copy(s.address), rec: () => openRecord(s, day.date) })[b.dataset.act]();
    }));
  }
  function renderAll() {
    const k = ($("#q").value || "").trim();
    const list = DATA.visits.filter((v) => v.active && (!k || (v.name + v.address).includes(k)));
    const when = {};
    DATA.days.forEach((d) => d.stops.forEach((s) => (when[s.id] = d.date)));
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
    $("#recs").innerHTML = a.map((r) => `<div class="card"><h3>${esc(r.name)}</h3>
      <div class="meta">${esc(r.date)} ${esc(r.start)}~${esc(r.end)} · ${esc(r.result)} ${r.exported ? '<span class="badge">내보냄</span>' : '<span class="badge warn">미전송</span>'}</div>
      <div class="addr">${esc(r.memo)}</div></div>`).join("") || '<p class="empty">아직 기록이 없습니다.</p>';
  }
  function renderAllViews() { renderDates(); renderDay(); renderAll(); renderRecs(); }

  // ---------- 점검기록 ----------
  let recTarget = null;
  function openRecord(stop, date) {
    recTarget = stop;
    const f = $("#recForm");
    $("#dlgTitle").textContent = stop.name;
    f.date.value = date || today(); f.start.value = stop.start || ""; f.end.value = stop.end || nowHM(); f.result.value = "이상 없음"; f.memo.value = "";
    $("#dlg").showModal();
  }
  $("#recForm").addEventListener("submit", async (e) => {
    if (e.submitter && e.submitter.value !== "save") return;
    const f = e.target;
    const id = "M" + new Date().toISOString().replace(/\D/g, "").slice(0, 14) + "-" + Math.random().toString(36).slice(2, 6);
    const r = { id, vid: recTarget.id, name: recTarget.name, date: f.date.value, start: f.start.value, end: f.end.value,
      result: f.result.value, memo: f.memo.value.trim(), version: DATA.version ?? "", created: new Date().toISOString(), exported: false };
    await idb.putRecord(r); RECORDS.push(r);
    toast("저장했습니다. 엑셀로 옮기려면 [점검기록 → 기록 내보내기]"); renderAllViews();
  });
  function csvCell(s) { s = String(s ?? ""); return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; }
  function recordsCsv() {
    const head = ["기록ID", "관리번호", "표시명(원문)", "방문일", "점검시작", "점검종료", "점검결과", "특이사항", "일정버전", "입력일시", "입력경로"];
    const loc = (iso) => { const d = new Date(iso); return new Date(d - d.getTimezoneOffset() * 60000).toISOString().replace("T", " ").slice(0, 19); };
    const rows = RECORDS.map((r) => [r.id, r.vid, r.name, r.date, r.start, r.end, r.result, r.memo, r.version, loc(r.created), "모바일"]);
    return "\ufeff" + [head, ...rows].map((a) => a.map(csvCell).join(",")).join("\r\n") + "\r\n";
  }
  window.PatrolNav.recordsCsv = recordsCsv;
  $("#exportRec").onclick = async () => {
    if (!RECORDS.length) return toast("내보낼 기록이 없습니다.");
    const text = recordsCsv();
    const name = `점검기록_${today()}_${nowHM().replace(":", "")}.csv`;
    const file = new File([text], name, { type: "text/csv" });
    try {
      if (navigator.canShare && navigator.canShare({ files: [file] })) await navigator.share({ files: [file], title: name });
      else { const a = document.createElement("a"); a.href = URL.createObjectURL(file); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); }
      for (const r of RECORDS) { r.exported = true; await idb.putRecord(r); }
      renderRecs(); toast(name + " 을(를) 만들었습니다.");
    } catch (err) { if (err && err.name !== "AbortError") toast("내보내기 실패: " + err.message); }
  };

  // ---------- 시작 ----------
  function start(data) {
    DATA = data;
    $("#lock").hidden = true; $("#app").hidden = false;
    $("#sub").textContent = `${data.label} · ${data.days.length}일 · 만든 시각 ${data.generated_at}`;
    const t = today();
    CUR = (data.days.find((d) => d.date >= t) || data.days[data.days.length - 1] || {}).date;
    renderAllViews();
  }
  async function tryRemembered() {
    const saved = await idb.get("key");
    if (!saved || saved.salt !== envelope.salt) return false;
    try { start(await decryptWith(saved.key, envelope)); return true; } catch { await idb.del("key"); return false; }
  }
  $("#unlock").onclick = async () => {
    $("#lockErr").textContent = ""; $("#unlock").disabled = true;
    try {
      const key = await deriveKey($("#pw").value, envelope);
      const data = await decryptWith(key, envelope);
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
  addEventListener("online", netState); addEventListener("offline", netState);

  (async () => {
    netState();
    if (!window.crypto || !crypto.subtle) { $("#sub").textContent = "이 브라우저(또는 주소)에서는 암호 해제를 지원하지 않습니다. https 주소나 최신 Chrome/Safari로 여세요."; return; }
    if ("serviceWorker" in navigator && !document.getElementById("embedded-data") && /^https:|^http:\/\/(localhost|127\.0\.0\.1)/.test(location.href)) {
      navigator.serviceWorker.register("sw.js").catch(() => {});
    }
    try { envelope = await loadEnvelope(); } catch (e) { $("#sub").textContent = e.message + " – 처음 한 번은 인터넷 연결이 필요합니다."; return; }
    RECORDS = (await idb.allRecords()) || [];
    if (!(await tryRemembered())) { $("#lock").hidden = false; $("#sub").textContent = "잠김"; $("#pw").focus(); }
  })();
})();
