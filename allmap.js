/* 순회점검 전체 일정 동선 지도(별도 페이지, 2026-12-13)
   - 휴대폰 일정표(index.html)와 같은 암호화 자료(data.enc.json)를 같은 비밀번호로 엽니다. PC 브라우저에서도 같은 화면.
   - 날짜마다 선·번호 색이 다릅니다. 날짜를 누르면 그 날만 진하게 + 확대, 체크를 끄면 그 날을 숨깁니다.
   - 선은 PC가 넣어 준 실제 도로 모양(paths), 없는 구간은 점선 직선. 이동값은 저장된 값만(새로 조회·계산 안 함).
   - 휴대폰에서 고친 순서가 이 기기에 있으면(보내기 전·후 모두) 고친 순서로 그립니다. */
(() => {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const WD = "일월화수목금토";
  const fmtDate = (s) => { const d = new Date(s + "T00:00:00"); return `${d.getMonth() + 1}/${d.getDate()}(${WD[d.getDay()]})`; };
  const fmtMin = (m) => (m >= 60 ? `${Math.floor(m / 60)}시간 ${Math.round(m % 60)}분` : `${Math.round(m)}분`);
  const okLL = (p) => p && typeof p.lat === "number" && typeof p.lng === "number";
  const OSM_URL = "https://tile.openstreetmap.org/{z}/{x}/{y}.png";
  const COLORS = ["#d7263d", "#1b998b", "#3a5bd9", "#f46036", "#8e3ccb", "#2e8540", "#c2185b", "#0077b6", "#9c6644", "#e09f00", "#5c6b73", "#00a6a6"];
  const EMB = !!document.getElementById("embedded-data");
  const FILE_MODE = location.protocol === "file:";
  let DATA = null, envelope = null, EDIT = null, G = [], MONTH = "", FOCUS = -1, LMAP = null, LAYERS = [];
  $("#back").href = EMB ? "순회점검_모바일.html" : "index.html";

  // ---------- 저장소: 일정표(index.html)와 같은 IndexedDB("patrol") ----------
  function idbOpen() {
    return new Promise((res, rej) => {
      if (!("indexedDB" in window)) return rej(new Error("no idb"));
      const r = indexedDB.open("patrol", 1);
      r.onupgradeneeded = () => { r.result.createObjectStore("kv"); r.result.createObjectStore("records", { keyPath: "id" }); };
      r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
    });
  }
  async function kv(mode, fn) {
    const db = await idbOpen();
    return new Promise((res, rej) => { const t = db.transaction("kv", mode), q = fn(t.objectStore("kv")); t.oncomplete = () => res(q && q.result); t.onerror = () => rej(t.error); });
  }
  const kvGet = (k) => kv("readonly", (s) => s.get(k)).catch(() => null);
  const kvSet = (k, v) => kv("readwrite", (s) => s.put(v, k)).catch(() => {});
  const kvDel = (k) => kv("readwrite", (s) => s.delete(k)).catch(() => {});

  // ---------- 암호(일정표와 같은 방식) ----------
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  async function deriveKey(pw, env) {
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: b64(env.salt), iterations: env.iter }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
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

  // ---------- 날짜별 동선(일정표 app.js 와 같은 규칙) ----------
  const sameArr = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  function viewDays() {
    const base = DATA.days.map((d) => ({ ...d }));
    if (!EDIT || EDIT.build !== envelope.iv || !EDIT.cur) return base;
    const idx = {}; DATA.days.forEach((d) => d.stops.forEach((s) => (idx[s.id] = s)));
    const home = DATA.home || {};
    const out = base.filter((d) => !(d.date in EDIT.cur));
    for (const [date, ids] of Object.entries(EDIT.cur)) {
      if (!ids.length) continue;
      const b = DATA.days.find((d) => d.date === date);
      const stops = ids.filter((id) => idx[id]).map((id, i) => ({ ...idx[id], seq: i + 1 }));
      const edited = !sameArr(EDIT.orig[date] || [], ids);
      out.push(b ? { ...b, stops, edited } : { date, kind: "", stops, lodging: false, from: { ...home, code: "HOME" }, to: { ...home, code: "HOME" }, edited: true });
    }
    return out.sort((a, b) => (a.date < b.date ? -1 : 1));
  }
  function seg(a, b, fb) {
    const t = (DATA.travel || {})[a + ">" + b];
    if (t) return { min: t[0], km: t[1] };
    if (fb && fb.min !== "" && fb.min != null && !isNaN(+fb.min)) return { min: +fb.min, km: fb.km === "" || fb.km == null || isNaN(+fb.km) ? null : +fb.km };
    return null;
  }
  function legs(day) {   // 하루 이동 합계(숙박지 이동은 계산 안 함)
    const st = day.stops, L = { sum: 0, km: 0, hasKm: true, missing: 0 };
    const add = (x) => { if (!x) { L.missing++; return; } L.sum += x.min; if (x.km == null) L.hasKm = false; else L.km += x.km; };
    if (!st.length) return L;
    if (day.from && day.from.code) add(seg(day.from.code, st[0].id));
    for (let i = 0; i < st.length - 1; i++) add(seg(st[i].id, st[i + 1].id, day.edited ? null : { min: st[i].next_min, km: st[i].next_km }));
    if (!day.lodging) add(day.to && day.to.code ? seg(st[st.length - 1].id, day.to.code) : null);
    return L;
  }
  function points(day) {
    const P = [];
    if (day.from && day.from.code && okLL(day.from)) P.push({ kind: "start", code: day.from.code, name: day.from.name, lat: day.from.lat, lng: day.from.lng });
    day.stops.forEach((s, i) => { if (okLL(s)) P.push({ kind: "stop", n: i + 1, code: s.id, name: s.name, lat: s.lat, lng: s.lng, s }); });
    if (!day.lodging && day.to && day.to.code && okLL(day.to)) P.push({ kind: "end", code: day.to.code, name: day.to.name, lat: day.to.lat, lng: day.to.lng });
    return P;
  }
  function lines(P) {
    const out = [];
    for (let k = 0; k < P.length - 1; k++) {
      const a = P[k], b = P[k + 1], road = (DATA.paths || {})[a.code + ">" + b.code];
      out.push(road ? { road: true, pts: road } : { road: false, pts: [[a.lat, a.lng], [b.lat, b.lng]] });
    }
    return out;
  }
  function groups() {
    return viewDays().map((day, k) => {
      const P = points(day), ln = lines(P);
      return { day, P, ln, L: legs(day), color: COLORS[k % COLORS.length], show: true, pts: ln.flatMap((x) => x.pts).concat(P.map((p) => [p.lat, p.lng])) };
    });
  }
  const visible = () => G.filter((g) => g.show && (!MONTH || g.day.date.startsWith(MONTH)));

  // ---------- 화면 ----------
  function render() {
    const V = visible();
    let nStop = 0, sum = 0, km = 0, hasKm = true, miss = 0, nStr = 0;
    V.forEach((g) => { nStop += g.day.stops.length; sum += g.L.sum; if (g.L.hasKm) km += g.L.km; else hasKm = false; miss += g.L.missing; nStr += g.ln.filter((x) => !x.road).length; });
    $("#chip").textContent = V.length ? `${V.length}일 · ${nStop}곳 · 이동 약 ${fmtMin(sum)}${hasKm ? ` · ${km.toFixed(1)}km` : ""}` : "표시할 날짜 없음";
    $("#legend").innerHTML = `<span><i></i>선 색 = 날짜</span>${nStr ? `<span><i class="str"></i>도로 모양 없음(직선 ${nStr}구간)</span>` : ""}<span>번호 = 그 날 방문 순서</span>${miss ? `<span>이동값 없는 구간 ${miss}개는 합계 제외</span>` : ""}`;
    const months = [...new Set(G.map((g) => g.day.date.slice(0, 7)))];
    $("#ctl").innerHTML = (months.length > 1 ? [["", "전체 기간"], ...months.map((m) => [m, +m.slice(5) + "월"])].map(([v, t]) => `<button class="btn ${MONTH === v ? "on" : ""}" data-m="${v}">${t}</button>`).join("") : "")
      + `<button class="btn" id="allOn">모두 켜기</button><button class="btn" id="allOff">모두 끄기</button>`;
    let h = `<div class="row ${FOCUS < 0 ? "on" : ""}" data-k="-1"><span class="sw all"></span><span class="nm"><b>모든 날짜 한꺼번에 보기</b></span></div>`;
    G.forEach((g, k) => {
      if (MONTH && !g.day.date.startsWith(MONTH)) return;
      h += `<div class="row ${FOCUS === k ? "on" : ""} ${g.show ? "" : "off"}" data-k="${k}"><input type="checkbox" data-c="${k}" ${g.show ? "checked" : ""} aria-label="지도에 표시">
        <span class="sw" style="background:${g.color}"></span>
        <span class="nm">${g.day.edited ? "✎ " : ""}${fmtDate(g.day.date)}${g.day.kind ? " · " + esc(g.day.kind) : ""}<br><span class="m">${g.day.stops.length}곳 · 약 ${fmtMin(g.L.sum)}${g.L.hasKm ? ` · ${g.L.km.toFixed(1)}km` : ""}${g.day.lodging ? " · 숙박" : ""}</span></span></div>`;
      if (FOCUS === k) h += `<div class="stops">${g.day.stops.map((s, i) => `<div data-s="${i}"><b style="background:${g.color}">${i + 1}</b>${esc(s.name)}</div>`).join("")}</div>`;
    });
    $("#list").innerHTML = h;
    $("#ctl").querySelectorAll("[data-m]").forEach((b) => (b.onclick = () => { MONTH = b.dataset.m; FOCUS = -1; render(); draw(); }));
    $("#allOn").onclick = () => { G.forEach((g) => (g.show = true)); render(); draw(); };
    $("#allOff").onclick = () => { G.forEach((g) => (g.show = false)); FOCUS = -1; render(); draw(); };
    $("#list").querySelectorAll("[data-c]").forEach((c) => (c.onclick = (e) => { e.stopPropagation(); const g = G[+c.dataset.c]; g.show = c.checked; if (!g.show && FOCUS === +c.dataset.c) FOCUS = -1; render(); draw(); }));
    $("#list").querySelectorAll(".row").forEach((r) => (r.onclick = () => {
      const k = +r.dataset.k; FOCUS = FOCUS === k ? -1 : k;
      if (FOCUS >= 0) G[FOCUS].show = true;
      render(); draw();
      if (innerWidth < 900) window.scrollTo({ top: 0, behavior: "smooth" });
    }));
    $("#list").querySelectorAll("[data-s]").forEach((x) => (x.onclick = () => openStop(FOCUS, +x.dataset.s)));
  }
  let openStop = () => {};
  function popup(g, p) {
    return `<b style="color:${g.color}">${fmtDate(g.day.date)}</b> ${p.n}번<br><b>${esc(p.name)}</b>${p.s.address ? `<br><span class="small">${esc(p.s.address)}</span>` : ""}`;
  }
  function draw() {
    const box = $("#mapbox"), V = visible();
    if (LMAP) { LMAP.remove(); LMAP = null; }
    box.innerHTML = "";
    const allPts = V.flatMap((g) => g.pts);
    if (!allPts.length) { box.innerHTML = '<p class="empty">표시할 날짜가 없거나 좌표가 있는 지점이 없습니다.</p>'; return; }
    const fpts = FOCUS >= 0 && G[FOCUS].pts.length ? G[FOCUS].pts : allPts;
    // 파일(file://)로 열면 오픈스트리트맵이 정책상 바탕 그림을 막는다(403 Access blocked, 2026-12-13 PC 크롬). 바탕 없이 그림으로.
    if (FILE_MODE) { svg(box, V, "파일로 연 화면이라 바탕 지도를 쓸 수 없습니다(오픈스트리트맵 정책). 바탕 지도는 PC 프로그램의 [휴대폰 화면 열기]나 게시 주소로 여세요."); return; }
    if (window.L && navigator.onLine) {
      try {
        const m = window.L.map(box, { zoomControl: true });
        let err = 0, ok = 0;
        const t = window.L.tileLayer(OSM_URL, { maxZoom: 19, attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> 기여자' }).addTo(m);
        t.on("tileload", () => ok++);
        t.on("tileerror", () => { if (++err >= 6 && !ok) { if (LMAP) { LMAP.remove(); LMAP = null; } svg(box, V, "바탕 지도를 받지 못해 그림으로 표시합니다."); } });
        const ends = {}, mk = {};
        const order = V.slice().sort((a, b) => (G.indexOf(a) === FOCUS) - (G.indexOf(b) === FOCUS));   // 강조한 날을 맨 위에
        order.forEach((g) => {
          const k = G.indexOf(g), on = FOCUS < 0 || FOCUS === k;
          g.ln.forEach((x) => window.L.polyline(x.pts, { color: g.color, weight: on && FOCUS >= 0 ? 6 : 4, opacity: on ? 0.85 : 0.12, dashArray: x.road ? null : "6 8" }).addTo(m));
          mk[k] = [];
          g.P.forEach((p) => {
            if (p.kind !== "stop") {
              const key = p.lat.toFixed(5) + "," + p.lng.toFixed(5);
              if (ends[key]) return;
              ends[key] = window.L.marker([p.lat, p.lng], { icon: window.L.divIcon({ className: "", html: `<div class="pin end">${p.code === "HOME" ? "집" : "■"}</div>`, iconSize: [22, 22], iconAnchor: [11, 11] }) }).addTo(m).bindPopup(`<b>${esc(p.name)}</b>`);
              return;
            }
            const x = window.L.marker([p.lat, p.lng], { opacity: on ? 1 : 0.2, zIndexOffset: on ? 1000 : 0,
              icon: window.L.divIcon({ className: "", html: `<div class="pin" style="background:${g.color}">${p.n}</div>`, iconSize: [22, 22], iconAnchor: [11, 11] }) }).addTo(m).bindPopup(popup(g, p));
            mk[k][p.n - 1] = x;
          });
        });
        m.fitBounds(fpts, { padding: [24, 24] });
        LMAP = m;
        openStop = (k, i) => { const x = mk[k] && mk[k][i]; if (x) { m.setView(x.getLatLng(), Math.max(m.getZoom(), 14)); x.openPopup(); } };
        return;
      } catch (e) { /* 아래 그림으로 */ }
    }
    svg(box, V, navigator.onLine ? "" : "오프라인: 바탕 지도 없이 그림으로 표시합니다.");
  }
  // 좌표만으로 그린 그림(바탕 지도 없음, 인터넷 불필요)
  function svg(box, V, msg) {
    const all = (FOCUS >= 0 && G[FOCUS].pts.length ? G[FOCUS].pts : V.flatMap((g) => g.pts));
    const la = all.map((q) => q[0]), ln = all.map((q) => q[1]), a0 = Math.min(...la), n0 = Math.min(...ln);
    const c = Math.cos(((a0 + Math.max(...la)) / 2) * Math.PI / 180);
    const W = box.clientWidth || 360, H = box.clientHeight || 330, pad = 24;
    const w = Math.max((Math.max(...ln) - n0) * c, 1e-4), h = Math.max(Math.max(...la) - a0, 1e-4);
    const k = Math.min((W - 2 * pad) / w, (H - 2 * pad) / h), ox = (W - w * k) / 2, oy = (H - h * k) / 2;
    const X = (q) => (ox + (q[1] - n0) * c * k).toFixed(1), Y = (q) => (H - oy - (q[0] - a0) * k).toFixed(1);
    let s = `<svg width="100%" height="100%" viewBox="0 0 ${W} ${H}">`;
    const order = V.slice().sort((a, b) => (G.indexOf(a) === FOCUS) - (G.indexOf(b) === FOCUS));
    order.forEach((g) => {
      const gk = G.indexOf(g), on = FOCUS < 0 || FOCUS === gk;
      s += `<g opacity="${on ? 1 : 0.12}">`;
      g.ln.forEach((x) => (s += `<polyline fill="none" stroke="${g.color}" stroke-opacity=".85" stroke-width="${x.road ? 3.5 : 2}" ${x.road ? "" : 'stroke-dasharray="6 8"'} points="${x.pts.map((q) => X(q) + "," + Y(q)).join(" ")}"/>`));
      g.P.forEach((p, i) => {
        const q = [p.lat, p.lng];
        if (p.kind !== "stop") { s += `<circle cx="${X(q)}" cy="${Y(q)}" r="5" fill="#333" stroke="#fff" stroke-width="1.5"/>`; return; }
        s += `<g class="svgpin" data-g="${gk}" data-i="${i}"><circle cx="${X(q)}" cy="${Y(q)}" r="9" fill="${g.color}" stroke="#fff" stroke-width="1.5"/><text x="${X(q)}" y="${(+Y(q) + 3.5).toFixed(1)}" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">${p.n}</text></g>`;
      });
      s += "</g>";
    });
    box.innerHTML = s + "</svg>" + (msg ? `<div class="mapmsg">${esc(msg)}</div>` : "") + '<div class="svgpop" hidden></div>';
    const pop = box.querySelector(".svgpop");
    box.querySelectorAll(".svgpin").forEach((el) => (el.onclick = () => { const g = G[+el.dataset.g]; pop.innerHTML = popup(g, g.P[+el.dataset.i]); pop.hidden = false; }));
    openStop = (gk, i) => { const g = G[gk], p = g && g.P.find((x) => x.kind === "stop" && x.n === i + 1); if (p) { pop.innerHTML = popup(g, p); pop.hidden = false; } };
  }

  // ---------- 시작 ----------
  async function start(data) {
    DATA = data;
    EDIT = await kvGet("edit");
    G = groups();
    const nEd = G.filter((g) => g.day.edited).length;
    $("#lock").hidden = true; $("#app").hidden = false;
    $("#sub").textContent = `${data.label} · ${G.length}일 · 만든 시각 ${data.generated_at}${nEd ? ` · 휴대폰 수정 ${nEd}일(✎) 반영` : ""}`;
    render(); draw();
  }
  $("#unlock").onclick = async () => {
    $("#lockErr").textContent = ""; $("#unlock").disabled = true;
    try {
      const key = await deriveKey($("#pw").value, envelope);
      const data = await decryptWith(key, envelope);
      if ($("#remember").checked) await kvSet("key", { key, salt: envelope.salt });
      $("#pw").value = ""; await start(data);
    } catch { $("#lockErr").textContent = "비밀번호가 맞지 않거나 자료가 손상되었습니다."; }
    finally { $("#unlock").disabled = false; }
  };
  $("#pw").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#unlock").click(); });
  $("#pwShow").onclick = () => { const m = $("#pw").classList.toggle("masked"); $("#pwShow").textContent = m ? "보기" : "가리기"; };
  let rt = null;
  addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(() => { if (LMAP) LMAP.invalidateSize(); else if (DATA) draw(); }, 200); });
  addEventListener("online", () => DATA && draw()); addEventListener("offline", () => DATA && draw());

  (async () => {
    if (!window.crypto || !crypto.subtle) { $("#sub").textContent = "이 브라우저(또는 주소)에서는 암호 해제를 지원하지 않습니다. https 주소나 최신 Chrome/Edge/Safari로 여세요."; return; }
    try { envelope = await loadEnvelope(); } catch (e) { $("#sub").textContent = e.message; return; }
    const saved = await kvGet("key");
    if (saved && saved.salt === envelope.salt) {
      try { return await start(await decryptWith(saved.key, envelope)); } catch { await kvDel("key"); }
    }
    $("#sub").textContent = "비밀번호를 넣으면 지도가 열립니다.";
    $("#lock").hidden = false;
  })();
  window.PatrolAllMap = { groups: () => G.map((g) => ({ date: g.day.date, color: g.color, stops: g.day.stops.length, lines: g.ln.length, road: g.ln.filter((x) => x.road).length, show: g.show })), focus: (k) => { FOCUS = k; render(); draw(); } };
})();
