(() => {
  "use strict";
  const shelf = document.querySelector("#archive-shelf");
  if (!shelf) return;
  const canvas = shelf.querySelector("canvas");
  if (!canvas || !window.ResizeObserver) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const find = (selector) => shelf.querySelector(selector);
  const links = [...shelf.querySelectorAll(".shelf-records a")];
  const items = links.map((link, id) => ({
    id,
    x: 0,
    z: -id * 0.95,
    lift: 0,
    title: link.dataset.title,
    description: link.dataset.description,
    date: link.dataset.date,
    href: link.href,
  }));
  const prefix =
    { journal: "J", study: "S", thoughts: "T" }[shelf.dataset.series] || "A";
  const serial = (id) => prefix + "-" + String(id + 1).padStart(3, "0");
  let chosen = 0,
    detail = false,
    progress = 0,
    trackX = 0,
    trackZ = 0,
    w = 0,
    h = 0,
    raf = 0,
    last = 0,
    hits = [];
  const reduced = matchMedia("(prefers-reduced-motion:reduce)");
  const smooth = (t) => t * t * (3 - 2 * t),
    clamp = (t) => Math.max(0, Math.min(1, t)),
    mix = (a, b, k) => a + (b - a) * k;
  function paintFace(it) {
    const c = document.createElement("canvas");
    c.width = 644;
    c.height = 420;
    const g = c.getContext("2d");
    const grad = g.createLinearGradient(0, 0, 644, 420);
    grad.addColorStop(0, "#f8f6ec");
    grad.addColorStop(0.55, "#e9e8db");
    grad.addColorStop(1, "#cfcebf");
    g.fillStyle = grad;
    g.fillRect(0, 0, 644, 420);
    function rect(x, y, width, height, color) {
      g.fillStyle = color;
      g.fillRect(x, y, width, height);
    }
    function circle(x, y, r, color, fill = false, width = 1) {
      g.beginPath();
      g.arc(x, y, r, 0, Math.PI * 2);
      g.lineWidth = width;
      g[fill ? "fillStyle" : "strokeStyle"] = color;
      fill ? g.fill() : g.stroke();
    }
    function text(str, x, y, sz, bold = false) {
      g.fillStyle = "#44483e";
      g.font = (bold ? "bold " : "") + sz + "px monospace";
      g.fillText(str, x, y);
    }
    g.strokeStyle = "#b5b6a7";
    g.lineWidth = 2;
    g.strokeRect(9, 8, 626, 402);
    g.strokeRect(16, 17, 612, 385);
    rect(23, 26, 8, 66, "#706f60");
    text("AOM   /   ARCHIVES", 43, 49, 15, true);
    text(serial(it.id), 43, 82, 27, true);
    rect(480, 30, 121, 5, "#919680");
    text(it.date, 481, 58, 15);
    function port(x, y, r) {
      const bevel = g.createLinearGradient(x - r, y - r, x + r, y + r);
      bevel.addColorStop(0, "#a6a597");
      bevel.addColorStop(0.4, "#fcfaed");
      bevel.addColorStop(0.65, "#d5d3c6");
      bevel.addColorStop(1, "#9e9e8f");
      circle(x, y, r + 9, "#c1bfb0", true);
      circle(x - 2, y - 4, r + 9, "#f9f7eb", false, 3);
      circle(x, y, r, bevel, true);
      circle(x, y, r * 0.83, "#b2b2a5", true);
      circle(x, y, r * 0.76, "#edebdf", true);
      circle(x, y, r * 0.6, "#b8b9aa", true);
      circle(x, y, r * 0.54, "#f6f4e7", true);
    }
    port(287, 228, 92);
    port(445, 157, 44);
    circle(445, 157, 29, "#a78f65", false, 5);
    for (const [x, y] of [
      [30, 110],
      [610, 91],
      [31, 380],
      [610, 379],
    ]) {
      circle(x, y, 5, "#949587", true);
      rect(x - 3, y - 0.7, 6, 1.4, "#d7d7cb");
    }
    text("NO." + String(it.id + 1).padStart(3, "0"), 39, 355, 19, true);
    text(it.title.slice(0, 20), 39, 379, 16);
    for (let i = 0; i < 34; i++) {
      const x = 475 + i * 3;
      rect(x, 345, i % 3 === 0 ? 2.2 : 1, 22 - (i % 4), "#7b7d70");
    }
    return c;
  }

  const textures = new Map();
  function mediaFace(item) {
    if (!textures.has(item.id)) textures.set(item.id, paintFace(item));
    return textures.get(item.id);
  }
  const selectors = links.map((link, i) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = link.textContent.trim();
    button.addEventListener("click", () => {
      select(i);
    });
    link.replaceWith(button);
    return button;
  });
  const read = find(".shelf-read"),
    action = find(".shelf-toggle");
  function ui() {
    const a = items[chosen];
    find(".shelf-code").textContent =
      "AOM / " + shelf.dataset.series.toUpperCase() + " / " + serial(chosen);
    find(".shelf-hint").textContent = detail
      ? "调阅中"
      : "点选档案 · 左右滑动换档";
    find(".shelf-counter").textContent =
      a.date + "  /  " + (chosen + 1) + " OF " + items.length;
    find(".shelf-info h3").textContent = a.title;
    find(".shelf-desc").textContent = detail ? a.description : "";
    read.href = a.href;
    read.hidden = !detail;
    action.textContent = detail ? "放回档案" : "抽取档案";
    action.setAttribute("aria-expanded", String(detail));
    selectors.forEach((b, i) => {
      if (i === chosen) b.setAttribute("aria-current", "true");
      else b.removeAttribute("aria-current");
      b.disabled = detail && i !== chosen;
    });
  }
  function select(i) {
    if (detail) return;
    chosen = (i + items.length) % items.length;
    ui();
    schedule();
  }
  function toggle() {
    detail = !detail;
    ui();
    schedule();
  }
  action.addEventListener("click", toggle);
  shelf.addEventListener("keydown", (e) => {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      e.preventDefault();
      select(chosen + (e.key === "ArrowLeft" ? -1 : 1));
    } else if (e.key === "Escape" && detail) {
      e.preventDefault();
      toggle();
      action.focus();
    } else if (e.key === "Enter" && e.target === canvas && !e.repeat) {
      e.preventDefault();
      toggle();
    }
  });
  function resize() {
    const b = canvas.getBoundingClientRect();
    w = b.width;
    h = b.height;
    let d = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(w * d);
    canvas.height = Math.round(h * d);
    ctx.setTransform(d, 0, 0, d, 0, 0);
    schedule();
  }
  function poly(points, color, stroke) {
    ctx.beginPath();
    points.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y)));
    ctx.closePath();
    ctx.fillStyle = color;
    ctx.fill();
    if (stroke) {
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 0.7;
      ctx.stroke();
    }
  }
  function inside(p, poly) {
    let sign = 0;
    for (let i = 0; i < 4; i++) {
      const [a, b] = poly[i],
        [x, y] = poly[(i + 1) % 4];
      let d = (x - a) * (p[1] - b) - (y - b) * (p[0] - a);
      if (!d) continue;
      if (sign && Math.sign(d) !== sign) return false;
      sign = Math.sign(d);
    }
    return true;
  }
  function frame(now) {
    raf = 0;
    const dt = Math.min(0.06, (now - (last || now - 16)) / 1000);
    last = now;
    const k = reduced.matches ? 1 : 1 - Math.exp(-dt * 10);
    const a = items[chosen];
    trackX = mix(trackX, a.x, k);
    trackZ = mix(trackZ, a.z, k);
    progress = detail
      ? Math.min(1, progress + (reduced.matches ? 1 : dt / 1.05))
      : Math.max(0, progress - (reduced.matches ? 1 : dt / 0.88));
    const focus = smooth(clamp((progress - 0.24) / 0.76)),
      up = smooth(clamp(progress / 0.62)),
      yaw = mix(0.85, 0.08, focus),
      el = mix(0.49, 0.075, focus);
    const co = Math.cos(yaw),
      si = Math.sin(yaw),
      ce = Math.cos(el),
      se = Math.sin(el);
    const s = mix(
      Math.min(w / 7.5, h / 4.9),
      Math.min(w / 5.5, h / 3.7),
      focus,
    );
    const aimY = mix(1.34, 4.87, focus);
    function project(x, y, z) {
      x -= trackX;
      z -= trackZ;
      return [
        w * 0.5 + s * (co * x + si * z),
        h * 0.52 + s * ((-si * x + co * z) * se - (y - aimY) * ce),
      ];
    }
    const bg = ctx.createLinearGradient(0, 0, w, h);
    bg.addColorStop(0, "#1a2525");
    bg.addColorStop(0.52, "#344440");
    bg.addColorStop(1, "#182123");
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, w, h);
    const floor = (x, z) => project(x, -0.1, z);

    // Only paint the part of a long rail visible around the moving camera.
    const visible = items.filter(
      (it) => Math.abs(it.z - trackZ) < 10 || it.id === chosen,
    );
    for (const id of textures.keys())
      if (!visible.some((it) => it.id === id)) textures.delete(id);
    const nearest = Math.round(trackZ / 0.95);
    for (let slot = nearest - 12; slot <= nearest + 12; slot++) {
      const z = slot * 0.95;
      poly(
        [
          floor(-2.3, z - 0.24),
          floor(2.3, z - 0.24),
          floor(2.3, z + 0.24),
          floor(-2.3, z + 0.24),
        ],
        "#45524e",
        "#50615a",
      );
      poly(
        [
          floor(-2.1, z - 0.16),
          floor(2.1, z - 0.16),
          floor(2.1, z + 0.02),
          floor(-2.1, z + 0.02),
        ],
        "#18221f",
      );
    }
    let moving = false;
    hits = [];
    const sorted = visible.sort((a, b) => a.z - b.z);
    if (progress > 0.22) {
      sorted.splice(sorted.indexOf(a), 1);
      sorted.push(a);
    }
    for (const it of sorted) {
      const active = it.id === chosen;
      it.lift = mix(it.lift, active ? 0.56 : 0, k);
      if (Math.abs(it.lift - (active ? 0.56 : 0)) > 0.002) moving = true;
      const x = it.x,
        z = it.z,
        lo = it.lift + (active ? 3.05 * up : 0),
        hi = lo + 2.55,
        L = x - 2.04,
        R = x + 2.04,
        F = z + 0.17,
        B = z - 0.17;
      const p = (xx, yy, zz) => project(xx, yy, zz);
      const front = [p(L, hi, F), p(R, hi, F), p(R, lo, F), p(L, lo, F)],
        top = [p(L, hi, B), p(R, hi, B), front[1], front[0]],
        side = [top[0], front[0], front[3], p(L, lo, B)];
      poly(side, active ? "#b3b4a4" : "#c3c1b0", "#b6b4a6");
      poly(front, "#e2e1d3");
      ctx.save();
      const [tl, tr, , bl] = front;
      ctx.transform(
        (tr[0] - tl[0]) / 644,
        (tr[1] - tl[1]) / 644,
        (bl[0] - tl[0]) / 420,
        (bl[1] - tl[1]) / 420,
        tl[0],
        tl[1],
      );
      ctx.drawImage(mediaFace(it), 0, 0);
      if (!active) {
        ctx.fillStyle = "rgba(199,198,177,.24)";
        ctx.fillRect(0, 0, 644, 420);
      }
      ctx.restore();
      poly(top, active ? "#e0eec6" : "#f5f3e7", "#c8c9bb");
      const quad = (left, right, back, fore) => [
        p(left, hi + 0.008, back),
        p(right, hi + 0.008, back),
        p(right, hi + 0.008, fore),
        p(left, hi + 0.008, fore),
      ];
      poly(
        quad(L + 0.13, L + 0.22, B + 0.04, F - 0.04),
        active ? "#434f25" : "#888f7c",
      );
      poly(
        quad(R - 0.5, R - 0.13, B + 0.065, F - 0.06),
        active ? "#a5ca37" : "#b7baac",
      );
      hits.push({ id: it.id, faces: [front, top, side] });
    }
    if (progress === 0) {
      const pos = project(a.x, 3.03 + a.lift, a.z);
      const tx = Math.max(10, Math.min(w - 79, pos[0] - 36)),
        ty = Math.max(38, Math.min(h - 36, pos[1] - 17));
      ctx.fillStyle = "#283121";
      ctx.fillRect(tx, ty, 72, 22);
      ctx.fillStyle = "#d2f57e";
      ctx.font = "bold 12px monospace";
      ctx.textAlign = "center";
      ctx.fillText(serial(chosen), tx + 36, ty + 15);
      ctx.textAlign = "start";
    }
    if (
      moving ||
      Math.abs(trackX - a.x) + Math.abs(trackZ - a.z) > 0.001 ||
      progress !== (detail ? 1 : 0)
    )
      schedule();
  }
  function schedule() {
    if (!raf) raf = requestAnimationFrame(frame);
  }
  let start = null;
  canvas.addEventListener("pointerdown", (e) => {
    if (!e.isPrimary) return;
    start = { x: e.clientX, y: e.clientY };
    canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointercancel", () => (start = null));
  canvas.addEventListener("pointerup", (e) => {
    if (!start || !e.isPrimary) return;
    const dx = e.clientX - start.x,
      dy = e.clientY - start.y;
    start = null;
    if (Math.abs(dx) > 32 && Math.abs(dx) > Math.abs(dy)) {
      select(chosen + (dx < 0 ? 1 : -1));
      return;
    }
    if (Math.hypot(dx, dy) > 12) return;
    const box = canvas.getBoundingClientRect(),
      xy = [e.clientX - box.left, e.clientY - box.top];
    const hit = [...hits]
      .reverse()
      .find((o) => o.faces.some((f) => inside(xy, f)));
    if (!hit) return;
    if (hit.id === chosen) toggle();
    else select(hit.id);
  });
  find(".shelf-view").hidden = false;
  new ResizeObserver(resize).observe(canvas);
  ui();
  resize();
})();
