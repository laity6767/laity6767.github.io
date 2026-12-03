import { renderDossier } from "./glass-dossier.js?v=folio-1";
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
  const compact = matchMedia("(max-width: 700px)");
  const reduced = matchMedia("(prefers-reduced-motion:reduce)");
  const smooth = (t) => t * t * (3 - 2 * t),
    clamp = (t) => Math.max(0, Math.min(1, t)),
    mix = (a, b, k) => a + (b - a) * k;
  let poseKey = "";
  const sprites = new Map();
  let inspectionAngle = 0.34;
  function spriteFor(it, active, yaw, el) {
    const key = it.decor ? "decor" : it.id + (active ? ":active" : "");
    if (!sprites.has(key)) {
      const label = it.decor
        ? null
        : { number: serial(it.id), title: it.title, date: it.date };
      sprites.set(key, renderDossier(yaw, el, label, active));
    }
    return sprites.get(key);
  }

  // A small filtered copy of the already-painted rack diffuses background detail
  // without redrawing the scene or casting a shadow under the document.
  const diffuse = document.createElement("canvas");
  const diffuseCtx = diffuse.getContext("2d");
  function frostBackdrop(sprite, origin, mm) {
    const dx = origin[0] + sprite.left * mm,
      dy = origin[1] + sprite.top * mm;
    const sx = Math.max(0, dx),
      sy = Math.max(0, dy);
    const sw = Math.min(w, dx + sprite.width * mm) - sx,
      sh = Math.min(h, dy + sprite.height * mm) - sy;
    if (sw <= 0 || sh <= 0) return;
    const tw = Math.max(1, Math.ceil(sw / 6)),
      th = Math.max(1, Math.ceil(sh / 6));
    if (diffuse.width !== tw) diffuse.width = tw;
    if (diffuse.height !== th) diffuse.height = th;
    diffuseCtx.drawImage(
      canvas,
      (sx * canvas.width) / w,
      (sy * canvas.height) / h,
      (sw * canvas.width) / w,
      (sh * canvas.height) / h,
      0,
      0,
      tw,
      th,
    );
    ctx.save();
    ctx.beginPath();
    sprite.mask.forEach(([x, y], i) =>
      ctx[i ? "lineTo" : "moveTo"](origin[0] + mm * x, origin[1] + mm * y),
    );
    ctx.closePath();
    ctx.clip();
    ctx.drawImage(diffuse, sx, sy, sw, sh);
    ctx.restore();
  }
  let pulses = [];
  function waveAt(x, z, now) {
    let displacement = 0;
    for (const pulse of pulses) {
      const distance = Math.abs(z - pulse.z) + Math.abs(x) * 0.38;
      const phase = (now - pulse.time) / 1000 - distance * 0.064;
      if (phase > 0 && phase < 0.72) {
        const envelope = Math.sin((Math.PI * phase) / 0.72) ** 2;
        displacement +=
          0.48 * envelope * Math.sin(phase * 8) * Math.exp(-distance * 0.1);
      }
    }
    return Math.max(-0.28, Math.min(0.75, displacement));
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
  const picker = find(".shelf-picker");
  items.forEach((item, index) => picker.add(new Option(item.title, String(index))));
  picker.addEventListener("change", () => select(picker.selectedIndex));

  function ui() {
    picker.selectedIndex = chosen;
    shelf.classList.toggle("is-extracted", detail);
    const a = items[chosen];
    find(".shelf-code").textContent =
      "AOM / " + shelf.dataset.series.toUpperCase() + " / " + serial(chosen);
    find(".shelf-hint").textContent = detail
      ? "左右拖动查看侧面"
      : "滚轮 / 滑动选档 · 点按抽取";
    find(".shelf-counter").hidden = !detail;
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
    const target = (i + items.length) % items.length;
    if (target === chosen) return;
    chosen = target;
    if (!reduced.matches)
      pulses = [
        ...pulses.slice(-2),
        { z: items[chosen].z, time: performance.now() },
      ];
    ui();
    schedule();
  }
  function toggle() {
    if (!detail) inspectionAngle = 0.34;
    detail = !detail;
    ui();
    schedule();
  }
  action.addEventListener("click", toggle);
  shelf.addEventListener("keydown", (e) => {
    if (e.target === picker || e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
      e.preventDefault();
      const step = e.key === "ArrowLeft" ? -1 : 1;
      if (detail) {
        inspectionAngle = Math.max(
          0.04,
          Math.min(1.16, inspectionAngle + step * 0.13),
        );
        schedule();
      } else select(chosen + step);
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
    if (!w || !h) return;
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
      yaw = mix(1.02, inspectionAngle, focus),
      el = mix(0.43, 0.13, focus);
    const co = Math.cos(yaw),
      si = Math.sin(yaw),
      ce = Math.cos(el),
      se = Math.sin(el);
    const s = mix(
      compact.matches ? Math.min(w / 8.6, h / 5.4) : Math.min(w / 17, h / 8.5),
      Math.min(w / 5.5, h / 3.7),
      focus,
    );
    const aimY = mix(1.95, 5.55, focus);
    function project(x, y, z) {
      x -= trackX;
      z -= trackZ;
      return [
        w * 0.5 + s * (co * x + si * z),
        h * 0.52 + s * ((-si * x + co * z) * se - (y - aimY) * ce),
      ];
    }
    ctx.fillStyle = "#f1eee6";
    ctx.fillRect(0, 0, w, h);
    const pose = yaw.toFixed(2) + "/" + el.toFixed(2);
    if (pose !== poseKey) {
      sprites.clear();
      poseKey = pose;
    }
    // Only paint the part of a long rail visible around the moving camera.
    const visible = items.filter(
      (it) => Math.abs(it.z - trackZ) < 10 || it.id === chosen,
    );
    pulses = pulses.filter(
      (pulse) => !reduced.matches && now - pulse.time < 2900,
    );
    const visibleKeys = new Set([
      "decor",
      ...visible.map((it) => it.id + (it.id === chosen ? ":active" : "")),
    ]);
    for (const key of sprites.keys())
      if (!visibleKeys.has(key)) sprites.delete(key);
    const sorted = [...visible];
    const nearest = Math.round(trackZ / 0.95);
    // The middle rail holds the articles. The side rails contain unlabelled storage media.
    const lanes = compact.matches ? 1 : 3;
    const depth = compact.matches ? 6 : 18;
    for (let lane = -lanes; lane <= lanes; lane++) {
      const x = lane * 4.62;
      for (let slot = nearest - depth; slot <= nearest + depth; slot++) {
        const step = lane === 0 ? 0.95 : 0.58;
        const z =
          lane === 0
            ? slot * step
            : (slot - nearest) * step + Math.round(trackZ / step) * step;
        if (lane === 0 && slot <= 0 && -slot < items.length) continue;
        const sway = 0.11 * Math.cos(z * 0.81 + lane * 0.44);
        sorted.push({
          decor: true,
          x,
          z,
          lift: 0,
          base: (lane === 0 ? -0.8 : -0.48) + sway,
        });
      }
    }
    let moving = false;
    hits = [];
    sorted.sort((a, b) => b.x - a.x || a.z - b.z);
    for (const it of sorted) {
      const active = it.id === chosen;
      it.lift = mix(it.lift, active ? 1.25 : 0, k);
      if (Math.abs(it.lift - (active ? 1.25 : 0)) > 0.002) moving = true;
      const x = it.x,
        z = it.z,
        lo =
          (it.base || 0) +
          it.lift +
          (active ? 3.05 * up : 0) +
          waveAt(x, z, now) * (1 - focus),
        hi = lo + 2.55,
        L = x - 2.04,
        R = x + 2.04,
        F = z + 0.2,
        B = z - 0.2;
      const p = (xx, yy, zz) => project(xx, yy, zz);
      const front = [p(L, hi, F), p(R, hi, F), p(R, lo, F), p(L, lo, F)],
        top = [p(L, hi, B), p(R, hi, B), front[1], front[0]],
        side = [top[0], front[0], front[3], p(L, lo, B)];
      const minX = Math.min(side[0][0], front[0][0]),
        maxX = front[1][0];
      if (
        maxX < 0 ||
        minX > w ||
        Math.max(front[3][1], front[2][1]) < 0 ||
        Math.min(top[0][1], top[1][1]) > h
      )
        continue;
      const sprite = spriteFor(it, active, yaw, el);
      const origin = p(x, hi, z);
      const mm = s * (4.08 / 100);
      if (active) frostBackdrop(sprite, origin, mm);
      ctx.globalAlpha = it.decor ? 0.88 : 1;
      ctx.drawImage(
        sprite.image,
        origin[0] + sprite.left * mm,
        origin[1] + sprite.top * mm,
        sprite.width * mm,
        sprite.height * mm,
      );
      ctx.globalAlpha = 1;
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
      pulses.length ||
      moving ||
      Math.abs(trackX - a.x) + Math.abs(trackZ - a.z) > 0.001 ||
      progress !== (detail ? 1 : 0)
    )
      schedule();
  }
  function schedule() {
    if (!raf) raf = requestAnimationFrame(frame);
  }
  // Consume a wheel gesture only while the pointer is on the rail.
  // Small trackpad deltas accumulate; a physical notch advances one record.
  let wheelSum = 0,
    lastWheel = 0,
    lastStep = -Infinity;
  canvas.addEventListener(
    "wheel",
    (e) => {
      if (e.ctrlKey || detail || items.length < 2) return;
      e.preventDefault();
      const now = performance.now();
      let delta = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY;
      delta *= e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? h : 1;
      if (now - lastWheel > 210 || Math.sign(delta) !== Math.sign(wheelSum))
        wheelSum = 0;
      lastWheel = now;
      wheelSum += delta;
      if (Math.abs(wheelSum) >= 36 && now - lastStep >= 125) {
        select(chosen + Math.sign(wheelSum));
        wheelSum = 0;
        lastStep = now;
      }
    },
    { passive: false },
  );
  let start = null;
  canvas.addEventListener("pointerdown", (e) => {
    if (!e.isPrimary) return;
    start = {
      x: e.clientX,
      y: e.clientY,
      angle: inspectionAngle,
      dragged: false,
    };
    canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointermove", (e) => {
    if (!start || !detail || !e.isPrimary) return;
    const dx = e.clientX - start.x;
    if (Math.abs(dx) > 5) start.dragged = true;
    if (start.dragged) {
      inspectionAngle = Math.max(
        0.04,
        Math.min(1.16, start.angle + dx * 0.006),
      );
      schedule();
    }
  });
  canvas.addEventListener("pointercancel", () => (start = null));
  canvas.addEventListener("pointerup", (e) => {
    if (!start || !e.isPrimary) return;
    const dx = e.clientX - start.x,
      dy = e.clientY - start.y;
    const dragged = start.dragged;
    start = null;
    if (dragged) return;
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
    if (!hit || hit.id === undefined) return;
    if (hit.id === chosen) toggle();
    else select(hit.id);
  });
  find(".shelf-view").hidden = false;
  new ResizeObserver(resize).observe(canvas);
  ui();
  resize();
})();
