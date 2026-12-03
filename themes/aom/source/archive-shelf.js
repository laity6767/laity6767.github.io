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
  const shell = new Image();
  shell.src = new URL(
    "assets/cassette-face.webp",
    document.currentScript.src,
  ).href;
  shell.addEventListener("load", schedule);
  function face(item) {
    ctx.fillStyle = "#e8e4d8";
    ctx.fillRect(0, 0, 644, 420);
    if (shell.complete && shell.naturalWidth)
      ctx.drawImage(shell, 0, 0, 644, 420);
    ctx.fillStyle = "#474a3f";
    ctx.font = "bold 19px monospace";
    ctx.fillText("AOM  /  ARCHIVES", 62, 48);
    ctx.font = "14px monospace";
    ctx.fillText(
      item.decor ? "REFERENCE MEDIA" : serial(item.id) + "   " + item.date,
      62,
      69,
    );
    ctx.font = "bold 21px monospace";
    ctx.fillText(item.decor ? "TYPE  I" : serial(item.id), 483, 58);
    if (!item.decor) {
      ctx.font = "bold 16px sans-serif";
      ctx.fillText(item.title, 45, 351, 390);
    }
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
  function ui() {
    const a = items[chosen];
    find(".shelf-code").textContent =
      "AOM / " + shelf.dataset.series.toUpperCase() + " / " + serial(chosen);
    find(".shelf-hint").textContent = detail
      ? "调阅中"
      : "滚轮 / 滑动选档 · 点按抽取";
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
      yaw = mix(0.94, 0.08, focus),
      el = mix(0.53, 0.075, focus);
    const co = Math.cos(yaw),
      si = Math.sin(yaw),
      ce = Math.cos(el),
      se = Math.sin(el);
    const s = mix(
      Math.min(w / 9.6, h / 5.8),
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
    const bg = ctx.createLinearGradient(0, 0, w, h);
    bg.addColorStop(0, "#eeeae2");
    bg.addColorStop(0.52, "#dad3c6");
    bg.addColorStop(1, "#f3ede1");
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, w, h);

    // Only paint the part of a long rail visible around the moving camera.
    const visible = items.filter(
      (it) => Math.abs(it.z - trackZ) < 10 || it.id === chosen,
    );
    pulses = pulses.filter(
      (pulse) => !reduced.matches && now - pulse.time < 2900,
    );
    const sorted = [...visible];
    const nearest = Math.round(trackZ / 0.95);
    // The middle rail holds the articles. The side rails contain unlabelled storage media.
    for (let lane = -2; lane <= 2; lane++) {
      const x = lane * 4.62;
      for (let slot = nearest - 16; slot <= nearest + 16; slot++) {
        const step = lane === 0 ? 0.95 : 0.64;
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
      const edge = ctx.createLinearGradient(
        side[0][0],
        side[0][1],
        front[0][0],
        front[0][1] + 1,
      );
      edge.addColorStop(0, "#a8a395");
      edge.addColorStop(0.18, "#e0dacd");
      edge.addColorStop(0.49, "#c1bbac");
      edge.addColorStop(0.54, "#aba697");
      edge.addColorStop(1, "#e3ded3");
      poly(side, edge, "#bab4a6");
      const [tl, tr, , bl] = front;
      ctx.save();
      ctx.transform(
        (tr[0] - tl[0]) / 644,
        (tr[1] - tl[1]) / 644,
        (bl[0] - tl[0]) / 420,
        (bl[1] - tl[1]) / 420,
        tl[0],
        tl[1],
      );
      face(it);
      if (!active) {
        ctx.fillStyle = it.decor
          ? "rgba(228,222,212,.70)"
          : "rgba(212,206,194,.26)";
        ctx.fillRect(0, 0, 644, 420);
      }
      ctx.restore();
      poly(top, active ? "#e4ebd5" : "#f6f2e8", "#bdb7a9");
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
      poly(quad(L + 0.26, R - 0.21, B + 0.04, B + 0.065), "#d3cbbd");
      poly(
        quad(L + 0.4, L + 1.1, B + 0.1, F - 0.08),
        it.decor ? "#ece7dc" : "#8b947e",
      );
      for (let tick = 0; tick < 5; tick++)
        poly(
          quad(
            R - 0.94 + tick * 0.068,
            R - 0.92 + tick * 0.068,
            B + 0.07,
            F - 0.08,
          ),
          "#aaa89a",
        );
      // Haze settles into the other aisles as the camera isolates the extracted tape.
      if (it.decor) {
        const veil =
          0.22 +
          Math.min(0.36, Math.abs(x) * 0.025 + Math.abs(z - trackZ) * 0.021) +
          focus * 0.25;
        const haze = "rgba(243,238,228," + veil + ")";
        poly(front, haze);
        poly(side, haze);
        poly(top, haze);
      }
      hits.push({ id: it.id, faces: [front, top, side] });
    }
    const beam = ctx.createLinearGradient(0, 0, w, h);
    beam.addColorStop(0, "rgba(250,246,239,.50)");
    beam.addColorStop(0.42, "rgba(250,246,239,0)");
    beam.addColorStop(0.78, "rgba(250,246,239,0)");
    beam.addColorStop(1, "rgba(234,223,208,.27)");
    ctx.fillStyle = beam;
    ctx.fillRect(0, 0, w, h);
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
    if (!hit || hit.id === undefined) return;
    if (hit.id === chosen) toggle();
    else select(hit.id);
  });
  find(".shelf-view").hidden = false;
  new ResizeObserver(resize).observe(canvas);
  ui();
  resize();
})();
