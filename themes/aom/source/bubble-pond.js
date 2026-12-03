const field = document.querySelector(".pond-field");
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
const bubbles = Array.from(field.querySelectorAll("a"), (link) => ({
  link, x: 0, y: 0, vx: 0, vy: 0, radius: 0, holdUntil: 0,
  phase: Math.random() * Math.PI * 2,
  pace: 0.6 + Math.random() * 0.7,
}));
let width, height, previous = 0, frameId = 0;
let ocean;
let grip = null, tap = null, opening = null;
const clamp = (v, min, max) => Math.max(min, Math.min(max, v));

function bound(b) {
  b.x = clamp(b.x, b.radius + 3, width - b.radius - 3);
  b.y = clamp(b.y, b.radius + 3, height - b.radius - 3);
}
function paint(b) {
  if (reduced.matches) ocean?.invalidate();
  b.link.style.transform = 'translate3d(' + (b.x - b.radius) + 'px,' + (b.y - b.radius) + 'px,0)';
}
function layout() {
  width = field.clientWidth;
  if (!width) return;
  const cols = Math.max(1, Math.min(bubbles.length, Math.round(width / (width < 700 ? 177 : 285))));
  const rows = Math.ceil(bubbles.length / cols);
  const diameter = Math.min(width < 700 ? 140 : 184, width / cols - 16);
  height = Math.max(Math.min(innerHeight * .78, 820), rows * (diameter + 18) + 20);
  field.style.height = height + 'px';
  bubbles.forEach((b, i) => {
    const row = Math.floor(i / cols);
    const inRow = Math.min(cols, bubbles.length - row * cols);
    b.radius = diameter * (.45 + .05 * Math.sin(i * 4.3 + .5));
    b.x = (i % cols + .5) * width / inRow + Math.sin(i + 3) * width / inRow * .12;
    b.y = (row + .5) * height / rows + Math.cos(i * 2) * height / rows * .12;
    b.link.style.width = b.link.style.height = 2 * b.radius + 'px';
    bound(b);
    paint(b);
  });
}
let keyboardFocus = null;
function movable(b, now) {
  return grip?.b !== b && opening !== b && b.holdUntil < now && b.link !== keyboardFocus;
}
function animate(now) {
  const dt = Math.min((now - (previous || now)) / 1000, .045);
  previous = now;
  keyboardFocus = document.activeElement?.matches(":focus-visible") ? document.activeElement : null;
  for (const b of bubbles) {
    if (!movable(b, now)) continue;
    const t = now / 1000 * .22 * b.pace + b.phase;
    const blend = 1 - Math.exp(-dt * .8);
    b.vx += (11 * Math.cos(t) - b.vx) * blend;
    b.vy += (9 * Math.sin(t * 1.3 + b.phase) - b.vy) * blend;
    b.x += b.vx * dt; b.y += b.vy * dt;
  }
  for (let i = 0; i < bubbles.length; i++) {
    const a = bubbles[i];
    for (const b of bubbles.slice(i + 1)) {
      const dx = b.x - a.x, dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || .01;
      const overlap = a.radius + b.radius + 5 - dist;
      if (overlap <= 0) continue;
      const step = Math.min(overlap / 2, dt * 90);
      if (movable(a, now)) { a.x -= dx / dist * step; a.y -= dy / dist * step; }
      if (movable(b, now)) { b.x += dx / dist * step; b.y += dy / dist * step; }
    }
  }
  bubbles.forEach(b => { bound(b); paint(b); });
  frameId = requestAnimationFrame(animate);
}
function motion() {
  cancelAnimationFrame(frameId);
  previous = 0;
  if (!reduced.matches && !document.hidden) frameId = requestAnimationFrame(animate);
}
function ripple(x, y, size) {
  if (reduced.matches) return;
  ocean?.disturb(x,y,opening ? .19 : .065);
  const ring = document.createElement('i');
  ring.className = 'pond-ripple';
  ring.setAttribute('aria-hidden', 'true');
  Object.assign(ring.style, {left:x+'px', top:y+'px', width:size+'px', height:size+'px'});
  field.append(ring);
  setTimeout(() => ring.remove(), 740);
}
function burst(b) {
  if (opening) return;
  opening = b;
  b.link.classList.add('is-burst');
  ripple(b.x, b.y, b.radius * 1.7);
  setTimeout(() => location.assign(b.link.href), reduced.matches ? 0 : 330);
}
for (const b of bubbles) {
  const el = b.link;
  el.addEventListener('pointerdown', e => {
    if (opening || grip || !e.isPrimary || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    grip = {b, id:e.pointerId, sx:e.clientX, sy:e.clientY, x:b.x, y:b.y, moved:false, lastRing:0};
    el.setPointerCapture(e.pointerId);
  });
  el.addEventListener('pointermove', e => {
    if (grip?.id !== e.pointerId || grip.b !== b) return;
    const dx = e.clientX - grip.sx, dy = e.clientY - grip.sy;
    if (!grip.moved && Math.hypot(dx, dy) < 7) return;
    grip.moved = true;
    tap = null;
    b.x = grip.x + dx; b.y = grip.y + dy;
    bound(b); paint(b);
    if (e.timeStamp - grip.lastRing > 160) { ripple(b.x, b.y, b.radius * .8); grip.lastRing = e.timeStamp; }
  });
  el.addEventListener('pointerup', e => {
    if (grip?.id !== e.pointerId || grip.b !== b) return;
    const moved = grip.moved;
    grip = null;
    if (moved) return;
    const now = performance.now();
    b.holdUntil = now + 480;
    if (tap?.b === b && e.timeStamp - tap.at < 460 && Math.hypot(e.clientX - tap.x,e.clientY - tap.y) < 24) {
      tap = null;
      burst(b);
    } else tap = {b, at:e.timeStamp, x:e.clientX, y:e.clientY};
  });
  el.addEventListener('lostpointercapture', () => { if (grip?.b === b) { grip = null; tap = null; } });
  el.addEventListener('click', e => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    if (e.detail === 0) burst(b);
  });
}
field.classList.add('is-live');
layout();
new ResizeObserver(() => { if (field.clientWidth !== width) layout(); }).observe(field);
document.addEventListener('visibilitychange', motion);
reduced.addEventListener('change', motion);
window.addEventListener('pageshow', () => {
  opening?.link.classList.remove('is-burst');
  opening = null; grip = null; tap = null; motion();
});
motion();

const pond = field.closest(".pond");
let fallbackVideo;
function useRecordedWaves() {
  if (reduced.matches || fallbackVideo) return;
  const video = document.createElement("video");
  video.muted = video.loop = video.playsInline = true;
  video.src = new URL("assets/pond-swell.mp4", import.meta.url).href;
  fallbackVideo = video;
  pond.querySelector(".pond-surface").prepend(video);
  const playback = () => {
    if (document.hidden || reduced.matches || pond.classList.contains("ocean-ready")) video.pause();
    else video.play().catch(() => {});
  };
  document.addEventListener("visibilitychange", playback);
  reduced.addEventListener("change", playback);
  pond.addEventListener("ocean-restored", playback);
  playback();
}
pond.addEventListener("ocean-lost", useRecordedWaves);
import("./pond-scene.js?v=ocean-1")
  .then(module => module.startOcean(pond, bubbles, reduced))
  .then(scene => { ocean = scene; })
  .catch(() => {
    useRecordedWaves();
    reduced.addEventListener("change", useRecordedWaves);
  });
