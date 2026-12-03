const gallery = document.querySelector(".cover-gallery");
const viewport = gallery.querySelector(".cover-viewport");
const turntable = gallery.querySelector(".cover-turntable");
const screen = document.querySelector("#launch-screen");
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
function introduce() {
  if (reduced.matches) return;
  gallery.classList.add("is-entering");
  const camera = gallery.querySelector(".cover-camera");
  function finish(event) {
    if (event.target !== camera) return;
    gallery.classList.remove("is-entering");
    camera.removeEventListener("animationend", finish);
  }
  camera.addEventListener("animationend", finish);
}
if (screen && !screen.hidden) {
  const observer = new MutationObserver(() => {
    if (screen.hidden) {observer.disconnect(); introduce();}
  });
  observer.observe(screen,{attributes:true, attributeFilter:["hidden"]});
} else introduce();

let angle = 0, drag = null, suppressClick = false;
function rotate(next) {
  gallery.classList.remove("is-entering");
  angle = next;
  turntable.style.setProperty("--turn", angle + "deg");
}
viewport.addEventListener("pointerdown", event => {
  if (!event.isPrimary || event.button !== 0) return;
  suppressClick = false;
  drag = {id:event.pointerId,x:event.clientX,y:event.clientY,angle};
});
viewport.addEventListener("pointermove", event => {
  if (drag?.id !== event.pointerId) return;
  const dx = event.clientX-drag.x;
  if (!suppressClick && Math.abs(dx) < Math.max(7,Math.abs(event.clientY-drag.y))) return;
  suppressClick = true;
  viewport.setPointerCapture(event.pointerId);
  rotate(drag.angle + dx * .38);
});
for (const type of ["pointerup","pointercancel"]) window.addEventListener(type,event=>{
  if (drag?.id === event.pointerId) drag = null;
});
viewport.addEventListener("dragstart",event=>event.preventDefault());
viewport.addEventListener("click",event=>{
  if (suppressClick && event.detail) event.preventDefault();
  suppressClick=false;
},true);
viewport.addEventListener("focusin", event=>{
  const card=event.target.closest(".cover-leaf");
  if (card?.matches(":focus-visible")) rotate(40-parseFloat(card.style.getPropertyValue("--bearing")));
});
