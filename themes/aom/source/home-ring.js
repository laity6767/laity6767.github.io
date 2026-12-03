const gallery = document.querySelector(".cover-gallery");
const viewport = gallery.querySelector(".cover-viewport");
const turntable = gallery.querySelector(".cover-turntable");
const camera = gallery.querySelector(".cover-camera");
const deck = gallery.querySelector(".cover-deck");
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
const cards = [...deck.querySelectorAll(".cover-leaf")];
const effects = [];
const clamp = x => Math.max(0, Math.min(x, 1));
const ease = x => { const v=clamp(x); return v*v*(3-2*v); };
const mix = (a,b,t) => a+(b-a)*t;
function finishIntro() {
  gallery.classList.remove("is-entering");
  for (const effect of effects.splice(0)) effect.cancel();
}

function introduce() {
  if (reduced.matches || !cards.length || !deck.animate) return;
  const {width,height} = viewport.getBoundingClientRect();
  const radius = Math.min(285,Math.max(105,innerWidth*.27));
  const reachX = Math.min(width*.55,height*.81);
  const reachY = Math.min(height*.59,width*.88);
  const duration = 5800;
  const timing = {duration,fill:"both"};
  const degrees = Math.PI / 180;
  gallery.classList.add("is-entering");
  const pitch = camera.animate([
    {transform:"rotateX(0deg)",offset:0}, {transform:"rotateX(0deg)",offset:.79},
    {transform:"rotateX(-14deg)",offset:1,easing:"ease-out"}
  ],timing);
  effects.push(pitch,deck.animate([
    {transform:"rotateY(0deg)",offset:0},{transform:"rotateY(0deg)",offset:.79},
    {transform:"rotateY(8deg)",offset:1}
  ],timing));

  // Use the same article elements for both views. Each route starts near the
  // lens, spirals out across the screen, then lands at its own ring bearing.
  cards.forEach((card,i) => {
    const bearing = i*360/cards.length;
    const lane = i%3;
    const delay = [.18,.32,.54][lane] + (i%5)*.012;
    const keys = [];
    for (let frame=0;frame<=60;frame++) {
      const t=frame/60;
      const flight=clamp((Math.min(t,.84)-delay)/(.83-delay));
      const settle=ease((t-.795-(i%4)*.009)/(.205-(i%4)*.009));
      const orbit=(bearing-96+flight*(125-lane*14))*degrees;
      const distance=(.065+(1.09-lane*.24)*Math.pow(flight,.86));
      const x=mix(reachX*distance*Math.cos(orbit),radius*Math.sin(bearing*degrees),settle);
      const y=reachY*distance*Math.sin(orbit)*(.94+lane*.04)*(1-settle);
      const z=mix(-85+lane*26,radius*Math.cos(bearing*degrees),settle);
      const tilt=Math.sin(orbit*2+.4)*25*(1-settle);
      const face=14*Math.sin(orbit+lane);
      const finalYaw=((bearing+82-face+540)%360)-180+face;
      const yaw=mix(face,finalYaw,settle);
      const roll=Math.sin(orbit*1.3+lane*.8)*37*(1-settle);
      const growth=ease(flight*3);
      const scale=mix((.16+.64*growth)*(1-.11*lane),1,settle);
      // A card is slightly narrower and longer as its inner edge emerges.
      const pull=(1-growth)*.27;
      keys.push({offset:t,opacity:ease(flight*8),
        transform:'translate3d('+x+'px,'+y+'px,'+z+'px) rotateZ('+roll+'deg) rotateY('+yaw+'deg) rotateX('+tilt+'deg) scale('+scale*(1-pull)+','+scale*(1+pull)+')'});
    }
    effects.push(card.animate(keys,timing));
  });
  pitch.onfinish=finishIntro;
}
introduce();
reduced.addEventListener("change",finishIntro);
window.addEventListener("pagehide",finishIntro);

let angle = 0, drag = null, suppressClick = false;
function rotate(next) {
  if (effects.length) finishIntro();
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
