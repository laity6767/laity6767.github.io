const heading = document.querySelector('.shelf[data-series="thoughts"] .shelf-head h2');
let count = 0;
let start = 0;

document.addEventListener('click', event => {
  if (event.target !== heading) {
    count = 0;
    return;
  }
  const now = performance.now();
  if (count === 0 || now - start > 3000) {
    start = now;
    count = 0;
  }
  if (++count === 5) {
    count = 0;
    location.assign(new URL('thoughts/private/', import.meta.url));
  }
});
