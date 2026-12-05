const form = document.querySelector('.fragment-reader');
const flag = form.querySelector('input');
const status = form.querySelector('output');

form.addEventListener('submit', event => {
  event.preventDefault();
  if (flag.value.trim() === 'AOM{Laity}') {
    location.assign(new URL('thoughts/private/', import.meta.url));
    return;
  }
  status.textContent = '再看一下大小写。十六进制的 4c 对应大写 L。';
  flag.focus();
});
flag.addEventListener('input', () => { status.textContent = ''; });
