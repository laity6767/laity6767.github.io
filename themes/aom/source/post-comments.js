const section = document.querySelector('#comments');
const list = section.querySelector('.comments-list');
const status = section.querySelector('.comments-status');
const more = section.querySelector('.comments-more');
const shown = new Set();
let page = 1;

async function loadPage() {
  more.disabled = true;
  status.textContent = '正在读取留言…';
  try {
    const response = await fetch(section.dataset.endpoint + '?per_page=20&page=' + page, {
      credentials: 'omit', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(12000)
    });
    if (!response.ok) throw new Error();
    const comments = await response.json();
    for (const comment of comments) {
      if (shown.has(comment.id)) continue;
      const item = document.createElement('li');
      const author = document.createElement('strong');
      author.textContent = comment.user?.login || 'GitHub 用户';
      const time = document.createElement('time');
      time.dateTime = comment.created_at;
      time.textContent = new Date(comment.created_at).toLocaleDateString('zh-CN');
      const body = document.createElement('p');
      body.textContent = comment.body;
      item.append(author, time, body);
      list.append(item);
      shown.add(comment.id);
    }
    page++;
    more.hidden = !(response.headers.get('Link') || '').includes('rel="next"');
    more.textContent = '查看更多留言';
    status.textContent = shown.size ? '' : '还没有留言。';
  } catch {
    status.textContent = '暂时读不到留言，可以重试或到 GitHub 查看。';
    more.textContent = '重新读取';
    more.hidden = false;
  } finally {
    more.disabled = false;
  }
}

more.addEventListener('click', loadPage);
if ('IntersectionObserver' in window) {
  const observer = new IntersectionObserver(entries => {
    if (entries.some(entry => entry.isIntersecting)) {
      observer.disconnect();
      loadPage();
    }
  }, {rootMargin: '240px'});
  observer.observe(section);
} else {
  loadPage();
}
