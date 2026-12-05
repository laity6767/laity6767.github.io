// Only the publishing workflow provisions public threads; local builds stay offline.
hexo.extend.filter.register('before_generate', async function () {
  const threads = new Map();
  this.extend.helper.register('comment_thread', path => threads.get(path));
  const repository = this.config.comments_repository;
  const token = process.env.AOM_COMMENTS_TOKEN;
  if (!token) return;
  if (repository !== process.env.GITHUB_REPOSITORY) throw new Error('Unexpected comments repository');

  const endpoint = 'https://api.github.com/repos/' + repository + '/issues';
  const headers = {Authorization: 'Bearer ' + token, Accept: 'application/vnd.github+json', 'Content-Type': 'application/json'};
  async function request(url, options) {
    const response = await fetch(url, {headers, ...options, signal: AbortSignal.timeout(20000)});
    if (!response.ok) throw new Error('GitHub issue API returned ' + response.status);
    return response.json();
  }

  // Match the permanent post path even when the article or thread title changes.
  for (let page = 1; ; page++) {
    const issues = await request(endpoint + '?state=all&per_page=100&page=' + page);
    for (const issue of issues) {
      if (issue.user?.login !== 'github-actions[bot]' && issue.author_association !== 'OWNER') continue;
      const match = /^<!-- aom-post (\S+) -->/.exec(issue.body || '');
      if (match && !issue.pull_request) threads.set(match[1], issue.number);
    }
    if (issues.length < 100) break;
  }

  for (const post of this.locals.get('posts').toArray()) {
    if (threads.has(post.path)) continue;
    const url = new URL(post.path, this.config.url.replace(/\/?$/, '/')).href;
    const issue = await request(endpoint, {
      method: 'POST',
      body: JSON.stringify({
        title: '留言 · ' + post.title,
        body: '<!-- aom-post ' + post.path + ' -->\n\n这篇文章的公开留言会显示在 AOM 文末。\n\n[阅读原文](<' + url + '>)'
      })
    });
    threads.set(post.path, issue.number);
  }
});
