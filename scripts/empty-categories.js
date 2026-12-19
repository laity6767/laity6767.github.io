// Keep all three category links usable before the first post in a category.
hexo.extend.generator.register('empty-category-indexes',function(locals){
  const used=new Set(locals.categories.map(c=>c.name));
  return Object.entries(this.config.category_map).filter(([name])=>!used.has(name)).map(([name,slug])=>({
    path:'categories/'+slug+'/index.html',layout:'empty',data:{title:name}
  }));
});

// Compare full paths since both collections have directions with identical names.
hexo.extend.generator.register('empty-journal-sections', function (locals) {
  const config = this.config;
  const journal = `categories/${config.category_map['个人手记']}/`;
  const published = new Set(locals.categories.filter(c => c.length).map(c => c.path));
  const pages = [];
  for (const section of config.journal_sections) {
    for (const direction of [null, ...config.journal_directions]) {
      const base = journal + section + '/' + (direction ? direction + '/' : '');
      if (published.has(base)) continue;
      pages.push({
        path: base + 'index.html',
        layout: 'category',
        data: {base, category: direction || section}
      });
    }
  }

  // Preserve bookmarks for the two former journal tabs.
  for (const name of ['Misc', 'Pwn']) {
    const target = encodeURI(config.root + journal + '校赛/' + name + '/');
    pages.push({
      path: journal + name + '/index.html',
      data: `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=${target}"><a href="${target}">校赛 · ${name}</a>`
    });
  }
  return pages;
});
