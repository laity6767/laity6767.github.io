// Keep all three category links usable before the first post in a category.
hexo.extend.generator.register('empty-category-indexes',function(locals){
  const used=new Set(locals.categories.map(c=>c.name));
  return Object.entries(this.config.category_map).filter(([name])=>!used.has(name)).map(([name,slug])=>({
    path:'categories/'+slug+'/index.html',layout:'empty',data:{title:name}
  }));
});

// Hexo only emits category pages with posts. Keep empty journal sections reachable.
hexo.extend.generator.register('empty-journal-sections', function (locals) {
  const journal = locals.categories.findOne({name: '个人手记'});
  return this.config.journal_sections.flatMap(name => {
    if (journal && locals.categories.findOne({parent: journal._id, name})) return [];
    return [{
      path: 'categories/' + this.config.category_map['个人手记'] + '/' + name + '/index.html',
      layout: 'category',
      data: {category: name}
    }];
  });
});
