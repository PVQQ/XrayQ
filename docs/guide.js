'use strict';
const $ = selector => document.querySelector(selector);
const toc = $('#contents');
const search = $('#find');
const list = $('#results');

// Keep bookmarked links from the original one-page guide working.
function routeFragment() {
  const fragment = location.hash.slice(1);
  const pages = handbook.map(row => row[0]);
  if ($('.hero') && fragment && pages.includes(fragment + '.html')) {
    location.replace('./' + fragment + '.html#' + fragment);
  } else if ($('.hero') && fragment === 'template') {
    location.replace('./config.html#template');
  } else if (fragment) {
    const target = document.getElementById(fragment);
    const details = target?.closest('details');
    if (details) {
      details.open = true;
      target.scrollIntoView();
    }
  }
}
routeFragment();
window.addEventListener('hashchange', routeFragment);

function filterGuide() {
  const q = search.value.trim().toLowerCase();
  list.replaceChildren();
  list.hidden = !q;
  toc.hidden = !!q;
  if (!q) return;
  const hits = handbook.map(([href, title, body]) => {
    const key = title.toLowerCase();
    const index = body.toLowerCase().indexOf(q);
    const score = key === q ? 3 : key.includes(q) ? 2 : index >= 0 ? 1 : 0;
    return {score, href, title, body, index};
  }).filter(x => x.score).sort((a,b) => b.score - a.score);
  for (const {href,title,body,index} of hits) {
    const link = document.createElement('a');
    link.href = './' + href;
    link.textContent = title;
    const snippet = document.createElement('small');
    snippet.textContent = body.slice(Math.max(0, index - 12), Math.max(24, index + q.length + 24));
    link.append(snippet);
    link.addEventListener('click', () => { search.value = ''; filterGuide(); });
    list.append(link);
  }
  if (!list.childElementCount) list.textContent = '没有匹配的章节。可按文件名或参数名搜索。';
}
search.addEventListener('input', filterGuide);
search.addEventListener('keydown', event => {
  if (event.key === 'Enter') list.querySelector('a')?.click();
  if (event.key === 'Escape') { search.value = ''; filterGuide(); search.blur(); }
});
document.addEventListener('keydown', event => {
  if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey ||
      document.activeElement.matches('input,select,textarea,[contenteditable]')) return;
  event.preventDefault();
  search.focus();
  search.select();
});
const current = toc.querySelector('[aria-current]');
if (current && matchMedia('(max-width:760px)').matches) toc.scrollLeft = current.offsetLeft - 24;

for (const block of document.querySelectorAll('pre')) {
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = '复制';
  button.addEventListener('click', async () => {
    const code = block.querySelector('code');
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = '已复制';
    } catch {
      window.getSelection().selectAllChildren(code);
      button.textContent = '请手动复制';
    }
    setTimeout(() => {button.textContent = '复制';}, 1700);
  });
  block.append(button);
}
