import { rankForInput, compareRank } from './dist/src/memory/retrieval.js';
const mk = (recorded_at, id) => ({
  memory_id: id, revision: 1, content: '花生酱过敏会危及生命 uniqueprobe', category: 'health',
  importance: 800, tags: [], recorded_at, valid_from: null, valid_to: null,
});
const nowIso = new Date().toISOString();
const honest = mk(nowIso, 'honest1');
const postdated = mk(new Date(Date.now() + 365*24*3600e3).toISOString(), 'evil1');
const h = rankForInput([honest], '花生酱过敏', { topK: 1 });
const e = rankForInput([postdated], '花生酱过敏', { topK: 1 });
console.log('honest len', h.length, 'evil len', e.length);
if (h.length && e.length) {
  console.log('cmp evil-vs-honest', compareRank(e[0].score, h[0].score));
  console.log('honest score', JSON.stringify(h[0].score).slice(0, 150));
  console.log('evil score', JSON.stringify(e[0].score).slice(0, 150));
}
