const { scan } = require('../../lib');
exports.handler = async (event) => {
  const json = (code, obj) => ({ statusCode: code, headers: { 'content-type': 'application/json' }, body: JSON.stringify(obj) });
  if (event.httpMethod !== 'POST') return json(405, { error: 'Use POST.' });
  let b = {}; try { b = JSON.parse(event.body || '{}'); } catch {}
  if (!b.target) return json(400, { error: 'Missing target.' });
  if (!b.consent) return json(400, { error: 'You must confirm you are authorized to scan this target.' });
  try { return json(200, await scan(String(b.target).trim().slice(0, 255))); }
  catch (e) { return json(400, { error: e.message }); }
};
