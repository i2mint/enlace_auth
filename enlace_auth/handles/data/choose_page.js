// The "choose your username" page's script (enlace_auth/handles/page.py fills
// the __PLACEHOLDERS__). The rules live on the server: this prints its words.
__CSRF__
__NEXT__
const NEXT = __NEXT_URL__;
const DEBOUNCE = __DEBOUNCE__;
const $ = (id) => document.getElementById(id);
const input = $('h'), verdict = $('verdict'), sugg = $('sugg'), go = $('go');
let current = null, chosen = false, seq = 0, ctl = null, timer = null;
let preview = '', ok = false, busy = false;
$('skip').href = nextUrl(NEXT);

function say(text, kind){ verdict.textContent = text; verdict.className = 'verdict' + (kind ? ' ' + kind : ''); }
function setButton(){
  const same = preview && current && preview === current;
  go.textContent = busy ? 'Saving…' : (same && chosen ? 'Keep @' + preview
    : (preview ? 'Continue as @' + preview : 'Continue'));
  go.setAttribute('aria-disabled', String(busy || !ok));
}
function suggest(list){
  sugg.textContent = '';
  if (!list || !list.length) return;
  const lab = document.createElement('span'); lab.className = 'muted'; lab.textContent = 'Free instead:';
  sugg.appendChild(lab);
  for (const s of list.slice(0, 3)) {
    const b = document.createElement('button'); b.type = 'button'; b.textContent = '@' + s;
    b.addEventListener('click', () => { input.value = s; check(); input.focus(); });
    sugg.appendChild(b);
  }
}
function unchanged(){
  if (chosen) say('This is your username.', 'ok');
  else say('We made this from your email address. Keep it or type another; others see it once you continue.');
}
async function check(){
  clearTimeout(timer);
  const draft = input.value.trim();
  sugg.textContent = ''; input.removeAttribute('aria-invalid');
  if (!draft) { preview = ''; ok = false; say('Letters, digits, and . _ - between them.'); setButton(); return; }
  if (draft === current) { preview = current; ok = true; unchanged(); setButton(); return; }
  const mine = ++seq;
  if (ctl) ctl.abort();
  ctl = new AbortController();
  ok = false; setButton(); say('Checking @' + draft + '…');
  try {
    const r = await fetch('/auth/handles/check?handle=' + encodeURIComponent(draft),
      {credentials: 'include', signal: ctl.signal});
    if (mine !== seq) return;
    if (!r.ok) { say(r.status === 429 ? 'Slow down a little, then try again.' : 'Could not check right now.', 'err'); return; }
    const c = await r.json();
    if (mine !== seq) return;
    preview = c.handle;
    if (c.handle === current) { ok = true; unchanged(); }
    else if (c.available) { ok = true; say(c.note ? '@' + c.handle + ' is free. ' + c.note : '@' + c.handle + ' is available.', 'ok'); }
    else { ok = false; say(c.problem || 'This name cannot be used.', 'err'); suggest(c.suggestions); }
    setButton();
  } catch (e) { if (e.name !== 'AbortError' && mine === seq) say('Could not check right now.', 'err'); }
}
input.addEventListener('input', () => { clearTimeout(timer); ok = false; setButton(); timer = setTimeout(check, DEBOUNCE); });

async function dismissNotice(){
  try {
    const token = await csrfToken();
    await fetch('/auth/handles/me/notice', {method: 'DELETE', credentials: 'include', headers: {'X-CSRF-Token': token}});
  } catch (e) {}
}
function showNotice(n){
  const words = {
    renamed: n.to ? 'An administrator changed your username to @' + n.to + '.' : '',
    released: 'An administrator took your username away; choose a new one.',
    approved: 'Your username @' + n.to + ' was approved.',
    rejected: 'The username @' + n.from + ' was not approved; choose another.',
  }[n.kind] || '';
  if (!words) return;
  $('note').textContent = words + (n.reason ? ' Reason: ' + n.reason : '');
  $('note').hidden = false;
  dismissNotice();
}

$('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (busy || !ok) return;
  if (preview === current && chosen) { location.href = nextUrl(NEXT); return; }
  busy = true; setButton();
  try {
    const token = await csrfToken();
    const r = await fetch('/auth/handles/me', {method: 'POST', credentials: 'include',
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': token},
      body: JSON.stringify({handle: input.value.trim()})});
    let body = {}; try { body = await r.json(); } catch (x) {}
    if (r.ok) { location.href = nextUrl(NEXT); return; }
    const d = (body && body.detail) || {};
    busy = false;
    if (d.code === 'review') {
      ok = false; setButton(); say(d.message, 'ok');
      $('skip').textContent = 'Continue'; return;
    }
    ok = false; setButton();
    say(d.message || (typeof d === 'string' ? d : 'Could not save (' + r.status + ').'), 'err');
    input.setAttribute('aria-invalid', 'true'); suggest(d.suggestions); input.focus();
  } catch (x) { busy = false; ok = true; setButton(); say(x.message || 'Something went wrong.', 'err'); }
});

(async () => {
  let me;
  try {
    const r = await fetch('/auth/handles/me', {credentials: 'include'});
    if (r.status === 404) { location.replace(nextUrl(NEXT)); return; }
    if (!r.ok) { say('Could not load your username. Reload to try again.', 'err'); return; }
    me = await r.json();
  } catch (e) { say('Could not load your username. Reload to try again.', 'err'); return; }
  current = me.handle; chosen = !!me.chosen; preview = current; ok = true;
  if (chosen) { $('title').textContent = 'Change your username'; document.title = 'Change your username'; }
  if (me.notice) showNotice(me.notice);
  if (me.pending) { $('note').textContent = '@' + me.pending.handle + ' is waiting for a moderator.' + ($('note').hidden ? '' : ' ' + $('note').textContent); $('note').hidden = false; }
  input.value = current; input.disabled = false;
  unchanged(); setButton(); input.focus(); input.select();
})();
