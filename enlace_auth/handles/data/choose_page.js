// The "choose your username" page's script (enlace_auth/handles/page.py fills
// the __PLACEHOLDERS__). The rules live on the server: this prints its words, in the
// page's language when there are such (`said`), and the page's own from `T`.
__CSRF__
__NEXT__
__SAID__
const NEXT = __NEXT_URL__;
const DEBOUNCE = __DEBOUNCE__;
const COOLDOWN_DAYS = __COOLDOWN_DAYS__;
const WHOSE = __WHOSE__;  // tells this account from another, and says nothing of it
const $ = (id) => document.getElementById(id);
const input = $('h'), verdict = $('verdict'), sugg = $('sugg'), go = $('go');

// One verdict at a time, for one draft: `checked` is the draft it belongs to.
// Every keystroke bumps `seq` and aborts the request in flight, so a reply for
// an older draft is never applied, and the button acts only on `checked`.
let current = null, chosen = false, seq = 0, ctl = null, timer = null;
let checked = null, preview = '', ok = false, busy = false;
$('skip').href = nextUrl(NEXT);

function say(text, kind) {
  verdict.textContent = text;
  verdict.className = 'verdict' + (kind ? ' ' + kind : '');
}
function setButton() {
  const same = ok && preview === current;
  go.textContent = busy ? T.saving
    : same && chosen ? fill(T.keep, {name: preview})
    : ok && preview ? fill(T.continue_as, {name: preview})
    : T.go_on;
  go.setAttribute('aria-disabled', String(busy || !ok));
  input.readOnly = busy;  // the name being saved stays the name on screen
}
function invalidate() {
  seq += 1;
  if (ctl) { ctl.abort(); ctl = null; }
  checked = null; ok = false;
  sugg.textContent = '';
  input.removeAttribute('aria-invalid');
}
function refuse(text, suggestions) {
  ok = false;
  say(text, 'err');
  input.setAttribute('aria-invalid', 'true');
  suggest(suggestions);
}
function suggest(list) {
  sugg.textContent = '';
  if (!list || !list.length) return;
  const lab = document.createElement('span');
  lab.className = 'muted';
  lab.textContent = T.free_instead;
  sugg.appendChild(lab);
  for (const s of list.slice(0, 3)) {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = '@' + s;
    b.addEventListener('click', () => { input.value = s; keep(s); check(); input.focus(); });
    sugg.appendChild(b);
  }
}
function unchanged() {
  if (chosen) say(T.yours, 'ok');
  else say(T.made);
}
function signInAgain() {
  say(T.session_ended, 'err');
  const a = document.createElement('a');
  a.href = '/auth/login?next=' + encodeURIComponent(location.pathname + location.search);
  a.textContent = T.sign_in_again;
  verdict.appendChild(a);
}

async function check() {
  clearTimeout(timer);
  invalidate();
  const mine = seq;
  const draft = input.value.trim();
  if (!draft) {
    preview = '';
    say(T.hint);
    setButton();
    return;
  }
  if (draft === current) {
    checked = draft; preview = current; ok = true;
    unchanged(); setButton();
    return;
  }
  ctl = new AbortController();
  setButton();
  say(fill(T.checking, {name: draft}));
  try {
    const r = await fetch('/auth/handles/check?handle=' + encodeURIComponent(draft),
      {credentials: 'include', signal: ctl.signal});
    if (mine !== seq) return;
    if (r.status === 401) { signInAgain(); return; }
    if (!r.ok) {
      say(r.status === 429 ? T.slow : T.no_check, 'err');
      return;
    }
    const c = await r.json();
    if (mine !== seq) return;
    checked = draft; preview = c.handle;
    if (c.handle === current) { ok = true; unchanged(); }
    else if (c.available) {
      ok = true;
      const words = c.note ? T.free : T.available;
      say(fill(words, {name: c.handle, note: said(c.note)}), 'ok');
    } else refuse(said(c.problem) || T.unusable, c.suggestions);
    setButton();
  } catch (e) {
    if (e.name !== 'AbortError' && mine === seq) {
      say(T.no_check, 'err');
    }
  }
}
// The browser asks for this page again on Back, so what is being typed is kept in its
// place in the history, with whose it is and the name it was to replace: a name of
// another account, or from before one was saved, is not shown.
function keep(draft) {
  try {
    const username = {draft, whose: WHOSE, of: current};
    history.replaceState(draft === null ? null : {username}, '');
  } catch (e) { /* too many in a short time: the last ones are not kept */ }
}
function kept() {
  const was = (history.state || {}).username;
  const mine = was && was.whose === WHOSE && was.of === current;
  return mine && was.draft.trim() ? was.draft : null;
}
input.addEventListener('input', () => {
  keep(input.value);
  clearTimeout(timer);
  invalidate();
  setButton();
  timer = setTimeout(check, DEBOUNCE);
});

async function dismissNotice() {
  try {
    const token = await csrfToken();
    await fetch('/auth/handles/me/notice', {method: 'DELETE', credentials: 'include',
      headers: {'X-CSRF-Token': token}});
  } catch (e) { /* shown once more next time: harmless */ }
}
function showNotice(n) {
  if (!['renamed', 'released', 'approved', 'rejected'].includes(n.kind)) return;
  const at = (h) => (h ? '@' + h : T.your_username);
  $('note').textContent = fill(T[n.kind], {to: at(n.to), from: at(n.from)})
    + (n.reason ? fill(T.reason, {reason: n.reason}) : '');
  $('note').hidden = false;
  dismissNotice();
}

$('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (busy) return;
  const draft = input.value.trim();
  if (!ok || checked !== draft) { check(); return; }  // check what is in the field
  if (preview === current && chosen) { location.href = nextUrl(NEXT); return; }
  busy = true; setButton();
  try {
    const token = await csrfToken();
    const r = await fetch('/auth/handles/me', {method: 'POST', credentials: 'include',
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': token},
      body: JSON.stringify({handle: preview})});
    let body = {};
    try { body = await r.json(); } catch (x) { /* not JSON */ }
    busy = false;
    if (r.ok) { location.href = nextUrl(NEXT); return; }
    if (r.status === 401) { ok = false; setButton(); signInAgain(); return; }
    const d = (body && body.detail) || {};
    if (d.code === 'review') {
      ok = false; setButton();
      say(said(d.message), 'ok');
      keep(null);  // it is no draft any more
      go.hidden = true;  // the claim is waiting: nothing left to press but Continue
      $('skip').textContent = T.go_on;
      return;
    }
    refuse(said(d.message) || said(d) || fill(T.not_saved, {status: r.status}),
      d.suggestions);
    setButton();
    input.focus();
  } catch (x) {
    busy = false;
    setButton();
    say(T.went_wrong, 'err');
  }
});

(async () => {
  let me;
  try {
    const r = await fetch('/auth/handles/me', {credentials: 'include'});
    if (r.status === 404) { location.replace(nextUrl(NEXT)); return; }
    if (r.status === 401) { signInAgain(); return; }
    if (!r.ok) { say(T.not_loaded, 'err'); return; }
    me = await r.json();
  } catch (e) {
    say(T.not_loaded, 'err');
    return;
  }
  current = me.handle; chosen = !!me.chosen;
  if (chosen) {
    $('title').textContent = T.change_title;
    document.title = T.change_title;
    $('skip').textContent = T.cancel;
    $('rename').textContent = fill(T.again_after, {days: COOLDOWN_DAYS});
    $('rename').hidden = false;
  }
  if (me.notice) showNotice(me.notice);
  if (me.pending) {
    const was = $('note').hidden ? '' : ' ' + $('note').textContent;
    $('note').textContent = fill(T.waiting, {name: me.pending.handle}) + was;
    $('note').hidden = false;
  }
  input.value = current;
  input.disabled = false;
  checked = current; preview = current; ok = true;
  unchanged(); setButton();
  const draft = kept();
  if (draft !== null) { input.value = draft; check(); }
  input.focus(); input.select();
})();
