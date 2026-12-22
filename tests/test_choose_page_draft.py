"""What is typed on the "choose your username" page survives leaving it and Back.

The browser does not keep the page (it is about the account), so the page's script
keeps the draft in its place in the history. It runs here in Node, on a stand-in page.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess

import pytest

from enlace_auth.handles.page import render_choose_page

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node is not installed"
)

_STAND_IN = """
const els = {}, askedFor = [], timers = [];
const element = (id) => ({
  id, value: "", on: {}, kids: [],
  addEventListener(kind, f) { this.on[kind] = f; },
  setAttribute() {}, removeAttribute() {}, focus() {}, select() {},
  appendChild(kid) { this.kids.push(kid); },
});
const document = {
  getElementById: (id) => els[id] ||= element(id), createElement: element,
};
const window = { addEventListener() {} };
const location = { hash: "", pathname: "/auth/handles/choose", search: "" };
const history = {
  state: STATE,
  replaceState(state) { if (FULL) throw new Error("too many"); this.state = state; },
};
const setTimeout = (f) => timers.push(f), clearTimeout = () => {};
const fetch = async (url, o = {}) => {
  if (o.method === "POST") {
    const detail = { code: "review", message: "A moderator will look." };
    return { ok: false, status: 409, json: async () => ({ detail }) };
  }
  if (url === "/auth/csrf") return { ok: true, json: async () => ({ csrf: "tok" }) };
  const asked = /check\\?handle=(.*)/.exec(url);
  if (asked) askedFor.push(asked[1]);
  const body = asked
    ? { handle: asked[1], available: FREE, problem: "Taken.", suggestions: ["ann2"] }
    : { handle: ME, chosen: true };
  return { ok: true, status: 200, json: async () => body };
};
"""


def _open(
    tmp_path, *, state=None, me="ann", whose="1", then="", full=False, free=False
) -> dict:
    """The page opened with *state* in its place in the history, after *then*."""
    html = render_choose_page(whose=whose)
    [script] = re.findall(r"<script>(.*?)</script>", html, re.S)
    given = "".join(
        f"const {name} = {json.dumps(value)};"
        for name, value in {
            "STATE": state,
            "ME": me,
            "FULL": full,
            "FREE": free,
        }.items()
    )
    settle = "await new Promise(setImmediate);"
    (tmp_path / "page.js").write_text(
        f"{given}{_STAND_IN}{script}\n"
        f"(async () => {{ {settle} {then}; {settle} console.log(JSON.stringify("
        "{field: els.h.value, checked: askedFor, state: history.state})); })();"
    )
    run = ["node", str(tmp_path / "page.js")]
    out = subprocess.run(run, capture_output=True, text=True, timeout=30, check=True)
    return json.loads(out.stdout)


_TYPE = 'els.h.value = "robin"; els.h.on.input()'


def test_a_draft_is_there_again_and_is_checked(tmp_path):
    left = _open(tmp_path, then=_TYPE)["state"]
    back = _open(tmp_path, state=left)
    assert back["field"] == "robin" and back["checked"] == ["robin"]


def test_a_suggestion_taken_is_a_draft_too(tmp_path):
    take = f"{_TYPE}; await check(); els.sugg.kids[1].on.click()"
    left = _open(tmp_path, then=take)["state"]
    assert _open(tmp_path, state=left)["field"] == "ann2"


def test_another_account_or_a_name_saved_since_does_not_get_it(tmp_path):
    left = _open(tmp_path, then=_TYPE)["state"]
    for me in ("bob", "robin"):
        got = _open(tmp_path, state=left, me=me)
        assert got["field"] == me and got["checked"] == []
    # two accounts may be proposed the same name, until one of them takes it
    got = _open(tmp_path, state=left, whose="2")
    assert got["field"] == "ann" and got["checked"] == []


@pytest.mark.parametrize("blank", ["", "  "])
def test_an_emptied_field_is_no_draft(tmp_path, blank):
    empty = f"els.h.value = {json.dumps(blank)}; els.h.on.input()"
    left = _open(tmp_path, then=empty)["state"]
    assert _open(tmp_path, state=left)["field"] == "ann"


def test_a_name_that_waits_for_a_moderator_is_no_draft(tmp_path):
    send = f"{_TYPE}; await check(); await els.f.on.submit({{ preventDefault() {{}} }})"
    got = _open(tmp_path, then=send, free=True)
    assert got["field"] == "robin" and got["state"] is None


@pytest.mark.parametrize("state", [None, {}, {"username": None}, {"idx": 3}])
def test_without_a_draft_the_saved_name_is_shown(tmp_path, state):
    assert _open(tmp_path, state=state)["field"] == "ann"


def test_a_browser_that_refuses_to_keep_it_does_not_stop_the_page(tmp_path):
    got = _open(tmp_path, then=_TYPE, full=True)
    assert got["field"] == "robin" and got["state"] is None
