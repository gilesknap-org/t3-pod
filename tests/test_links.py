# Adapted from DiamondLightSource/t3-sandbox and claude-sandbox (Apache-2.0).
"""The private Chromium pipe and desktop link handoff."""

import json
import os
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest

from t3_pod import devcontainer, links

DOCS = "https://docs.python.org/3/?q=a&b#c"


class Browser:
    def __init__(self):
        self.sent: list[links.Message] = []
        self.shown: list[str] = []
        self.links = links.Links(self.sent.append, self.shown.append)
        self.links.start()
        self.event(
            "Target.attachedToTarget", sessionId="main", targetInfo={"targetId": "page"}
        )

    def event(self, method: str, session: str = "main", **params: Any):
        self.links.handle({"method": method, "sessionId": session, "params": params})

    def click(self, payload: str):
        self.event("Runtime.bindingCalled", name="clicked", payload=payload)


def test_binding_is_private_and_installed_before_resume():
    browser = Browser()
    attach, page, runtime, binding, script, adapter, resume = browser.sent
    assert attach["params"]["waitForDebuggerOnStart"]
    assert attach["params"]["filter"] == [{"type": "page"}]
    assert page["method"] == "Page.enable"
    assert runtime["method"] == "Runtime.enable"
    assert binding["method"] == "Runtime.addBinding"
    assert script["method"] == "Page.addScriptToEvaluateOnNewDocument"
    assert script["params"]["runImmediately"]
    world = script["params"]["worldName"]
    assert world and binding["params"]["executionContextName"] == world
    assert adapter["params"] == {"source": links.BLANK, "runImmediately": True}
    assert resume["method"] == "Runtime.runIfWaitingForDebugger"


@pytest.mark.parametrize("popup_first", [True, False])
def test_anchor_and_script_share_one_handoff(popup_first: bool):
    b = Browser()
    b.click("+" + DOCS)
    if not popup_first:
        b.click("open")
    b.event("Page.windowOpen", url=DOCS, userGesture=True)
    b.click("open")
    assert b.shown == [DOCS]
    b.click("+http://example.org/")
    b.click("open")
    assert b.shown == [DOCS, "http://example.org/"]


def test_direct_handoff_opens_once_and_clears_pending_anchor():
    b = Browser()
    b.click("+https://example.org/")
    b.click("!" + DOCS)
    b.click("open")
    b.event("Page.windowOpen", url="https://example.org/", userGesture=True)
    assert b.shown == [DOCS]


def test_no_unsolicited_or_unrelated_navigation():
    b = Browser()
    b.event("Runtime.bindingCalled", name="other", payload="+" + DOCS)
    b.click("open")
    b.event("Page.windowOpen", url=DOCS, userGesture=True)
    b.click("+" + DOCS)
    b.event("Page.windowOpen", url=DOCS, userGesture=False)
    b.event("Page.windowOpen", "other", url=DOCS, userGesture=True)
    b.event("Page.windowOpen", url=DOCS + "other", userGesture=True)
    b.click("cancel")
    b.event("Page.windowOpen", url=DOCS, userGesture=True)
    b.click("+" + DOCS)
    b.event("Runtime.executionContextsCleared")
    b.click("open")
    assert not b.shown


@pytest.mark.parametrize(
    "case", ["match", "expired", "wrong-url", "other", "script", "cleared"]
)
@pytest.mark.parametrize("cancel_at", ["before", "during", "after"])
def test_deferred_blank_window(
    case: str, cancel_at: str, monkeypatch: pytest.MonkeyPatch
):
    b = Browser()
    now = 0
    monkeypatch.setattr(links.time, "monotonic", lambda: now)
    b.click("+" + DOCS)
    if cancel_at == "before":
        b.click("cancel")
    if case == "cleared":
        b.event("Runtime.executionContextsCleared")
    for name in ("popup", "second"):
        b.event("Page.windowOpen", url="about:blank", userGesture=case != "script")
        b.event(
            "Target.attachedToTarget",
            sessionId=name,
            targetInfo={
                "targetId": name,
                "openerId": "other" if case == "other" else "page",
            },
        )
        if cancel_at == "during":
            b.click("cancel")
        now = 2 if case == "expired" else 0
        b.event(
            "Page.frameStartedNavigating",
            name,
            frameId=name,
            url=DOCS + "other" if case == "wrong-url" else DOCS,
        )
        if cancel_at == "after":
            b.click("cancel")
    assert b.shown == ([DOCS] if case == "match" else [])


def test_only_close_new_popups_navigating_off_site():
    b = Browser()
    for name in ("internal", "external"):
        b.event(
            "Target.attachedToTarget",
            sessionId=name,
            targetInfo={"targetId": name, "openerId": "main"},
        )
    b.event(
        "Page.frameStartedNavigating",
        "internal",
        frameId="internal",
        url="http://127.0.0.1:3773/preview",
    )
    for name in ("main", "internal", "external"):
        b.event("Page.frameStartedNavigating", name, frameId=name, url=DOCS)
    assert [m["params"] for m in b.sent if m["method"] == "Target.closeTarget"] == [
        {"targetId": "external"}
    ]
    assert not b.shown


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:3773/pair#token=secret",
        "https://localhost.:3773/",
        "https://server.example/pair#token=example",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://127.1/",
        "http://0x7f000001/",
        "http://%31%32%37.0.0.1/",
        "http://0.0.0.0/",
        "http://127.0.0.1:3773@example.org/",
        "file:///tmp/a",
        "javascript:void(0)",
        "--help",
        "https:///path",
        "https://[",
        "https://a:99999/",
        'http://a/"b',
        "https://a/ x",
        "http://a/\n",
        "https://a/\\",
        DOCS + "x" * 8192,
    ],
)
def test_bad_or_local_urls_never_reach_the_opener(url: str):
    b = Browser()
    b.click("!" + url)
    b.click("+" + url)
    b.event("Page.windowOpen", url=url, userGesture=True)
    b.click("open")
    assert not b.shown


def test_serve_speaks_the_pipes_framing() -> None:
    (theirs, write), (read, ours) = os.pipe(), os.pipe()
    shown: list[str] = []
    done = threading.Thread(target=links.serve, args=(read, write, shown.append))
    done.start()
    assert json.loads(os.read(theirs, 4096).rstrip(b"\0"))["id"] == 1
    info = {"sessionId": "s", "targetInfo": {"targetId": "t", "url": ""}}
    event = json.dumps({"method": "Target.attachedToTarget", "params": info}).encode()
    os.write(ours, event[:9])  # in two pieces, then two at once
    os.write(ours, event[9:] + b'\0{"method": "Other"}\0')
    told = b""
    while b"runIfWaitingForDebugger" not in told:
        told += os.read(theirs, 4096)
    os.close(ours)
    done.join(5)
    assert not done.is_alive()
    os.close(theirs)


def test_open_outside_passes_one_argument(tmp_path: Path) -> None:
    out = tmp_path / "out"
    program = tmp_path / "open"
    script = f'printf "%s|" "$PWD" "$#" "$@" > {out}.new; mv {out}.new {out}'
    program.write_text(f"#!/bin/sh\n{script}\n")
    program.chmod(0o755)
    links.open_outside(str(program), "https://a/$(id)&b;c")
    for _ in range(100):
        if out.exists():
            break
        threading.Event().wait(0.05)
    assert out.read_text() == "/|1|https://a/$(id)&b;c|"
    links.open_outside(str(tmp_path / "absent"), "https://a/")  # no error


def test_configure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
):
    command = ["chrome", "--app=http://127.0.0.1:3773/"]
    monkeypatch.setenv("PATH", str(tmp_path))
    assert links.configure(command) is None
    assert "copy its address" in capsys.readouterr().err
    assert len(command) == 2
    opener = tmp_path / "xdg-open"
    opener.touch(mode=0o700)
    assert links.configure(command)
    assert command == [
        "chrome",
        "--remote-debugging-pipe",
        "--app=http://127.0.0.1:3773/",
    ]


def run_listener(exercise: str):
    fixture = """
const assert = require('node:assert/strict');
const window = globalThis, top = window, location = new URL('http://127.0.0.1:3773/');
const reports = [], clicked = value => reports.push(value);
const capture = {}, bubble = {};
const addEventListener = (type, fn, first) => (first ? capture : bubble)[type] = fn;
const removeEventListener = type => delete bubble[type];
window.open = () => null;
class HTMLButtonElement {}
class HTMLAnchorElement extends URL {
  hasAttribute(name) { return name === 'href'; }
}
const a = new HTMLAnchorElement('https://example.org/path');
"""
    subprocess.run(
        [devcontainer.node(), "-e", fixture + links.CLICKS + links.BLANK + exercise],
        check=True,
    )


def test_listener_cancels_only_unhandled_external_activations():
    run_listener("""
function activate(type, options = {}, handled = false) {
  const e = {isTrusted: true, cancelable: true, button: type === 'click' ? 0 : 1,
             composedPath: () => [{}, a],
             preventDefault() { this.defaultPrevented = true; },
             ...options};
  capture[type](e);
  if (options.stopped) return !!e.defaultPrevented;
  if (handled) assert(!e.defaultPrevented);
  if (handled) e.preventDefault();
  bubble[type]?.(e);
  return !!e.defaultPrevented;
}
for (const [type, options] of [['click', {}], ['click', {ctrlKey:true}],
                               ['click', {shiftKey:true}], ['auxclick', {}]]) {
  capture.pointerdown({isTrusted:true, button:type === 'click' ? 0 : 1});
  assert(activate(type, options));
  assert.deepEqual(reports.splice(0), ['+' + a.href, 'open']);
  activate(type); // second click from the same press
  assert.deepEqual(reports, []);
}
for (const [type, options] of [['click', {ctrlKey:true}], ['click', {shiftKey:true}],
                               ['click', {metaKey:true}], ['auxclick', {}]]) {
  capture.pointerdown({isTrusted:true, button:type === 'click' ? 0 : 1});
  assert(activate(type, {...options, stopped:true}));
  assert.deepEqual(reports.splice(0), ['+' + a.href, 'open']);
}
capture.keydown({isTrusted:true, key:'Enter'});
assert(activate('click'));
assert.deepEqual(reports.splice(0), ['+' + a.href, 'open']);
capture.keydown({isTrusted:true, key:'Enter', repeat:true});
activate('click');
capture.pointerdown({isTrusted:true, button:0});
activate('click', {isTrusted:false});
assert.deepEqual(reports, []);
activate('click', {}, true);
assert.deepEqual(reports.splice(0), ['+' + a.href, 'cancel']);
a.href = location.href + 'pair#token=example';
capture.pointerdown({isTrusted:true, button:0});
assert(!activate('click'));
assert.deepEqual(reports, []);
""")


def test_linked_items_menu_preserves_the_clicked_destination():
    run_listener("""
const innerWidth = 800, innerHeight = 600, copies = [];
const navigator = {clipboard:{async writeText(url) { copies.push(url); }}};
let menu;
const document = {
  body: {append(node) { menu = node; }},
  createElement(tag) {
    if (tag === 'button') return Object.assign(new HTMLButtonElement(), {style:{}});
    return {
      style:{}, append(button) { this.firstChild ??= button; this.lastChild = button; },
      addEventListener() {}, matches() { return this.visible; },
      showPopover() { this.visible = true; }, hidePopover() { this.visible = false; },
      getBoundingClientRect() { return {width:174.25, height:72}; }
    };
  }
};
const url = 'https://example.org/pull/65';
a.href = url;
function context(phase, options = {}) {
  const eventPhase = phase === capture ? Event.CAPTURING_PHASE : Event.BUBBLING_PHASE;
  const e = {eventPhase, isTrusted:true, cancelable:true, composedPath:()=>[a],
             clientX:799, clientY:599, preventDefault() { this.prevented = true; },
             stopPropagation() { this.stopped = true; }, ...options};
  phase.contextmenu(e);
  assert.equal(e.prevented, e.stopped);
  return !!e.prevented;
}
function choose(button, isTrusted = true) {
  capture.pointerdown({button:0, isTrusted:true});
  capture.click({isTrusted, button:0, composedPath:()=>[button], stopPropagation() {}});
}
assert(!context(capture)); // Ordinary links give T3 first refusal.
assert(!context(bubble, {defaultPrevented:true}));
assert(!context(bubble, {isTrusted:false}));
assert(!menu);
assert(context(bubble));
assert.equal(menu.style.left, '625.75px');
assert.equal(menu.style.top, '528px');
a.href = 'https://example.org/changed';
choose(menu.lastChild);
assert.deepEqual(copies, [url]);
assert.deepEqual(reports, []);
assert(!context(bubble)); // Unrelated link.
a.parentElement = {querySelector:s => s.includes('Actions for #')};
assert(!context(capture, {isTrusted:false}));
assert(context(capture)); // Linked Items intercepts before the row handler.
a.href = url;
choose(menu.firstChild, false);
assert(menu.visible);
assert.deepEqual(reports, []);
choose(menu.firstChild);
assert(!menu.visible);
assert.deepEqual(reports, ['!https://example.org/changed']);
assert.deepEqual(copies, [url]);
""")


def test_blank_window_requires_an_intentional_activation():
    run_listener("""
let now = 0;
const performance = {now: () => now};
class HTMLCanvasElement {
  style = {cursor:"pointer"};
  nextElementSibling = {matches: selector => selector === "textarea.t3-ghostty-input"};
}
function press(label, isTrusted = true) {
  const button = new HTMLButtonElement();
  button.getAttribute = () => label;
  capture.pointerdown({isTrusted:true, button:0});
  const event = {isTrusted, button:0, composedPath:()=>[button], eventPhase:3};
  capture.click(event);
  return event;
}
class MouseEvent {
  constructor(type, options) { Object.assign(this, options, {type}); }
  preventDefault() { this.defaultPrevented = true; }
}
window.dispatchEvent = e => { capture[e.type](e); return !e.defaultPrevented; };
const document = {implementation: {createHTMLDocument() {
  return {
    createElement() {
      const link = new HTMLAnchorElement('about:blank');
      link.addEventListener = (type, fn) => { link[type] = fn; };
      link.dispatchEvent = e => link[e.type]?.();
      link.click = () => this.click({target:link, preventDefault() {}});
      return link;
    },
    addEventListener(type, fn) { this[type] = fn; }
  };
}}};
function blank() { return window.open('', '_blank'); }
function external() {
  const popup = blank();
  popup.opener = null;
  const link = popup.document.createElement('a');
  link.href = 'https://example.org/';
  link.click();
  link.click();
}
assert(!blank());
press('Open browser', false);
assert(!blank());
press('Copy sign-in link');
assert(!blank());
const pr = press('Open pull request #64 on host');
external();
external();
assert.deepEqual(reports.splice(0), ['!https://example.org/']);
pr.eventPhase = 0;
assert(!blank());
press('Open claude.ai');
assert(!blank());
location.pathname = '/welcome';
for (const label of ['Open claude.ai', 'Open auth.openai.com', 'Open again',
                     'Open the sign-in page']) {
  press(label);
  external();
  assert.deepEqual(reports.splice(0), ['!https://example.org/']);
}
press('Open settings');
assert(!blank());
press('Open again', false);
assert(!blank());
location.pathname = '/';
const auth = press('Open browser');
const finish = blank();
auth.eventPhase = 0;
now += 4999;
finish.location.href = 'https://example.org/';
assert.deepEqual(reports.splice(0), ['!https://example.org/']);
const consent = press('Open browser');
const expired = blank();
consent.eventPhase = 0;
now += 5001;
expired.location.href = 'https://example.org/';
assert.deepEqual(reports, []);
press('Open browser');
const interrupted = blank();
press('Copy link');
interrupted.location.href = 'https://example.org/';
press('Open sign-in page');
press('Open browser', false);
assert(!blank());
assert.deepEqual(reports, []);
const canvas = new HTMLCanvasElement();
capture.pointerdown({isTrusted:true, button:0, target:canvas});
capture.pointerup({isTrusted:true, button:0, eventPhase:2, target:canvas});
external();
assert.deepEqual(reports.splice(0), ['!https://example.org/']);
canvas.style.cursor = '';
capture.pointerdown({isTrusted:true, button:0, target:canvas});
capture.pointerup({isTrusted:true, button:0, eventPhase:2, target:canvas});
assert(!blank());
""")


@pytest.mark.parametrize("online", [False, True])
@pytest.mark.parametrize("appearance", ["", "seed()"])
def test_online_only_with_tailnet(online: bool, appearance: str):
    sent: list[links.Message] = []
    installed = threading.Event()
    pipe = links.Links(sent.append, None, appearance, installed, online)
    pipe.handle({"method": "Target.attachedToTarget", "params": {"sessionId": "page"}})
    scripts = [
        msg for msg in sent if msg["method"] == "Page.addScriptToEvaluateOnNewDocument"
    ]
    assert len(scripts) == int(online) + int(bool(appearance))
    if online:
        assert scripts[-1]["params"] == {"source": links.ONLINE, "runImmediately": True}
        assert '"onLine"' in links.ONLINE and '"offline"' in links.ONLINE
        assert not installed.is_set()
        pipe.handle({"id": scripts[-1]["id"], "result": {"identifier": "ok"}})
        assert installed.is_set()
