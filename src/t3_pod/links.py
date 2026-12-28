# Adapted from DiamondLightSource/t3-sandbox and claude-sandbox (Apache-2.0).
"""Hand clicked web links to the desktop over Chromium's private control pipe."""

import contextlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from functools import partial
from typing import Any
from urllib.parse import urlsplit

Message = dict[str, Any]
WORLD = "t3-pod-links"

# T3 web's shell.openExternal writes an anchor into a new blank window.
# Offer an inert substitute before Chromium creates a target. This page-world
# adapter has no binding or authority. The isolated listener must opt in.
BLANK = """
(() => {
  if (window !== top || location.origin !== "http://127.0.0.1:3773") return;
  const open = window.open;
  window.open = function(...args) {
    if (window.event?.isTrusted === false ||
        args.length !== 2 || args[0] !== "" || args[1] !== "_blank")
      return open.apply(this, args);
    const doc = document.implementation.createHTMLDocument();
    const link = doc.createElement("a");
    const request = new MouseEvent("t3-blank", {relatedTarget: link, cancelable: true});
    if (window.dispatchEvent(request)) return open.apply(this, args);

    let closed = false;
    function navigate(url) {
      if (closed) return;
      closed = true;
      link.href = url;
      link.dispatchEvent(new Event("navigate"));
    }
    doc.addEventListener("click", e => {
      e.preventDefault();
      if (e.target instanceof HTMLAnchorElement) navigate(e.target.href);
    });
    return {
      document: doc, close() { closed = true; },
      location: { set href(url) { navigate(url); } }
    };
  };
})();
"""

# Only the isolated world can call the binding. Capture the destination before
# page handlers can change it. Let T3 handle ordinary clicks first. Modified
# clicks can stop bubbling without cancelling navigation. One press can
# produce several trusted clicks (label forwarding, keyboard auto-repeat).
CLICKS = r"""
(() => {
  if (window !== top || location.origin !== "http://127.0.0.1:3773") return;
  if (globalThis.installed) return;
  globalThis.installed = true;
  let pressed = false, pointer, activation;
  // Keep the actual event, not a timer or navigator.userActivation. A
  // synthetic nested click invalidates it. Only consent may finish later,
  // through the same detached link claimed during the trusted dispatch.
  addEventListener("t3-blank", request => {
    const current = activation;
    if (!current?.event.isTrusted || !current.event.eventPhase) return;
    const link = request.relatedTarget;
    if (!(link instanceof HTMLAnchorElement) || link.isConnected) return;
    request.preventDefault();
    if (current.claimed) return;
    current.claimed = true;
    const deadline = performance.now() + 5000;
    link.addEventListener("navigate", () => {
      if (current !== activation || !current.event.isTrusted ||
          performance.now() > deadline) return;
      if (current.url) {
        if (link.href === current.url) clicked("open");
      } else if (current.consent || current.event.eventPhase) {
        if (["http:", "https:"].includes(link.protocol) && link.href.length <= 8192)
          clicked("!" + link.href);
      }
    }, {once:true});
  }, true);
  function externalAnchor(e) {
    const a = e.composedPath().find(x => x instanceof HTMLAnchorElement);
    if (a && a.hasAttribute("href") && !a.hasAttribute("download") &&
        ["http:", "https:"].includes(a.protocol) &&
        a.origin !== location.origin && a.href.length <= 8192) return a;
  }
  // Chromium's app menu bypasses window.open. Replace it on unhandled
  // PR/issue links. Linked Items also handles contextmenu on the row
  // itself. Its other actions remain available from the ellipsis.
  let menuAction;
  function contextMenu(e) {
    if (!e.isTrusted || e.defaultPrevented || !e.cancelable) return;
    const a = externalAnchor(e);
    if (!a) return;
    const row = a.parentElement?.querySelector('button[aria-label^="Actions for #"]');
    if (!row && (e.eventPhase === Event.CAPTURING_PHASE ||
        !/\/(pull|issues|merge_requests)\/\d+\/?$/.test(a.pathname))) return;
    e.preventDefault();
    e.stopPropagation();
    const url = a.href;
    const menu = document.createElement("div");
    menu.popover = "auto";
    menu.style.cssText = "position:fixed;inset:auto;margin:0;padding:4px;" +
      "border:1px solid GrayText;border-radius:6px;background:Canvas;color:CanvasText";
    for (const label of ["Open in desktop browser", "Copy link address"]) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = label;
      button.style.cssText = "display:block;width:100%;padding:6px;text-align:left";
      menu.append(button);
    }
    menuAction = {menu, url, open:menu.firstChild, copy:menu.lastChild};
    menu.addEventListener("toggle", () => {
      if (!menu.matches(":popover-open")) {
        if (menuAction?.menu === menu) menuAction = null;
        menu.remove();
      }
    });
    document.body.append(menu);
    menu.showPopover();
    const clamp = (x, max) => Math.max(0, Math.min(x, max)) + "px";
    // Integer offsetWidth can wrap a label at the right edge.
    const {width, height} = menu.getBoundingClientRect();
    menu.style.left = clamp(e.clientX, innerWidth - width);
    menu.style.top = clamp(e.clientY, innerHeight - height);
  }
  addEventListener("contextmenu", contextMenu, true);
  addEventListener("contextmenu", contextMenu);
  addEventListener("pointerup", e => {
    activation = null;
    if (pressed && e.isTrusted && e.button === 0 &&
        pointer && pointer.pointerId === e.pointerId && pointer.target === e.target &&
        e.target instanceof HTMLCanvasElement &&
        (e.pointerType === "touch" || e.target.style.cursor === "pointer") &&
        e.target.nextElementSibling?.matches("textarea.t3-ghostty-input")) {
      pressed = false;
      activation = {event:e};
    }
  }, true);
  addEventListener("pointerdown", e => {
    activation = null;
    pointer = e;
    pressed = e.isTrusted && (e.button === 0 || e.button === 1);
  }, true);
  addEventListener("keydown", e => {
    activation = null;
    pointer = null;
    pressed = e.isTrusted && ["Enter", " "].includes(e.key) && !e.repeat;
  }, true);
  for (const type of ["click", "auxclick"]) {
    addEventListener(type, e => {
      activation = null;
      if (!e.isTrusted) return;
      const active = pressed;
      pressed = false;
      if (!active || e.button !== (type === "click" ? 0 : 1)) return;
      const a = externalAnchor(e);
      if (!a) {
        const button = e.composedPath().find(x => x instanceof HTMLButtonElement);
        if (!button) return;
        if ((button === menuAction?.open || button === menuAction?.copy) &&
            menuAction.menu.matches(":popover-open")) {
          const {menu, url, open} = menuAction;
          menuAction = null;
          menu.hidePopover();
          e.stopPropagation();
          if (button === open) clicked("!" + url);
          else navigator.clipboard.writeText(url).catch(() => {});
          return;
        }
        const label = button.getAttribute("aria-label") || button.innerText.trim();
        const consent = label === "Open browser";
        const welcome = location.pathname === "/welcome" &&
          /^Open (again|the sign-in page|(?:[a-z0-9-]+\.)+[a-z]{2,})$/i.test(label);
        if (consent || welcome ||
            /^Open (pull|merge|change) request #\d+ on host$/.test(label) ||
            ["Open sign-in page", "Open ChatGPT sign-in",
             "Try sign-in in your browser"].includes(label))
          activation = {event:e, consent};
        return;
      }
      activation = {event:e, url:a.href};
      clicked("+" + a.href);
      if ((e.ctrlKey || e.shiftKey || e.metaKey || type === "auxclick") &&
          !e.altKey && !e.defaultPrevented && e.cancelable) {
        e.preventDefault();
        clicked("open");
        return;
      }
      const finish = event => {
        if (event && event !== e) return;
        removeEventListener(type, finish);
        clearTimeout(timer);
        if (!e.defaultPrevented && e.cancelable && (event || !e.altKey)) {
          if (event) e.preventDefault();
          clicked("open");
        } else {
          clicked("cancel");
        }
      };
      const timer = setTimeout(finish, 0);
      addEventListener(type, finish);
    }, true);
  }
})();
"""


def external(url: str) -> bool:
    """Accept a bounded, Chromium-serialized HTTP(S) URL without credentials."""
    if len(url) > 8192 or not re.fullmatch(r"https?://[!#-;=?-~]+", url) or "\\" in url:
        return False
    try:
        parts = urlsplit(url)
        if parts.path == "/pair" and parts.fragment.startswith("token="):
            return False
        host = (parts.hostname or "").rstrip(".")
        if not host or parts.username is not None or parts.port == 0 or "%" in host:
            return False
        if host == "localhost" or host.endswith(".localhost"):
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            # Chromium normalizes abbreviated, octal and hex IPv4 addresses.
            return not re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", host.split(".")[-1])
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return not (address.is_loopback or address.is_unspecified)
    except ValueError:
        return False


def open_outside(opener: str, url: str) -> None:
    """Keep the desktop browser independent of T3 and out of the project."""
    with contextlib.suppress(OSError):
        child = subprocess.Popen(
            [opener, url],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            cwd="/",
        )
        threading.Thread(target=child.wait, daemon=True).start()


# Chromium sees only loopback and reports offline. T3 then never opens
# its live connections to environments paired in this window.
ONLINE = """
if (location.origin === "http://127.0.0.1:3773") {
  Object.defineProperty(Navigator.prototype, "onLine", {get: () => true});
  addEventListener("offline", event => event.stopImmediatePropagation(), true);
}
"""


class Links:
    def __init__(
        self,
        send: Callable[[Message], None],
        show: Callable[[str], None] | None,
        appearance: str = "",
        installed: threading.Event | None = None,
        online: bool = False,
    ):
        self.online = online
        self.installed = installed
        self.registration: int | None = None
        self.appearance = appearance
        self.send = send
        self.show = show
        self.counter = 0
        self.pending: dict[str, str] = {}
        self.targets: dict[str, str] = {}
        self.popups: dict[str, tuple[str, str]] = {}
        self.deferred: dict[str, tuple[str, float]] = {}
        self.blank: set[str] = set()

    def call(self, method: str, session: str = "", **params: Any) -> None:
        self.counter += 1
        message: Message = {"id": self.counter, "method": method, "params": params}
        if session:
            message["sessionId"] = session
        self.send(message)

    def start(self) -> None:
        self.call(
            "Target.setAutoAttach",
            autoAttach=True,
            waitForDebuggerOnStart=True,
            flatten=True,
            filter=[{"type": "page"}],
        )

    def handle(self, message: Message) -> None:
        session = message.get("sessionId", "")
        params = message.get("params", {})
        if (
            self.installed
            and self.registration is not None
            and self.registration == message.get("id")
            and message.get("result", {}).get("identifier")
        ):
            self.installed.set()
        if message.get("method") == "Target.attachedToTarget":
            session = params["sessionId"]
            self.call("Page.enable", session)
            if self.appearance:
                self.call(
                    "Page.addScriptToEvaluateOnNewDocument",
                    session,
                    source=self.appearance,
                    worldName="t3-pod-appearance",
                    runImmediately=True,
                )
            if self.online:
                self.call(
                    "Page.addScriptToEvaluateOnNewDocument",
                    session,
                    source=ONLINE,
                    runImmediately=True,
                )
            if self.appearance or self.online:
                target = params.get("targetInfo", {})
                if self.registration is None and not target.get("openerId"):
                    self.registration = self.counter
            if not self.show:
                self.call("Runtime.runIfWaitingForDebugger", session)
        if not self.show:
            return
        match message.get("method"):
            case "Target.attachedToTarget":
                target = params["targetInfo"]
                self.targets[session] = target["targetId"]
                if opener := target.get("openerId"):
                    self.popups[session] = (target["targetId"], opener)
                self.call("Runtime.enable", session)
                self.call(
                    "Runtime.addBinding",
                    session,
                    name="clicked",
                    executionContextName=WORLD,
                )
                self.call(
                    "Page.addScriptToEvaluateOnNewDocument",
                    session,
                    source=CLICKS,
                    worldName=WORLD,
                    runImmediately=True,
                )
                self.call(
                    "Page.addScriptToEvaluateOnNewDocument",
                    session,
                    source=BLANK,
                    runImmediately=True,
                )
                self.call("Runtime.runIfWaitingForDebugger", session)
            case "Target.detachedFromTarget":
                self.clear(params["sessionId"])
                self.targets.pop(params["sessionId"], None)
                self.popups.pop(params["sessionId"], None)
            case "Page.frameStartedNavigating":
                # A script can create a real popup before we hear windowOpen.
                # Only close a new popup headed straight off-site.
                popup = self.popups.get(session)
                if popup and popup[0] == params["frameId"]:
                    target, opener = self.popups.pop(session)
                    # T3 opens a blank window after handling an anchor click
                    # and then navigates it. Accept only the clicked address.
                    if opener in self.blank:
                        self.blank.remove(opener)
                        link = self.deferred.pop(opener, None)
                        if (
                            link
                            and link[0] == params["url"]
                            and time.monotonic() < link[1]
                        ):
                            self.show(link[0])
                    if external(params["url"]):
                        self.call("Target.closeTarget", targetId=target)
            case "Runtime.executionContextsCleared":
                self.clear(session)
            case "Runtime.bindingCalled" if params["name"] == "clicked":
                payload = params["payload"]
                url = self.pending.pop(session, None)
                if payload.startswith("!"):
                    self.clear(session)
                    if external(payload[1:]):
                        self.show(payload[1:])
                elif payload.startswith("+"):
                    self.clear(session)
                    if external(payload[1:]):
                        self.pending[session] = payload[1:]
                elif payload == "open" and url:
                    self.show(url)
                elif payload == "cancel" and url:
                    self.deferred[self.targets[session]] = (url, time.monotonic() + 1)
            case "Page.windowOpen":
                # An onclick handler can open the anchor itself. Never give
                # another page, URL or subsequent navigation a click credit.
                if params["userGesture"] and self.pending.get(session) == params["url"]:
                    self.show(self.pending.pop(session))
                elif params["userGesture"] and params["url"] == "about:blank":
                    # A synchronous handler or microtask can run before the
                    # click bubbles. Claim it once, regardless of event order.
                    target_id = self.targets.get(session)
                    if target_id:
                        if url := self.pending.pop(session, None):
                            self.deferred[target_id] = (url, time.monotonic() + 1)
                        if target_id in self.deferred:
                            self.blank.add(target_id)
            case _:
                pass

    def clear(self, session: str) -> None:
        self.pending.pop(session, None)
        if target := self.targets.get(session):
            self.deferred.pop(target, None)
            self.blank.discard(target)


def serve(
    read: int,
    write: int,
    show: Callable[[str], None] | None,
    appearance: str = "",
    installed: threading.Event | None = None,
    online: bool = False,
) -> None:
    """Read and write NUL-delimited CDP messages until Chromium exits."""

    def send(message: Message) -> None:
        data = json.dumps(message).encode() + b"\0"
        while data:
            data = data[os.write(write, data) :]

    links = Links(send, show, appearance, installed, online)
    buffer = b""
    try:
        links.start()
        while data := os.read(read, 65536):
            *messages, buffer = (buffer + data).split(b"\0")
            for message in messages:
                links.handle(json.loads(message))
    except OSError:
        pass  # browser closed the pipe
    finally:
        os.close(read)
        os.close(write)


def configure(
    command: list[str],
    appearance: str = "",
    installed: threading.Event | None = None,
    *,
    online: bool = False,
) -> Callable[[int, int], None] | None:
    """Use the private pipe for desktop links and startup scripts."""
    opener = shutil.which("xdg-open")
    if not opener:
        print(
            "t3-pod: xdg-open unavailable. Right-click an external link and "
            "copy its address into your browser.",
            file=sys.stderr,
        )
        if not appearance and not online:
            return None
    command.insert(1, "--remote-debugging-pipe")
    return partial(
        serve,
        show=partial(open_outside, opener) if opener else None,
        appearance=appearance,
        installed=installed,
        online=online,
    )
