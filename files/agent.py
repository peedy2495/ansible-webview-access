#!/usr/bin/env python3
"""Linux AT-SPI bridge. HTTPS at runtime; no SSH dependency. MIT licensed."""
import argparse
import hashlib
import hmac
import json
import os
import pwd
from pathlib import Path
import re
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class AgentError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


KEYSYMS = {"Tab": 0xff09, "Return": 0xff0d, "Escape": 0xff1b, "space": 0x20,
           "BackSpace": 0xff08, "Delete": 0xffff, "Home": 0xff50, "End": 0xff57,
           "Left": 0xff51, "Up": 0xff52, "Right": 0xff53, "Down": 0xff54,
           "Page_Up": 0xff55, "Page_Down": 0xff56, **{f"F{i}": 0xffbd + i for i in range(1, 13)}}
MODIFIERS = {"Shift": 1, "Ctrl": 4, "Alt": 8, "Super": 64}


def key_sequence(keys):
    if not isinstance(keys, list) or not 1 <= len(keys) <= 12:
        raise AgentError("keys must contain between 1 and 12 key names or chords.")
    result = []
    for key in keys:
        if not isinstance(key, str) or len(key) > 64:
            raise AgentError("Invalid key chord.")
        parts = key.split("+")
        mods = parts[:-1]
        if parts[-1] not in KEYSYMS or len(mods) != len(set(mods)) or any(m not in MODIFIERS for m in mods):
            raise AgentError("Unsupported key or modifier.")
        result.append((KEYSYMS[parts[-1]], sum(MODIFIERS[m] for m in mods)))
    return result


def integer(value, default, low, high):
    value = default if value is None else value
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise AgentError(f"Expected integer in [{low}, {high}].")
    return value


def indices(path):
    if not isinstance(path, str) or not re.fullmatch(r"/(?:[0-9]+(?:/[0-9]+)*)?", path) or len(path) > 256:
        raise AgentError("path must be / or a child-index path such as /0/2.")
    parts = [] if path == "/" else [int(p) for p in path[1:].split("/")]
    if len(parts) > 32 or any(p > 100000 for p in parts):
        raise AgentError("Path is too deep or child index too large.")
    return parts


def identity(node):
    # The AT-SPI D-Bus owner and object path identify the object across tree slices.
    owner = node.app.bus_name if node.app else "desktop"
    scope = f"{os.getuid()}:{os.environ.get('WEB_CONTROL_SESSION_ID', '')}:{node.get_process_id()}"
    return hashlib.sha256(f"{scope}:{owner}:{node.path}".encode()).hexdigest()[:24]


def resolve(root, path):
    node = root
    for index in indices(path):
        if index >= node.get_child_count():
            raise AgentError("Accessibility path no longer exists. Read its parent again.", 404)
        node = node.get_child_at_index(index)
        if node is None:
            raise AgentError("Accessibility object is unavailable.", 404)
    return node


def check_identity(node, expected):
    if expected is not None and expected != identity(node):
        raise AgentError("Accessibility path now refers to another object. Refresh the parent slice.", 409)


def read_tree(root, query, atspi):
    path = query.get("path", "/")
    node = resolve(root, path)
    check_identity(node, query.get("nodeId"))
    depth = integer(query.get("depth"), 1, 0, 8)
    offset = integer(query.get("offset"), 0, 0, 100000)
    limit = integer(query.get("limit"), 20, 1, 100)
    maximum = integer(query.get("maxNodes"), 100, 1, 500)
    deadline = time.monotonic() + 3
    count = 0
    partial = False
    seen = set()

    def visit(obj, obj_path, remaining, start=0):
        nonlocal count, partial
        count += 1
        obj_id = identity(obj)
        child_count = max(0, obj.get_child_count())
        result = {"path": obj_path, "id": obj_id, "role": obj.get_role_name(),
                  "name": (obj.get_name() or "")[:256], "childCount": child_count}
        states = obj.get_state_set().get_states()
        state_names = [state.value_nick for state in states]
        result["states"] = [state.value_nick for state in states if state.value_nick in (
            "focused", "focusable", "enabled", "showing", "visible", "checked", "selected", "editable", "expanded", "defunct")]
        component = obj.get_component_iface()
        operations = []
        if component and ("focusable" in state_names or "focused" in state_names):
            operations.append("focus")
            if os.environ.get("WEB_CONTROL_SESSION_TYPE") == "x11":
                operations.append("keys")
        editable = obj.get_editable_text_iface()
        if editable and "editable" in state_names:
            operations.append("text")
        if operations:
            result["operations"] = operations
        if component:
            try:
                r = component.get_extents(atspi.CoordType.SCREEN)
                if r.width > 0 and r.height > 0 and abs(r.x) < 1000000 and abs(r.y) < 1000000:
                    result["bounds"] = {"x": r.x, "y": r.y, "width": r.width, "height": r.height}
            except Exception:
                pass
        action = obj.get_action_iface()
        if action:
            result["actions"] = [action.get_action_name(i) for i in range(min(20, action.get_n_actions()))]
        if obj_id in seen:
            result["truncated"] = "cycle"
            partial = True
            return result
        seen.add(obj_id)
        if remaining == 0:
            if child_count:
                result["truncated"] = "depth"
                partial = True
            return result
        result["children"] = []
        index = min(start, child_count)
        stop = min(child_count, index + limit)
        while index < stop:
            if count >= maximum or time.monotonic() >= deadline:
                result["truncated"] = "maxNodes" if count >= maximum else "timeBudget"
                partial = True
                break
            child_path = f"{obj_path.rstrip('/')}/{index}"
            try:
                child = obj.get_child_at_index(index)
                if child is None:
                    raise AgentError("Unavailable child")
                result["children"].append(visit(child, child_path, remaining - 1))
            except Exception:
                result["children"].append({"path": child_path, "unavailable": True})
                partial = True
            index += 1
        if index < child_count:
            result["nextOffset"] = index
            result.setdefault("truncated", "limit")
            partial = True
        return result

    return {"provider": "atspi", "path": path, "depth": depth, "root": visit(node, path, depth, offset),
            "nodes": count, "partial": partial, "coordinateSpace": "guest-desktop-reported",
            "capturedAt": int(time.time() * 1000), "cache": "none"}


def invoke(root, query):
    if not isinstance(query.get("nodeId"), str) or not query["nodeId"]:
        raise AgentError("nodeId from a fresh tree slice is required.")
    node = resolve(root, query.get("path", "/"))
    check_identity(node, query["nodeId"])
    action = node.get_action_iface()
    if not action:
        raise AgentError("No native action interface. Inspect focus/text/keys in operations before using a screenshot.")
    names = [action.get_action_name(i) for i in range(action.get_n_actions())]
    if query.get("action") not in names:
        raise AgentError("Unknown accessibility action. Read the actions field again.")
    if not action.do_action(names.index(query["action"])):
        raise AgentError("The application rejected the accessibility action.", 409)
    return {"invoked": True, "path": query["path"], "nodeId": query["nodeId"], "action": query["action"]}


def interact(root, operation, query, atspi):
    if not isinstance(query.get("nodeId"), str) or not re.fullmatch(r"[a-f0-9]{24}", query["nodeId"]):
        raise AgentError("nodeId from a fresh tree slice is required.")
    sequence = key_sequence(query.get("keys")) if operation == "keys" else None
    text = query.get("text")
    if operation == "text" and (not isinstance(text, str) or len(text.encode("utf8")) > 1024 or "\0" in text):
        raise AgentError("text must be a string of at most 1024 UTF-8 bytes without NUL.")
    node = resolve(root, query.get("path", "/"))
    check_identity(node, query["nodeId"])
    names = {state.value_nick for state in node.get_state_set().get_states()}
    if "defunct" in names or not {"enabled", "showing"}.issubset(names):
        raise AgentError("Target is not enabled and showing.", 409)
    if operation == "text":
        editable = node.get_editable_text_iface()
        if not editable or "editable" not in names:
            raise AgentError("Target does not support editable text.")
        if not editable.set_text_contents(text):
            raise AgentError("The application rejected the text update.", 409)
        return {"operation": operation, "written": True, "path": query["path"], "nodeId": query["nodeId"]}
    if operation not in ("focus", "keys"):
        raise AgentError("Unsupported interaction.")
    if operation == "keys" and os.environ.get("WEB_CONTROL_SESSION_TYPE") != "x11":
        raise AgentError("AT-SPI keyboard synthesis is currently supported only on X11.", 503)
    component = node.get_component_iface()
    if not component or not ({"focusable", "focused"} & names) or not component.grab_focus():
        raise AgentError("Target could not receive keyboard focus.", 409)
    if operation == "focus":
        return {"operation": operation, "focused": True, "path": query["path"], "nodeId": query["nodeId"]}
    # Verify the target again after changing focus, before generating input.
    check_identity(resolve(root, query["path"]), query["nodeId"])
    if "focused" not in {s.value_nick for s in node.get_state_set().get_states()}:
        raise AgentError("Target lost keyboard focus.", 409)
    for keysym, modifiers in sequence:
        try:
            if modifiers and not atspi.generate_keyboard_event(modifiers, None, atspi.KeySynthType.LOCKMODIFIERS):
                raise AgentError("AT-SPI could not set keyboard modifiers.", 503)
            if not atspi.generate_keyboard_event(keysym, None, atspi.KeySynthType.SYM):
                raise AgentError("AT-SPI keyboard synthesis failed.", 503)
        finally:
            if modifiers:
                atspi.generate_keyboard_event(modifiers, None, atspi.KeySynthType.UNLOCKMODIFIERS)
    return {"operation": operation, "sent": True, "events": len(sequence), "path": query["path"],
            "nodeId": query["nodeId"], "transport": "atspi-keyboard"}


def graphical_session():
    sessions = subprocess.check_output(["loginctl", "list-sessions", "--no-legend"], text=True, timeout=3)
    candidates = []
    for line in sessions.splitlines():
        session_id = line.split()[0]
        info = subprocess.check_output(["loginctl", "show-session", session_id, "-p", "User", "-p", "Type", "-p", "Class", "-p", "Active", "-p", "Seat", "-p", "Remote"], text=True, timeout=3)
        props = dict(item.split("=", 1) for item in info.splitlines() if "=" in item)
        if props.get("Active") == "yes" and props.get("Seat") == "seat0" and props.get("Remote") == "no" and props.get("Type") in ("x11", "wayland"):
            candidates.append({"id": session_id, "uid": int(props["User"]), "type": props["Type"], "class": props["Class"]})
    if not candidates:
        raise AgentError("No active graphical session on seat0.", 503)
    return sorted(candidates, key=lambda item: item["class"] != "user")[0]


def session_environment(session, proc_root="/proc"):
    uid = session["uid"]
    environment = {"DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{uid}/bus",
                   "XDG_RUNTIME_DIR": f"/run/user/{uid}", "WEB_CONTROL_SESSION_ID": session["id"],
                   "WEB_CONTROL_SESSION_TYPE": session.get("type", "")}
    # GDM can start a private session bus rather than the user's systemd bus.
    # Only inspect processes owned by this UID in this exact logind scope.
    # Desktop processes in a user-manager scope retain the standard bus fallback.
    scope = f"session-{session['id']}.scope"
    candidates = []
    for process in Path(proc_root).iterdir():
        if not process.name.isdigit():
            continue
        try:
            if process.stat().st_uid != uid:
                continue
            groups = (process / "cgroup").read_text().splitlines()
            if not any(scope in line.split(":", 2)[-1].split("/") for line in groups):
                continue
            values = dict(item.split("=", 1) for item in (process / "environ").read_text().split("\0") if "=" in item)
            bus = values.get("DBUS_SESSION_BUS_ADDRESS", "")
            if not bus.startswith("unix:") or len(bus) > 4096:
                continue
            selected = {key: values[key] for key in ("DBUS_SESSION_BUS_ADDRESS", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DCONF_PROFILE") if values.get(key)}
            priority = 0 if (process / "comm").read_text().strip() == "gnome-shell" else 1
            candidates.append((priority, int(process.name), selected))
        except (OSError, UnicodeError, ValueError):
            continue  # Processes may exit while the session is inspected.
    if candidates:
        environment.update(min(candidates, key=lambda item: item[:2])[2])
    return environment


def dispatch(operation, query):
    session = graphical_session()
    if operation == "health":
        return {"available": True, "provider": "atspi", "protocolVersion": 3, "session": session,
                "operations": ["invoke", "focus", "text"] + (["keys"] if session["type"] == "x11" else [])}
    if operation not in ("tree", "invoke", "focus", "text", "keys"):
        raise AgentError("Unknown operation.", 404)
    user = pwd.getpwuid(session["uid"]).pw_name
    environment = {**os.environ, **session_environment(session)}
    result = subprocess.run(["runuser", "-u", user, "--", "/usr/bin/python3", os.path.realpath(__file__), "--request"],
                            input=json.dumps({"operation": operation, "query": query}), capture_output=True, text=True,
                            timeout=12, env=environment)
    try:
        response = json.loads(result.stdout)
    except (ValueError, TypeError):
        raise AgentError("AT-SPI helper failed in the graphical session. Check its accessibility support.", 503)
    if "error" in response:
        raise AgentError(response["error"], response.get("status", 503))
    return {**response, "session": session}


def serve(args):
    token = open(args.token_file, encoding="utf8").read().strip()
    if len(token) < 32:
        raise RuntimeError("A token of at least 32 characters is required.")
    lock = threading.BoundedSemaphore(2)

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, *_args):
            pass

        def do_POST(self):
            try:
                if not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + token):
                    raise AgentError("Unauthorized", 401)
                if self.path not in ("/tree", "/invoke", "/health", "/focus", "/text", "/keys"):
                    raise AgentError("Not found", 404)
                if self.headers.get("Content-Type") != "application/json":
                    raise AgentError("JSON required", 415)
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4096:
                    raise AgentError("Invalid request size", 413)
                query = json.loads(self.rfile.read(length))
                if not isinstance(query, dict):
                    raise AgentError("JSON object required")
                if not lock.acquire(blocking=False):
                    raise AgentError("Guest agent is busy", 429)
                try:
                    result = dispatch(self.path[1:], query)
                finally:
                    lock.release()
                status = 200
            except AgentError as error:
                status, result = error.status, {"error": str(error)}
            except Exception:
                status, result = 503, {"error": "Guest accessibility request failed."}
            body = json.dumps(result, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


def main():
    if "--request" in sys.argv:
        try:
            import gi
            gi.require_version("Atspi", "2.0")
            from gi.repository import Atspi
            Atspi.set_timeout(250, 1000)
            request = json.load(sys.stdin)
            root = Atspi.get_desktop(0)
            if root is None:
                raise AgentError("No accessibility desktop is available.", 503)
            operation = request["operation"]
            if operation == "tree":
                result = read_tree(root, request["query"], Atspi)
            elif operation == "invoke":
                result = invoke(root, request["query"])
            else:
                result = interact(root, operation, request["query"], Atspi)
        except Exception as error:
            result = {"error": str(error), "status": getattr(error, "status", 503)}
        print(json.dumps(result, ensure_ascii=False))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=17890)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    serve(parser.parse_args())


if __name__ == "__main__":
    main()
