#!/usr/bin/env python3
"""Linux AT-SPI bridge. HTTPS at runtime; no SSH dependency. MIT licensed."""
import argparse
import hashlib
import hmac
import json
import os
import pwd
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
        result["states"] = [state.value_nick for state in states if state.value_nick in (
            "focused", "enabled", "showing", "visible", "checked", "selected", "editable", "expanded", "defunct")]
        component = obj.get_component_iface()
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
        raise AgentError("This object has no accessibility actions. Use a screenshot click.")
    names = [action.get_action_name(i) for i in range(action.get_n_actions())]
    if query.get("action") not in names:
        raise AgentError("Unknown accessibility action. Read the actions field again.")
    if not action.do_action(names.index(query["action"])):
        raise AgentError("The application rejected the accessibility action.", 409)
    return {"invoked": True, "path": query["path"], "nodeId": query["nodeId"], "action": query["action"]}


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


def dispatch(operation, query):
    session = graphical_session()
    if operation == "health":
        return {"available": True, "provider": "atspi", "protocolVersion": 2, "session": session}
    if operation not in ("tree", "invoke"):
        raise AgentError("Unknown operation.", 404)
    user = pwd.getpwuid(session["uid"]).pw_name
    environment = {**os.environ, "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{session['uid']}/bus", "XDG_RUNTIME_DIR": f"/run/user/{session['uid']}", "WEB_CONTROL_SESSION_ID": session['id']}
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
                if self.path not in ("/tree", "/invoke", "/health"):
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
            result = read_tree(root, request["query"], Atspi) if operation == "tree" else invoke(root, request["query"])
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
