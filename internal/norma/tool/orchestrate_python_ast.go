package tool

// orchestratePythonASTValidator enforces a strict allowlist over the script
// subset. It exposes validate(src, names) for reuse by the executor, which
// re-applies it before running a script. It is a shape check, not a sandbox.
const orchestratePythonASTValidator = `
import ast, json, sys, re

ALLOWED_CALLS = {"call", "ref", "note", "finish"}
DENIED_NAMES = {"eval", "exec", "compile", "open", "input", "__import__",
                "getattr", "setattr", "vars", "globals", "locals",
                "os", "sys", "subprocess", "socket", "pathlib", "shutil",
                "ctypes", "importlib", "while", "lambda",
                "__builtins__", "__name__", "__doc__", "__loader__"}
DENIED_TOOLS = {"bash", "read", "write", "edit", "multiedit", "glob", "grep",
                "ls", "webfetch", "web_fetch", "web_search", "todowrite",
                "askuserquestion", "monitor", "tasklist", "taskoutput",
                "taskstop", "orchestrate_python", "executeextratool",
                "searchextratools", "passive_recon"}
PATH_RE = re.compile(r"^\s*[A-Za-z]:[\\/]|^\s*/(etc|var|usr|home|tmp|Users|proc|dev|root|opt)\b|^\s*~|^\s*\.\.[\\/]|\\\\")

def check_expr(node, known):
    if isinstance(node, ast.Call):
        f = node.func
        if not isinstance(f, ast.Name) or f.id not in ALLOWED_CALLS:
            return "script:call:" + (f.id if isinstance(f, ast.Name) else "shape")
        if f.id == "call":
            if not node.args:
                return "script:call:missing_tool"
            first = node.args[0]
            if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
                return "script:call:tool_not_literal"
            name = first.value.lower()
            if name.startswith("shell_") or name in DENIED_TOOLS:
                return "script:tool:" + name
        if f.id == "ref":
            if len(node.args) != 1 or not isinstance(node.args[0], ast.Attribute) or node.args[0].attr != "seq":
                return "script:ref:arg"
            bad = check_expr(node.args[0].value, known)
            if bad: return bad
        if f.id == "finish":
            for kw in node.keywords:
                if kw.arg == "evidence":
                    if not isinstance(kw.value, (ast.List, ast.Tuple)):
                        return "script:evidence:shape"
                    for elem in kw.value.elts:
                        if not (isinstance(elem, ast.Call) and isinstance(elem.func, ast.Name) and elem.func.id == "ref"):
                            return "script:evidence:element"
        for kw in node.keywords:
            if kw.arg is None:
                return "script:kwargs:star"
            bad = check_expr(kw.value, known)
            if bad: return bad
        for arg in node.args:
            bad = check_expr(arg, known)
            if bad: return bad
        return ""
    if isinstance(node, ast.Name):
        if node.id in DENIED_NAMES or (node.id.startswith("__") and node.id.endswith("__")):
            return "script:name:" + node.id
        if node.id not in known:
            return "script:name:unknown:" + node.id
        return ""
    if isinstance(node, ast.Attribute):
        if node.attr != "seq":
            return "script:attr:" + node.attr
        return check_expr(node.value, known)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str) and PATH_RE.search(node.value):
            return "script:path"
        if not isinstance(node.value, (str, int, float, bool, type(None))):
            return "script:constant:type"
        return ""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for elem in node.elts:
            bad = check_expr(elem, known)
            if bad: return bad
        return ""
    if isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values):
            for elem in (key, value):
                bad = check_expr(elem, known)
                if bad: return bad
        return ""
    return "script:expr:" + type(node).__name__

def validate(src, names):
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return ["script:parse_error:" + str(e.lineno)]
    known = set(ALLOWED_CALLS)
    known.update(names)
    reasons = []
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
                reasons.append("script:assign:shape")
                continue
            bad = check_expr(stmt.value, known)
            if bad:
                reasons.append(bad)
                continue
            name = stmt.targets[0].id
            if name in ALLOWED_CALLS or name in DENIED_NAMES or name in known or (name.startswith("__") and name.endswith("__")):
                reasons.append("script:assign:name:" + name)
                continue
            known.add(name)
        elif isinstance(stmt, ast.Expr):
            bad = check_expr(stmt.value, known)
            if bad: reasons.append(bad)
        else:
            reasons.append("script:statement:" + type(stmt).__name__)
    return sorted(set(reasons))

if __name__ == "__main__":
    names = json.loads(sys.argv[1]) if len(sys.argv) > 1 else []
    print(json.dumps(validate(sys.stdin.read(), names)))
`
