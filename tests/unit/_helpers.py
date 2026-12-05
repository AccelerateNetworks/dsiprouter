"""Shared helpers for the unit tests (stdlib only)."""
import ast
import os
import re
import sys
import types

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
KAMCFG = os.path.join(REPO, 'kamailio', 'configs', 'kamailio.cfg')
STIRCFG = os.path.join(REPO, 'kamailio', 'configs', 'stir-shaken.cfg')
GUI = os.path.join(REPO, 'gui')


def load_functions(path, names, inject=None):
    """Exec only the named top-level functions/assignments of a module file.

    Lets pure helpers be tested without importing the whole module (which
    pulls in settings, the DB layer and Flask). `inject` supplies globals the
    extracted code expects (e.g. re, settings, requests)."""
    with open(path) as f:
        src = f.read()
    tree = ast.parse(src)
    wanted = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names:
            wanted.append(node)
        elif isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id in names for t in node.targets):
            wanted.append(node)
    missing = set(names) - {getattr(n, 'name', None) for n in wanted} - {
        t.id for n in wanted if isinstance(n, ast.Assign) for t in n.targets}
    if missing:
        raise LookupError(f'{path}: not found: {sorted(missing)}')
    ns = dict(inject or {})
    exec(compile(ast.Module(body=wanted, type_ignores=[]), path, 'exec'), ns)
    return types.SimpleNamespace(**{k: ns[k] for k in names})


def stub_module(name, **attrs):
    mod = types.ModuleType(name)
    mod.__dict__.update(attrs)
    sys.modules[name] = mod
    return mod


# ---------------------------------------------------------------- kamailio cfg
_DIRECTIVE = re.compile(r'^\s*#!(ifdef|ifndef|else|endif)\b(.*)$')


def preprocess_roles(text, role):
    """Keep only the WITH_ROLE_* branches for `role` ('LCR' or 'SBC'); all
    other preprocessor directives and lines pass through unchanged."""
    out, stack, active = [], [], True
    for line in text.split('\n'):
        m = _DIRECTIVE.match(line)
        if m and m.group(1) in ('ifdef', 'ifndef') and 'WITH_ROLE_' in m.group(2):
            want = m.group(2).strip() == f'WITH_ROLE_{role}'
            cond = want if m.group(1) == 'ifdef' else not want
            stack.append((True, active, cond))
            active = active and cond
            continue
        if m and m.group(1) in ('ifdef', 'ifndef'):
            stack.append((False, active, None))
        elif m and m.group(1) == 'else' and stack and stack[-1][0]:
            _, before, cond = stack[-1]
            active = before and not cond
            continue
        elif m and m.group(1) == 'endif' and stack:
            is_role, before, _ = stack.pop()
            if is_role:
                active = before
                continue
        if active:
            out.append(line)
    if stack:
        raise ValueError('unbalanced #!ifdef')
    return '\n'.join(out)


def extract_route(text, name):
    """Return the full `route[NAME] { ... }` block, or failure_route/
    onreply_route/branch_route[NAME] (brace-balanced, ignoring braces inside
    strings and comments)."""
    m = re.search(r'^(?:[a-z]+_)?route\[' + re.escape(name) + r'\]\s*\{', text, re.M)
    if not m:
        raise LookupError(name)
    i, depth, in_str = m.end() - 1, 0, False
    while i < len(text):
        c = text[i]
        if in_str:
            if c == '\\':
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == '#':
            i = text.index('\n', i)
            continue
        elif text.startswith('$(', i):
            # a transformation, $(var(x){re.subst,/([\\"])/\\\1/g}): its
            # braces are balanced and a '"' inside is not a string
            j, par = i + 1, 0
            while j < len(text):
                par += {'(': 1, ')': -1}.get(text[j], 0)
                if par == 0:
                    break
                j += 1
            i = j + 1
            continue
        elif c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                return text[m.start():i + 1]
        i += 1
    raise ValueError('unterminated route ' + name)


SQL_CALL = re.compile(r'\bsql_(?:x?query|query_async|pvquery)\s*\(\s*"[^"]*"\s*,((?:\s*"(?:[^"\\]|\\.)*")+)')
RAW_PV = re.compile(r'\$(?!\$)(?!\()[A-Za-z_]\w*(?:\([^)]*\))?')


def sql_statements(text):
    """(line, sql-argument-text) for every sql_* call, joining adjacent
    string literals the way Kamailio does. Comment lines are skipped."""
    for m in SQL_CALL.finditer(text):
        ls = text.rfind('\n', 0, m.start()) + 1
        if '#' in text[ls:m.start()]:
            continue
        yield text.count('\n', 0, m.start()) + 1, m.group(1)
