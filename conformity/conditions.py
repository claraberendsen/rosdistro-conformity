"""REP 149 condition expressions: parse, check syntax, evaluate.

REP 149: the expression can consist of balanced parentheses, `and` / `or`, the comparison
operators == != < <= > >=, $variables (alphanumerics and underscores), literals
(alphanumerics, underscores, dashes), quoted literals, and whitespace. Variables and
literals are strings; the result is evaluated "as a Python interpreter would".
"""
import re

TOKEN = re.compile(r'''\s*(?:
    (?P<paren>[()])
  | (?P<op>==|!=|<=|>=|<|>)
  | (?P<var>\$[A-Za-z0-9_]+)
  | (?P<quoted>"[^"]*"|'[^']*')
  | (?P<word>[A-Za-z0-9_-]+)
)''', re.VERBOSE)


class ConditionError(ValueError):
    pass


def tokenize(text):
    tokens, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise ConditionError(f'unexpected {text[pos:pos + 10]!r}')
        pos = m.end()
        kind = m.lastgroup
        value = m.group(kind)
        if kind == 'word' and value in ('and', 'or'):
            kind = value
        tokens.append((kind, value))
    return tokens


def parse(text):
    """Syntax tree of a condition; ConditionError if it isn't valid REP 149 syntax."""
    tokens = tokenize(text)
    if not tokens:
        raise ConditionError('empty condition')
    pos = 0

    def peek():
        return tokens[pos][0] if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def expr():
        node = conj()
        while peek() == 'or':
            take()
            node = ('or', node, conj())
        return node

    def conj():
        node = comparison()
        while peek() == 'and':
            take()
            node = ('and', node, comparison())
        return node

    def comparison():
        node = atom()
        while peek() == 'op':
            op = take()[1]
            node = ('cmp', op, node, atom())
        return node

    def atom():
        kind = peek()
        if kind == 'paren' and tokens[pos][1] == '(':
            take()
            node = expr()
            if peek() != 'paren' or tokens[pos][1] != ')':
                raise ConditionError('unbalanced parenthesis')
            take()
            return node
        if kind in ('var', 'quoted', 'word'):
            k, v = take()
            return ('var', v[1:]) if k == 'var' else ('lit', v[1:-1] if k == 'quoted' else v)
        raise ConditionError('expected a value' if kind is None else f'unexpected {tokens[pos][1]!r}')

    node = expr()
    if pos != len(tokens):
        raise ConditionError(f'unexpected {tokens[pos][1]!r}')
    return node


OPS = {'==': lambda a, b: a == b, '!=': lambda a, b: a != b, '<': lambda a, b: a < b,
       '<=': lambda a, b: a <= b, '>': lambda a, b: a > b, '>=': lambda a, b: a >= b}


def evaluate(node, env):
    kind = node[0]
    if kind == 'or':
        return evaluate(node[1], env) or evaluate(node[2], env)
    if kind == 'and':
        return evaluate(node[1], env) and evaluate(node[2], env)
    if kind == 'cmp':
        return OPS[node[1]](evaluate(node[2], env), evaluate(node[3], env))
    if kind == 'var':
        return env.get(node[1], '')
    return node[1]


def active(condition, env):
    """True if a tag with this condition applies in env. An invalid condition counts
    as active (the policy reports it separately)."""
    if not condition:
        return True
    try:
        return bool(evaluate(parse(condition), env))
    except ConditionError:
        return True


def error(condition):
    """None if the condition is valid, else what's wrong with it."""
    try:
        parse(condition)
        return None
    except ConditionError as e:
        return str(e)


def ros2_env(distro):
    return {'ROS_VERSION': '2', 'ROS_DISTRO': distro, 'ROS_PYTHON_VERSION': '3'}
