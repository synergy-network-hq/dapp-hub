"""Bounded, in-memory reader for the application-authenticated installer.

The caller supplies both digests and exact lengths in the short command, never
in the byte stream. Consume only the compressed source. The installation archive
or authorization wire follows on the original buffered stdin, without rewriting.
"""
import ast
import hashlib
import sys
import zlib


def _read_bootstrap(stream, compressed_size, compressed_hash, source_size, source_hash):
    packed = stream.read(compressed_size)
    if len(packed) != compressed_size or hashlib.sha256(packed).hexdigest() != compressed_hash:
        raise SystemExit("Authenticated bootstrap frame refused")
    codec = zlib.decompressobj()
    source = codec.decompress(packed, source_size + 1)
    if (len(source) != source_size or not codec.eof or codec.unused_data
            or codec.unconsumed_tail or hashlib.sha256(source).hexdigest() != source_hash):
        raise SystemExit("Authenticated bootstrap source refused")
    return source


_authorization_phase = "unentered"


def _observe_phase(phase):
    global _authorization_phase
    _authorization_phase = phase


def _authorization_diagnostic(error):
    phase = _authorization_phase if _authorization_phase in _PHASES else "unentered"
    reason = _REASONS.get(str(error))
    if reason is None:
        reason = {
            "AuthorizationStageBusy": "lock_busy",
            "FileNotFoundError": "filesystem_missing",
            "PermissionError": "filesystem_permission",
            "JSONDecodeError": "malformed_json",
            "KeyError": "missing_field",
            "TypeError": "type_error",
        }.get(type(error).__name__)
    if reason is None:
        reason = ("filesystem_error" if isinstance(error, OSError)
                  else "unclassified_refusal" if isinstance(error, ValueError)
                  else "unclassified_error")
    return {"phase": phase, "reason": reason}


def _observe_authorization(source):
    """Instrument statement boundaries, leaving every original statement intact."""
    tree = ast.parse(source)

    def one(nodes):
        values = list(nodes)
        if len(values) != 1:
            raise SystemExit("Ambiguous authenticated authorization stage")
        return values[0]

    def defines(node, name):
        return isinstance(node, ast.FunctionDef) and node.name == name

    def assigns(node, name):
        return (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name)

    def calls(node, name):
        return any((isinstance(expr.func, ast.Name) and expr.func.id == name)
                   or (isinstance(expr.func, ast.Attribute) and expr.func.attr == name)
                   for expr in ast.walk(node) if isinstance(expr, ast.Call))

    def uses(node, name):
        return any(isinstance(item, ast.Name) and item.id == name for item in ast.walk(node))

    def mark(body, phase, predicate):
        node = one(item for item in body if predicate(item))
        marker = ast.Expr(ast.Call(ast.Name("_observe_phase", ast.Load()),
                                   [ast.Constant(phase)], []))
        body.insert(body.index(node), ast.copy_location(marker, node))

    stage = one(f for f in tree.body if defines(f, "stage_engineering_authorization"))
    body = one(n.body for n in stage.body if isinstance(n, ast.Try)
               and calls(n, "authorization_lifecycle_lock"))
    change = one(n.body for n in body if isinstance(n, ast.Try) and calls(n, "copytree"))
    mark(stage.body, "entry", lambda n: isinstance(n, ast.Import)
         and any(alias.name == "ctypes" for alias in n.names))
    mark(stage.body, "engine", lambda n: isinstance(n, ast.Expr)
         and calls(n, "authenticate_installed_controller_engine"))
    for phase, function in (("lock", "authorization_lifecycle_lock"),
                            ("inventory", "control_inventory")):
        mark(body, phase, lambda n: isinstance(n, ast.Expr) and calls(n, function))
    for phase, name in (("reconciliation", "previous"), ("document", "doc"),
                        ("continuation", "continuation"), ("inputs", "inputs"),
                        ("audit", "consumed"), ("grants", "expired_grants"),
                        ("release", "selected"), ("receipt", "receipt_path"),
                        ("guest", "guest_manager"), ("requests", "seen"),
                        ("predecessor", "predecessor")):
        mark(body, phase, lambda n: assigns(n, name))
    mark(body, "pending", lambda n: isinstance(n, ast.Expr) and uses(n, "HOST_REMOVAL"))
    mark(body, "node", lambda n: isinstance(n, ast.If) and
         any(assigns(child, "status") for child in ast.walk(n)))
    mark(body, "quiescence", lambda n: isinstance(n, ast.If)
         and calls(n, "_assert_no_application_processes") and uses(n.test, "active"))
    mark(change, "copy", lambda n: isinstance(n, ast.Expr) and calls(n, "copytree"))
    mark(change, "input_exchange", lambda n: isinstance(n, ast.For) and uses(n.iter, "inputs"))
    mark(change, "grant_write", lambda n: isinstance(n, ast.For)
         and uses(n.target, "request") and uses(n.target, "key"))
    mark(change, "sync", lambda n: isinstance(n, ast.For) and calls(n.iter, "rglob")
         and calls(n, "fsync"))
    mark(change, "exchange", lambda n: assigns(n, "exchange"))
    mark(change, "verification", lambda n: assigns(n, "exchanged"))
    mark(change, "cleanup", lambda n: isinstance(n, ast.Expr) and calls(n, "rmtree"))

    main = one(f for f in tree.body if defines(f, "main"))
    branch = one(n for handler in ast.walk(main)
                 if isinstance(handler, ast.ExceptHandler) and handler.name == "error"
                 for n in ast.walk(handler) if isinstance(n, ast.If)
                 and any(isinstance(key, ast.Constant) and key.value == "--stage-engineering-authorization"
                         for key in ast.walk(n.test)))
    result = one(n for n in branch.body if assigns(n, "result"))
    diagnostic = ast.parse(
        "if sys.argv[1:] == ['--stage-engineering-authorization']:\n"
        "    result['error']['diagnostic'] = _authorization_diagnostic(error)"
    ).body[0]
    branch.body.insert(branch.body.index(result) + 1, ast.copy_location(diagnostic, result))
    return ast.fix_missing_locations(tree)


def _run_bootstrap(compressed_size, compressed_hash, source_size, source_hash):
    source = _read_bootstrap(sys.stdin.buffer, compressed_size, compressed_hash,
                             source_size, source_hash)
    program = (_observe_authorization(source)
               if sys.argv[1:] == ["--stage-engineering-authorization"] else source)
    exec(compile(program, "<authenticated-node-bootstrap>", "exec"), globals())
