"""Python scanner. The ast walk is the point: regex would miss fewer docstrings badly."""

import ast

from crypto_agility_lint.classify import classify_literal
from crypto_agility_lint.constants import CLASSICAL_SLOT_SIZES, KEY_SIZE_VALUES
from crypto_agility_lint.findings import line_text, make_finding
from crypto_agility_lint.models import Finding
from crypto_agility_lint.names import (
    name_is_algorithm_field,
    name_is_crypto_slot,
    name_is_key_size,
    name_is_version,
)
from crypto_agility_lint.sizes import buffer_message, key_size_cwe, key_size_message
from crypto_agility_lint.sql import find_tables

# attr lower-name -> (rule, canonical, extra cwe)
_HASHLIB: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "sha224": ("CAL001", "SHA-224", ()),
    "sha256": ("CAL001", "SHA-256", ()),
    "sha384": ("CAL001", "SHA-384", ()),
    "sha512": ("CAL001", "SHA-512", ()),
    "sha3_224": ("CAL001", "SHA3-224", ()),
    "sha3_256": ("CAL001", "SHA3-256", ()),
    "sha3_384": ("CAL001", "SHA3-384", ()),
    "sha3_512": ("CAL001", "SHA3-512", ()),
    "blake2b": ("CAL001", "BLAKE2b", ()),
    "blake2s": ("CAL001", "BLAKE2s", ()),
    "shake_128": ("CAL001", "SHAKE128", ()),
    "shake_256": ("CAL001", "SHAKE256", ()),
    "md5": ("CAL009", "MD5", ("CWE-328",)),
    "sha1": ("CAL009", "SHA-1", ("CWE-327", "CWE-328")),
    "md4": ("CAL009", "MD4", ("CWE-328",)),
    "md2": ("CAL009", "MD2", ("CWE-328",)),
}

_CONSTRUCTORS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "AES": ("CAL001", "AES", ()),
    "CHACHA20": ("CAL001", "ChaCha20", ()),
    "DES": ("CAL009", "DES", ("CWE-327",)),
    "TRIPLEDES": ("CAL009", "3DES", ("CWE-327",)),
    "BLOWFISH": ("CAL009", "Blowfish", ("CWE-327",)),
    "ARC2": ("CAL009", "RC2", ("CWE-327",)),
    "ARC4": ("CAL009", "RC4", ("CWE-327",)),
}

_CURVES: dict[str, tuple[str, tuple[str, ...]]] = {
    "SECP256R1": ("secp256r1", ()),
    "SECP384R1": ("secp384r1", ()),
    "SECP521R1": ("secp521r1", ()),
    "SECP256K1": ("secp256k1", ()),
    "SECP192R1": ("secp192r1", ("CWE-326",)),
    "PRIME256V1": ("prime256v1", ()),
    "PRIME192V1": ("prime192v1", ("CWE-326",)),
}

_MODES: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "MODE_ECB": ("CAL009", "ECB", ("CWE-327",)),
    "MODE_GCM": ("CAL001", "GCM", ()),
    "MODE_CBC": ("CAL001", "CBC", ()),
    "MODE_CTR": ("CAL001", "CTR", ()),
    "MODE_CCM": ("CAL001", "CCM", ()),
    "MODE_EAX": ("CAL001", "EAX", ()),
    "MODE_OFB": ("CAL001", "OFB", ()),
    "MODE_CFB": ("CAL001", "CFB", ()),
}


def scan_python(path: str, text: str) -> list[Finding]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    scanner = _Scanner(path, text)
    scanner.prepare(tree)
    scanner.visit(tree)
    return scanner.findings


class _Scanner(ast.NodeVisitor):
    def __init__(self, path: str, text: str) -> None:
        self.path = path
        self.text = text
        self.findings: list[Finding] = []
        self.parents: dict[ast.AST, ast.AST] = {}

    def prepare(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node

    def _add(
        self,
        rule_id: str,
        line: int,
        column: int,
        message: str,
        extra_cwe: tuple[str, ...] = (),
    ) -> None:
        self.findings.append(
            make_finding(
                rule_id,
                path=self.path,
                line=line,
                column=column,
                message=message,
                snippet=line_text(self.text, line),
                extra_cwe=extra_cwe,
            )
        )

    def _opts_out(self, node: ast.AST) -> bool:
        current: ast.AST | None = node
        while current is not None:
            if isinstance(current, ast.Call) and _call_opts_out(current):
                return True
            current = self.parents.get(current)
        return False

    def visit_Call(self, node: ast.Call) -> None:
        self._flag_call(node)
        size = _keyword_size(node)
        if size is not None:
            self._add(
                "CAL002",
                node.lineno,
                node.col_offset + 1,
                key_size_message(size),
                key_size_cwe(size),
            )
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        parent = self.parents.get(node)
        is_callee = isinstance(parent, ast.Call) and parent.func is node
        if not is_callee:
            self._flag_loaded_name(
                node.attr, node.lineno, node.col_offset + 1, owner=_owner_name(node.value)
            )
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._assignment(target, node.value, node.lineno, node.col_offset + 1)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._assignment(node.target, node.value, node.lineno, node.col_offset + 1)
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._class_shape(node)
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        raw = _as_text(node.value)
        if raw is None or _is_bare_string(node, self.parents):
            return
        opted_out = self._opts_out(node)
        line = getattr(node, "lineno", 1)
        column = getattr(node, "col_offset", 0) + 1
        for hit in classify_literal(raw):
            if opted_out and hit.rule_id == "CAL009":
                continue
            hit_line = line + raw[: hit.start].count("\n")
            self._add(hit.rule_id, hit_line, column, hit.message, hit.cwe)
        self._sql(raw, line)

    def _flag_call(self, node: ast.Call) -> None:
        owner, attr = _split_call(node.func)
        if attr is None:
            return
        column = node.col_offset + 1
        if _flag_hashlib(self, attr, owner, node, column):
            return
        upper = attr.upper()
        if upper in _CONSTRUCTORS:
            rule_id, canonical, cwe = _CONSTRUCTORS[upper]
            self._constructor(rule_id, canonical, cwe, node.lineno, column)
            return
        if attr == "new" and owner and owner.upper() in _CONSTRUCTORS:
            rule_id, canonical, cwe = _CONSTRUCTORS[owner.upper()]
            self._constructor(rule_id, canonical, cwe, node.lineno, column)
            return
        self._flag_loaded_name(attr, node.lineno, column, owner=owner)
        if owner and owner.lower() == "rsa" and attr.lower() == "generate":
            self._positional_size(node)

    def _constructor(
        self,
        rule_id: str,
        canonical: str,
        cwe: tuple[str, ...],
        line: int,
        column: int,
    ) -> None:
        if rule_id == "CAL009":
            message = (
                f"{canonical} is constructed directly. Replace the primitive; "
                "do not only move the call into a policy module."
            )
        else:
            message = f"{canonical} is chosen by a constructor outside the policy module."
        self._add(rule_id, line, column, message, cwe)

    def _flag_loaded_name(
        self,
        attr: str,
        line: int,
        column: int,
        owner: str | None,
    ) -> None:
        curve = _CURVES.get(attr.upper())
        if curve is not None:
            canonical, cwe = curve
            weak = " That curve is under the 224-bit floor in SP 800-131A Rev. 2." if cwe else ""
            self._add(
                "CAL003",
                line,
                column,
                f"Curve {canonical} is hard-coded via {attr}.{weak} "
                "Pass a curve name from the policy module.",
                cwe,
            )
            return
        mode = _MODES.get(attr.upper())
        if mode is None and owner and owner.lower() == "modes" and attr.upper() == "ECB":
            mode = ("CAL009", "ECB", ("CWE-327",))
        if mode is None:
            return
        rule_id, canonical, cwe = mode
        if rule_id == "CAL009":
            message = (
                f"Mode {canonical} is hard-coded. ECB leaks equality of blocks; "
                "pick another mode and name it in policy."
            )
        else:
            message = (
                f"Mode {canonical} is hard-coded on the call. Take the mode from the policy module."
            )
        self._add(rule_id, line, column, message, cwe)

    def _positional_size(self, node: ast.Call) -> None:
        if not node.args:
            return
        arg = node.args[0]
        if (
            isinstance(arg, ast.Constant)
            and isinstance(arg.value, int)
            and arg.value in KEY_SIZE_VALUES
        ):
            self._add(
                "CAL002",
                arg.lineno,
                arg.col_offset + 1,
                key_size_message(arg.value),
                key_size_cwe(arg.value),
            )

    def _assignment(self, target: ast.AST, value: ast.AST, line: int, column: int) -> None:
        if not isinstance(target, ast.Name):
            return
        if (
            isinstance(value, ast.Constant)
            and isinstance(value.value, int)
            and name_is_key_size(target.id)
            and value.value in KEY_SIZE_VALUES
        ):
            self._add(
                "CAL002", line, column, key_size_message(value.value), key_size_cwe(value.value)
            )
        size = _alloc_size(value)
        if size is not None and name_is_crypto_slot(target.id):
            self._add("CAL006", line, column, buffer_message(target.id, size))
        width = _keyword_int(value, {"max_length", "length"})
        if width in CLASSICAL_SLOT_SIZES and name_is_crypto_slot(target.id):
            self._add("CAL006", line, column, buffer_message(target.id, width))

    def _class_shape(self, node: ast.ClassDef) -> None:
        fields: list[tuple[str, ast.AST | None]] = []
        schema = _is_schema_class(node)
        wire = _is_wire_class(node) and not schema
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                fields.append((stmt.target.id, stmt.value))
            elif isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        fields.append((target.id, stmt.value))
        names = [name for name, _ in fields]
        if any(name_is_version(name) for name in names):
            return
        has_alg = any(name_is_algorithm_field(name) for name in names)
        has_slot = any(name_is_crypto_slot(name) for name in names)
        if schema and (has_alg or has_slot):
            self._add(
                "CAL007",
                node.lineno,
                node.col_offset + 1,
                (
                    f"Schema {node.name} stores an algorithm or cryptographic "
                    "value without a version field."
                ),
            )
        elif wire and has_alg and has_slot:
            self._add(
                "CAL008",
                node.lineno,
                node.col_offset + 1,
                (
                    f"Wire type {node.name} carries an algorithm and a cryptographic "
                    "value without a version field."
                ),
            )

    def _sql(self, raw: str, line: int) -> None:
        for table in find_tables(raw):
            hit_line = line + raw[: table.start].count("\n")
            if table.missing_version:
                self._add(
                    "CAL007",
                    hit_line,
                    1,
                    (
                        f"Table {table.name} stores an algorithm or cryptographic "
                        "value without a version column."
                    ),
                )
            for name, size in table.fixed_slots:
                self._add("CAL006", hit_line, 1, buffer_message(name, size))


def _flag_hashlib(
    scanner: _Scanner,
    attr: str,
    owner: str | None,
    node: ast.Call,
    column: int,
) -> bool:
    spec = _HASHLIB.get(attr.lower())
    if spec is None:
        return False
    if owner is not None and owner.lower() not in {"hashlib", "hashes"}:
        return False
    rule_id, canonical, cwe = spec
    if rule_id == "CAL009" and scanner._opts_out(node):
        return True
    if rule_id == "CAL009":
        message = (
            f"{canonical} is constructed directly. Replace the primitive; "
            "do not only move the call into a policy module."
        )
    else:
        message = (
            f"{canonical} is chosen by a constructor outside the policy module. "
            "Call hashlib.new with a name that comes from policy."
        )
    scanner._add(rule_id, node.lineno, column, message, cwe)
    return True


def _split_call(func: ast.AST) -> tuple[str | None, str | None]:
    if isinstance(func, ast.Name):
        return None, func.id
    if isinstance(func, ast.Attribute):
        return _owner_name(func.value), func.attr
    return None, None


def _owner_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _call_opts_out(node: ast.Call) -> bool:
    for keyword in node.keywords:
        if keyword.arg != "usedforsecurity":
            continue
        if isinstance(keyword.value, ast.Constant) and keyword.value.value is False:
            return True
    return False


def _keyword_size(node: ast.Call) -> int | None:
    for keyword in node.keywords:
        if keyword.arg is None or not name_is_key_size(keyword.arg):
            continue
        if (
            isinstance(keyword.value, ast.Constant)
            and isinstance(keyword.value.value, int)
            and keyword.value.value in KEY_SIZE_VALUES
        ):
            return keyword.value.value
    return None


def _keyword_int(node: ast.AST, names: set[str]) -> int | None:
    if not isinstance(node, ast.Call):
        return None
    for keyword in node.keywords:
        if (
            keyword.arg in names
            and isinstance(keyword.value, ast.Constant)
            and isinstance(keyword.value.value, int)
        ):
            return keyword.value.value
    return None


def _alloc_size(node: ast.AST) -> int | None:
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
        return None
    if node.func.id not in {"bytearray", "bytes"} or len(node.args) != 1 or node.keywords:
        return None
    arg = node.args[0]
    if (
        isinstance(arg, ast.Constant)
        and isinstance(arg.value, int)
        and arg.value in CLASSICAL_SLOT_SIZES
    ):
        return arg.value
    return None


def _as_text(value: object) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        try:
            return value.decode("ascii")
        except UnicodeDecodeError:
            return None
    return None


def _is_bare_string(node: ast.Constant, parents: dict[ast.AST, ast.AST]) -> bool:
    parent = parents.get(node)
    return isinstance(parent, ast.Expr)


def _base_names(node: ast.ClassDef) -> set[str]:
    names: set[str] = set()
    for base in node.bases:
        if isinstance(base, ast.Name):
            names.add(base.id)
        elif isinstance(base, ast.Attribute):
            names.add(base.attr)
    return names


def _decorator_names(node: ast.ClassDef) -> set[str]:
    names: set[str] = set()
    for deco in node.decorator_list:
        target = deco.func if isinstance(deco, ast.Call) else deco
        if isinstance(target, ast.Name):
            names.add(target.id)
        elif isinstance(target, ast.Attribute):
            names.add(target.attr)
    return names


def _is_schema_class(node: ast.ClassDef) -> bool:
    if "Model" in _base_names(node):
        return True
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        func = child.func
        if isinstance(func, ast.Name) and func.id in {"Column", "mapped_column"}:
            return True
        if (
            isinstance(func, ast.Attribute)
            and func.attr in {"Column", "mapped_column", "CharField", "BinaryField"}
            and isinstance(func.value, ast.Name)
            and func.value.id == "models"
        ):
            return True
    return False


def _is_wire_class(node: ast.ClassDef) -> bool:
    if "dataclass" in _decorator_names(node):
        return True
    return bool(_base_names(node).intersection({"BaseModel", "NamedTuple"}))
