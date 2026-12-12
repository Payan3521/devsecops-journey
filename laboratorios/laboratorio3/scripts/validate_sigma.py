#!/usr/bin/env python3
"""Validador básico de reglas Sigma del Laboratorio 3.

Hace dos cosas:
1. Comprueba que cada YAML tenga los campos mínimos de una regla Sigma.
2. Prueba el matching de las reglas contra eventos JSONL de ejemplo.

No sustituye a un motor Sigma completo (pySigma/sigmac): solo implementa
los modificadores y condiciones usadas en este laboratorio. Si PyYAML está
instalado lo usa para parsear; si no, usa un parser mínimo incluido.
"""

from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import json
import re
import sys
import uuid
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

try:  # PyYAML es opcional: el laboratorio debe funcionar sin dependencias.
    import yaml as pyyaml  # type: ignore
except ImportError:  # pragma: no cover - depende del entorno
    pyyaml = None


LAB_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES = LAB_ROOT / "sigma"
DEFAULT_EVENTS = LAB_ROOT / "evidencias" / "logs-simulados.jsonl"

REQUIRED_FIELDS = (
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "logsource",
    "detection",
    "falsepositives",
    "level",
    "tags",
    "x-lab3-id",
)
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
VALID_STATUS = {"stable", "test", "experimental", "deprecated", "unsupported"}
LAB_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
AGG_RE = re.compile(
    r"^count\(\s*([^)]*)\s*\)\s+by\s+([A-Za-z0-9_.]+)\s*(>=|>|<=|<|==)\s*(\d+)$",
    re.IGNORECASE,
)
TIMEFRAME_RE = re.compile(r"^(\d+)([smhd])$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Parser YAML mínimo (subconjunto usado por las reglas del laboratorio)
# ---------------------------------------------------------------------------

class MiniYAML:
    """Parser de un subconjunto de YAML: mapas, listas y escalares simples."""

    def __init__(self, text: str) -> None:
        self.lines: List[Tuple[int, str]] = []
        for raw in text.splitlines():
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            if raw.strip() in {"---", "..."}:
                continue
            if "\t" in raw[: len(raw) - len(raw.lstrip())]:
                raise ValueError("no se permiten tabulaciones en la indentación")
            indent = len(raw) - len(raw.lstrip(" "))
            content = self._strip_comment(raw.lstrip(" ")).rstrip()
            if content:
                self.lines.append((indent, content))
        self.index = 0

    @staticmethod
    def _strip_comment(text: str) -> str:
        quote: Optional[str] = None
        out: List[str] = []
        i = 0
        while i < len(text):
            ch = text[i]
            if quote:
                out.append(ch)
                if quote == "'" and ch == "'":
                    if i + 1 < len(text) and text[i + 1] == "'":
                        out.append(text[i + 1])
                        i += 2
                        continue
                    quote = None
                elif quote == '"' and ch == '"' and (i == 0 or text[i - 1] != "\\"):
                    quote = None
                i += 1
                continue
            if ch in {"'", '"'}:
                quote = ch
                out.append(ch)
            elif ch == "#" and (i == 0 or text[i - 1].isspace()):
                break
            else:
                out.append(ch)
            i += 1
        return "".join(out)

    def parse(self) -> Any:
        if not self.lines:
            return {}
        value = self._parse_block(self.lines[0][0])
        if self.index != len(self.lines):
            indent, content = self.lines[self.index]
            raise ValueError(f"contenido inesperado en la línea con indentación {indent}: {content}")
        return value

    def _parse_block(self, indent: int) -> Any:
        if self.index >= len(self.lines):
            return None
        if self.lines[self.index][1].startswith("- "):
            return self._parse_list(indent)
        return self._parse_map(indent)

    def _parse_map(self, indent: int) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        while self.index < len(self.lines):
            line_indent, content = self.lines[self.index]
            if line_indent < indent:
                break
            if line_indent > indent:
                raise ValueError(f"indentación inconsistente: {content}")
            if content.startswith("- "):
                break
            if ":" not in content:
                raise ValueError(f"se esperaba 'clave: valor': {content}")
            key, _, rest = content.partition(":")
            key = key.strip()
            rest = rest.strip()
            if not key:
                raise ValueError("clave vacía")
            if key in result:
                raise ValueError(f"clave duplicada: {key}")
            self.index += 1
            if rest == "":
                if self.index < len(self.lines) and self.lines[self.index][0] > indent:
                    result[key] = self._parse_block(self.lines[self.index][0])
                else:
                    result[key] = None
            else:
                result[key] = self._parse_scalar(rest)
        return result

    def _parse_list(self, indent: int) -> List[Any]:
        result: List[Any] = []
        while self.index < len(self.lines):
            line_indent, content = self.lines[self.index]
            if line_indent < indent:
                break
            if line_indent > indent:
                raise ValueError(f"indentación inconsistente en lista: {content}")
            if not content.startswith("- "):
                break
            item = content[2:].strip()
            self.index += 1
            if item == "":
                if self.index < len(self.lines) and self.lines[self.index][0] > indent:
                    result.append(self._parse_block(self.lines[self.index][0]))
                else:
                    result.append(None)
            elif re.match(r"^[^:]+:\s", item) or item.endswith(":"):
                raise ValueError("no se soportan mapas dentro de listas en este parser mínimo")
            else:
                result.append(self._parse_scalar(item))
        return result

    def _parse_scalar(self, value: str) -> Any:
        value = value.strip()
        if value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            if not inner:
                return []
            return [self._parse_scalar(part) for part in self._split_inline(inner)]
        if value.startswith("'") and value.endswith("'"):
            return value[1:-1].replace("''", "'")
        if value.startswith('"') and value.endswith('"'):
            return json.loads(value)
        low = value.lower()
        if low in {"true", "false"}:
            return low == "true"
        if low in {"null", "~"}:
            return None
        if re.fullmatch(r"-?\d+", value):
            return int(value)
        return value

    @staticmethod
    def _split_inline(value: str) -> List[str]:
        parts: List[str] = []
        start = 0
        quote: Optional[str] = None
        for i, ch in enumerate(value):
            if quote:
                if ch == quote and (quote == "'" or i == 0 or value[i - 1] != "\\"):
                    quote = None
            elif ch in {"'", '"'}:
                quote = ch
            elif ch == ",":
                parts.append(value[start:i].strip())
                start = i + 1
        parts.append(value[start:].strip())
        return parts


def load_yaml(path: Path) -> Tuple[Any, str]:
    text = path.read_text(encoding="utf-8")
    if pyyaml is not None:
        return pyyaml.safe_load(text), "PyYAML"
    return MiniYAML(text).parse(), "parser mínimo"


# ---------------------------------------------------------------------------
# Utilidades de eventos y matching
# ---------------------------------------------------------------------------

def flatten(value: Any, prefix: str = "") -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    if isinstance(value, dict):
        for key, child in value.items():
            full = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(child, dict):
                result.update(flatten(child, full))
            else:
                result[full] = child
    elif prefix:
        result[prefix] = value
    return result


def get_field(event: Dict[str, Any], field: str) -> Any:
    return event.get(field)


def parse_timestamp(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_timeframe(value: Any) -> Optional[int]:
    if value is None:
        return None
    match = TIMEFRAME_RE.fullmatch(str(value).strip())
    if not match:
        raise ValueError(f"timeframe inválido: {value!r}")
    amount = int(match.group(1))
    unit = match.group(2).lower()
    return amount * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def parse_field(key: str) -> Tuple[str, Set[str]]:
    pieces = key.split("|")
    return pieces[0], {piece.lower() for piece in pieces[1:]}


def equal_value(actual: Any, expected: Any, cased: bool) -> bool:
    if isinstance(actual, bool) or isinstance(expected, bool):
        return actual is expected
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        return actual == expected
    if cased:
        return str(actual) == str(expected)
    return str(actual).lower() == str(expected).lower()


def match_single(actual: Any, expected: Any, modifiers: Set[str]) -> bool:
    if "exists" in modifiers:
        exists = actual is not None
        wanted = expected if isinstance(expected, bool) else str(expected).lower() == "true"
        return exists is wanted

    if actual is None:
        return False

    if "cidr" in modifiers:
        networks = expected if isinstance(expected, list) else [expected]
        try:
            address = ipaddress.ip_address(str(actual))
        except ValueError:
            return False
        for network in networks:
            try:
                if address in ipaddress.ip_network(str(network), strict=False):
                    return True
            except ValueError:
                continue
        return False

    cased = "cased" in modifiers

    if "re" in modifiers:
        flags = 0 if cased else re.IGNORECASE
        try:
            return re.search(str(expected), str(actual), flags) is not None
        except re.error:
            return False

    actual_text = str(actual)
    expected_text = str(expected)
    if "contains" in modifiers:
        haystack = actual_text if cased else actual_text.lower()
        needle = expected_text if cased else expected_text.lower()
        return needle in haystack
    if "startswith" in modifiers:
        haystack = actual_text if cased else actual_text.lower()
        needle = expected_text if cased else expected_text.lower()
        return haystack.startswith(needle)
    if "endswith" in modifiers:
        haystack = actual_text if cased else actual_text.lower()
        needle = expected_text if cased else expected_text.lower()
        return haystack.endswith(needle)
    return equal_value(actual, expected, cased)


def match_field(key: str, expected: Any, event: Dict[str, Any]) -> bool:
    field, modifiers = parse_field(key)
    actual = get_field(event, field)

    if "exists" in modifiers:
        return match_single(actual, expected, modifiers)

    if isinstance(expected, list):
        if "all" in modifiers:
            return all(match_single(actual, item, modifiers - {"all"}) for item in expected)
        if not expected:
            return False
        return any(match_single(actual, item, modifiers) for item in expected)
    return match_single(actual, expected, modifiers)


def match_selection(selection: Dict[str, Any], event: Dict[str, Any]) -> bool:
    if not isinstance(selection, dict) or not selection:
        return False
    return all(match_field(key, value, event) for key, value in selection.items())


# ---------------------------------------------------------------------------
# Condiciones Sigma
# ---------------------------------------------------------------------------

TOKEN_RE = re.compile(r"[A-Za-z0-9_.*\-]+")


def tokenize(expression: str) -> List[str]:
    tokens: List[str] = []
    index = 0
    while index < len(expression):
        ch = expression[index]
        if ch.isspace():
            index += 1
        elif ch in "()":
            tokens.append(ch)
            index += 1
        else:
            match = TOKEN_RE.match(expression, index)
            if not match:
                raise ValueError(f"token inválido en la condición: {expression[index:]!r}")
            token = match.group(0)
            if token.lower() in {"and", "or", "not", "of", "all", "them"}:
                token = token.lower()
            tokens.append(token)
            index = match.end()
    return tokens


class ConditionParser:
    def __init__(self, tokens: List[str]) -> None:
        self.tokens = tokens
        self.index = 0

    def peek(self) -> Optional[str]:
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise ValueError("condición incompleta")
        self.index += 1
        return token

    def parse(self) -> Tuple[Any, ...]:
        node = self.parse_or()
        if self.index != len(self.tokens):
            raise ValueError(f"token inesperado: {self.peek()!r}")
        return node

    def parse_or(self) -> Tuple[Any, ...]:
        node = self.parse_and()
        while self.peek() == "or":
            self.take()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self) -> Tuple[Any, ...]:
        node = self.parse_not()
        while self.peek() == "and":
            self.take()
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self) -> Tuple[Any, ...]:
        if self.peek() == "not":
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self) -> Tuple[Any, ...]:
        token = self.peek()
        if token is None:
            raise ValueError("condición incompleta")
        if token == "(":
            self.take()
            node = self.parse_or()
            if self.take() != ")":
                raise ValueError("falta cerrar paréntesis")
            return node
        if token.isdigit() or token == "all":
            if self.index + 1 >= len(self.tokens) or self.tokens[self.index + 1] != "of":
                raise ValueError(f"se esperaba 'of' después de {token!r}")
            self.take()
            self.take()
            target = self.take()
            return ("quant", token, target)
        if token in {"and", "or", "not", "of", "them"}:
            raise ValueError(f"token inesperado: {token!r}")
        self.take()
        return ("ref", token)


def collect_refs(node: Tuple[Any, ...]) -> Tuple[Set[str], Set[str]]:
    kind = node[0]
    if kind == "ref":
        return {node[1]}, set()
    if kind == "quant":
        return set(), ({node[2]} if node[2] != "them" else set())
    if kind == "not":
        return collect_refs(node[1])
    if kind in {"and", "or"}:
        left_refs, left_patterns = collect_refs(node[1])
        right_refs, right_patterns = collect_refs(node[2])
        return left_refs | right_refs, left_patterns | right_patterns
    return set(), set()


def eval_condition(node: Tuple[Any, ...], selections: Dict[str, bool]) -> bool:
    kind = node[0]
    if kind == "ref":
        return selections.get(node[1], False)
    if kind == "not":
        return not eval_condition(node[1], selections)
    if kind == "and":
        return eval_condition(node[1], selections) and eval_condition(node[2], selections)
    if kind == "or":
        return eval_condition(node[1], selections) or eval_condition(node[2], selections)
    if kind == "quant":
        count, target = node[1], node[2]
        names = list(selections) if target == "them" else [
            name for name in selections if fnmatch.fnmatchcase(name, target)
        ]
        results = [selections[name] for name in names]
        if count == "all":
            return bool(results) and all(results)
        try:
            needed = int(count)
        except ValueError:
            raise ValueError(f"cantidad inválida en 'of': {count!r}")
        return sum(results) >= needed
    raise ValueError(f"nodo de condición desconocido: {kind}")


def split_aggregation(condition: str) -> Tuple[str, Optional[str]]:
    if "|" not in condition:
        return condition.strip(), None
    base, aggregation = condition.split("|", 1)
    return base.strip(), aggregation.strip()


def compare_count(count: int, operator: str, threshold: int) -> bool:
    if operator == ">":
        return count > threshold
    if operator == ">=":
        return count >= threshold
    if operator == "<":
        return count < threshold
    if operator == "<=":
        return count <= threshold
    if operator == "==":
        return count == threshold
    raise ValueError(f"operador no soportado: {operator}")


def apply_aggregation(
    aggregation: str,
    indices: List[int],
    events: List[Dict[str, Any]],
    timeframe: Any,
) -> Set[int]:
    match = AGG_RE.fullmatch(aggregation)
    if not match:
        raise ValueError(f"agregación no soportada: {aggregation!r}")
    group_field = match.group(2)
    operator = match.group(3)
    threshold = int(match.group(4))
    seconds = parse_timeframe(timeframe)

    groups: Dict[str, List[int]] = defaultdict(list)
    for index in indices:
        value = get_field(events[index], group_field)
        if value is not None:
            groups[str(value)].append(index)

    selected: Set[int] = set()
    for group_indices in groups.values():
        if seconds is None:
            if compare_count(len(group_indices), operator, threshold):
                selected.update(group_indices)
            continue

        timed: List[Tuple[datetime, int]] = []
        for index in group_indices:
            timestamp = parse_timestamp(events[index].get("@timestamp"))
            if timestamp is not None:
                timed.append((timestamp, index))
        timed.sort(key=lambda item: item[0])
        for start, _ in timed:
            end = start + timedelta(seconds=seconds)
            window = [index for timestamp, index in timed if start <= timestamp < end]
            if compare_count(len(window), operator, threshold):
                selected.update(window)
    return selected


# ---------------------------------------------------------------------------
# Validación de reglas
# ---------------------------------------------------------------------------

def validate_rule(rule: Any, path: Path) -> List[str]:
    errors: List[str] = []
    if not isinstance(rule, dict):
        return ["el documento YAML no es un mapa"]

    for field in REQUIRED_FIELDS:
        if field not in rule:
            errors.append(f"falta el campo obligatorio '{field}'")
    if errors:
        return errors

    for field in ("title", "description", "author", "x-lab3-id"):
        if not isinstance(rule[field], str) or not rule[field].strip():
            errors.append(f"'{field}' debe ser una cadena no vacía")

    try:
        uuid.UUID(str(rule["id"]))
    except (ValueError, TypeError, AttributeError):
        errors.append("'id' debe ser un UUID válido")

    if rule["status"] not in VALID_STATUS:
        errors.append(f"'status' inválido: {rule['status']!r}")

    raw_date = rule["date"]
    if isinstance(raw_date, date):
        pass
    elif isinstance(raw_date, str) and DATE_RE.fullmatch(raw_date):
        try:
            datetime.strptime(raw_date, "%Y-%m-%d")
        except ValueError:
            errors.append(f"'date' no es una fecha real: {raw_date!r}")
    else:
        errors.append("'date' debe tener formato YYYY-MM-DD")

    if not LAB_ID_RE.fullmatch(str(rule["x-lab3-id"])):
        errors.append("'x-lab3-id' debe ser un slug en minúsculas (a-z, 0-9, guiones)")

    logsource = rule["logsource"]
    if not isinstance(logsource, dict) or not any(
        key in logsource for key in ("category", "product", "service")
    ):
        errors.append("'logsource' debe ser un mapa con category, product o service")

    tags = rule["tags"]
    if not isinstance(tags, list) or not tags or not all(isinstance(tag, str) for tag in tags):
        errors.append("'tags' debe ser una lista no vacía de cadenas")
    elif not any(tag.startswith("attack.") for tag in tags):
        errors.append("'tags' debe incluir al menos una táctica o técnica ATT&CK")

    falsepositives = rule["falsepositives"]
    if not isinstance(falsepositives, list) or not falsepositives:
        errors.append("'falsepositives' debe ser una lista no vacía")

    if rule["level"] not in VALID_LEVELS:
        errors.append(f"'level' inválido: {rule['level']!r}")

    references = rule.get("references")
    if references is not None and (
        not isinstance(references, list) or not all(isinstance(item, str) for item in references)
    ):
        errors.append("'references' debe ser una lista de cadenas")

    detection = rule["detection"]
    if not isinstance(detection, dict):
        errors.append("'detection' debe ser un mapa")
        return errors
    condition = detection.get("condition")
    if not isinstance(condition, str) or not condition.strip():
        errors.append("'detection.condition' debe ser una cadena no vacía")
        return errors

    selections = {
        key: value for key, value in detection.items() if key != "condition"
    }
    if not selections:
        errors.append("'detection' debe incluir al menos una selección")
    for name, selection in selections.items():
        if not isinstance(selection, dict) or not selection:
            errors.append(f"la selección '{name}' debe ser un mapa no vacío")

    try:
        base_condition, aggregation = split_aggregation(condition)
        ast = ConditionParser(tokenize(base_condition)).parse()
        refs, patterns = collect_refs(ast)
        for ref in refs:
            if ref not in selections:
                errors.append(f"la condición referencia una selección inexistente: '{ref}'")
        for pattern in patterns:
            if not any(fnmatch.fnmatchcase(name, pattern) for name in selections):
                errors.append(f"la condición no encuentra selecciones para el patrón: '{pattern}'")
        if aggregation is not None:
            match = AGG_RE.fullmatch(aggregation)
            if not match:
                errors.append(f"agregación no soportada: '{aggregation}'")
            elif "timeframe" not in rule:
                errors.append("una condición con agregación debe declarar 'timeframe'")
            else:
                parse_timeframe(rule["timeframe"])
    except ValueError as exc:
        errors.append(f"condición inválida: {exc}")

    return errors


def evaluate_rule(rule: Dict[str, Any], events: List[Dict[str, Any]]) -> Set[int]:
    detection = rule["detection"]
    base_condition, aggregation = split_aggregation(detection["condition"])
    ast = ConditionParser(tokenize(base_condition)).parse()

    matched: List[int] = []
    for index, event in enumerate(events):
        selections = {
            name: match_selection(selection, event)
            for name, selection in detection.items()
            if name != "condition"
        }
        if eval_condition(ast, selections):
            matched.append(index)

    if aggregation is not None:
        return apply_aggregation(aggregation, matched, events, rule.get("timeframe"))
    return set(matched)


# ---------------------------------------------------------------------------
# Carga de archivos
# ---------------------------------------------------------------------------

def collect_rule_files(paths: Iterable[Path]) -> List[Path]:
    files: List[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(sorted(path.glob("*.yml")))
            files.extend(sorted(path.glob("*.yaml")))
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(f"no existe la ruta de reglas: {path}")
    unique: List[Path] = []
    seen: Set[Path] = set()
    for path in files:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)
    return unique


def load_events(path: Path) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{number}: JSON inválido: {exc}") from exc
            if not isinstance(raw, dict):
                raise ValueError(f"{path}:{number}: el evento debe ser un objeto JSON")
            event = flatten(raw)
            if "@timestamp" not in event:
                raise ValueError(f"{path}:{number}: falta '@timestamp'")
            if parse_timestamp(event["@timestamp"]) is None:
                raise ValueError(f"{path}:{number}: '@timestamp' no es ISO 8601")
            events.append(event)
    if not events:
        raise ValueError(f"no hay eventos en {path}")
    return events


def relative(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(LAB_ROOT))
    except ValueError:
        return str(path)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Valida reglas Sigma del Laboratorio 3 y las prueba contra eventos JSONL."
    )
    parser.add_argument(
        "rules",
        nargs="*",
        default=[str(DEFAULT_RULES)],
        help="archivos o directorios de reglas (por defecto: sigma/)",
    )
    parser.add_argument(
        "--events",
        default=str(DEFAULT_EVENTS),
        help="archivo JSONL de eventos (por defecto: evidencias/logs-simulados.jsonl)",
    )
    args = parser.parse_args()

    rule_paths = [Path(item) for item in args.rules]
    try:
        rule_files = collect_rule_files(rule_paths)
        events = load_events(Path(args.events))
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    if not rule_files:
        print("[ERROR] no se encontraron reglas .yml/.yaml", file=sys.stderr)
        return 1

    print("== Validación Sigma · Laboratorio 3 ==")
    print(f"Cargador YAML: {'PyYAML' if pyyaml is not None else 'parser mínimo (PyYAML no instalado)'}")
    print(f"Reglas encontradas: {len(rule_files)}")
    print()

    valid_rules: List[Dict[str, Any]] = []
    seen_ids: Set[str] = set()
    seen_uuid: Set[str] = set()
    schema_errors = 0

    for path in rule_files:
        try:
            rule, _ = load_yaml(path)
        except Exception as exc:  # YAML inválido
            print(f"[ERROR] {relative(path)}: YAML inválido: {exc}")
            schema_errors += 1
            continue

        errors = validate_rule(rule, path)
        if isinstance(rule, dict):
            lab_id = str(rule.get("x-lab3-id", ""))
            rule_uuid = str(rule.get("id", ""))
            if lab_id and lab_id in seen_ids:
                errors.append(f"'x-lab3-id' duplicado: {lab_id}")
            if rule_uuid and rule_uuid in seen_uuid:
                errors.append(f"'id' duplicado: {rule_uuid}")
            if lab_id:
                seen_ids.add(lab_id)
            if rule_uuid:
                seen_uuid.add(rule_uuid)

        if errors:
            print(f"[ERROR] {relative(path)}")
            for error in errors:
                print(f"        - {error}")
            schema_errors += 1
            continue

        valid_rules.append(rule)
        print(f"[OK] {relative(path)} -> {rule['x-lab3-id']} ({rule['id']})")

    print()
    print(f"Eventos: {len(events)} · {relative(Path(args.events))}")
    print()

    results: Dict[str, Set[int]] = {}
    for rule in valid_rules:
        try:
            matched = evaluate_rule(rule, events)
        except ValueError as exc:
            print(f"[ERROR] matching de {rule['x-lab3-id']}: {exc}")
            schema_errors += 1
            continue
        results[rule["x-lab3-id"]] = matched
        ids = ", ".join(events[index]["event.id"] for index in sorted(matched))
        print(f"[OK] {rule['x-lab3-id']}: {len(matched)} evento(s){': ' + ids if ids else ''}")

    print()
    print("Prueba de matching contra expectativas:")
    false_positives = 0
    false_negatives = 0
    expected_total = 0
    actual_total = 0
    for index, event in enumerate(events):
        expected = set(event.get("x-expected-rules", []) or [])
        actual = {rule_id for rule_id, matched in results.items() if index in matched}
        expected_total += len(expected)
        actual_total += len(actual)
        missing = expected - actual
        extra = actual - expected
        if missing or extra:
            false_negatives += len(missing)
            false_positives += len(extra)
            print(
                f"  [FALLO] {event.get('event.id', index)}: "
                f"esperado={sorted(expected) or '[]'} obtenido={sorted(actual) or '[]'}"
            )

    if false_positives == 0 and false_negatives == 0:
        print("  [OK] todas las expectativas coinciden; sin falsos positivos ni falsos negativos")

    print()
    print(
        f"Resumen: {expected_total} coincidencias esperadas, {actual_total} obtenidas, "
        f"{false_positives} FP, {false_negatives} FN, {schema_errors} error(es) de validación."
    )
    if schema_errors or false_positives or false_negatives:
        print("Resultado: FALLO")
        return 1
    print("Resultado: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
