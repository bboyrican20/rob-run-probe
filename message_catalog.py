"""Lossless offline catalog of the supplied IL2CPP message metadata.

Declaration/memory offsets and the generator's string-literal membership are
source facts, not independently verified wire layouts or native type bindings.
Every public result is detached from internal state and from caller inputs.
"""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path

SOURCE_PATH = Path(__file__).resolve().parent / "research/message-catalog/messages-42a5a3bab4b2.json"
SOURCE_SHA256 = "42a5a3bab4b29ad20a43c4312bf426726f156b7a8901a5a3bb341336891683c2"


def _validate_entries(entries):
    if not isinstance(entries, list):
        raise ValueError("message catalog root must be a list")
    required = {"class", "namespace", "tdi", "base", "abstract", "is_base",
                "fields", "own_fields", "type_string", "type_source", "type_inferred"}
    identities, tdis = set(), set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not required <= entry.keys():
            raise ValueError(f"entry {index} is missing required original metadata")
        if type(entry["tdi"]) is not int:
            raise ValueError(f"entry {index} tdi must be a literal integer")
        if any(not isinstance(entry[key], str) for key in ("namespace", "class", "base", "type_source", "type_inferred")):
            raise ValueError(f"entry {index} has invalid literal identifiers")
        if type(entry["abstract"]) is not bool or type(entry["is_base"]) is not bool:
            raise ValueError(f"entry {index} flags must be booleans")
        if entry["type_string"] is not None and not isinstance(entry["type_string"], str):
            raise ValueError(f"entry {index} type_string must be a string or None")
        identity = (entry["namespace"], entry["class"])
        if identity in identities or entry["tdi"] in tdis:
            raise ValueError(f"entry {index} has a duplicate class identity or tdi")
        identities.add(identity)
        tdis.add(entry["tdi"])
        for key in ("fields", "own_fields"):
            if not isinstance(entry[key], list):
                raise ValueError(f"entry {index} {key} must be a list")
            names = set()
            for field in entry[key]:
                if (not isinstance(field, dict) or not {"name", "type", "offset"} <= field.keys()
                        or any(not isinstance(field[k], str) for k in ("name", "type", "offset"))):
                    raise ValueError(f"entry {index} {key} has invalid required field metadata")
                if field["name"] in names:
                    raise ValueError(f"entry {index} {key} has a duplicate original field name")
                names.add(field["name"])
    return entries


@lru_cache(maxsize=1)
def _source():
    raw = SOURCE_PATH.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SOURCE_SHA256:
        raise ValueError("frozen message catalog SHA-256 mismatch")
    return _validate_entries(json.loads(raw))


def load_catalog(path=None) -> list[dict]:
    """Return every original entry, including abstracts and missing names.

    The default source is resolved beside this module on E:, never from the
    caller's current directory. An explicit path is a detached load only; it
    never replaces the default registry.
    """
    if path is None or Path(path).resolve() == SOURCE_PATH:
        return deepcopy(_source())
    return _validate_entries(json.loads(Path(path).read_bytes()))


def _class_id(entry):
    return entry["namespace"] + "." + entry["class"]


def _base_of(entry, entries):
    """Resolve a literal base by namespace/ancestry, never by nearest tdi."""
    base = entry["base"]
    matches = [x for x in entries if _class_id(x) == base]
    if not matches:
        namespace = entry["namespace"]
        while namespace:
            matches = [x for x in entries if _class_id(x) == namespace + "." + base]
            if matches:
                break
            namespace = namespace.rpartition(".")[0]
    if not matches:
        matches = [x for x in entries if x["class"] == base]
    return matches[0] if len(matches) == 1 else None


def _descends_from(entry, ancestor, entries):
    seen = set()
    while entry is not None and _class_id(entry) not in seen:
        if _class_id(entry) == _class_id(ancestor):
            return True
        seen.add(_class_id(entry))
        entry = _base_of(entry, entries)
    return False


def _choose_definition(candidates, entries):
    if len(candidates) == 1:
        return candidates[0]
    # The explicit family base is useful only for an actual common source
    # layout. A marker or coincidentally identical fields alone is not enough.
    bases = [x for x in candidates if x["is_base"] and all(
        x["fields"] == variant["fields"] and _descends_from(variant, x, entries)
        for variant in candidates
    )]
    return bases[0] if len(bases) == 1 else None


def definitions_for_command(name) -> list[dict]:
    """All original candidates in supplied source order; no inferred aliases."""
    if not isinstance(name, str) or not name:
        return []
    return deepcopy([x for x in _source() if x["type_string"] == name])


def all_command_names() -> list[str]:
    """Sorted, distinct nonempty supplied wire names (not native proof)."""
    return sorted({x["type_string"] for x in _source() if x["type_string"]})


def definition_for_command(name, class_id=None) -> dict | None:
    """Resolve a unique source definition, or an explicit common family base.

    class_id is a literal fully qualified namespace.class or an integer tdi.
    Bare class names, stringified tdi values and bools are not normalized.
    An ambiguous non-common family returns None instead of guessing a variant.
    """
    candidates = definitions_for_command(name)
    if class_id is not None:
        matches = [x for x in candidates if
                   (type(class_id) is int and x["tdi"] == class_id) or
                   (isinstance(class_id, str) and _class_id(x) == class_id)]
        return matches[0] if len(matches) == 1 else None
    return deepcopy(_choose_definition(candidates, _source()))


def _lineage(entry, entries):
    lineage, seen, consistent = [], set(), True
    while entry is not None:
        identity = _class_id(entry)
        if identity in seen:
            consistent = False
            break
        seen.add(identity)
        lineage.append(identity)
        base = _base_of(entry, entries)
        inherited = base["fields"] if base is not None else []
        if entry["fields"] != inherited + entry["own_fields"]:
            consistent = False
        if base is None and entry["base"] != "Message":
            consistent = False
        entry = base
    return list(reversed(lineage)), consistent


def catalog_summary() -> dict:
    """Source coverage, not a count of native-verified wire schemas.

    coverage enumerates every (tdi, namespace, class), even when there is no
    dispatch name. Composed fields are checked against lineage, never appended
    to a composed list a second time.
    """
    entries = _source()
    counts = Counter(x["type_string"] for x in entries if x["type_string"])
    coverage = []
    for index, entry in enumerate(entries):
        lineage, consistent = _lineage(entry, entries)
        row = {key: entry[key] for key in ("tdi", "namespace", "class", "base", "abstract", "type_string")}
        row.update(source_index=index, class_id=_class_id(entry),
                   field_count=len(entry["fields"]), own_field_count=len(entry["own_fields"]),
                   lineage=lineage, lineage_consistent=consistent)
        coverage.append(row)
    return deepcopy({
        "entries": len(entries),
        "concrete": sum(not x["abstract"] for x in entries),
        "abstract": sum(x["abstract"] for x in entries),
        "named_entries": sum(counts.values()),
        "unique_commands": len(counts),
        "missing_names": sum(not x["type_string"] for x in entries),
        "missing_name_concrete": sum(not x["type_string"] and not x["abstract"] for x in entries),
        "shared_commands": {name: count for name, count in sorted(counts.items()) if count > 1},
        "type_sources": dict(Counter(x["type_source"] for x in entries)),
        "source": {"path": str(SOURCE_PATH), "sha256": SOURCE_SHA256,
                   "native_name_binding_proven": False,
                   "name_evidence": "supplied stringliteral means literal presence only; shared-family is declared",
                   "field_order_evidence": "composed declaration order only; memory offsets are not wire offsets"},
        "coverage": coverage,
        "missing_name_entries": [row for row in coverage if not row["type_string"]],
    })


_DECLARED_LOGICAL_TYPES = {
    "IPrimitiveData<int>": "int32", "IPrimitiveData<long>": "int64",
    "IPrimitiveData<byte>": "int32", "IPrimitiveData<bool>": "bool",
    "IPrimitiveData<float>": "float", "IPrimitiveData<string>": "string",
    "IPrimitiveData<byte[]>": "bytes",
}


def _logical_type(declared_type):
    # These are managed/source categories, not any assertion about wire width,
    # bounds, alignment, order, enum values or primitive implementations.
    if declared_type in _DECLARED_LOGICAL_TYPES:
        return _DECLARED_LOGICAL_TYPES[declared_type]
    if declared_type.startswith("ListData<"):
        return "list"
    if declared_type.startswith("ReferenceMapData<"):
        return "map"
    if declared_type.startswith("IPrimitiveData<") and declared_type.endswith("Description>"):
        return "reference"
    return "composite"


def _metadata_field(field):
    logical_type = _logical_type(field["type"])
    requires_context = [] if logical_type in {
        "int32", "int64", "bool", "float", "string", "bytes"
    } else [field["type"]]
    return {
        "name": field["name"], "declared_type": field["type"],
        "logical_type": logical_type, "type": logical_type,
        "kind": "unresolved", "source_field": deepcopy(field),
        "memory_offset": field["offset"], "bit_offset": None,
        "wire_location": None, "wire_location_known": False,
        "minimum": None, "maximum": None, "bits": None,
        "value": None, "editable": False, "read_only": True,
        "wire_proven": False, "resolved": False, "plan": None,
        "evidence": [], "unresolved": ["native field descriptor is unavailable"],
        "requires_context": requires_context,
    }


def schema_for_command(name, layouts=None, context=None) -> dict:
    """Return detached source metadata with unproved wire facts explicit.

    Source offsets never become wire offsets. Logical managed categories do
    not imply numeric wire limits. A schema has no actual arrival/body, hence
    its wire_location and bit_offset remain unknown even with proven plans.
    """
    candidates = definitions_for_command(name)
    definition = definition_for_command(name)
    fields = [_metadata_field(f) for f in definition["fields"]] if definition else []
    ambiguous = bool(candidates) and definition is None
    state = "ambiguous" if ambiguous else "metadata-only" if definition else "unknown"
    unresolved = ["shared command has no unambiguous common source layout"] if ambiguous else [
        "native class-to-name binding is unverified",
        "native registration order and wire descriptors are unverified",
    ] if definition else ["no supplied command name matches"]
    schema = {
        "command": name, "known": bool(candidates), "state": state,
        "complete": False, "name_verified": False, "name_status": "declared" if candidates else "unknown",
        "order_verified": False, "definition": definition,
        "class_id": _class_id(definition) if definition else None,
        "tdi": definition["tdi"] if definition else None,
        "candidates": candidates, "ambiguous": ambiguous,
        "family_common_layout": len(candidates) > 1 and definition is not None,
        "fields": fields, "arguments": {f["name"]: deepcopy(f) for f in fields},
        "requires_context": list(dict.fromkeys(key for f in fields for key in f["requires_context"])),
        "unresolved": unresolved, "reason": "; ".join(unresolved),
        "evidence": [{"kind": "source-metadata", "path": str(SOURCE_PATH), "sha256": SOURCE_SHA256,
                      "name_binding": "not proven by stringliteral presence",
                      "field_offsets": "managed memory offsets only"}],
    }
    return _apply_layout(schema, layouts, context)


def _bounded_int_valid(plan):
    return (type(plan.get("minimum")) is int and type(plan.get("maximum")) is int
            and type(plan.get("bits")) is int and plan["minimum"] <= plan["maximum"]
            and 0 <= plan["bits"] <= 64
            and (plan["maximum"] - plan["minimum"]).bit_length() <= plan["bits"])


def _finite_number(value):
    return type(value) in (int, float) and math.isfinite(value)


def _scalar_valid(plan):
    kind = plan.get("kind")
    if kind == "bounded-int":
        return _bounded_int_valid(plan)
    if kind in ("bool", "float32"):
        return type(plan.get("bits")) is int and plan["bits"] == (1 if kind == "bool" else 32)
    if kind == "quantized-float":
        return (all(_finite_number(plan.get(key)) for key in ("minimum", "maximum", "step"))
                and plan["minimum"] <= plan["maximum"] and plan["step"] > 0
                and type(plan.get("bits")) is int and 0 < plan["bits"] <= 64)
    if kind in ("string", "bytes"):
        length_bits = plan.get("length_bits")
        maximum = plan.get("max_bytes") if kind == "string" else plan.get("max_length")
        return (type(length_bits) is int and 0 <= length_bits <= 64
                and type(maximum) is int and maximum >= 0 and maximum.bit_length() <= length_bits
                and (kind != "string" or plan.get("encoding") == "utf-8"))
    return False


def _context_count(context, key):
    value = context.get(key) if isinstance(context, dict) else None
    if not isinstance(value, dict) or value.get("validated", True) is not True:
        return None
    catalog = value.get("catalog")
    count = value.get("count", len(catalog) if isinstance(catalog, (list, tuple, dict)) else None)
    if type(count) is not int or count < 0:
        return None
    if catalog is not None and (not isinstance(catalog, (list, tuple, dict)) or len(catalog) != count):
        return None
    return count


def _evidence_shape_valid(evidence):
    return isinstance(evidence, list) and all(
        (isinstance(item, str) and bool(item)) or (isinstance(item, dict) and bool(item))
        for item in evidence
    )


def _evidence_has_proof(evidence):
    return _evidence_shape_valid(evidence) and bool(evidence)


def _evaluate_plan(plan, nested, context, trail=()):
    result = {"wire_proven": False, "resolved": False,
              "unresolved": [], "requires_context": [], "facts": {},
              "effective_plan": deepcopy(plan)}
    kind = plan.get("kind")
    key = plan.get("context_key")
    if kind == "reference" and isinstance(key, str) and key:
        result["requires_context"] = [key]
    evidence = plan.get("evidence")
    if (not _evidence_has_proof(evidence)
            or plan.get("complete", True) is not True or plan.get("unresolved")):
        reasons = plan.get("unresolved")
        result["unresolved"] = list(reasons) if isinstance(reasons, list) and reasons else [
            "native descriptor has insufficient evidence or is explicitly incomplete"]
        return result
    if _scalar_valid(plan):
        result.update(wire_proven=True, resolved=True)
        result["facts"] = {k: plan[k] for k in ("minimum", "maximum", "bits") if k in plan}
        return result
    if kind == "reference":
        static = _bounded_int_valid(plan)
        dynamic = (type(plan.get("minimum")) is int and type(plan.get("maximum_from_count")) is int
                   and plan.get("bits_from_range") is True)
        if not isinstance(key, str) or not key or not (static or dynamic):
            result["unresolved"] = ["native reference descriptor needs an exact context_key and proven bounds/count formula"]
            return result
        result["wire_proven"] = True
        result["facts"] = {k: plan[k] for k in ("minimum", "maximum", "bits") if k in plan}
        count = _context_count(context, key)
        if count is None:
            result["unresolved"] = ["reference context count/catalog is missing or invalid: " + key]
            return result
        effective = result["effective_plan"]
        if dynamic:
            effective["maximum"] = count + plan["maximum_from_count"]
            if effective["maximum"] < plan["minimum"]:
                result["unresolved"] = ["reference context count produces an invalid proven range: " + key]
                return result
            effective["bits"] = (effective["maximum"] - plan["minimum"]).bit_length()
        if not _bounded_int_valid(effective):
            result["unresolved"] = ["reference descriptor/context yields unsupported numeric bounds"]
            return result
        result.update(resolved=True, requires_context=[])
        result["facts"] = {k: effective[k] for k in ("minimum", "maximum", "bits")}
        return result
    if kind in ("list", "map", "composite"):
        if len(trail) >= 32:
            result["unresolved"] = ["native nested descriptor depth limit exceeded"]
            return result
        nested_type = plan.get("nested_type")
        if kind == "composite" and nested_type is not None:
            if not isinstance(nested_type, str) or not nested_type:
                result["unresolved"] = ["nested descriptor type must be a literal nonempty string"]
                return result
            if nested_type in trail:
                result["unresolved"] = ["native nested descriptor cycle: " + nested_type]
                return result
            child = nested.get(nested_type) if isinstance(nested, dict) else None
            if not isinstance(child, dict):
                result["requires_context"] = [nested_type]
                result["unresolved"] = ["native nested layout is missing: " + nested_type]
                return result
            evaluated = _evaluate_plan(child, nested, context, trail + (nested_type,))
            for key in ("wire_proven", "resolved", "unresolved", "requires_context"):
                result[key] = evaluated[key]
            result["effective_plan"]["resolved_layout"] = evaluated["effective_plan"]
            return result
        if kind == "composite":
            fields, order = plan.get("fields"), plan.get("order")
            if (not isinstance(fields, dict) or not isinstance(order, list)
                    or plan.get("order_verified") is not True
                    or not all(isinstance(name, str) for name in order)
                    or len(order) != len(fields) or set(order) != set(fields)):
                result["unresolved"] = ["native composite descriptor needs a verified complete registration order"]
                return result
            children = {name: fields[name] for name in order}
        else:
            length = plan.get("length")
            if (not isinstance(length, dict) or length.get("kind") != "bounded-int"
                    or not _bounded_int_valid(length) or length["minimum"] < 0):
                result["unresolved"] = ["native collection descriptor needs a proven bounded nonnegative length"]
                return result
            children = {"length": length}
            children.update({key: plan.get(key) for key in (("element",) if kind == "list" else ("key", "value"))})
        evaluations = {}
        for label, child in children.items():
            if not isinstance(child, dict):
                result["unresolved"] = ["native compound descriptor has a missing child: " + label]
                return result
            evaluations[label] = _evaluate_plan(child, nested, context, trail + ("." + label,))
        result["wire_proven"] = all(e["wire_proven"] for e in evaluations.values())
        result["resolved"] = all(e["resolved"] for e in evaluations.values())
        result["requires_context"] = list(dict.fromkeys(key for e in evaluations.values() for key in e["requires_context"]))
        result["unresolved"] = [label + ": " + str(reason) for label, e in evaluations.items() for reason in e["unresolved"]]
        if kind == "composite":
            result["effective_plan"]["fields"] = {label: e["effective_plan"] for label, e in evaluations.items()}
        else:
            result["effective_plan"].update({label: e["effective_plan"] for label, e in evaluations.items()})
        return result
    result["unresolved"] = ["native descriptor is incomplete or unsupported"]
    return result


def _unresolved_schema(schema, reason):
    schema["unresolved"].append(reason)
    schema["reason"] = "; ".join(schema["unresolved"])
    return deepcopy(schema)


def _encoding_signature(plan):
    annotations = {"evidence", "registration", "constructor_va", "constructor_arguments",
                   "native_data_type", "native_declared_type", "declared_type", "memory_offset",
                   "complete", "unresolved", "source_entry"}
    if isinstance(plan, dict):
        return {key: _encoding_signature(value) for key, value in plan.items() if key not in annotations}
    if isinstance(plan, list):
        return [_encoding_signature(value) for value in plan]
    return plan


def _family_layout_conflict(schema, classes):
    orders, plans = [], {}
    for entry in schema["candidates"]:
        native = classes.get(_class_id(entry))
        if (not isinstance(native, dict) or type(native.get("tdi")) is not int
                or native["tdi"] != entry["tdi"] or native.get("name_verified") is not True
                or not isinstance(native.get("evidence"), list) or not native["evidence"]):
            continue
        if native.get("type_string") != schema["command"]:
            return "conflicting native family binding versus supplied shared command"
        names = {f["name"] for f in entry["fields"]}
        order = native.get("order")
        if (native.get("order_verified") is True and isinstance(order, list)
                and all(isinstance(name, str) for name in order)
                and len(order) == len(names) and set(order) == names):
            orders.append(order)
        fields = native.get("fields", {})
        if isinstance(fields, dict):
            for name, plan in fields.items():
                if (isinstance(plan, dict) and plan.get("kind") != "opaque"
                        and isinstance(plan.get("evidence"), list) and plan["evidence"]
                        and plan.get("complete", True) is True and not plan.get("unresolved")):
                    signature = _encoding_signature(plan)
                    if name in plans and plans[name] != signature:
                        return "conflicting native family field descriptors"
                    plans[name] = signature
    if orders and any(order != orders[0] for order in orders[1:]):
        return "conflicting native family registration orders"
    return None


def _plan_logical_type(field, plan, evaluation):
    explicit = plan.get("logical_type")
    allowed = {"int32", "int64", "bool", "float", "string", "bytes", "reference", "list", "map", "composite"}
    if evaluation["wire_proven"] and isinstance(explicit, str) and explicit in allowed:
        return explicit
    kinds = {"bool": "bool", "float32": "float", "quantized-float": "float",
             "string": "string", "bytes": "bytes", "reference": "reference",
             "list": "list", "map": "map", "composite": "composite"}
    if plan.get("kind") in kinds:
        return kinds[plan["kind"]]
    if plan.get("kind") == "bounded-int" and evaluation["wire_proven"]:
        if field["logical_type"] in ("int32", "int64"):
            return field["logical_type"]
        facts = evaluation["facts"]
        if type(facts.get("minimum")) is int and type(facts.get("maximum")) is int:
            # This selects a UI integer representation that fits PROVEN bounds,
            # not a wire width or an inferred primitive constructor contract.
            return "int32" if -(1 << 31) <= facts["minimum"] <= facts["maximum"] < (1 << 31) else "int64"
    return field["logical_type"]


def _apply_layout(schema, layouts, context):
    if not layouts or not schema["definition"]:
        return deepcopy(schema)
    if (not isinstance(layouts, dict) or type(layouts.get("schema_version")) is not int
            or layouts["schema_version"] != 1):
        return _unresolved_schema(schema, "unsupported native layout root")
    hashes = layouts.get("input_hashes", {})
    if not isinstance(hashes, dict) or any(
        hashes[key] != SOURCE_SHA256 for key in ("source_sha256", "catalog_sha256") if key in hashes
    ):
        return _unresolved_schema(schema, "native layout source hash mismatch")
    classes = layouts.get("classes", {})
    if not isinstance(classes, dict):
        return _unresolved_schema(schema, "native layout classes mapping is invalid")
    if len(schema["candidates"]) > 1:
        schema["candidate_layouts"] = { _class_id(entry): deepcopy(classes[_class_id(entry)])
            for entry in schema["candidates"] if _class_id(entry) in classes }
        conflict = _family_layout_conflict(schema, classes)
        if conflict:
            schema.update(definition=None, class_id=None, tdi=None, fields=[], arguments={},
                          ambiguous=True, family_common_layout=False, state="ambiguous", requires_context=[])
            schema["unresolved"] = []
            return _unresolved_schema(schema, conflict)
    layout = classes.get(schema["class_id"])
    if not isinstance(layout, dict):
        return deepcopy(schema)
    schema["layout"] = deepcopy(layout)
    definition = schema["definition"]
    if (type(layout.get("tdi")) is not int or layout["tdi"] != definition["tdi"]
            or layout.get("type_string") != schema["command"]):
        return _unresolved_schema(schema, "native class identity or type_string mismatch")
    if "source_entry" in layout and layout["source_entry"] != definition:
        return _unresolved_schema(schema, "native layout source_entry mismatch")
    class_evidence = layout.get("evidence", [])
    if not _evidence_shape_valid(class_evidence):
        return _unresolved_schema(schema, "native class evidence must be a list of nonempty evidence records")
    if not isinstance(layout.get("unresolved", []), list) or any(
        not isinstance(reason, str) for reason in layout.get("unresolved", [])
    ):
        return _unresolved_schema(schema, "native class unresolved reasons must be a list of strings")
    plans = layout.get("fields", {})
    if not isinstance(plans, dict):
        return _unresolved_schema(schema, "native field descriptor mapping is invalid")
    source_names = {f["name"] for f in definition["fields"]}
    if any(name not in source_names for name in plans):
        return _unresolved_schema(schema, "native layout contains an unknown field")
    schema["unresolved"] = []
    schema["evidence"].extend(deepcopy(class_evidence))
    schema["name_verified"] = layout.get("name_verified") is True and bool(class_evidence)
    schema["name_status"] = "native-verified" if schema["name_verified"] else "declared"
    order = layout.get("order", [])
    names = [f["name"] for f in schema["fields"]]
    schema["order_verified"] = (layout.get("order_verified") is True and bool(class_evidence)
                                and isinstance(order, list) and len(order) == len(names)
                                and all(isinstance(x, str) for x in order) and set(order) == set(names))
    if not schema["name_verified"]:
        schema["unresolved"].append("native class-to-name binding is unverified")
    if not schema["order_verified"]:
        schema["unresolved"].append("native registration order is unverified or incomplete")
    if schema["order_verified"]:
        by_name = {f["name"]: f for f in schema["fields"]}
        schema["fields"] = [by_name[name] for name in order]
    lineage, consistent = _lineage(definition, _source())
    schema["lineage"] = lineage
    if not consistent:
        schema["unresolved"].append("provided composed fields disagree with source lineage")
    plans = layout.get("fields", {})
    if not isinstance(plans, dict):
        plans = {}
    for field in schema["fields"]:
        plan = plans.get(field["name"])
        if not isinstance(plan, dict):
            continue
        field["plan"] = deepcopy(plan)
        field["kind"] = plan.get("kind", "unresolved")
        field["evidence"] = deepcopy(plan.get("evidence", []))
        if "declared_type" in plan and plan["declared_type"] != field["declared_type"]:
            field["unresolved"] = ["native descriptor declared_type mismatch"]
            continue
        evaluation = _evaluate_plan(plan, layouts.get("nested", {}), context)
        for key in ("wire_proven", "resolved", "unresolved", "requires_context", "effective_plan"):
            field[key] = evaluation[key]
        field["logical_type"] = field["type"] = _plan_logical_type(field, plan, evaluation)
        if field["kind"] == "reference":
            field["context_key"] = plan.get("context_key")
        for key, value in evaluation["facts"].items():
            field[key] = value
        field["editable"] = (field["resolved"] and schema["name_verified"] and schema["order_verified"] and consistent)
        field["read_only"] = not field["editable"]
    schema["unresolved"].extend(str(x) for x in layout.get("unresolved", []))
    schema["unresolved"].extend(f["name"] + ": " + "; ".join(f["unresolved"])
                                for f in schema["fields"] if f["unresolved"])
    schema["complete"] = (layout.get("complete") is True and schema["name_verified"]
                          and schema["order_verified"] and consistent and not schema["unresolved"])
    if not schema["complete"] and layout.get("complete") is not True:
        schema["unresolved"].append("native class layout is explicitly incomplete")
    schema["state"] = "complete" if schema["complete"] else "partial"
    schema["arguments"] = {f["name"]: deepcopy(f) for f in schema["fields"]}
    schema["requires_context"] = list(dict.fromkeys(key for f in schema["fields"] for key in f["requires_context"]))
    if schema["requires_context"]:
        schema["state"] = "requires-context"
    schema["reason"] = "; ".join(schema["unresolved"])
    return deepcopy(schema)
