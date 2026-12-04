"""Catalog-wide live edit rules: pure validation and in-place request rewriting.

The frozen catalog facade (``catalog_runtime``) owns every wire decision here.
This module only accepts values for fields the catalog already proves editable,
normalises them without coercion, and patches the *current* genuine body on
arrival. It performs no I/O, transport, activation or packet send.

A rule is ``{'command': native_name, 'edits': {canonical_field: value}}`` with
an optional ``field_types`` map for the same experimental interpretations the
auto-edit path supports. The catalog's source field names (for example
``_amount``) are accepted on input and resolved to the facade's canonical
argument names (``amount``).
"""
from __future__ import annotations

import copy
from functools import lru_cache

try:
    import catalog_runtime as _catalog
except ModuleNotFoundError as exc:
    if exc.name != 'catalog_runtime':
        raise
    import importlib.util
    import pathlib

    _spec = importlib.util.spec_from_file_location(
        'packet_studio_catalog_bridge_runtime', pathlib.Path(__file__).with_name('catalog_runtime.py'))
    _catalog = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_catalog)

try:
    from typed_values import (field_kind, normalise_experimental_override,
                              normalise_override, values_match)
except ModuleNotFoundError as exc:
    if exc.name != 'typed_values':
        raise
    import importlib.util
    import pathlib

    _values_spec = importlib.util.spec_from_file_location(
        'packet_studio_catalog_bridge_values', pathlib.Path(__file__).with_name('typed_values.py'))
    _values = importlib.util.module_from_spec(_values_spec)
    _values_spec.loader.exec_module(_values)
    field_kind, normalise_experimental_override, normalise_override, values_match = (
        _values.field_kind, _values.normalise_experimental_override,
        _values.normalise_override, _values.values_match)

MAX_RULES = 256
MAX_EDIT_FIELDS = 64
MAX_VALUE_DEPTH = 16
EXPERIMENTAL_TYPES = frozenset({'string', 'string32', 'int32', 'int64', 'uint32', 'uint64',
                                'float32', 'float64', 'bool'})
GENERIC_TYPES = frozenset(getattr(_catalog, 'GENERIC_TYPES', ()))
ALIAS_COMMANDS = frozenset({'laundering_put', 'laundering_take_dirty'})


class CatalogEditError(ValueError):
    """A catalog rule or arriving request cannot be proven safe to rewrite."""


def _command_name(command):
    if type(command) is not str or not command or len(command) > 256:
        raise CatalogEditError('Catalog command must be a bounded nonempty string')
    return command


@lru_cache(maxsize=512)
def command_schema(command):
    """Return the frozen facade schema; cache is process-local and pure."""
    name = _command_name(command)
    try:
        schema = _catalog.schema_for_command(name)
    except (ValueError, TypeError, KeyError, OverflowError) as exc:
        raise CatalogEditError('Catalog schema unavailable for ' + name + ': ' + str(exc)) from exc
    if not isinstance(schema, dict) or schema.get('known') is not True:
        raise CatalogEditError('Unknown catalog command: ' + name)
    if schema.get('ambiguous') is True:
        raise CatalogEditError('Ambiguous native family has no single proven layout: ' + name)
    arguments = schema.get('arguments')
    if not isinstance(arguments, dict) or not arguments:
        raise CatalogEditError('Catalog command has no proven arguments: ' + name)
    return schema


def _argument(schema, name):
    if type(name) is not str or not name or len(name) > 256:
        raise CatalogEditError('Catalog field name must be a bounded nonempty string')
    arguments = schema['arguments']
    direct = arguments.get(name)
    if isinstance(direct, dict):
        return direct
    matches = [argument for argument in arguments.values()
               if isinstance(argument, dict) and argument.get('source_name') == name]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise CatalogEditError('Catalog field name is ambiguous: ' + name)
    raise CatalogEditError('Unknown catalog field: ' + name)


def _same_value(left, right):
    return values_match(left, right)


def _same_edits(left, right):
    return (isinstance(left, dict) and isinstance(right, dict)
            and set(left) == set(right)
            and all(_same_value(left[key], right[key]) for key in left))


def _check_value(value, field, name):
    if value is None:
        raise CatalogEditError('Explicit null is not supported for a live edit: ' + name)
    candidate = field
    if field_kind(field) == 'reference' and (type(field.get('minimum')) is not int
                                             or type(field.get('maximum')) is not int):
        # Reference plans carry their proven count/choices instead of scalar
        # bounds. Supply the exact index range only when the catalog proves it.
        plan = field.get('plan') if isinstance(field.get('plan'), dict) else {}
        count = plan.get('count', field.get('count'))
        choices = field.get('choices')
        values = []
        if isinstance(choices, list) and choices:
            values = [item.get('value') if isinstance(item, dict) else item for item in choices]
        if not values:
            safe = field.get('safe_edit_values_without_catalog')
            if isinstance(safe, list) and safe and all(type(item) is int for item in safe):
                values = list(safe)
        if values and all(type(item) is int for item in values):
            candidate = {**field, 'minimum': min(values), 'maximum': max(values),
                         'choices': choices}
        elif type(count) is int and count > 0:
            candidate = {**field, 'minimum': 0, 'maximum': count - 1}
        else:
            raise CatalogEditError('Reference bounds are not proven for this field: ' + name)
    try:
        return normalise_override(value, candidate)
    except (ValueError, TypeError, KeyError, OverflowError) as exc:
        raise CatalogEditError('Invalid value for ' + name + ': ' + str(exc)) from exc


def _check_typed_value(value, wire_type, name):
    if value is None:
        raise CatalogEditError('Explicit null is not supported for a live edit: ' + name)
    if type(wire_type) is not str or wire_type not in EXPERIMENTAL_TYPES:
        raise CatalogEditError('Unsupported experimental wire type for ' + name + ': ' + str(wire_type))
    try:
        return normalise_experimental_override(value, wire_type)
    except (ValueError, TypeError, KeyError, OverflowError) as exc:
        raise CatalogEditError('Invalid experimental value for ' + name + ': ' + str(exc)) from exc


def _supported_types(command):
    return EXPERIMENTAL_TYPES if command in ALIAS_COMMANDS else GENERIC_TYPES


def normalise_rules(rules):
    """Validate a compact rule list and return detached canonical copies.

    Canonical values use the proven native type/range. Values explicitly tagged
    with ``field_types`` use the same experimental wire interpretations as the
    single-command auto-edit path (for example a negative int32 or a string
    override for an otherwise non-text field). Duplicate commands with
    different edits/types, read-only fields, unknown commands and invalid
    experimental values are refused.
    """
    if type(rules) is not list or not rules:
        raise CatalogEditError('Catalog rules must be a nonempty list')
    if len(rules) > MAX_RULES:
        raise CatalogEditError('Too many catalog rules (maximum %d)' % MAX_RULES)
    result = []
    by_command = {}
    for index, item in enumerate(rules):
        if type(item) is not dict or set(item) not in ({'command', 'edits'},
                                                       {'command', 'edits', 'field_types'}):
            raise CatalogEditError('Each catalog rule requires command, edits and optional field_types')
        command = _command_name(item['command'])
        edits = item['edits']
        if type(edits) is not dict or not edits:
            raise CatalogEditError('Catalog rule edits must be a nonempty object: ' + command)
        if len(edits) > MAX_EDIT_FIELDS:
            raise CatalogEditError('Too many fields for catalog command: ' + command)
        schema = command_schema(command)
        field_types = item.get('field_types') or {}
        if type(field_types) is not dict:
            raise CatalogEditError('field_types must be an object: ' + command)
        supported = _supported_types(command)
        typed_by_field = {}
        for name, wire_type in field_types.items():
            field = _argument(schema, name)
            if type(wire_type) is not str or wire_type not in EXPERIMENTAL_TYPES:
                raise CatalogEditError('Unsupported experimental wire type for ' + command + '.' + str(name))
            if wire_type not in supported:
                raise CatalogEditError('Experimental wire type is unavailable for this catalog codec: '
                                       + command + '.' + str(name) + ' as ' + wire_type)
            canonical_name = field['name']
            if canonical_name in typed_by_field and typed_by_field[canonical_name] != wire_type:
                raise CatalogEditError('Conflicting experimental wire types for ' + command + '.' + canonical_name)
            typed_by_field[canonical_name] = wire_type
        canonical = {}
        canonical_types = {}
        for name, value in edits.items():
            field = _argument(schema, name)
            if field.get('editable') is not True:
                raise CatalogEditError(
                    'Field is not proven editable and cannot be armed: ' + command + '.' + str(name))
            canonical_name = field['name']
            wire_type = typed_by_field.get(canonical_name)
            if wire_type is None:
                canonical[canonical_name] = _check_value(value, field, command + '.' + str(name))
            else:
                canonical[canonical_name] = _check_typed_value(
                    value, wire_type, command + '.' + str(name))
                canonical_types[canonical_name] = wire_type
        if set(typed_by_field) - set(canonical):
            raise CatalogEditError('field_types refers to a field that is not edited: ' + command)
        rule = {'command': command, 'edits': canonical}
        if canonical_types:
            rule['field_types'] = canonical_types
        prior = by_command.get(command)
        if prior is not None:
            if not _same_edits(prior['edits'], canonical) or prior.get('field_types') != rule.get('field_types'):
                raise CatalogEditError('Conflicting catalog rules for the same command: ' + command)
            continue
        by_command[command] = rule
        result.append(rule)
    return result


@lru_cache(maxsize=1)
def editable_command_names():
    """Catalog commands with at least one proven editable field, minus EAC.

    This is the catalog-wide readiness set: any fresh, checksum-verified
    outbound message the bridge could actually edit is enough to open the
    driver. Pure anti-cheat traffic is excluded so a control-only flow cannot
    enable request controls.
    """
    names = []
    for name in _catalog.all_command_names():
        if name.startswith('anti_cheat'):
            continue
        try:
            schema = command_schema(name)
        except CatalogEditError:
            continue
        if any(isinstance(argument, dict) and argument.get('editable') is True
               for argument in schema.get('arguments', {}).values()):
            names.append(name)
    return frozenset(names)


def rule_summary(rules):
    """Status-safe projection: command, edited field names and experimental types."""
    result = []
    for rule in rules:
        item = {'command': rule['command'], 'fields': sorted(rule['edits'])}
        if rule.get('field_types'):
            item['field_types'] = dict(sorted(rule['field_types'].items()))
        result.append(item)
    return result


def _name_span(body):
    if len(body) < 13:
        raise CatalogEditError('Body is shorter than the five-byte wrapper and name lane')
    length = int.from_bytes(body[5:13], 'little') & 0x1ff
    if not 1 <= length <= 256 or len(body) < 13 + length:
        raise CatalogEditError('Body has no bounded length-delimited command name')
    return 13, 13 + length


def encode_rule(body, rule):
    """Patch one genuine arrival and prove the requested values.

    Canonical edits preserve the body length. Edits tagged with ``field_types``
    use the same experimental typed rebuild as single-command auto-edit and may
    legitimately change the body length (for example a text override). The
    five-byte wrapper and command name remain immutable, and every requested
    value must decode back through the typed codec.
    """
    if type(body) is not bytes or not 13 <= len(body) <= 1048576:
        raise CatalogEditError('Arriving body is not a bounded application message')
    if type(rule) is not dict or set(rule) not in ({'command', 'edits'},
                                                   {'command', 'edits', 'field_types'}):
        raise CatalogEditError('Catalog rule is malformed')
    command = _command_name(rule['command'])
    edits = rule['edits']
    if type(edits) is not dict or not edits:
        raise CatalogEditError('Catalog rule has no edits')
    schema = command_schema(command)
    field_types = rule.get('field_types') or {}
    if type(field_types) is not dict:
        raise CatalogEditError('field_types must be an object')
    supported = _supported_types(command)
    typed = {}
    for name, wire_type in field_types.items():
        field = _argument(schema, name)
        if field['name'] != name:
            raise CatalogEditError('Catalog rule field type is not canonical: ' + str(name))
        if type(wire_type) is not str or wire_type not in EXPERIMENTAL_TYPES or wire_type not in supported:
            raise CatalogEditError('Experimental wire type is unavailable for ' + command + '.' + str(name))
        typed[name] = wire_type
    if set(typed) - set(edits):
        raise CatalogEditError('field_types refers to a field that is not edited')
    for name, value in edits.items():
        field = _argument(schema, name)
        if field.get('editable') is not True or field['name'] != name:
            raise CatalogEditError('Catalog rule field is not canonical or editable: ' + name)
        if name in typed:
            _check_typed_value(value, typed[name], command + '.' + name)
        else:
            _check_value(value, field, command + '.' + name)

    try:
        before = _catalog.decode_command(body)
    except (ValueError, TypeError, KeyError, OverflowError) as exc:
        raise CatalogEditError('Arriving body cannot be decoded: ' + str(exc)) from exc
    if not isinstance(before, dict) or before.get('command') != command:
        raise CatalogEditError('Arriving body is not the armed catalog command: ' + command)
    arguments = before.get('arguments')
    if not isinstance(arguments, dict):
        raise CatalogEditError('Arriving body has no decoded argument map')
    for name in edits:
        argument = arguments.get(name)
        if not isinstance(argument, dict) or argument.get('editable') is not True:
            raise CatalogEditError('Arriving body does not prove this field editable: ' + name)

    name_start, name_end = _name_span(body)
    for name in edits:
        try:
            current = arguments[name].get('value')
        except (KeyError, TypeError):
            current = None
        if current is None:
            raise CatalogEditError('Arriving field has no decodable value: ' + name)

    if typed:
        try:
            replacement = _catalog.encode_typed_command(body, edits, typed)
        except (ValueError, TypeError, KeyError, OverflowError) as exc:
            raise CatalogEditError('Experimental catalog encoder refused the edit: ' + str(exc)) from exc
        if type(replacement) is not bytes or not 13 <= len(replacement) <= 1048576:
            raise CatalogEditError('Experimental catalog encoder returned an unbounded body')
        if (replacement[:5] != body[:5] or len(replacement) < name_end
                or replacement[13:name_end] != body[13:name_end]):
            raise CatalogEditError('Experimental encoder changed the command identity or wrapper')
        try:
            after = _catalog.decode_typed_command(replacement, typed)
        except (ValueError, TypeError, KeyError, OverflowError) as exc:
            raise CatalogEditError('Edited experimental body cannot be decoded again: ' + str(exc)) from exc
    else:
        try:
            replacement = _catalog.encode_command(body, edits)
        except (ValueError, TypeError, KeyError, OverflowError) as exc:
            raise CatalogEditError('Catalog encoder refused the edit: ' + str(exc)) from exc
        if type(replacement) is not bytes or len(replacement) != len(body):
            raise CatalogEditError('Catalog encoder changed the request length')
        if replacement[:5] != body[:5] or replacement[name_start:name_end] != body[name_start:name_end]:
            raise CatalogEditError('Catalog encoder changed the command identity or wrapper')
        try:
            after = _catalog.decode_command(replacement)
        except (ValueError, TypeError, KeyError, OverflowError) as exc:
            raise CatalogEditError('Edited body cannot be decoded again: ' + str(exc)) from exc

    if not isinstance(after, dict) or after.get('command') != command:
        raise CatalogEditError('Edited body no longer decodes as the armed command')
    after_arguments = after.get('arguments')
    if not isinstance(after_arguments, dict):
        raise CatalogEditError('Edited body has no decoded argument map')
    for name, expected in edits.items():
        actual = after_arguments.get(name, {}).get('value') if isinstance(after_arguments.get(name), dict) else None
        if not _same_value(actual, expected):
            raise CatalogEditError('Edited field did not roundtrip exactly: ' + name)
    return replacement, before, after


def canonical_copy(rules):
    """Defensive copy used before storing rules in a mutable broker."""
    return copy.deepcopy(normalise_rules(rules))
