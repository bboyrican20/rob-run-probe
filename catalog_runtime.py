"""Frozen-source, offline catalog facade; no transport or runtime activation.

command_schemas() maps native dispatch names to schemas. catalog_coverage()
retains every source entry in source order, including abstracts and families.
Python values/bounds are exact integers; public=True applies typed_values tags.
Schema availability is not capture availability or server acceptance.
Compound proofs enrich, never replace, the original records/scalar inventory.
Native fixed-catalog maps and sets stay explicitly unsupported/read-only.
Only exact-source static initializers or caller-validated source contexts
resolve reference widths; no authenticated active runtime profile is inferred.
"""
from collections import Counter
from copy import deepcopy
from functools import lru_cache
import builtins
import hashlib
import importlib.util
import json
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
LAYOUT_PATH = _ROOT / 'research/message-catalog/native-scalar/layouts.json'
COMPOUND_LAYOUT_PATH = _ROOT / 'research/message-catalog/native-compound/layouts.json'


def _sibling(name, imports=None):
    spec = importlib.util.spec_from_file_location(__name__ + '_' + name, _ROOT / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    if imports:
        # experimental_wire's absolute canonical import must also be fixed to
        # this directory, without mutating process-wide sys.path/sys.modules.
        def fixed_import(name, globals=None, locals=None, fromlist=(), level=0):
            if level == 0 and name in imports:
                return imports[name]
            return builtins.__import__(name, globals, locals, fromlist, level)
        module.__dict__['__builtins__'] = {**vars(builtins), '__import__': fixed_import}
    spec.loader.exec_module(module)
    return module


_catalog = _sibling('message_catalog')
_wire = _sibling('message_wire')
_values = _sibling('typed_values')
_canonical = _sibling('semantic_codec')
_experimental = _sibling('experimental_wire', {'semantic_codec': _canonical})
SOURCE_PATH = _catalog.SOURCE_PATH
SOURCE_SHA256 = _catalog.SOURCE_SHA256
_ALIASES = {'laundering_take_dirty': {'_entityId': 'entity_id', '_amount': 'amount'},
            'laundering_put': {'_entityId': 'entity_id', '_slot': 'slot'}}
GENERIC_TYPES = frozenset({'string', 'bytes', 'int32', 'int64', 'uint32', 'uint64', 'float32', 'bool'})
_PLAN_KEYS = {'kind', 'minimum', 'maximum', 'bits', 'bias', 'scalar_type', 'logical_type',
              'encoding', 'max_chars', 'max_length', 'max_bytes', 'length_bits', 'storage',
              'context_key', 'complete', 'requires_context', 'unresolved',
              'nullable', 'presence_bits', 'presence_true_means', 'catalog_source',
              'reference_type', 'consumer', 'layout_key', 'order', 'order_verified', 'fields',
              'count', 'element', 'key', 'value', 'mode', 'key_catalog', 'key_count',
              'key_order', 'keys_on_wire', 'count_prefix_bits', 'wire_form', 'unique', 'merge_conflicts'}


def _normalize_plan(plan):
    """Translate only the recovered producer grammar; retain its proof data."""
    result = deepcopy(plan)
    kind = result.get('kind')
    if kind == 'bounded-int':
        if 'wire_bias' in result:
            result['bias'] = result['wire_bias']
        if result.get('integer_width') == 64:
            result['scalar_type'] = 'long'
    if kind in ('string', 'bytes'):
        native_encoding = ('native reserved-lane length followed by raw UTF-8 bytes' if kind == 'string'
                           else 'native reserved-lane length followed by raw bytes')
        if result.get('encoding') == native_encoding:
            result['encoding'] = 'utf-8' if kind == 'string' else 'raw'
            result['storage'] = 'reserved-tail'
        if kind == 'string' and type(result.get('maximum_utf8_bytes')) is int:
            result['max_bytes'] = result['maximum_utf8_bytes']
    if kind == 'composite' and 'layout_ref' in result:
        result['layout_key'] = result.pop('layout_ref')
    if kind == 'list' and 'wire_form' not in result:
        result['encoding'] = 'count-items'
        result['count'] = {'kind': 'bounded-int', 'minimum': result.get('min_length', 0),
                           'maximum': result.get('max_length'), 'bits': result.get('length_bits'),
                           'complete': type(result.get('max_length')) is int,
                           'requires_context': deepcopy(result.get('requires_context', [])),
                           'evidence': deepcopy(result.get('evidence', []))}
    if isinstance(result.get('fields'), dict):
        result['fields'] = {key: _normalize_plan(value) for key, value in result['fields'].items()}
    for key in ('element', 'count', 'key', 'value', 'key_catalog'):
        if isinstance(result.get(key), dict):
            result[key] = _normalize_plan(result[key])
    return result


def _identity(entry):
    return entry['namespace'] + '.' + entry['class']


def _same_json(left, right):
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def _json_document(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JSON key in native layout: ' + key)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def _bind_contexts(plan, contexts, consumer):
    """Qualify shared reference types by their proven native source."""
    result = deepcopy(plan)
    if result.get('kind') == 'reference' or ('kind' not in result and result.get('context_key')):
        key, source = result.get('context_key'), result.get('catalog_source')
        result['reference_type'] = key
        result['consumer'] = consumer
        catalogs = contexts.get(key, {}).get('catalogs', {})
        if len(catalogs) > 1:
            result['context_key'] = key + ('::' + source if source else '::consumer:' + consumer)
    for key, child in result.get('fields', {}).items():
        result['fields'][key] = _bind_contexts(child, contexts, consumer + '.' + key)
    for key in ('element', 'count', 'key', 'value', 'key_catalog'):
        if isinstance(result.get(key), dict):
            result[key] = _bind_contexts(result[key], contexts, consumer + '.' + key)
    return result


def _merge_documents(entries, scalar, compound):
    """Add proofs; an opaque/delegated row is not counterevidence."""
    hashes = compound.get('input_hashes', {})
    if (type(compound.get('schema_version')) is not int or compound['schema_version'] != 1
            or any(hashes.get(k) != scalar['input_hashes'][v] for k, v in
                   (('catalog', 'source_sha256'), ('binary', 'binary_sha256'),
                    ('metadata', 'metadata_sha256')))
            or not isinstance(compound.get('classes'), dict)
            or set(compound['classes']) != set(scalar['classes'])):
        raise ValueError('native compound document differs from frozen scalar/source inputs')
    result = deepcopy(scalar)
    for entry in entries:
        identity = _identity(entry)
        original = scalar['classes'][identity]
        overlay = compound['classes'][identity]
        if (type(overlay.get('tdi')) is not int or overlay['tdi'] != entry['tdi']
                or not _same_json(overlay.get('original'), entry)
                or overlay.get('type_string') != entry['type_string']
                or (original.get('name_verified') and
                    (overlay.get('native_name_proved') is not True
                     or overlay.get('native_type_string') != original['type_string']))):
            raise ValueError('native compound identity/source binding mismatch: ' + identity)
        source_fields = {field['name']: field for field in entry['fields']}
        if (not isinstance(overlay.get('fields'), dict) or set(overlay['fields']) != set(source_fields)
                or any(not isinstance(plan, dict) or not _same_json(plan.get('original_field'), source_fields[name])
                       for name, plan in overlay['fields'].items())):
            raise ValueError('native compound original-field source binding mismatch: ' + identity)
        row = result['classes'][identity]
        conflicts = []
        if (original.get('order_verified') is True and overlay.get('order_verified') is True
                and original.get('order') != overlay.get('order')):
            conflicts.append({'property': 'order', 'scalar': deepcopy(original.get('order')),
                              'compound': deepcopy(overlay.get('order'))})
            row['order_verified'] = False
        for name, proof in original['fields'].items():
            additional = overlay.get('fields', {}).get(name, {})
            if not additional or additional.get('kind') == 'opaque':
                continue
            merged = {**deepcopy(proof), **deepcopy(additional)}
            merged['evidence'] = deepcopy(proof.get('evidence', [])) + deepcopy(additional.get('evidence', []))
            merged['unresolved'] = deepcopy(additional.get('unresolved', []))
            if proof.get('complete') is True and additional.get('complete') is not True:
                # Retain a completed scalar's grammar/bounds; new wrapper/source
                # facts are additive, not permission to null out its proven limit.
                for key in _PLAN_KEYS - {'nullable', 'presence_bits', 'presence_true_means',
                                         'catalog_source', 'reference_type', 'consumer'}:
                    if key in proof:
                        merged[key] = deepcopy(proof[key])
                merged['unresolved'] = deepcopy(proof.get('unresolved', []))
                merged['requires_context'] = deepcopy(proof.get('requires_context', []))
            if proof.get('complete') is True and additional.get('complete') is True:
                left, right = _normalize_plan(proof), _normalize_plan(additional)
                disagreements = [{'property': key, 'scalar': deepcopy(left[key]), 'compound': deepcopy(right[key])}
                                 for key in ('kind', 'minimum', 'maximum', 'bits', 'bias', 'max_chars',
                                             'max_length', 'length_bits', 'nullable', 'presence_bits',
                                             'presence_true_means', 'catalog_source')
                                 if key in left and key in right and
                                 json.dumps(left[key], sort_keys=True) != json.dumps(right[key], sort_keys=True)]
                if disagreements:
                    merged.update(complete=False, merge_conflicts=disagreements,
                                  unresolved=['conflicting proven native descriptors: ' + ', '.join(d['property'] for d in disagreements)])
            row['fields'][name] = _bind_contexts(_normalize_plan(merged), compound.get('contexts', {}), identity + '.' + name)
        row['evidence'] += deepcopy(overlay.get('evidence', []))
        row['merge_conflicts'] = conflicts
        row['unresolved'] = ['conflicting proven native registration orders'] if conflicts else []
        row['complete'] = (row.get('name_verified') is True and row.get('order_verified') is True
                           and all(p.get('complete') is True for p in row['fields'].values()))
    result['nested'] = {key: _bind_contexts(_normalize_plan(plan), compound.get('contexts', {}), key)
                        for key, plan in compound.get('nested', {}).items()}
    result['contexts'] = deepcopy(compound.get('contexts', {}))
    result['context_relations'] = deepcopy(compound.get('context_relations', {}))
    result['families'] = deepcopy(compound.get('families', {}))
    result['limitations'] += deepcopy(compound.get('limitations', []))
    return result


@lru_cache(maxsize=1)
def _metadata():
    entries = _catalog.load_catalog()
    raw = LAYOUT_PATH.read_bytes()
    document = _json_document(raw)
    if (type(document.get('schema_version')) is not int or document['schema_version'] != 1
            or document.get('input_hashes', {}).get('source_sha256') != SOURCE_SHA256
            or not isinstance(document.get('classes'), dict)):
        raise ValueError('native scalar document does not match frozen source/schema')
    classes = document['classes']
    if set(classes) != {_identity(entry) for entry in entries}:
        raise ValueError('native scalar inventory differs from the full frozen catalog')
    for entry in entries:
        row = classes[_identity(entry)]
        if (type(row.get('tdi')) is not int or row['tdi'] != entry['tdi']
                or not _same_json(row.get('source_entry'), entry)
                or row.get('supplied_type_string') != entry['type_string']
                or (not entry['abstract'] and (row.get('name_verified') is not True
                                              or not isinstance(row.get('type_string'), str)
                                              or not row['type_string']))):
            raise ValueError('native scalar identity/source binding mismatch: ' + _identity(entry))
    compound_raw = COMPOUND_LAYOUT_PATH.read_bytes()
    compound = _json_document(compound_raw)
    document = _merge_documents(entries, document, compound)
    document['compound_layout'] = {'path': str(COMPOUND_LAYOUT_PATH),
                                   'sha256': hashlib.sha256(compound_raw).hexdigest(),
                                   'input_hashes': deepcopy(compound['input_hashes'])}
    return entries, document, hashlib.sha256(raw).hexdigest()


def _static_contexts(document):
    result = {}
    for key, reference in document.get('contexts', {}).items():
        catalogs = reference.get('catalogs', {})
        # A type with multiple consumers/sources cannot use type-only lookup.
        if len(catalogs) != 1:
            continue
        for source, catalog in catalogs.items():
            count, values = catalog.get('count'), catalog.get('catalog')
            if (catalog.get('provenance') == 'hashed-native-static-initializer'
                    and type(count) is int and count >= 1 and isinstance(values, list)
                    and len(values) == count and catalog.get('evidence')
                    and all(type(v.get('index')) is int and v['index'] == i
                            for i, v in enumerate(values))):
                result[key] = {'validated': True, 'catalog_source': source, 'count': count,
                               'catalog': deepcopy(values), 'evidence': deepcopy(catalog['evidence']),
                               'provenance': catalog['provenance']}
    return result


def _effective_context(context):
    result = _static_contexts(_metadata()[1])
    if isinstance(context, dict):
        result.update(context)
    return result


def _contextual_plan(plan, context):
    result = deepcopy(plan)
    if result.get('merge_conflicts'):
        result['complete'] = False
        return result
    children = []
    for key, child in result.get('fields', {}).items():
        result['fields'][key] = _contextual_plan(child, context)
        children.append(result['fields'][key])
    for key in ('element', 'count', 'key', 'value', 'key_catalog'):
        if isinstance(result.get(key), dict):
            result[key] = _contextual_plan(result[key], context)
            children.append(result[key])
    if result.get('kind') == 'reference':
        detail = {key: result.get(key) for key in ('context_key', 'reference_type', 'catalog_source', 'consumer')}
        try:
            if not result.get('catalog_source'):
                raise ValueError('exact native reference catalog source is unresolved')
            _wire._reference_spec(result, context)
            result.update(complete=True, requires_context=[], requires_context_details=[], unresolved=[])
        except ValueError as exc:
            result.update(complete=False, requires_context=[result['context_key']],
                          requires_context_details=[detail], unresolved=[str(exc)])
    else:
        if children:
            required = [key for child in children for key in _requirement_keys(child)]
            details = [detail for child in children for detail in child.get('requires_context_details', [])]
            result['requires_context'] = list(dict.fromkeys(required))
            result['requires_context_details'] = details
        else:
            result['requires_context'] = _requirement_keys(result)
            if 'kind' not in result and result.get('context_key') and result['requires_context']:
                result['requires_context_details'] = [{key: result.get(key) for key in
                                                       ('context_key', 'reference_type', 'catalog_source', 'consumer')}]
        if result.get('kind') == 'composite':
            order, fields = result.get('order'), result.get('fields')
            result['complete'] = (result.get('order_verified') is True and isinstance(order, list)
                                   and isinstance(fields, dict) and len(order) == len(set(order))
                                   and set(order) == set(fields) and all(p.get('complete') is True for p in fields.values()))
            if result['complete']:
                result['unresolved'] = []
        elif result.get('kind') == 'list' and result.get('encoding') == 'count-items':
            result['complete'] = all(child.get('complete') is True for child in children)
    return result


def _requirement_keys(plan):
    required = plan.get('requires_context', [])
    if type(required) is bool:
        return [plan['context_key']] if required and plan.get('context_key') else []
    if not isinstance(required, list):
        return []
    return list(dict.fromkeys(item if isinstance(item, str) else
                             item['context_key'] if isinstance(item, dict) and isinstance(item.get('context_key'), str)
                             else json.dumps(item, sort_keys=True) for item in required))


def _effective_layout(identity, context):
    row = deepcopy(_metadata()[1]['classes'][identity])
    row['fields'] = {name: _contextual_plan(plan, context) for name, plan in row['fields'].items()}
    row['complete'] = (row.get('name_verified') is True and row.get('order_verified') is True
                       and not row.get('unresolved') and all(p.get('complete') is True for p in row['fields'].values()))
    return row


def _wire_layout(definition, context):
    row = _effective_layout(_identity(definition), context)
    row['fields'] = {key: _safe_plan(plan) for key, plan in row['fields'].items()}
    row['complete'] = row['complete'] and all(p.get('complete') is True for p in row['fields'].values())
    row['nested'] = _metadata()[1].get('nested', {})
    return row


def _grammar_issues(plan, path=''):
    """Consult strict native guards before the permissive scalar validator."""
    issues = []
    nullable = getattr(_wire, '_nullable_inner', None)
    if callable(nullable):
        try:
            nullable(plan)
        except ValueError as exc:
            issues.append(str(exc))
    elif plan.get('nullable') is not False and ('nullable' in plan or plan.get('presence_bits')):
        issues.append('codec lacks explicit nullable Data-wrapper capability')
    container = getattr(_wire, '_reject_native_container', None)
    if callable(container):
        try:
            container(plan)
        except ValueError as exc:
            issues.append(str(exc))
    elif (plan.get('kind') == 'map' and any(k in plan for k in ('mode', 'key_catalog', 'keys_on_wire'))):
        issues.append('unsupported native fixed-catalog map grammar; codec guard is unavailable')
    elif plan.get('kind') == 'set' or any(k in plan for k in ('wire_form', 'unique')):
        issues.append('unsupported native set grammar; codec guard is unavailable')
    result = [(path + ': ' if path else '') + reason for reason in issues]
    for key, child in plan.get('fields', {}).items():
        result += _grammar_issues(child, path + '.' + key if path else key)
    for key in ('element', 'count', 'key', 'value', 'key_catalog'):
        if isinstance(plan.get(key), dict):
            result += _grammar_issues(plan[key], path + '.' + key if path else key)
    return list(dict.fromkeys(result))


def _safe_plan(plan):
    issues = _grammar_issues(plan)
    if issues or plan.get('merge_conflicts'):
        issues += list(plan.get('unresolved', []))
        return {'kind': 'unsupported-native-grammar', 'complete': False, 'unresolved': issues}
    return deepcopy(plan)


def load_catalog():
    """Detached, unchanged original records; native names never rewrite them."""
    return deepcopy(_metadata()[0])


def _logical(field, plan):
    kinds = {'reference': 'reference', 'bool': 'bool', 'float32': 'float',
             'string': 'string', 'bytes': 'bytes', 'composite': 'composite', 'list': 'list', 'map': 'map'}
    if plan.get('kind') in kinds:
        return kinds[plan['kind']]
    if field['type'] == 'IPrimitiveData<long>' or plan.get('scalar_type') == 'long':
        return 'int64'
    if plan.get('kind') == 'bounded-int':
        return 'int32'
    return 'opaque'


def _field_schema(field, plan, command, trusted, context):
    plan = plan if isinstance(plan, dict) else {}
    reasons = list(plan.get('unresolved', []))
    unsupported = _grammar_issues(plan)
    reasons += unsupported
    resolved = False
    if plan.get('evidence') and not unsupported:
        try:
            # Reuse the finished wire codec's shape validator; no body is read
            # and an empty sample cannot promote an unsupported descriptor.
            _wire._unvisited_shape(plan, context, _metadata()[1].get('nested', {}))
            resolved = plan.get('complete') is True
        except ValueError as exc:
            reasons.append(str(exc))
    elif not plan.get('evidence'):
        reasons.append('native field descriptor/evidence unavailable')
    requires = _requirement_keys(plan)
    if not resolved and not reasons:
        reasons.append('native field plan is explicitly incomplete')
    source_name = field['name']
    name = _ALIASES.get(command, {}).get(source_name, source_name)
    result = {'name': name, 'source_name': source_name, 'source_field': deepcopy(field),
              'declared_type': field['type'], 'memory_offset': field['offset'],
              'type': _logical(field, plan), 'canonical_type': _logical(field, plan),
              'observed_type': None, 'kind': plan.get('kind', 'opaque'),
              'value': None, 'editable': bool(trusted and resolved),
              'experimental_types': sorted(_experimental.SUPPORTED_TYPES if command in _ALIASES else GENERIC_TYPES)
                                    if trusted and resolved else [],
              'read_only': not (trusted and resolved), 'resolved': resolved,
              'unsupported': bool(unsupported), 'unsupported_reasons': unsupported,
              'unsupported_reason': '; '.join(unsupported) or None,
              'wire_proven': bool(plan.get('evidence')) and plan.get('complete') is True,
              'bit_offset': None, 'bit_width': plan.get('bits'), 'wire_location_known': False,
              'minimum': plan.get('minimum'), 'maximum': plan.get('maximum'),
              'plan': {k: deepcopy(v) for k, v in plan.items() if k in _PLAN_KEYS},
              'evidence': deepcopy(plan.get('evidence', [])), 'requires_context': requires,
              'requires_context_details': deepcopy(plan.get('requires_context_details', [])),
              'unresolved': list(dict.fromkeys(reasons)), 'reason': '; '.join(dict.fromkeys(reasons)) or None}
    for key in ('max_chars', 'max_bytes', 'max_length', 'length_bits', 'context_key'):
        if key in plan:
            result[key] = plan[key]
    return result


def _entry_schema(index, entry, context):
    context = _effective_context(context)
    layout = _effective_layout(_identity(entry), context)
    order = layout.get('order')
    names = [field['name'] for field in entry['fields']]
    order_ok = (layout.get('order_verified') is True and isinstance(order, list)
                and len(order) == len(names) and len(set(order)) == len(order)
                and set(order) == set(names))
    verified = layout.get('name_verified') is True and bool(layout.get('evidence'))
    trusted = verified and order_ok
    source_fields = {f['name']: f for f in entry['fields']}
    fields = [_field_schema(source_fields[n], layout.get('fields', {}).get(n),
                            layout.get('type_string'), trusted, context)
              for n in (order if order_ok else names)]
    reasons = list(layout.get('unresolved', []))
    if not verified:
        reasons.append('abstract/source-only entry has no native dispatch binding')
    if not order_ok:
        reasons.append('native registration order is unverified or incomplete')
    reasons.extend(f['source_name'] + ': ' + f['reason'] for f in fields if f['reason'])
    complete = trusted and layout.get('complete') is True and all(f['resolved'] for f in fields) and not reasons
    if not complete and not reasons:
        reasons.append('native class layout is explicitly incomplete')
    required = list(dict.fromkeys(k for f in fields for k in f['requires_context']))
    unsupported = [reason for field in fields for reason in field['unsupported_reasons']]
    state = 'complete' if complete else 'unsupported' if unsupported else 'requires-context' if required else 'partial'
    command = layout.get('type_string')
    return {'source_index': index, 'class_id': _identity(entry), 'tdi': entry['tdi'],
            'class': entry['class'], 'namespace': entry['namespace'], 'abstract': entry['abstract'],
            'source_entry': deepcopy(entry), 'definition': deepcopy(entry),
            'command': command, 'supplied_type_string': entry['type_string'],
            'native_type_string': command, 'name_differs': entry['type_string'] != command,
            'known': verified, 'name_verified': verified, 'order_verified': order_ok,
            'native_complete': _metadata()[1]['classes'][_identity(entry)].get('complete') is True,
            'complete': bool(complete), 'state': state, 'fields': fields,
            'unsupported': bool(unsupported), 'unsupported_reasons': unsupported,
            'arguments': {f['name']: deepcopy(f) for f in fields},
            'requires_context': required, 'unresolved': list(dict.fromkeys(reasons)),
            'reason': '; '.join(dict.fromkeys(reasons)) or None,
            'evidence': deepcopy(layout.get('evidence', [])),
            'preview': {'available': False, 'reason': 'No capture template is registered by this offline facade.'}}


def _candidates(name):
    entries, document, _ = _metadata()
    return [(i, entry) for i, entry in enumerate(entries)
            if document['classes'][_identity(entry)].get('name_verified') is True
            and document['classes'][_identity(entry)].get('type_string') == name]


def _select(candidates):
    if len(candidates) == 1:
        return candidates[0]
    classes = _metadata()[1]['classes']
    signatures = []
    for _, entry in candidates:
        layout = classes[_identity(entry)]
        signatures.append((entry['fields'], layout.get('order_verified'), layout.get('order'),
                           {k: {p: v for p, v in plan.items() if p in _PLAN_KEYS and p != 'consumer'}
                            for k, plan in layout.get('fields', {}).items()}))
    bases = [item for item in candidates if item[1]['is_base']]
    if bases and len(bases) == 1 and all(s == signatures[0] for s in signatures):
        return bases[0]
    return None


def all_command_names():
    """Every distinct verified native dispatch string (no inferred aliases)."""
    return sorted({r['type_string'] for r in _metadata()[1]['classes'].values() if r['name_verified']})


def schema_for_command(name, *, context=None, public=False):
    candidates = _candidates(name)
    selected = _select(candidates)
    if selected is None:
        result = {'command': name, 'known': bool(candidates), 'complete': False,
                  'state': 'partial', 'class_id': None, 'fields': [], 'arguments': {},
                  'reason': 'Ambiguous native family: no identical proven common layout.' if candidates else 'Unknown native dispatch name.',
                  'requires_context': [], 'ambiguous': bool(candidates)}
    else:
        result = _entry_schema(*selected, context)
        result['ambiguous'] = False
    result['candidates'] = [deepcopy(e) for _, e in candidates]
    result['family_common_layout'] = len(candidates) > 1 and selected is not None
    return _values.public_json_value(result) if public else deepcopy(result)


def command_schemas(*, context=None, public=False):
    """Detached map keyed by native names, retaining every family candidate."""
    result = {name: schema_for_command(name, context=context) for name in all_command_names()}
    return _values.public_json_value(result) if public else result


def catalog_coverage(*, context=None, public=False):
    """Per-source-entry coverage, not capture/server/runtime acceptance."""
    entries, document, digest = _metadata()
    rows = [_entry_schema(i, entry, context) for i, entry in enumerate(entries)]
    fields = [field for row in rows for field in row['fields']]
    result = {'entries': len(entries), 'concrete': sum(not e['abstract'] for e in entries),
              'abstract': sum(e['abstract'] for e in entries), 'unique_commands': len(all_command_names()),
              'native_named_entries': sum(r['name_verified'] for r in rows),
              'native_complete_entries': sum(r['native_complete'] for r in rows),
              'states': dict(Counter(r['state'] for r in rows)), 'coverage': rows,
              'field_coverage': {'total': len(fields), 'resolved': sum(f['resolved'] for f in fields),
                                 'unresolved': sum(not f['resolved'] for f in fields),
                                 'editable': sum(f['editable'] for f in fields),
                                 'read_only': sum(f['read_only'] for f in fields),
                                 'unsupported': sum(f['unsupported'] for f in fields)},
              'context_requirement_entries': sum(bool(r['requires_context']) for r in rows),
              'reference_contexts': {'exact_types': len(document.get('contexts', {})),
                                     'source_contexts': sum(len(c.get('catalogs', {})) for c in document.get('contexts', {}).values()),
                                     'static_initializer_contexts': len(_static_contexts(document)),
                                     'authenticated_active_profiles': 0},
              'name_differences': [deepcopy(r) for r in rows if r['name_differs']],
              'source': {'path': str(SOURCE_PATH), 'sha256': SOURCE_SHA256},
              'native_layout': {'path': str(LAYOUT_PATH), 'sha256': digest,
                                'input_hashes': deepcopy(document['input_hashes'])},
              'compound_layout': deepcopy(document['compound_layout']),
              'limitations': deepcopy(document.get('limitations', []))}
    return _values.public_json_value(result) if public else result


def _dispatch(body):
    name = _wire.read_type_name(body)
    candidates = _candidates(name) if name is not None else []
    selected = _select(candidates)
    if selected is None:
        return name, None
    # Change only the codec-facing clone, never its attached frozen original.
    definition = deepcopy(selected[1])
    definition['type_string'] = name
    return name, definition


def _enrich(result, name, context):
    if result is None:
        return None
    schema = schema_for_command(name, context=context)
    for key in ('source_entry', 'definition', 'class_id', 'tdi', 'supplied_type_string',
                'native_type_string', 'name_differs', 'name_verified', 'order_verified',
                'candidates', 'family_common_layout', 'preview', 'unsupported', 'unsupported_reasons'):
        if key in schema:
            result[key] = deepcopy(schema[key])
    result['catalog_state'] = schema['state']
    result['catalog_complete'] = schema['complete']
    result.setdefault('state', 'complete' if result['complete'] else 'partial')
    result.setdefault('reason', None if result['complete'] else schema['reason'])
    result.setdefault('unresolved', [] if result['complete'] else deepcopy(schema['unresolved']))
    for field_name, actual in list(result['arguments'].items()):
        meta = schema['arguments'].get(field_name, {})
        merged = {**deepcopy(meta), **actual}
        merged['canonical_type'] = meta.get('canonical_type', actual['type'])
        merged['observed_type'] = actual['type'] if actual.get('value') is not None else None
        merged['wire_location_known'] = actual.get('bit_offset') is not None
        merged['editable'] = (actual.get('editable') is True and
                              (name in _ALIASES or meta.get('editable') is True))
        merged['read_only'] = not merged['editable']
        if not merged['editable'] and not merged.get('reason'):
            merged['reason'] = meta.get('reason') or 'No editable proven plan is available.'
        if result.get('experimental') and field_name in result.get('field_types', {}):
            merged['kind'] = actual['type']
        result['arguments'][field_name] = merged
    result['fields'] = [deepcopy(f) for f in result['arguments'].values()]
    result['requires_context'] = ([] if name in _ALIASES and result['complete'] else
        list(dict.fromkeys(result.get('requires_context', []) + schema['requires_context'])))
    if not result['complete'] and result.get('unsupported') and not result.get('experimental'):
        result['state'] = 'unsupported'
    elif not result['complete'] and result['requires_context'] and not result.get('experimental'):
        result['state'] = 'requires-context'
    return deepcopy(result)


def decode_command(body: bytes, *, slot_count=None, context=None, public=False):
    """Canonical original interpretation; exact Python values by default."""
    name, definition = _dispatch(body)
    if name in _ALIASES:
        result = _enrich(_canonical.decode_command(body, slot_count=slot_count), name, context)
    elif definition is None:
        if name is None or not _candidates(name):
            return None
        result = schema_for_command(name, context=context)
        result.update(state='ambiguous', complete=False)
    else:
        effective = _effective_context(context)
        schema = schema_for_command(name, context=context)
        if schema.get('unsupported') and any(not callable(getattr(_wire, guard, None))
                for guard in ('_nullable_inner', '_reject_native_container')):
            result = schema
        else:
            result = _enrich(_wire.decode_catalog_command(body, definition, _wire_layout(definition, effective), effective), name, context)
    return _values.public_json_value(result) if public else result


def encode_command(body: bytes, edits: dict, *, slot_count=None, context=None):
    """Canonical in-place edits only; no coercion, transport or activation."""
    if type(edits) is not dict:
        raise TypeError('edits must be a dict keyed by command field names')
    name, definition = _dispatch(body)
    if name in _ALIASES:
        return _canonical.encode_command(body, edits, slot_count=slot_count)
    if definition is None:
        if name is not None and _candidates(name) and not edits:
            return body
        raise ValueError('unknown or ambiguous native command')
    canonical = decode_command(body, context=context)
    if canonical is None:
        raise ValueError('malformed canonical command')
    if any(type(k) is not str or k not in canonical['arguments'] for k in edits):
        raise ValueError('unsupported original field edit')
    if any(not canonical['arguments'][k]['editable'] for k in edits):
        raise ValueError('field has no editable proven plan or remains unresolved/read-only')
    effective = _effective_context(context)
    return _wire.encode_catalog_command(body, edits, definition, _wire_layout(definition, effective), effective)


def _generic_types(field_types, definition, context):
    if field_types is None:
        return {}
    if type(field_types) is not dict:
        raise TypeError('field_types must be a dict')
    schema = schema_for_command(definition['type_string'], context=context)
    for name, kind in field_types.items():
        if type(name) is not str or name not in schema['arguments']:
            raise ValueError('unsupported original field override target')
        if type(kind) is not str or kind not in GENERIC_TYPES:
            raise ValueError('unsupported generic experimental type: ' + str(kind))
        if schema['arguments'][name]['editable'] is not True:
            raise ValueError('experimental target has no supported proven native plan')
    return dict(field_types)


def _output_plan(kind):
    if kind in ('int32', 'int64', 'uint32', 'uint64'):
        return {'kind': 'raw-int', 'bits': 32 if kind.endswith('32') else 64,
                'signed': not kind.startswith('u')}
    return {'string': {'kind': 'string', 'max_chars': 64},
            'bytes': {'kind': 'bytes', 'max_length': 256},
            'float32': {'kind': 'float32'}, 'bool': {'kind': 'bool'}}[kind]


def _generic_preview(body, definition, overrides, context):
    # Canonical verdict is established before any experimental layout exists.
    canonical = decode_command(body, context=context)
    effective = _effective_context(context)
    layout = _wire_layout(definition, effective)
    layout.update(complete=True, unresolved=[])
    for name, kind in overrides.items():
        plan = _output_plan(kind)
        if plan['kind'] == 'raw-int':
            plan = {'kind': 'bounded-int', 'minimum': 0, 'maximum': (1 << plan['bits']) - 1}
        layout['fields'][name] = plan
    result = _wire.decode_catalog_command(body, definition, layout, effective)
    if result is None:
        return None
    for name, kind in overrides.items():
        field = result['arguments'][name]
        if field.get('value') is None:
            continue
        if kind in ('int32', 'int64', 'uint32', 'uint64'):
            bits = 32 if kind.endswith('32') else 64
            signed = not kind.startswith('u')
            if signed and field['value'] & (1 << (bits - 1)):
                field['value'] -= 1 << bits
            field.update(type=kind, minimum=-(1 << (bits - 1)) if signed else 0,
                         maximum=(1 << (bits - 1 if signed else bits)) - 1)
        elif kind == 'float32':
            field['type'] = 'float32'
    result.update(experimental=True, state='experimental', typed_complete=result['complete'],
                  complete=False, field_types=dict(overrides), canonical=canonical,
                  reason='Explicit experimental profile; canonical decoding and server acceptance are separate.')
    return _enrich(result, definition['type_string'], context)


def encode_typed_command(body: bytes, edits: dict, field_types=None, *, slot_count=None,
                         source_field_types=None, context=None):
    """Rebuild canonical source via the generic codec; legacy paths unchanged.

    Generic profiles support GENERIC_TYPES. Already-experimental generic
    sources are refused; the legacy two-command re-edit API remains available.
    """
    name, definition = _dispatch(body)
    if name in _ALIASES:
        return _experimental.encode_typed_command(body, edits, field_types, slot_count=slot_count,
                                                  source_field_types=source_field_types)
    if definition is None:
        raise ValueError('unknown or ambiguous native command')
    overrides = _generic_types(field_types, definition, context)
    if source_field_types is not None and type(source_field_types) is not dict:
        raise TypeError('source_field_types must be a dict')
    if source_field_types:
        raise ValueError('already-experimental generic source rebuilding is unavailable')
    if type(edits) is not dict:
        raise TypeError('edits must be a dict')
    if not overrides:
        return encode_command(body, edits, context=context)
    canonical = decode_command(body, context=context)
    if canonical is None:
        raise ValueError('malformed canonical source body')
    if any(type(k) is not str or k not in canonical['arguments'] for k in edits):
        raise ValueError('unsupported original field edit')
    if any(not canonical['arguments'][k]['editable'] for k in edits):
        raise ValueError('source field is unresolved or blocked')
    values = {k: edits.get(k, f['value']) for k, f in canonical['arguments'].items()}
    if any(field.get('editable') is not True or field.get('complete') is not True
           for field in canonical['arguments'].values()):
        raise ValueError('every original argument must resolve before generic rebuilding')
    effective = _effective_context(context)
    return _wire.encode_catalog_values(body, definition, _wire_layout(definition, effective), values,
                                       field_types={k: _output_plan(v) for k, v in overrides.items()}, context=effective)


def decode_typed_command(body: bytes, field_types=None, *, slot_count=None, context=None, public=False):
    """Explicit preview, independent of the unchanged canonical decoder."""
    name, definition = _dispatch(body)
    if name in _ALIASES:
        result = _enrich(_experimental.decode_typed_command(body, field_types, slot_count=slot_count), name, context)
    elif definition is None:
        result = decode_command(body, context=context)
    else:
        overrides = _generic_types(field_types, definition, context)
        result = (_generic_preview(body, definition, overrides, context) if overrides else
                  decode_command(body, context=context))
    return _values.public_json_value(result) if public else result


# Preserve the older intentional negative-amount helper exactly as well.
encode_experimental_command = _canonical.encode_experimental_command
decode_experimental_command = _canonical.decode_experimental_command
