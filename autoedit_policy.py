"""Parser-derived auto-edit form metadata; examples are NOT send templates.

Example application bodies are exact records 3319/3632 from the retained capture.
Every field/range/editability decision below comes from the real semantic parser.
Runtime edits must always operate on the newly arriving genuine request.
"""
import copy
try:
    from typed_values import normalise_experimental_override
except ModuleNotFoundError as exc:
    if exc.name != 'typed_values':
        raise
    import importlib.util
    import pathlib
    _typed_spec=importlib.util.spec_from_file_location('packet_studio_policy_typed',pathlib.Path(__file__).with_name('typed_values.py'))
    _typed_module=importlib.util.module_from_spec(_typed_spec)
    _typed_spec.loader.exec_module(_typed_module)
    normalise_experimental_override=_typed_module.normalise_experimental_override
try:
    from semantic_codec import decode_command
except ModuleNotFoundError as exc:
    if exc.name != 'semantic_codec':
        raise
    # The UI imports this file by absolute path from its own working folder.
    # Resolve the sibling codec without depending on cwd or changing sys.path.
    import importlib.util
    import pathlib
    _spec=importlib.util.spec_from_file_location('packet_studio_policy_codec',pathlib.Path(__file__).with_name('semantic_codec.py'))
    _codec=importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_codec)
    decode_command=_codec.decode_command

_RECORDED = {
    'laundering_put': (3319, '015d0200000e984b20000000006c61756e646572696e675f707574'),
    'laundering_take_dirty': (3632, '015e02000015984bc0fc0b00006c61756e646572696e675f74616b655f6469727479'),
    # A genuine inventory_move captured from the client (seq 11, 2026-11-13).
    # Registering a recorded example is what makes a command auto-editable: the
    # schema is derived from the real parse, never hand-written.
    'inventory_move': (0, '014e0200000e12800000400d67696e76656e746f72795f6d6f766500010000'),
}


def schema_from_decoded(decoded):
    fields={}
    for name,argument in decoded.get('arguments',{}).items():
        field=copy.deepcopy(argument)
        field.pop('value',None)
        field['editable']=(argument.get('editable') is True
            and argument.get('type') in ('int8','uint8','int16','uint16','int32','uint32','int64','uint64')
            and type(argument.get('bit_offset')) is int and type(argument.get('bit_width')) is int
            and argument['bit_width']>0 and type(argument.get('minimum')) is int
            and type(argument.get('maximum')) is int)
        if (decoded.get('command')=='laundering_take_dirty' and name=='amount'
                and field['editable'] and field.get('bit_width')==31):
            field.update(experimental_minimum=-(1<<31),experimental_bit_width=32,
                experimental_encoding='signed32-twos-complement')
        fields[name]=field
    return fields


AUTOEDIT_SCHEMA={}
AUTOEDIT_EXAMPLES={}
for _name,(_record,_hex) in _RECORDED.items():
    _decoded=decode_command(bytes.fromhex(_hex))
    if not _decoded or _decoded['command']!=_name:
        raise ValueError('Recorded example no longer matches the actual semantic parser')
    AUTOEDIT_SCHEMA[_name]=schema_from_decoded(_decoded)
    AUTOEDIT_EXAMPLES[_name]={'body_hex':_hex,'decoded':_decoded,
        'source':{'mode':'recorded-example','capture':'capture-20261111-110915','packet_id':_record}}


def validate_autoedit_rule(command,edits,continuous=True,*,field_types=None):
    if type(command) is not str or command not in AUTOEDIT_SCHEMA:
        raise ValueError('No proven auto-edit schema for this command')
    if type(continuous) is not bool:
        raise ValueError('continuous must be a strict boolean')
    if type(edits) is not dict or not edits:
        raise ValueError('Choose at least one explicit parsed field edit')
    if field_types is None:field_types={}
    if type(field_types)is not dict or set(field_types)-set(edits):
        raise ValueError('Inferred field types must refer only to explicitly edited fields')
    fields=AUTOEDIT_SCHEMA[command]
    normalised=copy.deepcopy(edits)
    for name,value in edits.items():
        field=fields.get(name)
        if not field or field.get('editable') is not True:
            raise ValueError('Field is unknown or read-only in the parsed schema: '+str(name))
        if name in field_types:
            normalised[name]=normalise_experimental_override(value,field_types[name])
            continue
        if type(value) is not int:
            raise ValueError('Parsed field requires an integer, not bool/float/string: '+name)
        if 'choices' in field and value not in field['choices']:
            raise ValueError('Parsed reference field requires one of its proven safe choices: '+name)
        minimum=field.get('experimental_minimum',field['minimum'])
        if 'choices' not in field and not minimum<=value<=field['maximum']:
            raise ValueError('Parsed field is outside its native range: '+name)
    return {'command':command,'edits':normalised,'continuous':continuous,
        **({'field_types':copy.deepcopy(field_types)} if field_types else {})}
