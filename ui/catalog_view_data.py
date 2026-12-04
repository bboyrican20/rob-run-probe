"""Build Packet Studio's read-only schema index; no codec or transport imports.

The saved native-analysis coverage is provenance, not a claim about decoded
captures. This projection deliberately omits bit plans, bodies and send controls.
"""
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path

UI=Path(__file__).resolve().parent
ROOT=UI.parent
SOURCE_PATH=ROOT/'research/message-catalog/messages-42a5a3bab4b2.json'
COVERAGE_PATH=ROOT/'research/catalog-compound-integration/coverage.json'
SOURCE_SHA256='42a5a3bab4b29ad20a43c4312bf426726f156b7a8901a5a3bb341336891683c2'
COVERAGE_SHA256='08cba4167f1dfc65eac891eb63172468b65dc9975285d80b4645df25e7d74a9e'
SAFE_INTEGER=9007199254740991
STATES={'complete','requires-context','partial','unsupported'}


def _pinned_json(path,digest):
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=digest:
        raise ValueError('Pinned metadata changed: '+str(path))
    return json.loads(raw)


def _field(source):
    result={key:deepcopy(source.get(key)) for key in ('type','declared_type','kind','reason')}
    result.update(name=source['source_name'],legacy_alias=source['name'] if source['name']!=source['source_name'] else None,
        editable=source.get('editable') is True,resolved=source.get('resolved') is True,
        nullable=source.get('plan',{}).get('nullable') is True,
        requires_context=deepcopy(source.get('requires_context') or []))
    for name in ('minimum','maximum'):
        value=source.get(name);decimal=source.get(name+'_decimal')
        if isinstance(value,dict) and set(value)=={'$int'}:decimal=value['$int'];value=None
        if type(value)is int and abs(value)>SAFE_INTEGER:decimal=str(value);value=None
        if type(value) not in (int,float) and value is not None:raise ValueError('Unexpected scalar bound')
        result[name]=value
        if decimal is not None:result[name+'_decimal']=str(decimal)
    for key in ('max_chars','max_bytes'):
        value=source.get(key,source.get('plan',{}).get(key))
        if type(value)is int:result[key]=value
    maximum_length=source.get('max_length',source.get('plan',{}).get('max_length'))
    if type(maximum_length)is int:result['maximum_length']=maximum_length
    if not result['editable'] and not result['reason']:
        result['reason']='This field requires unresolved schema or runtime context.'
    return result


def build_catalog_data():
    original=_pinned_json(SOURCE_PATH,SOURCE_SHA256)
    coverage=_pinned_json(COVERAGE_PATH,COVERAGE_SHA256)
    rows=coverage['coverage']
    if len(rows)!=len(original) or len(rows)!=378:raise ValueError('Catalog entry closure differs')
    entries=[]
    for index,(row,source) in enumerate(zip(rows,original)):
        identity=source['namespace']+'.'+source['class']
        if (row['source_index']!=index or row['class_id']!=identity or row['source_entry']!=source
                or type(row['tdi'])is not int or row['tdi']!=source['tdi']
                or type(row['abstract'])is not bool or row['abstract']is not source['abstract']):
            raise ValueError('Catalog original identity changed: '+identity)
        source_fields={field['name']:field for field in source['fields']}
        if len(row['fields'])!=len(source_fields) or {field['source_name'] for field in row['fields']}!=set(source_fields):
            raise ValueError('Field coverage differs: '+identity)
        for field in row['fields']:
            if field['source_field']!=source_fields[field['source_name']]:raise ValueError('Original field metadata changed')
        if row['state'] not in STATES:raise ValueError('Unknown schema state')
        entries.append({'source_index':index,'tdi':source['tdi'],'class_id':identity,'class':source['class'],
            'namespace':source['namespace'],'abstract':source['abstract'],
            'supplied_name':source['type_string'],'native_name':row['native_type_string'],
            'name_verified':row['name_verified'] is True,'name_differs':row['name_differs'] is True,
            'state':row['state'],'reason':row.get('reason'),'requires_context':deepcopy(row['requires_context']),
            'fields':[_field(field) for field in row['fields']]})
    counts={'entries':len(entries),'concrete':sum(not row['abstract'] for row in entries),
        'abstract':sum(row['abstract'] for row in entries),
        'commands':len({row['native_name'] for row in entries if row['name_verified']}),
        'fields':sum(len(row['fields']) for row in entries),'states':dict(Counter(row['state'] for row in entries))}
    if counts['states']!=coverage['states'] or counts['fields']!=coverage['field_coverage']['total']:
        raise ValueError('Coverage summary does not match enumerated entries')
    return {'schema_version':1,'mode':'local-catalog','source_sha256':SOURCE_SHA256,
        'revision':COVERAGE_SHA256,'counts':counts,'entries':entries,
        'capabilities':{'send':False,'packet_serialization':False,'local_apply':True},
        'limitations':['Schema evidence is not captured-body coverage or server acceptance.',
            'Runtime-context requirements and unsupported formats remain explicit.',
            'Apply stores a typed JSON draft in this browser only; no bridge or game configuration is changed.']}


def main():
    data=build_catalog_data()
    target=UI/'web/catalog-data.json'
    raw=(json.dumps(data,ensure_ascii=False,allow_nan=False,separators=(',',':'))+'\n').encode('utf-8')
    target.write_bytes(raw)
    print(json.dumps({'path':str(target),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'counts':data['counts'],'mode':data['mode']}))


if __name__=='__main__':main()
