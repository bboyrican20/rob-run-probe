"""Lossless typed command values shared by UI adapters and broker validation.

This module does not encode packets, infer wire layouts, or perform I/O.
"""
import copy
import math
import re
import struct

SAFE_INTEGER=(1<<53)-1

def field_kind(field):
    kind=str(field.get('kind') or field.get('wire_kind') or '').lower()
    name=str(field.get('type') or '').removeprefix('System.').lower()
    if kind=='reference' or name=='reference':return 'reference'
    if kind=='bounded-int' or re.fullmatch(r'(?:u?int(?:8|16|32|64)?|s?byte|u?short|u?long)',name):return 'integer'
    if kind=='bool' or name in ('bool','boolean'):return 'bool'
    if kind in ('float32','float64','quantized-float') or name in ('float','float32','float64','double'):return 'float'
    if kind=='string' or name=='string':return 'string'
    if kind=='bytes' or name in ('bytes','byte[]'):return 'bytes'
    if kind in ('list','map','composite'):return kind
    if name in ('list','map','composite'):return name
    return None

def _integer(value):
    if type(value)is dict and set(value)=={'$int'} and type(value['$int'])is str and re.fullmatch(r'-?\d+',value['$int']):
        if len(value['$int'])>100:raise ValueError('Tagged integer exceeds bound')
        return int(value['$int'])
    if type(value)is not int:raise TypeError('Integer requires an exact integer or tagged decimal')
    return value

def _tree(value,depth=0,budget=None):
    if budget is None:budget=[0]
    budget[0]+=1
    if depth>16 or budget[0]>4096:raise ValueError('Nested edit exceeds depth/item bounds')
    if type(value)is dict:
        if set(value)=={'$int'}:return _integer(value)
        if any(type(key)is not str for key in value):raise TypeError('JSON object keys must be strings')
        return {key:_tree(item,depth+1,budget) for key,item in value.items()}
    if type(value)is list:return [_tree(item,depth+1,budget) for item in value]
    if value is None or type(value)in (str,bool,int):return value
    if type(value)is float and math.isfinite(value):return value
    raise TypeError('Only finite JSON values and tagged integers are accepted')

def normalise_override(value,field):
    if field.get('editable')is not True:raise ValueError('No editable wire plan for field')
    kind=field_kind(field)
    if kind in ('integer','reference'):
        value=_integer(value)
        minimum=field.get('experimental_minimum',field.get('minimum'))
        maximum=field.get('maximum')
        if type(minimum)is not int or type(maximum)is not int:raise ValueError('Exact integer bounds unavailable')
        if not minimum<=value<=maximum:raise ValueError('Integer is outside its supplied wire range')
        choices=field.get('choices')
        if choices is not None and value not in [item.get('value') if type(item)is dict else item for item in choices]:raise ValueError('Reference is not one of the supplied choices')
        return value
    if kind=='bool':
        if type(value)is not bool:raise TypeError('Boolean requires true or false')
        return value
    if kind=='float':
        if type(value)not in (int,float) or not math.isfinite(value):raise TypeError('Float requires a finite number')
        value=float(value)
        if field.get('minimum')is not None and value<field['minimum']:raise ValueError('Float below supplied range')
        if field.get('maximum')is not None and value>field['maximum']:raise ValueError('Float above supplied range')
        if field.get('kind')=='float32' or field.get('type')=='float32':
            try:value=struct.unpack('<f',struct.pack('<f',value))[0]
            except (OverflowError,struct.error) as exc:raise ValueError('Float exceeds finite binary32') from exc
            if not math.isfinite(value):raise ValueError('Float exceeds finite binary32')
        return value
    if kind=='string':
        if type(value)is not str:raise TypeError('Text field requires a string')
        if field.get('max_chars')is not None and len(value.encode('utf-16-le'))//2>field['max_chars']:raise ValueError('Text exceeds supplied UTF-16 character bound')
        if len(value.encode('utf-8'))>field.get('max_bytes',65507):raise ValueError('Text exceeds supplied UTF-8 byte bound')
        return value
    if kind=='bytes':
        if type(value)is not str or re.fullmatch(r'(?:[a-fA-F0-9]{2})*',value)is None:raise TypeError('Bytes require complete hex pairs')
        if len(value)//2>field.get('maximum_length',65507):raise ValueError('Bytes exceed supplied length bound')
        return value.lower()
    if kind in ('list','map','composite'):
        if kind=='list' and type(value)is not list:raise TypeError('List field requires a list')
        if kind!='list' and type(value)is not dict:raise TypeError('Composite/map field requires an object')
        if len(value)>field.get('maximum_count',4096):raise ValueError('Container exceeds supplied count bound')
        return _tree(value)
    raise ValueError('Unresolved field kind has no edit handler')

EXPERIMENTAL_WIRE_TYPES = {
    'int32': {'type':'int32','minimum':-(1<<31),'maximum':(1<<31)-1},
    'uint32': {'type':'uint32','minimum':0,'maximum':(1<<32)-1},
    'int64': {'type':'int64','minimum':-(1<<63),'maximum':(1<<63)-1},
    'uint64': {'type':'uint64','minimum':0,'maximum':(1<<64)-1},
    'bool': {'type':'bool'},
    'float32': {'type':'float32','kind':'float32'},
    'float64': {'type':'float64'},
    'string': {'type':'string','max_chars':64,'max_bytes':256},
    'string32': {'type':'string','max_chars':65507,'max_bytes':65507},
    'bytes': {'type':'bytes','maximum_length':65507},
}

def normalise_experimental_override(value,wire_type):
    if type(wire_type)is not str or wire_type not in EXPERIMENTAL_WIRE_TYPES:
        raise ValueError('Unknown experimental wire type')
    return normalise_override(value,{**EXPERIMENTAL_WIRE_TYPES[wire_type],'editable':True})

def public_json_value(value):
    """Detach values and preserve integers that JSON/JavaScript would round."""
    if type(value)is int and abs(value)>SAFE_INTEGER:return {'$int':str(value)}
    if type(value)is float and not math.isfinite(value):return {'$float':repr(value)}
    if type(value)is dict:
        result={key:public_json_value(item) for key,item in value.items()}
        for name in ('minimum','maximum'):
            if type(value.get(name))is int and abs(value[name])>SAFE_INTEGER:result[name+'_decimal']=str(value[name])
        return result
    if type(value)in (list,tuple):return [public_json_value(item) for item in value]
    return copy.deepcopy(value)

def values_match(actual,expected):
    """Typed equality; True is never integer 1 and wide integers stay exact."""
    if type(actual)is not type(expected):return False
    if type(actual)is dict:return set(actual)==set(expected) and all(values_match(actual[key],expected[key]) for key in actual)
    if type(actual)in (list,tuple):return len(actual)==len(expected) and all(values_match(a,b) for a,b in zip(actual,expected))
    if type(actual)is float:return math.isfinite(actual) and math.isfinite(expected) and actual==expected
    return actual==expected
