// Typed command controls only; no network, encoding, or Native side effects.
export function displayFieldValue(value) {
  if (value === null || value === undefined) return 'unresolved';
  if (typeof value === 'object' && Object.keys(value).length === 1 && typeof value.$int === 'string') return value.$int;
  return typeof value === 'object' ? JSON.stringify(value) : String(value);
}
export function fieldInputKind(field = {}) {
  const kind = String(field.kind || field.wire_kind || '').toLowerCase();
  const type = String(field.type || '').replace(/^System\./,'').toLowerCase();
  if (kind === 'reference' || type === 'reference') return 'reference';
  if (kind === 'bounded-int' || /^(?:u?int(?:8|16|32|64)?|s?byte|u?short|u?long)$/.test(type)) return 'integer';
  if (kind === 'bool' || ['bool','boolean'].includes(type)) return 'boolean';
  if (['float32','float64','quantized-float'].includes(kind) || ['float','float32','float64','double'].includes(type)) return 'float';
  if (kind === 'string' || type === 'string') return 'string';
  if (kind === 'bytes' || ['bytes','byte[]'].includes(type)) return 'bytes';
  if (['list','map','composite'].includes(kind || type)) return kind || type;
  return null;
}
function integerBound(field, name) {
  const decimal = field[`${name}_decimal`];
  if (typeof decimal === 'string' && /^-?\d+$/.test(decimal)) return BigInt(decimal);
  if (Number.isSafeInteger(field[name])) return BigInt(field[name]);
  throw new Error(`Exact ${name} is unavailable for this integer field.`);
}
function boundedJSON(value, depth=0, budget={nodes:0}) {
  if (depth > 16 || ++budget.nodes > 4096) throw new Error('Nested edit exceeds depth/item limits.');
  if (typeof value === 'number' && (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)))) throw new Error('Use an exact tagged decimal for wide integer values.');
  if (value && typeof value === 'object') for (const child of Object.values(value)) boundedJSON(child,depth+1,budget);
  return value;
}
export function stringifyTypedJSON(value) {
  // JSON.stringify changes IEEE -0 into +0. Keep the actual experimental bits.
  let nodes=0;
  const encode = (item,depth=0) => {
    if (depth>16 || ++nodes>4096) throw new Error('Nested edit exceeds depth/item limits.');
    if (typeof item==='number' && !Number.isFinite(item)) throw new Error('Typed JSON requires finite numbers.');
    if (typeof item === 'number' && Object.is(item,-0)) return '-0.0';
    if (Array.isArray(item)) return '[' + item.map(child=>encode(child,depth+1)??'null').join(',') + ']';
    if (item && typeof item === 'object') return '{' + Object.keys(item).flatMap(key=>{
      const child=encode(item[key],depth+1);return child===undefined?[]:[JSON.stringify(key)+':'+child];
    }).join(',') + '}';
    return JSON.stringify(item);
  };
  return encode(value);
}

const nonzeroDecimal = text => /[1-9]/.test(text.trim().split(/[eE]/)[0]);

export function classifyFieldInput(raw, field) {
  const text=String(raw),trimmed=text.trim();
  if (!trimmed) return {value:undefined,intended:null,wireType:null,preserve:true};
  if (text.length>131014) throw new Error('Input exceeds the physical UDP edit bound.');
  if (field?.editable!==true && field?.experimental_editable!==true) throw new Error('The field position/layout is not available yet.');
  const canonical={...field};delete canonical.experimental_minimum;delete canonical.experimental_encoding;
  try {return {value:parseFieldOverride(text,canonical),intended:true,wireType:null,preserve:false};} catch {}
  let value,wireType;
  if (/^-?\d+$/.test(trimmed)) {
    if (trimmed.length>100) {value=text;wireType='string32';}
    else {
      const number=BigInt(trimmed);
      if (number>=-2147483648n && number<=2147483647n) {value=Number(number);wireType='int32';}
      else if (number>=-9223372036854775808n && number<=9223372036854775807n) {value=number>=BigInt(Number.MIN_SAFE_INTEGER)&&number<=BigInt(Number.MAX_SAFE_INTEGER)?Number(number):{$int:number.toString()};wireType='int64';}
      else if (number>=0n && number<=18446744073709551615n) {value={$int:number.toString()};wireType='uint64';}
      else {value=text;wireType='string32';}
    }
  } else if (['true','false'].includes(trimmed)) {value=trimmed==='true';wireType='bool';}
  else if (/^-?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(trimmed) && Number.isFinite(Number(trimmed)) && !(Number(trimmed)===0 && nonzeroDecimal(trimmed))) {
    value=Number(trimmed);const narrow=Math.fround(value);
    wireType=Number.isFinite(narrow) && !(value!==0 && narrow===0)?'float32':'float64';
    if (wireType==='float32') value=Math.fround(value);
  } else {
    value=text;
    if (trimmed.startsWith('"')) {try {const parsed=JSON.parse(trimmed);if(typeof parsed==='string')value=parsed;} catch {}}
    const bytes=new TextEncoder().encode(value).length;
    if (bytes>65507) throw new Error('UTF-8 value exceeds one UDP payload.');
    wireType=value.length<=64 && bytes<=256?'string':'string32';
  }
  return {value,intended:false,wireType,preserve:false};
}

export function parseFieldOverride(raw, field) {
  if (field?.editable !== true) throw new Error('This field has no editable wire plan.');
  const text = String(raw);
  if (text.trim() === '') return undefined;
  if (text.length > 131014) throw new Error('Typed field exceeds the UDP edit input bound.');
  const kind = fieldInputKind(field);
  if (kind === 'integer' || kind === 'reference') {
    if (!/^-?\d+$/.test(text.trim())) throw new Error('Enter a decimal integer.');
    const value = BigInt(text.trim());
    let minimum = integerBound(field,'minimum');
    if (field.experimental_encoding === 'signed32-twos-complement' && Number.isSafeInteger(field.experimental_minimum)) minimum = BigInt(field.experimental_minimum);
    const maximum = integerBound(field,'maximum');
    if (value < minimum || value > maximum) throw new Error(`Integer requires ${minimum}…${maximum}.`);
    if (Array.isArray(field.choices) && !field.choices.some(choice => BigInt(typeof choice === 'object' ? choice.value : choice) === value)) throw new Error('Select one of the supplied reference choices.');
    return value >= BigInt(Number.MIN_SAFE_INTEGER) && value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : {$int:value.toString()};
  }
  if (kind === 'boolean') {
    if (!['true','false'].includes(text.trim())) throw new Error('Boolean requires true or false.');
    return text.trim() === 'true';
  }
  if (kind === 'float') {
    if (!/^-?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(text.trim())) throw new Error('Enter a finite decimal number.');
    const value = Number(text);
    if (!Number.isFinite(value) || (Number.isFinite(field.minimum) && value < field.minimum) || (Number.isFinite(field.maximum) && value > field.maximum)) throw new Error('Number is outside the supplied finite range.');
    if (value===0 && nonzeroDecimal(text)) throw new Error('Nonzero input underflows every supported numeric format. Quote it to preserve the text.');
    if (field.kind==='float32' || field.type==='float32') {const encoded=Math.fround(value);if(!Number.isFinite(encoded) || (value!==0 && encoded===0))throw new Error('Value does not fit nonzero finite float32.');return encoded;}
    return value;
  }
  if (kind === 'string') {
    const value = text.trimStart().startsWith('"') ? JSON.parse(text) : text;
    if (typeof value !== 'string') throw new Error('Text override requires a string.');
    if (Number.isInteger(field.max_chars) && [...value].length > field.max_chars) throw new Error('Text exceeds the supplied character bound.');
    if (Number.isInteger(field.max_bytes) && new TextEncoder().encode(value).length > field.max_bytes) throw new Error('Text exceeds the supplied UTF-8 byte bound.');
    return value;
  }
  if (kind === 'bytes') {
    const value = text.trim();
    if (!/^(?:[a-f\d]{2})*$/i.test(value)) throw new Error('Bytes require complete hexadecimal pairs.');
    if (Number.isInteger(field.maximum_length) && value.length/2 > field.maximum_length) throw new Error('Bytes exceed the supplied length bound.');
    return value.toLowerCase();
  }
  if (['list','map','composite'].includes(kind)) {
    const value = boundedJSON(JSON.parse(text));
    if (kind === 'list' ? !Array.isArray(value) : !value || typeof value !== 'object' || Array.isArray(value)) throw new Error('JSON value does not match this container type.');
    if (Number.isInteger(field.maximum_count) && Object.keys(value).length > field.maximum_count) throw new Error('Container exceeds the supplied item bound.');
    return value;
  }
  throw new Error('No typed input handler for this unresolved field.');
}
