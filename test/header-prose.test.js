import assert from 'node:assert/strict';
import test from 'node:test';
import {
  AEON_DOCUMENT_PROJECTION, PARTIAL_AES_PROFILE, TelexReader, encodeTelex, parseTelex,
  readAesEvents, validateTelex, validateTelexRecords, writeAesEvents,
} from '../src/telex.js';
import { IncrementalFilmDecoder, decodeFilm, encodeFilm } from '../src/film.js';
import { computeAesIntegrityDigest } from '../src/integrity.js';
import { isEstablishedProse } from '../src/header-prose.js';

const context = { projection: AEON_DOCUMENT_PROJECTION };
const opts = { version: 2, nodes: 'indexed' };
const prose = { path: '$.message', kind: 'ProseLiteral', value: 'hello' };
const sample = [
  { header: '$.message', kind: 'ProseLiteral', value: 'A😀\n  B  ', datatype: 'description',
    generics: [{ datatype: 'string', generics: [], clarifiers: [] }],
    clarifiers: [{ kind: 'StringLiteral', value: 'custom' }] },
  { ...prose, identity: 'x', value: '', origin: 'sha256:' + '12'.repeat(32), span: '9:132' },
  { path: '$.other', kind: 'StringLiteral', value: '  hi', datatype: 'prose', generics: [], clarifiers: [] },
];

test('validated portable records retain both planes and descriptor presence, with independent storage', () => {
  const stream = { context, events: structuredClone(sample) };
  const native = readAesEvents(stream, opts);
  const exported = writeAesEvents(native, opts);
  assert.deepEqual(exported, stream);
  native.records[0].generics[0].datatype = 'changed';
  assert.deepEqual(stream.events, sample);
  assert.deepEqual(exported.events, sample);
  assert.throws(() => readAesEvents({ ...stream, context: {} }), { code: 'AES_HEADER_REQUIRES_PROJECTION' });
  assert.throws(() => readAesEvents({ ...stream, events: [...sample].reverse() }), { code: 'AES_HEADER_ORDER' });
});

test('established prose is checked without converting strings or changing declarations', () => {
  for (const value of ['', 'hi  ', ' a\n\tb', 'one\n\ntwo', '\u00a0word', 'x\t', '🍋']) {
    assert.equal(isEstablishedProse(value), true);
  }
  for (const value of [' ', '  hello', '\nhello', 'hi\n', 'a\r\nb', 'a\n \nb', '\tA\n\tB', '\ud800']) {
    const records = [{ ...sample[0], value }];
    const options = { ...opts, ...context, profile: PARTIAL_AES_PROFILE };
    for (const encode of [encodeFilm, encodeTelex]) {
      assert.throws(() => encode(records, options), { code: 'AES_INVALID_VALUE' });
    }
    assert.equal(records[0].value, value);
  }
});

test('Film and Telex format 2 preserve exact worked bytes and reject cross-version reads', () => {
  const film = encodeFilm([prose], opts);
  const telex = encodeTelex([prose], opts);
  assert.equal(film.toString('hex'), '4f5f5fff020012001a09242e6d6573736167650568656c6c6f');
  assert.equal(telex, 'telex.aes=2\n\npath=$.message\nkind=ProseLiteral\nvalue=hello\n');
  assert.throws(() => decodeFilm(film), { code: 'FILM_INVALID_PREAMBLE' });
  assert.throws(() => parseTelex(telex), { code: 'TELEX_INVALID_PREAMBLE' });
  for (const encode of [encodeFilm, encodeTelex]) assert.throws(() => encode([prose]), { code: 'unsupported-kind' });
  film[4] = 1;
  assert.throws(() => decodeFilm(film), { code: 'FILM_INVALID_KIND' });
  assert.equal(validateTelex(telex.replace('aes=2', 'aes=1')).diagnostics[0].code, 'AES_UNKNOWN_KIND');
});

test('both readers preserve records at every UTF-8 and framing split', () => {
  for (const [Decoder, encode] of [[IncrementalFilmDecoder, encodeFilm], [TelexReader, encodeTelex]]) {
    const bytes = Buffer.from(encode(sample, { ...opts, ...context }));
    for (let i = 0; i <= bytes.length; i++) {
      const reader = new Decoder(opts);
      assert.notEqual(reader.push(bytes.subarray(0, i)).status, 'complete');
      const result = reader.push(bytes.subarray(i), { final: true });
      assert.equal(result.status, 'complete');
      assert.deepEqual(writeAesEvents(result.stream, opts), { context, events: sample });
      assert.throws(() => reader.push(Buffer.alloc(0)));
    }
    const malformed = Buffer.from(encode([prose], opts));
    malformed[malformed.indexOf('hello')] = 0x20;
    const reader = new Decoder(opts);
    reader.push(malformed);
    assert.throws(() => reader.push(Buffer.alloc(0), { final: true }),
      error => (error.diagnostics?.[0]?.code ?? error.code) === 'AES_INVALID_VALUE');
  }
});

test('indexed and tagged node models reject reserved Film codes', () => {
  const node = { kind: 'NodeLiteral', path: '$.n' };
  const indexed = [node, { kind: 'NodeHead', path: '$.n[0]', value: 'n' }, { ...prose, path: '$.n[0][0]' }];
  const tagged = [{ ...node, tag: 'n' }, { ...prose, path: '$.n[0]' }];
  for (const [records, nodes] of [[indexed, 'indexed'], [[node], 'indexed'], [tagged, 'tagged']]) {
    const options = { ...opts, nodes };
    const bytes = encodeFilm(records, options);
    assert.deepEqual(decodeFilm(bytes, options).records, records);
    assert.throws(() => decodeFilm(bytes, { ...opts, nodes: nodes === 'tagged' ? 'indexed' : 'tagged' }),
      { code: 'FILM_INVALID_KIND' });
  }
  const wrong = validateTelexRecords([node, { ...prose, path: '$.n[0]' }], opts);
  assert.equal(wrong.diagnostics[0].code, 'AES_INVALID_NODE_HEAD');
});

test('body integrity validates both planes and preserves projection context', () => {
  const options = { ...context, ...opts, scope: 'aes.scope.body.v1', ordering: 'aes.order.exact.v1',
    provenance: 'aes.provenance.excluded.v1' };
  const rows = [
    { header: '$.z', kind: 'ProseLiteral', value: 'Hello' },
    { header: '$.a', kind: 'ProseLiteral', value: '😀' },
    { path: '$.x', kind: 'StringLiteral', value: 'Hello' },
  ];
  assert.equal(computeAesIntegrityDigest(rows, options).digest,
    '445331cebbab25fffff76ef8e8d0915bb9f5aabcaa759bb1383d356f53224b0e');
  rows[0].value = ' invalid';
  assert.throws(() => computeAesIntegrityDigest(rows, options),
    error => error.diagnostics[0].code === 'AES_INVALID_VALUE');
});

test('invalid Unicode cannot survive native import or be hidden by integrity scope', () => {
  const rows = [{ kind: 'NodeLiteral', path: '$.n' }, { kind: 'NodeHead', path: '$.n[0]', value: '\ud800' }];
  assert.throws(() => readAesEvents({ context: {}, events: rows }, opts), { code: 'AES_INVALID_VALUE' });
  const options = { ...context, ...opts, scope: 'aes.scope.body.v1', ordering: 'aes.order.exact.v1',
    provenance: 'aes.provenance.excluded.v1' };
  assert.throws(() => computeAesIntegrityDigest([{ header: '$.x', kind: 'StringLiteral', value: '\ud800' }], options));
  rows[1].value = '😀';
  assert.deepEqual(readAesEvents({ context: {}, events: rows }, opts).records, rows);
});

test('rejected descriptors and excess rows are not traversed again', () => {
  let child = { datatype: 't', generics: [], clarifiers: [{ kind: 'StringLiteral', value: 'ab' }] };
  for (let i = 0; i < 6; i++) child = { datatype: 't', generics: [child, child], clarifiers: [] };
  const events = [{ ...prose, value: 'a', datatype: 't', generics: [child], clarifiers: [] }];
  const limits = { maxGenericDepth: 0, maxStringCodepoints: 1 };
  for (const run of [
    () => readAesEvents({ context, events }, { ...opts, limits }),
    () => encodeFilm(events, { ...opts, aesLimits: limits }),
  ]) assert.throws(run, error => error.code === 'AES_DATATYPE_DEPTH' && error.diagnostics.length === 1);
  const excess = [prose, { get path() { throw new Error('unexpected visit'); } }];
  assert.throws(() => readAesEvents({ context, events: excess }, { ...opts, limits: { maxEvents: 1 } }),
    { code: 'AES_LIMIT_EXCEEDED' });
});

test('Film sizes fields, record bodies, plan and total before copying', () => {
  const rows = [{ ...prose, path: '$.x', value: 'a' }];
  const exact = { maxFieldBytes: 3, maxRecordBytes: 8, maxBufferedBytes: 8, maxInputBytes: 15 };
  assert.equal(encodeFilm(rows, { ...opts, filmLimits: exact }).length, 15);
  for (const [name, cap] of Object.entries(exact)) {
    assert.throws(() => encodeFilm(rows, { ...opts, filmLimits: { [name]: cap - 1 } }),
      { code: 'FILM_LIMIT_EXCEEDED' });
  }
  assert.throws(() => encodeFilm([...rows, { ...rows[0], path: '$.y' }],
    { ...opts, filmLimits: { maxBufferedBytes: 15 } }), { code: 'FILM_LIMIT_EXCEEDED' });
});
