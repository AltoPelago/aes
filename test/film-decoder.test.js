import assert from 'node:assert/strict';
import test from 'node:test';

import {
  DEFAULT_FILM_LIMITS,
  FILM_V1_PREAMBLE,
  FilmDecodeError,
  IncrementalFilmDecoder,
  decodeFilm,
  decodeFilmSyntax,
  filmV1IsDraft,
  normalizeFilmLimits,
} from '../src/film.js';

test('Film rejects a reopened header subtree before reporting completion', () => {
  // Three ObjectNodes at $.a, $.b and $.a.child.
  const bytes = fromHex('4f5f5fff01021061656f6e2e646f63756d656e742e763106011103242e6106011103242e620c011109242e612e6368696c64');
  assert.equal(decodeFilmSyntax(bytes).records.length, 3);
  assert.throws(() => decodeFilm(bytes), { code: 'FILM_AES_INVALID' });
  const decoder = new IncrementalFilmDecoder();
  decoder.push(bytes);
  assert.throws(() => decoder.finish(), { code: 'FILM_AES_INVALID' });
});

test('Film selects header and body independently of the address spelling', () => {
  // Rust telex_to_film output for a document with two $.version addresses.
  const bytes = fromHex('4f5f5fff01021061656f6e2e646f63756d656e742e76310e010109242e76657273696f6e013111000109242e76657273696f6e04626f6479');
  assert.deepEqual(decodeFilm(bytes).records, [
    { header: '$.version', kind: 'StringLiteral', value: '1' },
    { path: '$.version', kind: 'StringLiteral', value: 'body' },
  ]);
  const literal = fromHex('4f5f5fff01021061656f6e2e646f63756d656e742e76311901010f242e5b2261656f6e3a6d6f6465225d06737472696374');
  assert.equal(decodeFilm(literal).records[0].header, '$.["aeon:mode"]');
});

test('publishes the Film v1 identity and proposed local limits', () => {
  assert.deepEqual(FILM_V1_PREAMBLE, [0x4f, 0x5f, 0x5f, 0xff, 0x01]);
  assert.deepEqual(DEFAULT_FILM_LIMITS, {
    maxInputBytes: 67_108_864,
    maxRecordBytes: 16_777_216,
    maxFieldBytes: 4_194_304,
    maxBufferedBytes: 16_777_216,
  });
  assert.equal(filmV1IsDraft(), true);
  assert.deepEqual(normalizeFilmLimits({ limits: { maxRecordBytes: 12 } }), {
    ...DEFAULT_FILM_LIMITS,
    maxRecordBytes: 12,
  });
});

test('keeps Film syntax decoding provisional until AES validation', () => {
  const bytes = fromHex('4f5f5fff01000f00010a6e6f742d612d706174680178');
  assert.deepEqual(decodeFilmSyntax(bytes).records, [{
    path: 'not-a-path',
    kind: 'StringLiteral',
    value: 'x',
  }]);
  assert.throws(
    () => decodeFilm(bytes),
    (error) => error instanceof FilmDecodeError
      && error.code === 'FILM_AES_INVALID'
      && error.stage === 'aes'
      && error.diagnostics.some(({ code }) => code === 'AES_INVALID_PATH'),
  );
});

test('returns owned JavaScript values independent of later byte mutation', () => {
  const storage = new Uint8Array(40);
  const encoded = fromHex('4f5f5fff010012000109242e6d6573736167650568656c6c6f');
  storage.set(encoded, 7);
  const view = storage.subarray(7, 7 + encoded.length);
  const stream = decodeFilm(view);
  storage.fill(0);
  assert.equal(stream.records[0].path, '$.message');
  assert.equal(stream.records[0].value, 'hello');
});

test('decodes Film kind 18 as a symbolic literal', () => {
  const bytes = fromHex('4f5f5fff010008001803242e610178');
  assert.deepEqual(decodeFilm(bytes).records, [{
    path: '$.a',
    kind: 'SymbolicLiteral',
    value: 'x',
  }]);
});

test('requires an exact Uint8Array byte view', () => {
  assert.throws(
    () => decodeFilm(new ArrayBuffer(6)),
    /Film input must be a Uint8Array/u,
  );
});

test('enforces datatype component limits during provisional syntax decoding', () => {
  const bytes = fromHex(
    '4f5f5fff01010e6165732e7061727469616c2e76316b1e020a242e6974656d735b305d'
    + '19046c69737402000603696e7400000201330201012e020231300962696e64696e672d30'
    + '0234320123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0a14'
    + '0e782e6578616d706c652e6e6f746505636166c3a9',
  );
  assert.throws(
    () => decodeFilmSyntax(bytes, {
      limits: {
        maxDatatypeComponents: 4,
        maxGenericArguments: 2,
        maxClarifierValues: 2,
      },
    }),
    (error) => error instanceof FilmDecodeError
      && error.code === 'FILM_AES_INVALID'
      && error.stage === 'aes'
      && error.component === 'clarifier-count'
      && error.diagnostics.some(({ counter }) => counter === 'max_datatype_components'),
  );
});

function fromHex(input) {
  return Uint8Array.from(input.match(/../gu) ?? [], (pair) => Number.parseInt(pair, 16));
}
