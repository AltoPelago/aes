import assert from 'node:assert/strict';
import test from 'node:test';
import { exchange } from '../scripts/header-prose-cts.mjs';

const run = (lane, operation, fixture) =>
  exchange({ lane, operation, fixture: { version: 2, nodes: 'tagged', ...fixture } });

test('events diagnostics preserve multiplicity and explicit partial validation', () => {
  const stream = {
    context: { profile: 'aes.partial.v1' },
    events: [
      { path: '$.row', kind: 'NodeLiteral', tag: '' },
      { path: '$.n', kind: 'NodeLiteral' },
    ],
  };
  assert.deepEqual(run('events', 'diagnostics', { stream }), {
    ok: true, errors: [], warnings: [],
    result: { valid: false, profile: 'aes.partial.v1', diagnostic_codes: ['AES_INVALID_TAG', 'AES_INVALID_TAG'] },
  });
  const registered = { context: {}, events: [{ path: '$.row', kind: 'ObjectNode', 'x.example.test': 'yes' }] };
  assert.equal(run('events', 'diagnostics', { stream: registered }).result.valid, false);
  assert.equal(run('events', 'diagnostics', {
    stream: registered, registered_fields: ['x.example.test'],
  }).result.valid, true);
});

test('Telex syntax and canonicalization observe explicit context and decoded byte limits', () => {
  const telex = 'telex.aes=2\nprofile=aes.complete.v1\n\npath=$.[""]\nkind=NodeLiteral\ntag=\n';
  const parsed = run('telex', 'parse', { telex });
  assert.deepEqual(parsed.result.stream.context, { profile: 'aes.complete.v1' });
  assert.equal(parsed.result.stream.events[0].tag, '');
  assert.equal(run('telex', 'canonicalize', { telex }).result.telex, telex);
  assert.deepEqual(run('telex', 'parse', { telex, limits: { max_decoded_payload_bytes: 2 } }).errors,
    [{ code: 'TELEX_LIMIT_EXCEEDED', line: 2 }]);
});

test('Film transcodes an empty tag and distinguishes physical from AES failure', () => {
  const telex = 'telex.aes=2\n\npath=$.[""]\nkind=NodeLiteral\ntag=\n';
  const wire = run('film', 'transcode', { telex }).result;
  assert.equal(wire.telex, telex);
  const decoded = run('film', 'decode', wire).result;
  assert.equal(decoded.stream.events[0].tag, '');
  assert.equal(run('film', 'encode', { stream: decoded.stream }).result.bytes_hex, wire.bytes_hex);
  assert.deepEqual(run('film', 'reencode', wire).result, { canonical_hex: wire.bytes_hex });
  assert.deepEqual(run('film', 'decode', { bytes_hex: '4f5f5fff020008001905242e746167', locate: true }).errors,
    [{ stage: 'film', code: 'FILM_TRUNCATED', offset: 15, component: 'tag' }]);
  assert.deepEqual(run('film', 'decode', { bytes_hex: '4f5f5fff020009001905242e74616700' }).errors,
    [{ stage: 'aes', code: 'FILM_AES_INVALID', diagnostic_codes: ['AES_INVALID_TAG'] }]);
});
