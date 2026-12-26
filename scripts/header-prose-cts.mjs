/** Single local cts.protocol.v2 exchange for the development vocabulary. */
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import {
  COMPLETE_AES_PROFILE, encodeTelex, TelexReader, readAesEvents, writeAesEvents,
  requireValidEvents, validateTelexRecords,
} from '../src/telex.js';
import { IncrementalFilmDecoder, encodeFilm } from '../src/film.js';
import { computeAesIntegrityDigest } from '../src/integrity.js';

export function exchange({ operation, fixture, capability, lane = capability.split('.')[0] }) {
  const options = { version: fixture.version ?? 2, nodes: fixture.nodes ?? 'indexed' };
  function read(wire) {
    if (lane === 'events') return writeAesEvents(readAesEvents(wire.stream, options), options);
    const bytes = Buffer.from(wire.bytes_hex, 'hex');
    const reader = lane === 'film' ? new IncrementalFilmDecoder(options) : new TelexReader(options);
    let start = 0;
    for (const end of wire.chunk_ends ?? []) {
      reader.push(bytes.subarray(start, end));
      start = end;
    }
    const native = reader.push(bytes.subarray(start), { final: true }).stream;
    return writeAesEvents(native, options);
  }

  function write({ context, events }) {
    if (lane === 'events') {
      const native = {
        profileExplicit: Object.hasOwn(context, 'profile'), profile: context.profile ?? COMPLETE_AES_PROFILE,
        projectionExplicit: Object.hasOwn(context, 'projection'), projection: context.projection ?? null,
        records: events,
      };
      return { stream: writeAesEvents(native, options) };
    }
    const encoder = lane === 'film' ? encodeFilm : encodeTelex;
    return { bytes_hex: Buffer.from(encoder(events, { ...context, ...options })).toString('hex') };
  }

  const observed = operation === 'validate' ? { original: fixture.stream.events[0], emitted: [] }
    : operation === 'aes' ? { inputs_hex: [] } : null;
  const success = result => ({ result, ok: true, errors: [], warnings: [] });
  try {
    if (lane === 'integrity' && operation === 'aes') {
      const { stream, ...policy } = fixture;
      const { bytes, digest } = computeAesIntegrityDigest(stream.events, { ...policy, ...stream.context, ...options });
      return success({ inputs_hex: [bytes.toString('hex')], sha256: digest });
    }
    if (!['events', 'telex', 'film'].includes(lane)) throw new TypeError('Unsupported lane');
    if (operation === 'read') return success({ stream: read(fixture) });
    if (operation === 'write') return success(write(fixture.stream));
    if (operation === 'validate') {
      requireValidEvents(validateTelexRecords(fixture.stream.events, { ...fixture.stream.context, ...options }));
      return success(observed);
    }
    if (operation !== 'cycle') throw new TypeError('Unsupported operation');
    const passes = [];
    let wire = fixture;
    for (let pass = 0; pass < 2; pass++) {
      const stream = read(wire);
      wire = write(stream);
      passes.push({ stream, wire });
    }
    return success({ passes });
  } catch (error) {
    const code = error.diagnostics?.[0]?.code ?? error.code;
    if (!code) throw error;
    return { result: observed, ok: false, errors: [{ code }], warnings: [] };
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const request = JSON.parse(readFileSync(0, 'utf8'));
  const { protocol, case_id, capability } = request;
  if (protocol !== 'cts.protocol.v2') throw new TypeError('Unsupported protocol');
  process.stdout.write(JSON.stringify({ protocol, case_id, capability, ...exchange(request) }));
}
