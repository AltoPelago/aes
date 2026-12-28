/** Single local cts.protocol.v2 exchange for the development vocabulary. */
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import {
  COMPLETE_AES_PROFILE, encodeTelex, TelexReader, readAesEvents, writeAesEvents,
  requireValidEvents, validateTelexRecords, canonicalizeTelex, parseTelex, validateTelex,
} from '../src/telex.js';
import { IncrementalFilmDecoder, decodeFilm, encodeFilm } from '../src/film.js';
import { computeAesIntegrityDigest } from '../src/integrity.js';

// The scoped parser and decoder observations retain explicit context,
// error layers and multiplicity. They do not go through the cycle adapter.
function context(stream) {
  return {
    ...(stream.profileExplicit && { profile: stream.profile }),
    ...(stream.projectionExplicit && { projection: stream.projection }),
  };
}

function events(stream) {
  return { context: context(stream), events: stream.records };
}

function diagnosticCodes(diagnostics) {
  return diagnostics.map(({ code }) => code).sort();
}

function observation(lane, op, f, options) {
  if (op === 'diagnostics') {
    const r = lane === 'telex' ? validateTelex(f.telex, options)
      : validateTelexRecords(f.stream.events, { ...options, ...f.stream.context });
    return { valid: r.valid, profile: r.profile, diagnostic_codes: diagnosticCodes(r.diagnostics) };
  }
  if (lane === 'telex') {
    if (op === 'canonicalize') return { telex: canonicalizeTelex(f.telex, options) };
    if (op === 'parse') {
      const parsed = parseTelex(f.telex, options);
      return { version: parsed.version, canonical: parsed.canonical, stream: events(parsed) };
    }
  }
  if (lane === 'film') {
    if (op === 'encode') {
      const bytes = encodeFilm(f.stream.events, { ...options, ...f.stream.context });
      return { bytes_hex: Buffer.from(bytes).toString('hex') };
    }
    if (op === 'transcode') {
      const parsed = parseTelex(f.telex, options);
      const bytes = encodeFilm(parsed.records, { ...options, ...context(parsed) });
      const decoded = decodeFilm(bytes, options);
      const telex = encodeTelex(decoded.records, { ...options, ...context(decoded) });
      return { bytes_hex: Buffer.from(bytes).toString('hex'), telex };
    }
    if (op === 'decode' || op === 'reencode') {
      const decoded = decodeFilm(Buffer.from(f.bytes_hex, 'hex'), options);
      const wire = encodeFilm(decoded.records, { ...options, ...context(decoded) });
      const canonical_hex = Buffer.from(wire).toString('hex');
      return op === 'decode' ? { canonical_hex, stream: events(decoded) } : { canonical_hex };
    }
  }
  throw new TypeError('Unknown observation');
}

export function exchange({ operation, fixture, capability, lane = capability.split('.')[0] }) {
  const options = { version: fixture.version ?? 2, nodes: fixture.nodes ?? 'indexed' };
  if (fixture.limits) {
    options.limits = Object.fromEntries(Object.entries(fixture.limits).map(([key, value]) =>
      [key.replace(/_([a-z])/g, (_, ch) => ch.toUpperCase()), value]));
  }
  if (fixture.registered_fields) options.registeredFields = fixture.registered_fields;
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
    if (operation !== 'cycle') return success(observation(lane, operation, fixture, options));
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
    let diagnostic = { code };
    if (lane === 'telex' && ['parse', 'canonicalize'].includes(operation)) {
      diagnostic.line = error.line ?? null;
    } else if (lane === 'film' && ['decode', 'reencode', 'encode', 'transcode'].includes(operation)) {
      if (error.diagnostics?.length) {
        // Encoders raise the event diagnostic directly, decoders report the Film layer too.
        diagnostic = {
          code: error.stage ? error.code : 'FILM_AES_INVALID',
          stage: error.stage ?? 'aes',
          diagnostic_codes: diagnosticCodes(error.diagnostics),
        };
      } else {
        diagnostic = { code, stage: error.stage ?? 'film' };
        if (fixture.locate) {
          diagnostic.offset = error.offset;
          diagnostic.component = error.component;
        }
      }
    }
    return { result: observed, ok: false, errors: [diagnostic], warnings: [] };
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const request = JSON.parse(readFileSync(0, 'utf8'));
  const { protocol, case_id, capability } = request;
  if (protocol !== 'cts.protocol.v2') throw new TypeError('Unsupported protocol');
  process.stdout.write(JSON.stringify({ protocol, case_id, capability, ...exchange(request) }));
}
