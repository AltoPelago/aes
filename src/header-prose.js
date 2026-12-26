// At a fixed point there are no edge blank lines, nonempty blank lines,
// CRs, or common leading space/tab shared by all nonempty lines.
export function isEstablishedProse(text) {
  if (typeof text !== 'string' || !text.isWellFormed() || text.includes('\r')) return false;
  if (text === '') return true;
  if (text.startsWith('\n') || text.endsWith('\n')) return false;
  let sharedIndent = true;
  for (const line of text.split('\n')) {
    if (line.length === 0) continue;
    if (/^[ \t]+$/u.test(line)) return false;
    if (line[0] !== text[0]) sharedIndent = false;
  }
  return !sharedIndent || (text[0] !== ' ' && text[0] !== '\t');
}

/** The indexed node model is selected independently of the carrier version. */
export function indexedHeadDiagnostic({ event, pathDetails, index, address }, parent) {
  const headPosition = pathDetails.segments.at(-1).type === 'index' && parent?.event.kind === 'NodeLiteral';
  if ((event.kind === 'NodeHead') === headPosition) return null;
  return {
    code: 'AES_INVALID_NODE_HEAD',
    message: 'A node head must be an indexed child of a node and is required in that position',
    record: index, path: address,
  };
}
