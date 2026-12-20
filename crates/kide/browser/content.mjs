// A bounded, read-only view of one §2 content tree. The application supplies
// the authorized root and [id, Uint8Array] pairs from its own transport.
export function contentView() {
  const maxBytes = 4 * 1024 * 1024, maxObjects = 8192;
  const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  const fail = name => { throw Object.assign(new Error(name), {name}); };
  let cache = new Map(), generation = 0;

  async function read(root, objects) {
    const ticket = ++generation;
    if (typeof root !== 'string' || !/^[a-f0-9]{64}$/.test(root) || !Array.isArray(objects)) fail('Corrupt');
    if (objects.length > maxObjects) fail('LimitExceeded');
    const pending = new Map(cache);
    let total = 0;
    const ids = [];
    for (const [id, bytes] of objects) {
      if (typeof id !== 'string' || !/^[a-f0-9]{64}$/.test(id)) fail('Corrupt');
      ids.push(id);
      if (!(bytes instanceof Uint8Array)) fail('Corrupt');
      total += bytes.length;
      if (total > 2 * maxBytes) fail('LimitExceeded');
      pending.set(id, new Uint8Array(bytes));
    }
    if (new Set(ids).size !== ids.length) fail('Corrupt');
    for (let i = 0; i < ids.length; i += 64) {
      await Promise.all(ids.slice(i, i + 64).map(async id => {
        const hash = await crypto.subtle.digest('SHA-256', pending.get(id));
        if (hex(new Uint8Array(hash)) !== id) fail('Corrupt');
      }));
      if (ticket !== generation) fail('Superseded');
    }
    const next = new Map(), chunks = [];
    let visits = 0, length = 0;
    function walk(id, level, size) {
      if (++visits > maxObjects) fail('LimitExceeded');
      const bytes = pending.get(id);
      if (!bytes) fail('NotFound');
      next.set(id, bytes);
      if (level === 0) {
        if (bytes.length > 8192 || bytes.length !== size) fail('Corrupt');
        length += size;
        if (length > maxBytes) fail('LimitExceeded');
        chunks.push(bytes);
        return;
      }
      const n = (bytes.length - 1) / 40;
      if (!Number.isInteger(n) || !bytes[0] || n > 32 || (!n && bytes[0] !== 1)
          || (level !== undefined && level !== bytes[0])) fail('Corrupt');
      const view = new DataView(bytes.buffer);
      const start = length;
      for (let i = 1; i < bytes.length; i += 40) {
        const count = view.getBigUint64(i + 32, true);
        if (!count) fail('Corrupt');
        if (count > maxBytes) fail('LimitExceeded');
        walk(hex(bytes.subarray(i, i + 32)), bytes[0] - 1, Number(count));
      }
      if (size !== undefined && length - start !== size) fail('Corrupt');
    }
    walk(root);
    const result = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) {
      result.set(chunk, offset);
      offset += chunk.length;
    }
    cache = next;
    return result;
  }
  return {
    read,
    ids: () => [...cache.keys()],
    // Only persist on explicit application authorization. Recheck on import.
    snapshot: () => [...cache].map(([id, bytes]) => [id, bytes.slice()]),
    clear() { generation++; cache.clear(); }
  };
}
