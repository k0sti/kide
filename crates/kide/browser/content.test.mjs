import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {contentView} from './content.mjs';

const id = bytes => createHash('sha256').update(bytes).digest('hex');
function node(level, children) {
  const b = Buffer.alloc(1 + 40 * children.length);
  b[0] = level;
  children.forEach(([child, size], i) => {
    b.write(id(child), 1 + i * 40, 'hex');
    b.writeBigUInt64LE(BigInt(size), 33 + i * 40);
  });
  return b;
}
const hello = Buffer.from('hello\n');
const leaf = node(1, [[hello, 6]]);
const root = 'd47869fad8f086635a8b76ec59d377a364ba9cd89bda87d06bbf4140ec3476fe';
const pairs = (...objects) => objects.map(b => [id(b), b]);
const text = bytes => new TextDecoder().decode(bytes);

test('§8 content, reuse and repeated references', async () => {
  const view = contentView();
  assert.equal(text(await view.read(root, pairs(leaf, hello))), 'hello\n');
  hello[0] = 0;
  assert.equal(text(await view.read(root, [])), 'hello\n');
  hello[0] = 104;
  const parent = node(2, [[leaf, 6], [leaf, 6]]);
  assert.equal(text(await view.read(id(parent), pairs(parent))), 'hello\nhello\n');
  assert.equal(view.ids().length, 3);
  assert.equal((await view.read(id(Buffer.of(1)), pairs(Buffer.of(1)))).length, 0);
  assert.equal(view.ids().length, 1);
});

test('reject incomplete, damaged and inconsistent publications atomically', async () => {
  const view = contentView();
  await assert.rejects(view.read(root, pairs(leaf)), {name:'NotFound'});
  await assert.rejects(view.read(root, [[root, hello]]), {name:'Corrupt'});
  await view.read(root, pairs(leaf, hello));
  for (const bad of [node(1, [[hello, 7]]), node(3, [[leaf, 6]]), Buffer.of(0)]) {
    await assert.rejects(view.read(id(bad), pairs(bad)), {name:'Corrupt'});
  }
  assert.equal(text(await view.read(root, [])), 'hello\n');
  view.clear();
  assert.deepEqual(view.ids(), []);
});

test('retirement fences asynchronous verification and pins are independent', async () => {
  const view = contentView();
  await view.read(root, pairs(leaf, hello));
  const pin = view.snapshot();
  const stale = view.read(root, pin);
  view.clear();
  await assert.rejects(stale, {name:'Superseded'});
  assert.deepEqual(view.ids(), []);
  assert.equal(text(await view.read(root, pin)), 'hello\n');
  pin[0][1].fill(0);
  assert.equal(text(await view.read(root, [])), 'hello\n');
  await assert.rejects(view.read(root, pin), {name:'Corrupt'});
});

test('bounds chunks and expanded trees even when one ID repeats', async () => {
  const view = contentView();
  const large = Buffer.alloc(8193);
  const invalid = node(1, [[large, large.length]]);
  await assert.rejects(view.read(id(invalid), pairs(invalid, large)), {name:'Corrupt'});
  const next = node(2, Array(32).fill([leaf, 6]));
  const level3 = node(3, Array(32).fill([next, 192]));
  const level4 = node(4, Array(32).fill([level3, 6144]));
  await assert.rejects(view.read(id(level4), pairs(level4, level3, next, leaf, hello)), {name:'LimitExceeded'});
});
