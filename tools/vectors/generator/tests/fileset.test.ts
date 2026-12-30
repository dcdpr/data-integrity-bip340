import { expect, test } from 'bun:test';
import { compareSet, type Reference, type SetFile } from '../src/fileset.ts';

const file = (path: string, bytes: number[]): SetFile => ({ path, bytes: Uint8Array.from(bytes), cls: 'generated' });
const reference = (files: SetFile[]): Reference => ({
  name: 'in memory',
  list: () => files.map(f => f.path),
  read: path => files.find(f => f.path === path)!.bytes,
});

test('identical files, including an empty file, match in any order', () => {
  const files = [file('a', [0, 255]), file('b', [])];
  expect(compareSet(files, reference(files.toReversed()))).toEqual({ differences: [], extra: [] });
});

const changes: [string, number[], number[], number][] = [
  ['first byte', [0, 2, 3], [1, 2, 3], 0],
  ['middle byte', [1, 0, 3], [1, 2, 3], 1],
  ['last byte', [1, 2, 0], [1, 2, 3], 2],
  ['shorter reference', [1, 2, 0], [1, 2], 2],
  ['longer reference', [1, 2], [1, 2, 0], 2],
  ['empty reference', [0], [], 0],
  ['empty built file', [], [0], 0],
];
test.each(changes)('first differing byte: %s', (_label, built, want, at) => {
  const result = compareSet([file('a', built)], reference([file('a', want)]));
  expect(result.differences).toEqual([{
    path: 'a', detail: `built ${built.length} bytes, reference ${want.length} bytes, first difference at byte ${at}`,
  }]);
  expect(result.extra).toEqual([]);
});

test('report every mismatch and keep reference-only paths separate', () => {
  const built = [file('a', [1, 0]), file('b', [2]), file('b', [2]), file('c', [])];
  const ref = reference([file('a', [0, 0]), file('b', [2]), file('extra', [])]);
  expect(compareSet(built, ref)).toEqual({
    differences: [
      { path: 'a', detail: 'built 2 bytes, reference 2 bytes, first difference at byte 0' },
      { path: 'b', detail: 'duplicate path in the built set' },
      { path: 'c', detail: 'the reference does not have this file' },
    ],
    extra: ['extra'],
  });
});

test('reject duplicate reference paths rather than silently collapsing them', () => {
  const a = file('a', [1]);
  expect(() => compareSet([a], reference([a, a]))).toThrow('duplicate path in the reference: a');
});

test('reference listing and read errors propagate to the caller', () => {
  const files = [file('a', [])];
  const fail = () => { throw new Error('unusable reference'); };
  for(const ref of [{ ...reference(files), list: fail }, { ...reference(files), read: fail }]) {
    expect(() => compareSet(files, ref)).toThrow('unusable reference');
  }
});
