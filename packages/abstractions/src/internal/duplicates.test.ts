import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { duplicateJsonMember } from './index.js';

describe('duplicateJsonMember', () => {
  it('finds a member named twice in one object, at any depth, in arrays too', () => {
    for (const [document, name] of [
      ['{"a":1,"a":2}', 'a'], ['{"x":{"b":1,"c":{},"b":[]}}', 'b'], ['[1,{"k":"v","k":"w"}]', 'k'], ['{"l":[[{"m":1,"m":1}]]}', 'm'],
      // Compared unescaped: an escape is the same name.
      ['{"key":1,"k\\u0065y":2}', 'key'], ['{"\\"":1,"\\u0022":2}', '"'], ['{"\\ud800":1,"\\ud800":2}', '\ud800'],
    ] as const) {
      JSON.parse(document);
      assert.equal(duplicateJsonMember(document), name, document);
    }
  });

  it("doesn't take another object's member, a value, or another case for a duplicate", () => {
    for (const document of [
      '{"a":1,"b":{"a":2}}', '{"a":{"b":1},"c":{"b":2}}', '[{"a":1},{"a":2}]', '{"a":"a","b":"a"}', '{"a":["a","a"]}', '{"Key":1,"key":2}',
      '{"a":"\\",\\"a\\":","b":1}', '{"a":"}{","a\\\\":1}', '{}', '[]', '"a"', '7', '{"a":[],"b":{},"c":[{}]}',
    ]) {
      JSON.parse(document);
      assert.equal(duplicateJsonMember(document), undefined, document);
    }
  });

  it('scans nesting deeper than the JSON reader allows', () => {
    const deep = '{"a":'.repeat(500) + '{"z":1,"z":2}' + '}'.repeat(500);
    JSON.parse(deep);
    assert.equal(duplicateJsonMember(deep), 'z');
  });
});
