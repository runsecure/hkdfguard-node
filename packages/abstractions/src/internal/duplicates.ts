// Finds a member name some object of a JSON document names twice. JSON.parse keeps the last of the
// two without a word, and .NET's configuration refuses such a document, so a configuration reader
// refuses it too: a reviewer reading the first member would never see the second, which wins.

/**
 * A member name that some object in `document` names more than once, exactly (unescaped, case and
 * all), at any depth; undefined when no object does. Names that differ only in case aren't
 * duplicates here: each reader decides about those. `document` must be JSON that `JSON.parse` has
 * already accepted; this only scans it, without its own depth limit.
 */
export function duplicateJsonMember(document: string): string | undefined {
  // One entry per open container: the names an object has had so far, or undefined for an array.
  const open: (Set<string> | undefined)[] = [];
  let expectingName = false;
  let next = 0;
  while (next < document.length) {
    const start = next++;
    switch (document.charCodeAt(start)) {
      case 0x7b: // {
        open.push(new Set());
        expectingName = true;
        break;
      case 0x5b: // [
        open.push(undefined);
        expectingName = false;
        break;
      case 0x7d: // }
      case 0x5d: // ]
        open.pop();
        expectingName = false;
        break;
      case 0x2c: // , - in an array, the string after it is a value, which names below tells apart
        expectingName = true;
        break;
      case 0x22: { // "
        // To the closing quote, a backslash taking the character after it along; then past it.
        while (document.charCodeAt(next) !== 0x22) next += document.charCodeAt(next) === 0x5c ? 2 : 1;
        next++;
        const names = open[open.length - 1];
        if (expectingName && names !== undefined) {
          const name = JSON.parse(document.slice(start, next)) as string;
          if (names.has(name)) return name;
          names.add(name);
        }
        expectingName = false;
        break;
      }
      default:
        break;
    }
  }
  return undefined;
}
