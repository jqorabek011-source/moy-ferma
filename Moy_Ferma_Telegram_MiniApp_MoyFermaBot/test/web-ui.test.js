'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

test('all inline scripts in the web app are valid JavaScript', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  const scripts = html.split('<script>').slice(1)
    .map(part => part.split('</script>')[0])
    .filter(source => source.trim());
  assert.ok(scripts.length > 0, 'expected inline app scripts');
  scripts.forEach((source, index) => assert.doesNotThrow(() => new vm.Script(source), `inline script #${index + 1}`));
});
