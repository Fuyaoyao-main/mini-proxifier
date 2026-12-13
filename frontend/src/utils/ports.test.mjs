import assert from 'node:assert/strict';
import test from 'node:test';
import { parseRulePortsStrict } from './ports.ts';

test('blank input allows all ports (undefined)', () => {
  assert.deepEqual(parseRulePortsStrict(''), { ports: undefined });
  assert.deepEqual(parseRulePortsStrict('   '), { ports: undefined });
});

test('valid comma/space separated ports parse cleanly', () => {
  assert.deepEqual(parseRulePortsStrict('80, 443'), { ports: [80, 443] });
  assert.deepEqual(parseRulePortsStrict('443, 80, 443'), { ports: [443, 80] });
});

test('port range 443-445 is rejected instead of expanding to all ports', () => {
  const res = parseRulePortsStrict('443-445');
  assert.equal(res.ports, undefined);
  assert.match(res.error || '', /443-445/);
});

test('out-of-range ports 65536 and 0 are rejected', () => {
  const resHigh = parseRulePortsStrict('65536');
  assert.equal(resHigh.ports, undefined);
  assert.match(resHigh.error || '', /65536/);

  const resZero = parseRulePortsStrict('0');
  assert.equal(resZero.ports, undefined);
  assert.match(resZero.error || '', /0/);
});

test('mixed valid and invalid input 80,abc rejects entire save', () => {
  const res = parseRulePortsStrict('80,abc');
  assert.equal(res.ports, undefined);
  assert.match(res.error || '', /abc/);
});
