import assert from 'node:assert/strict';
import { test } from 'node:test';
import { forwardByLocalPart, forwardByMailboxConfig } from '../email/forwarder.js';
import { handleEmailEvent } from '../email/handler.js';

const ctx = { waitUntil() { throw new Error('Forwarding must finish inside the email handler'); } };
const target = 'destination@example.net';
const forwarders = {
  mailbox: message => forwardByMailboxConfig(message, target, ctx),
  rules: message => forwardByLocalPart(message, 'vip', ctx, { FORWARD_RULES: `vip=${target}` })
};

for (const [name, forward] of Object.entries(forwarders)) {
  test(`${name}: waits for forwarding to complete before reporting success`, async t => {
    const logs = t.mock.method(console, 'log', () => {});
    let complete;
    let settled = false;
    const pending = new Promise(resolve => { complete = resolve; });
    const resultPromise = forward({
      to: 'vip@first.example',
      forward(address) {
        assert.equal(address, target);
        return pending;
      }
    }).then(result => { settled = true; return result; });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(settled, false);
    assert.equal(logs.mock.callCount(), 0, 'must not log success before completion');
    complete();
    assert.deepEqual(await resultPromise, { hasTarget: true, forwarded: true });
  });

  for (const asyncFailure of [true, false]) {
    test(`${name}: catches ${asyncFailure ? 'asynchronous' : 'synchronous'} forwarding failures`, async t => {
      const errors = t.mock.method(console, 'error', () => {});
      const logs = t.mock.method(console, 'log', () => {});
      const failure = new Error('Destination rejected');
      const result = await forward({
        to: 'vip@first.example',
        forward() {
          if (asyncFailure) return Promise.reject(failure);
          throw failure;
        }
      });
      assert.deepEqual(result, { hasTarget: true, forwarded: false });
      assert.equal(logs.mock.callCount(), 0);
      assert.equal(errors.mock.callCount(), 1);
      const details = errors.mock.calls[0].arguments[1];
      assert.equal(details.recipient, 'vip@first.example');
      assert.equal(details.target, target);
      assert.match(details.error, /Destination rejected/);
    });
  }
}

test('disabled or unmatched forwarding does not attempt delivery', async () => {
  const message = { forward() { assert.fail('must not forward'); } };
  const skipped = { hasTarget: false, forwarded: false };
  for (const value of ['', 'disabled', 'none', '[]', undefined, 'news=other@example.net']) {
    assert.deepEqual(await forwardByLocalPart(message, 'vip', ctx, { FORWARD_RULES: value }), skipped);
  }
  for (const value of ['', '  ', null, undefined]) {
    assert.deepEqual(await forwardByMailboxConfig(message, value, ctx), skipped);
  }
});

test('JSON prefix rules and wildcard fallback remain compatible', async () => {
  const destinations = [];
  const message = { async forward(address) { destinations.push(address); } };
  const env = { FORWARD_RULES: JSON.stringify([
    { prefix: '*', email: 'fallback@example.net' },
    { prefix: 'VIP', email: target }
  ]) };
  await forwardByLocalPart(message, 'vip123', ctx, env);
  await forwardByLocalPart(message, 'other', ctx, env);
  assert.deepEqual(destinations, [target, 'fallback@example.net']);
});

// Simulate D1/R2 without accessing production mailboxes or sending real emails.
function createEnvironment(t, mailboxes, rules = '') {
  const saved = [];
  const objects = [];
  const previous = globalThis.__DB_INITED__;
  globalThis.__DB_INITED__ = new Set(['forwarding-test']);
  t.after(() => { globalThis.__DB_INITED__ = previous; });
  const db = {
    name: 'forwarding-test',
    prepare(sql) {
      let args = [];
      return {
        bind(...values) { args = values; return this; },
        async first() {
          assert.match(sql, /SELECT forward_to FROM mailboxes WHERE address = \?/);
          return mailboxes[args[0]] || null;
        },
        async all() {
          if (sql === 'SELECT 1') return { results: [{ value: 1 }] };
          assert.match(sql, /SELECT id FROM mailboxes WHERE address = \?/);
          return { results: mailboxes[args[0]] ? [mailboxes[args[0]]] : [] };
        },
        async run() {
          assert.match(sql, /INSERT INTO messages/);
          saved.push(args);
          return { success: true };
        }
      };
    }
  };
  return {
    env: {
      TEMP_MAIL_DB: db,
      MAIL_DOMAIN: 'first.example,second.example',
      FORWARD_RULES: rules,
      MAIL_EML: { async put(key, body) { objects.push({ key, body }); } }
    },
    saved,
    objects
  };
}

function createMessage(recipient, forward, toHeader = recipient) {
  const rejected = [];
  const raw = `From: sender@example.org\r\nTo: ${toHeader}\r\nSubject: Test\r\n\r\nTest body`;
  return {
    to: recipient,
    headers: new Headers({ from: 'sender@example.org', to: toHeader, subject: 'Test' }),
    raw: new Response(raw).body,
    forward,
    setReject(reason) { rejected.push(reason); },
    rejected
  };
}

test('same local part on two domains uses separate mailbox targets and envelope recipients', async t => {
  t.mock.method(console, 'log', () => {});
  const { env, saved, objects } = createEnvironment(t, {
    'vip@first.example': { id: 1, forward_to: 'first@example.net' },
    'vip@second.example': { id: 2, forward_to: 'second@example.net' }
  }, '*=fallback@example.net');
  const deliveries = [];
  const first = createMessage('vip@first.example', async address => deliveries.push(address), 'vip@second.example');
  const second = createMessage('vip@second.example', async address => deliveries.push(address));
  await Promise.all([handleEmailEvent(first, env, ctx), handleEmailEvent(second, env, ctx)]);
  assert.deepEqual(deliveries.sort(), ['first@example.net', 'second@example.net']);
  assert.deepEqual(saved.map(row => row[0]).sort(), [1, 2]);
  assert.equal(objects.length, 2);
  assert.deepEqual(first.rejected, []);
  assert.deepEqual(second.rejected, []);
});

for (const source of ['mailbox', 'rules']) {
  test(`handler rejects failed ${source} forwarding and still archives the message`, async t => {
    t.mock.method(console, 'error', () => {});
    const { env, saved, objects } = createEnvironment(t, {
      'vip@first.example': { id: 1, forward_to: source === 'mailbox' ? target : null }
    }, `*=${target}`);
    const destinations = [];
    const message = createMessage('vip@first.example', async address => {
      destinations.push(address);
      await Promise.resolve();
      throw new Error('Destination rejected');
    });
    await handleEmailEvent(message, env, ctx);
    assert.deepEqual(destinations, [target]);
    assert.deepEqual(message.rejected, ['Forward failed']);
    assert.equal(saved.length, 1);
    assert.equal(objects.length, 1);
  });
}
