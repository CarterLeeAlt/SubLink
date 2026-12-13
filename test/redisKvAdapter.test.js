import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { RedisKVAdapter } from '../src/adapters/kv/redisKv.js';
import { UpstashKVAdapter } from '../src/adapters/kv/upstashKv.js';
import { createApp } from '../src/app/createApp.jsx';

class FakeRedisClient {
    constructor() {
        this.store = new Map();
        this.ttls = new Map();
    }

    async get(key) {
        return this.store.has(key) ? this.store.get(key) : null;
    }

    async set(key, value, ...args) {
        if (args.at(-1) === 'NX' && this.store.has(key)) return null;
        this.store.set(key, value);
        if (args[0] === 'EX') {
            this.ttls.set(key, Number(args[1]));
        } else {
            this.ttls.delete(key);
        }
        return 'OK';
    }

    async del(key) {
        this.store.delete(key);
        this.ttls.delete(key);
    }

    async quit() {
        this.store.clear();
        this.ttls.clear();
    }
}

function createUpstashAdapter(client) {
    const fetch = vi.fn(async (_url, { body }) => {
        const [command, ...args] = JSON.parse(body);
        const result = await client[command.toLowerCase()](...args);
        return new Response(JSON.stringify({ result }));
    });
    vi.stubGlobal('fetch', fetch);
    const adapter = new UpstashKVAdapter({ url: 'https://kv.example', token: 'test-token' });
    return { adapter, fetch };
}

afterEach(() => vi.unstubAllGlobals());

describe('RedisKVAdapter', () => {
    let client;
    let adapter;

    beforeEach(() => {
        client = new FakeRedisClient();
        adapter = new RedisKVAdapter({ client, prefix: 'tests' });
    });

    it('stores and retrieves values', async () => {
        await adapter.put('greeting', 'hello');
        await adapter.put('farewell', 'bye');

        await expect(adapter.get('greeting')).resolves.toBe('hello');
        await expect(adapter.get('farewell')).resolves.toBe('bye');
    });

    it('deletes values', async () => {
        await adapter.put('temp', 'value');
        await adapter.delete('temp');

        await expect(adapter.get('temp')).resolves.toBeNull();
    });

    it('applies ttl when provided', async () => {
        await adapter.put('ttl-key', 'value', { expirationTtl: 30 });
        expect(client.ttls.get('tests:ttl-key')).toBe(30);
    });

    it('conditionally sets a prefixed key with and without expiration', async () => {
        const set = vi.spyOn(client, 'set');
        await expect(adapter.putIfAbsent('key', 'first', { expirationTtl: 30 })).resolves.toBe(true);
        await expect(adapter.putIfAbsent('key', 'second')).resolves.toBe(false);
        expect(set.mock.calls).toEqual([
            ['tests:key', 'first', 'EX', 30, 'NX'],
            ['tests:key', 'second', 'NX']
        ]);
        await expect(adapter.get('key')).resolves.toBe('first');
        expect(client.ttls.get('tests:key')).toBe(30);
    });
});

describe('UpstashKVAdapter', () => {
    it('sends the REST condition after the optional expiration', async () => {
        const client = new FakeRedisClient();
        const { adapter, fetch } = createUpstashAdapter(client);
        await expect(adapter.putIfAbsent('key', 'first', { expirationTtl: 60 })).resolves.toBe(true);
        await expect(adapter.putIfAbsent('key', 'second')).resolves.toBe(false);
        expect(fetch.mock.calls.map(([, { body }]) => JSON.parse(body))).toEqual([
            ['SET', 'key', 'first', 'EX', '60', 'NX'],
            ['SET', 'key', 'second', 'NX']
        ]);
        await expect(adapter.get('key')).resolves.toBe('first');
        expect(client.ttls.get('key')).toBe(60);
    });
});

it.each([
    ['Redis', client => new RedisKVAdapter({ client })],
    ['Upstash', client => createUpstashAdapter(client).adapter]
])('returns 409 for one of two concurrent requests using %s KV', async (_name, createAdapter) => {
    const kv = createAdapter(new FakeRedisClient());
    const app = createApp({ kv });
    const shortCode = 'contended-code';
    const queries = ['?config=first', '?config=second'];
    const responses = await Promise.all(queries.map(query => app.request('https://sublink.example/shorten-v2', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: `https://sublink.example/clash${query}`, shortCode })
    })));

    expect(responses.map(response => response.status).sort()).toEqual([200, 409]);
    const winningIndex = responses.findIndex(response => response.status === 200);
    expect(await responses[winningIndex].text()).toBe(shortCode);
    expect(await responses[1 - winningIndex].text()).toBe('Short code already exists');
    await expect(kv.get(`sl:${shortCode}`)).resolves.toBe(queries[winningIndex]);
});
