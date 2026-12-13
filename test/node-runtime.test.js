import { describe, expect, it, vi } from 'vitest';
import http from 'http';
import { Writable } from 'stream';
import { createApp } from '../src/app/createApp.jsx';
import { MemoryKVAdapter } from '../src/adapters/kv/memoryKv.js';
import { startNodeHttpServer } from '../src/platforms/nodeHttpServer.js';

vi.mock('ioredis', () => ({ default: class Redis {} }));
vi.mock('http', () => ({ default: { createServer: vi.fn() } }));

function startTestServer(app, options = {}) {
    const listen = vi.fn();
    http.createServer.mockReturnValue({ listen });
    startNodeHttpServer(app, { port: 0, ...options });
    expect(listen).toHaveBeenCalledWith(0, expect.any(Function));
    const [handleRequest] = http.createServer.mock.lastCall;

    return async (url, headers) => {
        const chunks = [];
        const responseHeaders = new Headers();
        const response = new Writable({
            write(chunk, _encoding, callback) {
                chunks.push(chunk);
                callback();
            }
        });
        response.setHeader = (name, value) => responseHeaders.set(name, value);
        await handleRequest({ url, method: 'GET', headers }, response);
        return new Response(Buffer.concat(chunks), { status: response.statusCode, headers: responseHeaders });
    };
}

describe('createNodeRuntime', () => {
    it('preserves zero as the no-expiration config TTL', async () => {
        const { createNodeRuntime } = await import('../src/runtime/node.js');
        const runtime = createNodeRuntime({
            CONFIG_TTL_SECONDS: '0',
            DISABLE_MEMORY_KV: 'true'
        });

        expect(runtime.config.configTtlSeconds).toBe(0);
    });
});

describe('Node HTTP server behind a reverse proxy', () => {
    it('ignores spoofed forwarded headers by default and honors them only when trustProxy is enabled', async () => {
        const app = createApp({ kv: new MemoryKVAdapter() });
        const publicOrigin = 'https://sub.example.com';
        const internalOrigin = 'http://node.example:8787';
        const shortCode = 'forwarded-host';
        const params = new URLSearchParams({ config: 'ss://YWVzLTEyOC1nY206dGVzdA@example.com:443#Test-Node' });
        const saved = await app.request(`${publicOrigin}/shorten-v2`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: `${publicOrigin}/clash?${params}`, shortCode })
        });
        expect(saved.status).toBe(200);

        const headers = { host: new URL(internalOrigin).host, 'x-forwarded-proto': 'https', 'x-forwarded-host': 'sub.example.com' };

        // Untrusted default: spoofed X-Forwarded-* headers must not alter the origin.
        const untrustedRequest = startTestServer(app);
        const untrustedResolve = await untrustedRequest(`/resolve?${new URLSearchParams({ url: `${publicOrigin}/c/${shortCode}` })}`, headers);
        expect(untrustedResolve.status).toBe(400);
        const untrustedSurge = await untrustedRequest(`/s/${shortCode}`, headers);
        expect(untrustedSurge.status).toBe(200);
        expect((await untrustedSurge.text()).split('\n')[0]).toBe(`#!MANAGED-CONFIG ${internalOrigin}/s/${shortCode} interval=43200 strict=false`);

        // Trusted reverse proxy: valid forwarded headers define the public origin.
        const request = startTestServer(app, { trustProxy: true });
        const resolve = (url, requestHeaders) => request(`/resolve?${new URLSearchParams({ url })}`, requestHeaders);

        const publicResponse = await resolve(`${publicOrigin}/c/${shortCode}`, headers);
        expect(publicResponse.status).toBe(200);
        expect(await publicResponse.json()).toEqual({ originalUrl: `${publicOrigin}/clash?${params}` });

        const otherResponse = await resolve(`https://other.example/c/${shortCode}`, headers);
        expect(otherResponse.status).toBe(400);
        await otherResponse.text();

        const surge = await request(`/s/${shortCode}`, {
            ...headers, 'x-forwarded-proto': 'https , http', 'x-forwarded-host': 'sub.example.com , node.example'
        });
        expect(surge.status).toBe(200);
        expect((await surge.text()).split('\n')[0]).toBe(`#!MANAGED-CONFIG ${publicOrigin}/s/${shortCode} interval=43200 strict=false`);

        // Valid IPv4-mapped IPv6 literal with dotted-quad suffix must be accepted under trustProxy.
        const ipv6Origin = 'https://[::ffff:192.0.2.4]:8443';
        const ipv6Headers = {
            host: headers.host,
            'x-forwarded-proto': 'https',
            'x-forwarded-host': '[::ffff:192.0.2.4]:8443'
        };
        const ipv6Resolve = await resolve(`${ipv6Origin}/c/${shortCode}`, ipv6Headers);
        expect(ipv6Resolve.status).toBe(200);
        expect(await ipv6Resolve.json()).toEqual({ originalUrl: `${new URL(ipv6Origin).origin}/clash?${params}` });
        const ipv6Surge = await request(`/s/${shortCode}`, ipv6Headers);
        expect(ipv6Surge.status).toBe(200);
        expect((await ipv6Surge.text()).split('\n')[0]).toBe(`#!MANAGED-CONFIG ${new URL(ipv6Origin).origin}/s/${shortCode} interval=43200 strict=false`);

        // Out-of-range port in forwarded host must fall back to Host instead of throwing 500.
        const outOfRangePortResponse = await resolve(`https://${headers.host}/c/${shortCode}`, {
            host: headers.host,
            'x-forwarded-proto': 'https',
            'x-forwarded-host': 'proxy.example:65536'
        });
        expect(outOfRangePortResponse.status).toBe(200);
        expect(await outOfRangePortResponse.json()).toEqual({ originalUrl: `https://${headers.host}/clash?${params}` });

        for (const directHeaders of [
            { host: headers.host },
            { host: headers.host, 'x-forwarded-proto': ' , https', 'x-forwarded-host': ' , sub.example.com' },
            { host: headers.host, 'x-forwarded-proto': 'javascript', 'x-forwarded-host': 'evil.example/path' }
        ]) {
            const internalResponse = await resolve(`${internalOrigin}/c/${shortCode}`, directHeaders);
            expect(internalResponse.status).toBe(200);
            expect(await internalResponse.json()).toEqual({ originalUrl: `${internalOrigin}/clash?${params}` });
        }
    });
});
