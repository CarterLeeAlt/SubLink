import { afterEach, describe, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';
import { createApp } from '../src/app/createApp.jsx';
import { CloudflareKVAdapter } from '../src/adapters/kv/cloudflareKv.js';
import { MemoryKVAdapter } from '../src/adapters/kv/memoryKv.js';
import { formLogicFn } from '../src/components/formLogic.js';
import {
    assertSafeSubscriptionUrl,
    fetchSubscription,
    fetchSubscriptionText,
    fetchSubscriptionWithFormat
} from '../src/parsers/subscription/httpSubscriptionFetcher.js';
import { ConfigStorageService } from '../src/services/configStorageService.js';
import { ShortLinkService } from '../src/services/shortLinkService.js';
import { decodeBase64, generateWebPath } from '../src/utils.js';

const origin = 'https://sublink.example';
const upstream = 'https://subscription.example/list';
const proxyUri = 'ss://YWVzLTEyOC1nY206dGVzdA@example.com:443#HK-Node';
const query = `?${new URLSearchParams({ config: proxyUri })}`;
const warn = vi.fn();

function createTestApp(kv = new MemoryKVAdapter()) {
    return createApp({ kv, logger: { warn }, config: { configTtlSeconds: 0 } });
}

function postJson(app, path, payload) {
    return app.request(`${origin}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    });
}

function resolveUrl(app, url) {
    return app.request(`${origin}/resolve?${new URLSearchParams({ url })}`);
}

function createFormData(fetch) {
    const window = {
        location: new URL(origin),
        APP_TRANSLATIONS: { shortenFailed: 'Shortening failed', alreadyShortened: 'Already shortened' }
    };
    const storage = {
        getItem: vi.fn(key => key === 'customShortCode' ? 'stale-code' : null),
        setItem: vi.fn(),
        removeItem: vi.fn()
    };
    const alert = vi.fn();
    vi.stubGlobal('window', window);
    vi.stubGlobal('localStorage', storage);
    vi.stubGlobal('alert', alert);
    vi.stubGlobal('confirm', () => true);
    if (fetch) vi.stubGlobal('fetch', fetch);
    formLogicFn();
    const data = window.formData();
    data.$watch = vi.fn();
    data.init();
    data.input = proxyUri;
    return { data, storage, alert };
}

afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    vi.useRealTimers();
    warn.mockClear();
});

describe('Outbound subscription fetch', () => {
    it.each([
        '0.0.0.0', '10.1.2.3', '100.127.255.255', '127.0.0.1', '169.254.169.254', '172.31.255.255',
        '192.0.0.1', '192.0.2.1', '192.168.1.1', '198.19.255.255', '198.51.100.1', '203.0.113.1',
        '224.0.0.1', '255.255.255.255', '[::]', '[::1]', '[fc00::1]', '[fd00::1]', '[fe80::1]',
        '[ff02::1]', '[100::1]', '[2001:db8::1]', '[::ffff:192.168.1.1]', '[::ffff:7f00:1]',
        'localhost', 'service.localhost', 'printer.local', 'server.internal', 'router.home.arpa',
        'metadata.google.internal', 'metadata.goog', 'instance-data', 'LOCALHOST.'
    ])('rejects %s before calling fetch', async (hostname) => {
        const fetch = vi.fn();
        vi.stubGlobal('fetch', fetch);
        await expect(fetchSubscriptionText(`http://${hostname}/list`)).rejects.toThrow('public host');
        expect(fetch).not.toHaveBeenCalled();
    });

    it.each(['http://redis:6379/', 'http://worker/sub', 'http://intranet.'])(
        'rejects the single-label host in %s before calling fetch', async (url) => {
            const fetch = vi.fn();
            vi.stubGlobal('fetch', fetch);
            await expect(fetchSubscriptionText(url)).rejects.toMatchObject({
                status: 400, message: 'Subscription URL must use a public host'
            });
            expect(fetch).not.toHaveBeenCalled();
        }
    );

    it.each(['http://8.8.8.8/', 'http://[2606:4700::1111]/', 'http://[::ffff:8.8.8.8]/', upstream])(
        'accepts the public URL %s', (url) => {
            expect(assertSafeSubscriptionUrl(url).href).toBe(new URL(url).href);
        }
    );

    it.each(['file:///list', 'ftp://subscription.example/list', 'not a URL'])('rejects %s', async (url) => {
        const fetch = vi.fn();
        vi.stubGlobal('fetch', fetch);
        await expect(fetchSubscriptionText(url)).rejects.toMatchObject({ status: 400 });
        expect(fetch).not.toHaveBeenCalled();
    });

    it('uses the shared guard in both parser entry points', async () => {
        const fetch = vi.fn();
        vi.stubGlobal('fetch', fetch);
        vi.spyOn(console, 'error').mockImplementation(() => {});
        await expect(fetchSubscription('http://localhost/list')).resolves.toBeNull();
        await expect(fetchSubscriptionWithFormat('http://localhost/list')).resolves.toBeNull();
        expect(fetch).not.toHaveBeenCalled();
    });

    it.each([301, 302, 303, 307, 308])('validates each hop following HTTP %s', async (status) => {
        const fetch = vi.fn()
            .mockResolvedValueOnce(new Response(null, { status, headers: { Location: '/second' } }))
            .mockResolvedValueOnce(new Response(null, { status, headers: { Location: 'http://10.0.0.1/list' } }));
        vi.stubGlobal('fetch', fetch);

        await expect(fetchSubscriptionText(upstream)).rejects.toThrow('public host');
        expect(fetch.mock.calls.map(([url]) => url)).toEqual([upstream, new URL('/second', upstream).href]);
        expect(fetch.mock.calls.every(([, options]) => options.redirect === 'manual')).toBe(true);
    });

    it('returns the final URL, headers and streaming UTF-8 text after an allowed redirect', async () => {
        const headers = { 'User-Agent': 'Test Client' };
        const body = new ReadableStream({
            start(controller) {
                controller.enqueue(Uint8Array.of(0xc3));
                controller.enqueue(Uint8Array.of(0xa9));
                controller.close();
            }
        });
        const response = new Response(body, { headers: { 'subscription-userinfo': 'download=0' } });
        const fetch = vi.fn()
            .mockResolvedValueOnce(new Response(null, { status: 302, headers: { Location: '/final' } }))
            .mockResolvedValueOnce(response);
        vi.stubGlobal('fetch', fetch);

        const finalUrl = new URL('/final', upstream).href;
        await expect(fetchSubscriptionText(upstream, { headers, maxBytes: 2 }))
            .resolves.toEqual({ text: 'é', finalUrl, response });
        expect(fetch).toHaveBeenLastCalledWith(finalUrl, expect.objectContaining({ headers, method: 'GET' }));
    });

    it('rejects a redirect with no location or beyond the configured hop limit', async () => {
        const fetch = vi.fn().mockResolvedValueOnce(new Response(null, { status: 302 }));
        vi.stubGlobal('fetch', fetch);
        await expect(fetchSubscriptionText(upstream)).rejects.toThrow('missing a location');
        fetch.mockClear().mockImplementation(async () => new Response(null, { status: 302, headers: { Location: '/list' } }));
        await expect(fetchSubscriptionText(upstream, { maxRedirects: 1 })).rejects.toThrow('Too many subscription redirects');
        expect(fetch).toHaveBeenCalledTimes(2);
    });

    it('reports a malformed redirect URL without requesting it', async () => {
        const fetch = vi.fn().mockResolvedValue(new Response(null, { status: 302, headers: { Location: 'https://[' } }));
        vi.stubGlobal('fetch', fetch);
        await expect(fetchSubscriptionText(upstream)).rejects.toMatchObject({ status: 400, message: 'Invalid subscription URL' });
        expect(fetch).toHaveBeenCalledTimes(1);
    });

    it.each([undefined, '9'])('cancels oversized bodies with content-length %s', async (contentLength) => {
        const cancel = vi.fn();
        const body = new ReadableStream({
            start(controller) {
                controller.enqueue(Uint8Array.of(1, 2, 3));
                controller.enqueue(Uint8Array.of(4, 5, 6));
            },
            cancel
        });
        const headers = contentLength === undefined ? {} : { 'Content-Length': contentLength };
        vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(body, { headers })));

        await expect(fetchSubscriptionText(upstream, { maxBytes: 5 })).rejects.toThrow('exceeds 5 bytes');
        expect(cancel).toHaveBeenCalledTimes(1);
    });

    it('counts UTF-8 bytes in the body-less response mock fallback', async () => {
        vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, headers: new Headers(), text: async () => 'é' }));
        await expect(fetchSubscriptionText(upstream, { maxBytes: 1 })).rejects.toThrow('exceeds 1 bytes');
    });

    it('aborts fetching stalled response headers', async () => {
        vi.useFakeTimers();
        const fetch = vi.fn(() => new Promise(() => {}));
        vi.stubGlobal('fetch', fetch);

        const result = expect(fetchSubscriptionText(upstream, { timeoutMs: 50 })).rejects.toThrow('timed out');
        await vi.advanceTimersByTimeAsync(50);
        await result;
        expect(fetch.mock.calls[0][1].signal.aborted).toBe(true);
    });

    it('keeps one timeout across redirects and cancels a stalled response body', async () => {
        vi.useFakeTimers();
        const cancel = vi.fn();
        const body = new ReadableStream({ cancel });
        const fetch = vi.fn()
            .mockImplementationOnce(() => new Promise(resolve => setTimeout(() => {
                resolve(new Response(null, { status: 302, headers: { Location: '/slow-body' } }));
            }, 40)))
            .mockResolvedValueOnce(new Response(body));
        vi.stubGlobal('fetch', fetch);

        const result = expect(fetchSubscriptionText(upstream, { timeoutMs: 50 })).rejects.toThrow('timed out');
        await vi.advanceTimersByTimeAsync(50);
        await result;
        expect(fetch).toHaveBeenCalledTimes(2);
        expect(fetch.mock.calls[0][1].signal).toBe(fetch.mock.calls[1][1].signal);
        expect(cancel).toHaveBeenCalledTimes(1);
    });

    it('discards non-2xx bodies in Xray and still returns other valid nodes', async () => {
        const fetch = vi.fn(async () => new Response(proxyUri, { status: 503, headers: { 'subscription-userinfo': 'invalid' } }));
        vi.stubGlobal('fetch', fetch);
        const app = createTestApp();
        const convert = (config) => app.request(`${origin}/xray?${new URLSearchParams({ config })}`);

        const failed = await convert(upstream);
        expect(failed.status).toBe(400);
        expect(await failed.text()).toBe('No valid proxy nodes');
        expect(warn).toHaveBeenCalledTimes(1);
        const partial = await convert(`${upstream}\n${proxyUri}`);
        expect(partial.status).toBe(200);
        expect(partial.headers.get('subscription-userinfo')).toBeNull();
        expect(decodeBase64(await partial.text())).toBe(proxyUri);
    });

    it('rejects a successful upstream response containing no node URIs', async () => {
        vi.stubGlobal('fetch', vi.fn(async () => new Response('Upstream subscription is unavailable')));
        const response = await createTestApp().request(`${origin}/xray?${new URLSearchParams({ config: upstream })}`);
        expect(response.status).toBe(400);
    });
});

describe('Short link APIs', () => {
    it('isolates config IDs, short codes and legacy unprefixed keys', async () => {
        const kv = new MemoryKVAdapter();
        const app = createTestApp(kv);
        const saved = await postJson(app, '/config', { type: 'clash', content: 'mode: global' });
        expect(saved.status).toBe(200);
        const code = await saved.text();
        expect(code).toMatch(/^clash_/);
        expect(await kv.get(`cfg:${code}`)).toBe('{"mode":"global"}');
        expect((await app.request(`${origin}/c/${code}`)).status).toBe(404);

        const shortened = await postJson(app, '/shorten-v2', { url: `${origin}/clash${query}`, shortCode: code });
        expect(shortened.status).toBe(200);
        expect(await kv.get(`sl:${code}`)).toBe(query);
        expect(await kv.get(`cfg:${code}`)).toBe('{"mode":"global"}');
        const converted = await app.request(`${origin}/clash${query}&configId=${code}`);
        expect(converted.status).toBe(200);
        expect(yaml.load(await converted.text()).mode).toBe('global');

        await kv.put('legacy-short', query);
        await kv.put('clash_legacy', '{"mode":"global"}');
        expect((await app.request(`${origin}/c/legacy-short`)).status).toBe(404);
        await expect(new ConfigStorageService(kv).getConfigById('clash_legacy')).resolves.toBeNull();
    });

    it.each([
        ['Memory', () => new MemoryKVAdapter()],
        ['Cloudflare', () => new CloudflareKVAdapter(new MemoryKVAdapter())]
    ])('preserves idempotency and rejects changed queries with %s KV', async (_name, createKv) => {
        const kv = createKv();
        const put = vi.spyOn(kv, 'put');
        const app = createTestApp(kv);
        const payload = { url: `${origin}/clash${query}`, shortCode: '_My-Code' };
        const saved = await postJson(app, '/shorten-v2', payload);
        expect(saved.status).toBe(200);
        expect(await saved.text()).toBe(payload.shortCode);

        const repeated = await postJson(app, '/shorten-v2', { ...payload, url: `${origin}/singbox${query}` });
        expect(repeated.status).toBe(200);
        expect(await repeated.text()).toBe(payload.shortCode);
        const conflict = await postJson(app, '/shorten-v2', { ...payload, url: `${payload.url}&lang=en` });
        expect(conflict.status).toBe(409);
        expect(await conflict.text()).toBe('Short code already exists');
        expect(put.mock.calls.map(([key, value]) => [key, value])).toEqual([['sl:_My-Code', query]]);
        expect(await kv.get('sl:_My-Code')).toBe(query);
    });

    it('returns 409 for one of two concurrent requests for the same Memory KV short code', async () => {
        const kv = new MemoryKVAdapter();
        const put = vi.spyOn(kv, 'put');
        const app = createTestApp(kv);
        const shortCode = 'contended-code';
        const queries = [query, `${query}&lang=en`];
        const responses = await Promise.all(queries.map(params => postJson(app, '/shorten-v2', {
            url: `${origin}/clash${params}`, shortCode
        })));

        expect(responses.map(response => response.status).sort()).toEqual([200, 409]);
        const winningIndex = responses.findIndex(response => response.status === 200);
        expect(await responses[winningIndex].text()).toBe(shortCode);
        expect(await responses[1 - winningIndex].text()).toBe('Short code already exists');
        expect(await kv.get(`sl:${shortCode}`)).toBe(queries[winningIndex]);
        expect(put).toHaveBeenCalledTimes(1);
    });

    it.each(['/bad', 'bad code', 'bad\n', 'a'.repeat(65), 42, {}, false])('rejects the invalid custom code %j', async (shortCode) => {
        const app = createTestApp();
        const response = await postJson(app, '/shorten-v2', { url: `${origin}/clash${query}`, shortCode });
        expect(response.status).toBe(400);
        if (shortCode === '/bad') expect((await app.request(`${origin}/c/%2Fbad`)).status).toBe(404);
    });

    it('generates resolvable codes for GET empty shortCode and POST null or empty shortCode', async () => {
        const app = createTestApp();
        const url = `${origin}/clash${query}`;
        const responses = [
            await app.request(`${origin}/shorten-v2?${new URLSearchParams({ url, shortCode: '' })}`),
            await postJson(app, '/shorten-v2', { url, shortCode: null }),
            await postJson(app, '/shorten-v2', { url, shortCode: '' })
        ];
        for (const response of responses) {
            expect(response.status).toBe(200);
            const code = await response.text();
            expect(code).toMatch(/^[A-Za-z0-9_-]+$/);
            expect(await (await resolveUrl(app, `${origin}/c/${code}`)).json()).toEqual({ originalUrl: url });
        }
    });

    it.each(['', '?lang=en', '?config=', '?config=+++'])('rejects missing or empty config for GET and POST (%s)', async (suffix) => {
        const app = createTestApp();
        const url = `${origin}/clash${suffix}`;
        const get = await app.request(`${origin}/shorten-v2?${new URLSearchParams({ url })}`);
        const post = await postJson(app, '/shorten-v2', { url });
        expect(get.status).toBe(400);
        expect(post.status).toBe(400);
    });

    it('retries a random collision without overwriting the occupied key', async () => {
        const kv = new MemoryKVAdapter();
        const random = vi.spyOn(Math, 'random').mockReturnValue(0);
        const occupiedCode = generateWebPath();
        const occupiedQuery = '?config=existing';
        await kv.put(`sl:${occupiedCode}`, occupiedQuery);
        const putIfAbsent = vi.spyOn(kv, 'putIfAbsent');
        random.mockReturnValue(0.5);
        for (const _ of occupiedCode) random.mockReturnValueOnce(0);
        const links = new ShortLinkService(kv, { shortLinkTtlSeconds: 60 });

        const code = await links.createShortLink(query);
        expect(code).not.toBe(occupiedCode);
        expect(putIfAbsent.mock.calls).toEqual([
            [`sl:${occupiedCode}`, query, { expirationTtl: 60 }],
            [`sl:${code}`, query, { expirationTtl: 60 }]
        ]);
        expect(await kv.get(`sl:${occupiedCode}`)).toBe(occupiedQuery);
        expect(await kv.get(`sl:${code}`)).toBe(query);
        await kv.delete(`sl:${code}`);
    });

    it('stops after five attempts when the generated code is still occupied', async () => {
        const kv = new MemoryKVAdapter();
        vi.spyOn(Math, 'random').mockReturnValue(0);
        const key = `sl:${generateWebPath()}`;
        await kv.put(key, '?config=existing');
        const putIfAbsent = vi.spyOn(kv, 'putIfAbsent');
        const links = new ShortLinkService(kv);
        await expect(links.createShortLink(query)).rejects.toMatchObject({ status: 409 });
        expect(putIfAbsent).toHaveBeenCalledTimes(5);
        expect(await kv.get(key)).toBe('?config=existing');
    });

    it('serves all four configs directly from a saved query over 20 KB', async () => {
        const app = createTestApp();
        const params = new URLSearchParams({ config: `${' '.repeat(20500)}\n${proxyUri}`, lang: 'en', include_auto_select: 'true' });
        expect(params.toString().length).toBeGreaterThan(20000);
        const saved = await postJson(app, '/shorten-v2', { url: `${origin}/singbox?${params}`, shortCode: 'long-config' });
        expect(saved.status).toBe(200);
        const code = await saved.text();

        for (const prefix of ['b', 'c', 's', 'x']) {
            const url = `${origin}/${prefix}/${code}`;
            const response = await app.request(url, { headers: { 'Accept-Language': 'zh-CN' } });
            expect(response.status, prefix).toBe(200);
            expect(response.headers.get('location')).toBeNull();
            const output = await response.text();
            if (prefix === 'x') {
                expect(decodeBase64(output)).toBe(proxyUri);
            } else {
                expect(output).toContain('HK-Node');
                expect(output).toContain('Auto Select');
                if (prefix === 'b') expect(JSON.parse(output).outbounds).toBeInstanceOf(Array);
                if (prefix === 'c') expect(yaml.load(output).proxies).toHaveLength(1);
                if (prefix === 's') expect(output.split('\n')[0]).toBe(`#!MANAGED-CONFIG ${url} interval=43200 strict=false`);
            }
        }
    });

    it('only resolves an exact, same-origin short path', async () => {
        const app = createTestApp();
        const code = 'source-checked';
        expect((await postJson(app, '/shorten-v2', { url: `${origin}/xray${query}`, shortCode: code })).status).toBe(200);

        for (const [prefix, endpoint] of Object.entries({ b: 'singbox', c: 'clash', s: 'surge', x: 'xray' })) {
            const resolved = await resolveUrl(app, `${origin}/${prefix}/${code}`);
            expect(resolved.status).toBe(200);
            expect(await resolved.json()).toEqual({ originalUrl: `${origin}/${endpoint}${query}` });
        }
        for (const url of [
            `https://other.example/b/${code}`, `http://sublink.example/b/${code}`, `https://sublink.example:8443/b/${code}`,
            `${origin}/b/${code}/more`, `${origin}/b/${code}/`, `${origin}/b/`, `${origin}/b/a%2Fb`, `${origin}/v/${code}`
        ]) {
            expect((await resolveUrl(app, url)).status, url).toBe(400);
        }
        expect((await resolveUrl(app, `${origin}/b/missing`)).status).toBe(404);
    });
});

describe('Base config storage', () => {
    it.each([
        { type: 'unknown', content: '{}' }, { type: 'singbox', content: '[]' }, { type: 'singbox', content: '42' },
        { type: 'singbox', content: '{invalid' }, { type: 'surge', content: null }, { type: 'surge', content: 'null' },
        { type: 'surge', content: [] }, { type: 'clash', content: '- entry' }, { type: 'clash', content: 'mode: [' },
        { type: 'clash', content: '!!timestamp 2026-01-01' }
    ])('rejects invalid payload %j without writing', async (payload) => {
        const kv = new MemoryKVAdapter();
        const put = vi.spyOn(kv, 'put');
        expect((await postJson(createTestApp(kv), '/config', payload)).status).toBe(400);
        expect(put).not.toHaveBeenCalled();
    });

    it.each(['{bad', 'null', '[]', '42'])('rejects a malformed or non-object request body %s', async (body) => {
        const app = createTestApp();
        const response = await app.request(`${origin}/config`, { method: 'POST', body });
        expect(response.status).toBe(400);
    });

    it.each(['{bad', 'null', '[]', '42', ''])('rejects an invalid stored config %s', async (value) => {
        const kv = new MemoryKVAdapter();
        const storage = new ConfigStorageService(kv);
        await kv.put('cfg:clash_invalid', value);
        await expect(storage.getConfigById('clash_invalid')).rejects.toMatchObject({ status: 400 });
    });

    it.each(['clash', 'singbox', 'surge'])('accepts and round-trips an object for %s', async (type) => {
        const kv = new MemoryKVAdapter();
        const response = await postJson(createTestApp(kv), '/config', { type, content: { example: true } });
        expect(response.status).toBe(200);
        const id = await response.text();
        expect(id.startsWith(`${type}_`)).toBe(true);
        await expect(new ConfigStorageService(kv).getConfigById(id)).resolves.toEqual({ example: true });
    });
});

describe('Short link form', () => {
    it('keeps Clash API disabled on direct /clash and /singbox requests when enable_clash_ui=false', async () => {
        const app = createTestApp();
        const params = new URLSearchParams({
            config: proxyUri,
            enable_clash_ui: 'false',
            external_controller: '127.0.0.1:9090',
            external_ui_download_url: 'https://dashboard.example/ui.zip'
        });

        const clashRes = await app.request(`${origin}/clash?${params}`);
        expect(clashRes.status).toBe(200);
        const clashConfig = yaml.load(await clashRes.text());
        expect(clashConfig['external-controller']).toBeUndefined();
        expect(clashConfig['external-ui-url']).toBeUndefined();

        const singboxRes = await app.request(`${origin}/singbox?${params}`);
        expect(singboxRes.status).toBe(200);
        const singboxConfig = await singboxRes.json();
        expect(singboxConfig.experimental?.clash_api).toBeUndefined();
    });

    it('keeps pasted Clash UI settings on omission and removes them on explicit disable', async () => {
        const app = createTestApp();
        const uiSettings = {
            'external-controller': '127.0.0.1:9090', 'external-controller-unix': './control.sock', 'external-ui': './dashboard',
            'external-ui-name': 'example', 'external-ui-url': 'https://dashboard.example/ui.zip', secret: 'local-secret'
        };
        const config = yaml.dump({ ...uiSettings, proxies: [{
            name: 'Node', type: 'ss', server: 'example.com', port: 443, cipher: 'aes-128-gcm', password: 'test'
        }] });
        const params = new URLSearchParams({ config });
        const implicit = await app.request(`${origin}/clash?${params}`);
        expect(implicit.status).toBe(200);
        expect(yaml.load(await implicit.text())).toMatchObject(uiSettings);

        params.set('enable_clash_ui', 'false');
        const disabled = await app.request(`${origin}/clash?${params}`);
        expect(disabled.status).toBe(200);
        const output = yaml.load(await disabled.text());
        for (const key of Object.keys(uiSettings)) expect(output).not.toHaveProperty(key);
    });

    it('does not pass through remote Clash UI settings when API is explicitly disabled', async () => {
        vi.stubGlobal('fetch', vi.fn(async () => new Response(yaml.dump({
            proxies: [{ name: 'Node', type: 'ss', server: 'example.com', port: 443,
                cipher: 'aes-128-gcm', password: 'test', 'dialer-proxy': 'DIRECT' }],
            'external-controller': '0.0.0.0:9090', secret: 'remote-secret'
        }))));
        const params = new URLSearchParams({ config: upstream, enable_clash_ui: 'false' });
        const response = await createTestApp().request(`${origin}/clash?${params}`);
        expect(response.status).toBe(200);
        const output = yaml.load(await response.text());
        expect(output.proxies).toHaveLength(1);
        expect(output).not.toHaveProperty('external-controller');
        expect(output).not.toHaveProperty('secret');
    });

    it('only sends the controller settings when Clash API is enabled', async () => {
        const { data } = createFormData();
        data.externalController = '127.0.0.1:9090';
        data.externalUiDownloadUrl = 'https://dashboard.example/ui.zip';
        for (const enabled of [true, false]) {
            data.enableClashUI = enabled;
            await data.submitForm();
            for (const link of Object.values(data.generatedLinks)) {
                const params = new URL(link).searchParams;
                expect(params.get('enable_clash_ui')).toBe(enabled ? 'true' : null);
                expect(params.get('external_controller')).toBe(enabled ? data.externalController : null);
                expect(params.get('external_ui_download_url')).toBe(enabled ? data.externalUiDownloadUrl : null);
            }
        }
    });

    it.each(['', 'custom-code'])('generates four links with one request and write (custom code %j)', async (customCode) => {
        const kv = new MemoryKVAdapter();
        const put = vi.spyOn(kv, 'put');
        const app = createTestApp(kv);
        const fetch = vi.fn((url, options) => app.request(url, options));
        const { data, storage, alert } = createFormData(fetch);
        expect(data.customShortCode).toBe('');
        data.customShortCode = customCode;
        await data.submitForm();
        const firstUrl = data.generatedLinks.singbox;
        await Promise.all([data.shortenLinks(), data.shortenLinks()]);

        expect(fetch).toHaveBeenCalledTimes(1);
        expect(fetch.mock.calls[0][0]).toBe(`${origin}/shorten-v2`);
        expect(fetch.mock.calls[0][1].method).toBe('POST');
        expect(JSON.parse(fetch.mock.calls[0][1].body)).toEqual(customCode
            ? { url: firstUrl, shortCode: customCode }
            : { url: firstUrl });
        const code = customCode || data.shortenedLinks.xray.split('/').at(-1);
        expect(put).toHaveBeenCalledExactlyOnceWith(`sl:${code}`, new URL(firstUrl).search, {});
        expect(data.shortenedLinks).toEqual({
            xray: `${origin}/x/${code}`, singbox: `${origin}/b/${code}`, clash: `${origin}/c/${code}`, surge: `${origin}/s/${code}`
        });
        expect(data.shortening).toBe(false);

        await data.shortenLinks();
        expect(alert).toHaveBeenCalledWith('Already shortened');
        expect(fetch).toHaveBeenCalledTimes(1);
        data.clearAll();
        for (const operation of [storage.getItem, storage.setItem, storage.removeItem, data.$watch]) {
            expect(operation.mock.calls.some(([key]) => key === 'customShortCode')).toBe(false);
        }
        expect(data.customShortCode).toBe('');
    });

    it.each([['taken', 'Short code already exists'], ['bad/code', 'Invalid shortCode parameter']])(
        'shows the server error for short code %s and allows a retry', async (code, message) => {
            const app = createTestApp();
            expect((await postJson(app, '/shorten-v2', { url: `${origin}/clash?config=other`, shortCode: 'taken' })).status).toBe(200);
            const fetch = vi.fn((url, options) => app.request(url, options));
            const { data, alert } = createFormData(fetch);
            vi.spyOn(console, 'error').mockImplementation(() => {});
            data.customShortCode = code;
            await data.submitForm();
            await data.shortenLinks();

            expect(alert).toHaveBeenCalledWith(`Shortening failed: ${message}`);
            expect(data.shortenedLinks).toBeNull();
            expect(data.shortening).toBe(false);

            data.customShortCode = 'available';
            await data.shortenLinks();
            expect(data.shortenedLinks.clash).toBe(`${origin}/c/available`);
            expect(fetch).toHaveBeenCalledTimes(2);
        }
    );
});
