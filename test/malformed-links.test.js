import { afterEach, describe, expect, it, vi } from 'vitest';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';
import { createApp } from '../src/app/createApp.jsx';
import { MemoryKVAdapter } from '../src/adapters/kv/memoryKv.js';
import { encodeBase64 } from '../src/utils.js';

const GOOD = `ss://${btoa('aes-128-gcm:pw')}@1.2.3.4:8388#GOOD`;
const BAD = [
    'vmess://not-base64!!',
    `vmess://${btoa('{"add":"1.2.3.4","port":"443"')}`,
    `vmess://${btoa('{"add":"1.2.3.4","port":"443","ps":"BAD"}')}`,
    'vless://%E0%A4%A@1.2.3.4:443#BAD',
    'vless://no-at-sign#BAD',
    'vless://11111111-2222-3333-4444-555555555555@[::1:443#BAD',
    'anytls://pw@[::1:443#BAD',
    'tuic://u:p@1.2.3.4:443#BADTUIC',
    'hysteria://pw@1.2.3.4:443#BAD',
];
const MIXED_INPUT = encodeURIComponent(`${BAD[0]}\n${GOOD}`);
const app = createApp({ kv: new MemoryKVAdapter(), assetFetcher: null, logger: console, config: { configTtlSeconds: 60, shortLinkTtlSeconds: null } });

async function proxyTags(input) {
    const builder = new SingboxConfigBuilder(input, [], [], null, 'en-US', 'test', false, false, undefined, undefined, '1.14');
    const config = await builder.build();
    return config.outbounds.filter(o => o.server).map(o => o.tag);
}

// One link the parser cannot read used to fail the whole request with a 500,
// or silently drop every node after it inside a subscription.
describe('malformed share links', () => {
    afterEach(() => {
        vi.unstubAllGlobals();
    });

    it.each(BAD)('skips %s and keeps the other nodes', async (bad) => {
        expect(await proxyTags(`${bad}\n${GOOD}`)).toEqual(['GOOD']);
    });

    it('keeps nodes after a malformed link inside a subscription', async () => {
        vi.stubGlobal('fetch', vi.fn(async () => ({
            ok: true,
            status: 200,
            text: async () => encodeBase64(`${BAD[0]}\n${GOOD}`),
            headers: { get: () => null }
        })));
        expect(await proxyTags('https://sub.example.com/link')).toEqual(['GOOD']);
    });

    it('returns 200 from /singbox and keeps the valid node', async () => {
        const res = await app.request(`http://localhost/singbox?config=${MIXED_INPUT}`);
        expect(res.status).toBe(200);
        expect(await res.text()).toContain('GOOD');
    });

    it('returns 400 from /clash for the same mixed input and for invalid TUIC UUID', async () => {
        const res = await app.request(`http://localhost/clash?config=${MIXED_INPUT}`);
        expect(res.status).toBe(400);
        const badTuic = await app.request(`http://localhost/clash?config=${encodeURIComponent(`${GOOD}\ntuic://u:p@1.2.3.4:443#BADTUIC`)}`);
        expect(badTuic.status).toBe(400);
    });
});
