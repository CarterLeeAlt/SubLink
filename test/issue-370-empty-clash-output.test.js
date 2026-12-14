import { afterEach, describe, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';
import { createApp } from '../src/app/createApp.jsx';
import { ClashConfigBuilder } from '../src/builders/ClashConfigBuilder.js';
import { fetchSubscriptionWithFormat } from '../src/parsers/subscription/httpSubscriptionFetcher.js';
import { encodeBase64 } from '../src/utils.js';

const plainClashYaml = `proxies:
  - name: HK-Plain
    type: ss
    server: hk.example.com
    port: 443
    cipher: aes-128-gcm
    password: test123
`;

function mockFetchText(text) {
    vi.stubGlobal('fetch', vi.fn(async () => ({
        ok: true,
        status: 200,
        text: async () => text,
        headers: {
            get: () => null
        }
    })));
}

function expectNoEmptyUrlTestGroup(config) {
    const emptyUrlTestGroups = (config['proxy-groups'] || []).filter(group =>
        group?.type === 'url-test' &&
        (!Array.isArray(group.proxies) || group.proxies.length === 0) &&
        (!Array.isArray(group.use) || group.use.length === 0)
    );

    expect(emptyUrlTestGroups).toEqual([]);
}

describe('Issues #370/#373/#277 - remote subscription decode and empty Clash output', () => {
    afterEach(() => {
        vi.unstubAllGlobals();
    });

    it('keeps plain Clash YAML intact when fetching remote subscriptions', async () => {
        mockFetchText(plainClashYaml);

        const result = await fetchSubscriptionWithFormat('https://example.com/plain-clash.yaml', 'test-agent');

        expect(result.format).toBe('clash');
        expect(result.content).toBe(plainClashYaml.trim());
        expect(result.content).toContain('HK-Plain');
    });

    it('still decodes Base64 wrapped Clash YAML when fetching remote subscriptions', async () => {
        mockFetchText(encodeBase64(plainClashYaml));

        const result = await fetchSubscriptionWithFormat('https://example.com/base64-clash', 'test-agent');

        expect(result.format).toBe('clash-inline');
        expect(result.content).toBe(plainClashYaml.trim());
        expect(result.content).toContain('HK-Plain');
    });

    it('uses a plain Clash subscription URL as provider instead of emitting empty url-test groups', async () => {
        mockFetchText(plainClashYaml);

        const builder = new ClashConfigBuilder(
            'https://example.com/plain-clash.yaml',
            'minimal',
            [],
            null,
            'zh-CN',
            'test-agent',
            false, false, null, null, true
        );
        const built = yaml.load(await builder.build());

        const providerName = Object.keys(built['proxy-providers'] ?? {})[0];
        expect(providerName).toMatch(/^_auto_provider_[a-z0-9]+$/);
        expect(built['proxy-providers'][providerName]?.url).toBe('https://example.com/plain-clash.yaml');

        const autoSelect = built['proxy-groups'].find(group => group.name === '⚡ 自动选择');
        expect(autoSelect.use).toEqual([providerName]);
        expectNoEmptyUrlTestGroup(built);
    });

    it('rejects a subscription without proxy sources rather than silently allowing DIRECT', async () => {
        const builder = new ClashConfigBuilder(
            'not-a-valid-subscription',
            'minimal',
            [],
            null,
            'zh-CN',
            'test-agent'
        );
        await expect(builder.build()).rejects.toThrow(/Unsupported|No valid proxy source/);
    });

    it.each(['direct', 'reject', 'dns'])('rejects a remote HTTP provider containing only %s nodes', async type => {
        mockFetchText(yaml.dump({ proxies: [{ name: 'Bypass', type, server: 'unused.example' }] }));
        const params = new URLSearchParams({ config: 'https://example.com/direct-only.yaml' });
        const response = await createApp().request(`/clash?${params}`);
        expect(response.status).toBe(400);
        expect(await response.text()).toContain('Upstream proxy provider has no valid nodes');
    });

    it.each([
        { type: 'inline', payload: [] },
        { type: 'inline', payload: [{ name: 'Bypass', type: 'direct' }] },
        { type: 'inline', payload: [{ name: 'Bypass', type: 'DiReCt', server: 'unused.example' }] },
        { type: 'inline', payload: [{ type: 'ss', server: 'proxy.example' }] },
        { type: 'inline', payload: [{ name: '  ', type: 'ss', server: 'proxy.example' }] },
        { type: 'http', url: 'https://' },
        { type: 'file', path: ' ' }
    ])('rejects an unusable provider %j as the only source', async provider => {
        const config = yaml.dump({ 'proxy-providers': { empty: provider } });
        const upstream = 'https://example.com/empty-provider.yaml';
        mockFetchText(config);
        const app = createApp();
        for (const input of [config, upstream]) {
            const response = await app.request(`/clash?${new URLSearchParams({ config: input })}`);
            expect(response.status).toBe(400);
            expect(await response.text()).toBe('No valid proxy source: refusing a direct-only subscription');
        }
    });

    it.each([
        { name: 'Overlay', type: 'tailscale' },
        { name: 'Overlay', type: 'wireguard', ip: '10.0.0.2', peers: [{ server: 'wg.example', port: 51820, 'allowed-ips': ['0.0.0.0/0'] }] },
        { name: 'Overlay', type: 'zerotier', network: '8056c2e21c000001' },
        { name: 'Overlay', type: 'zerotier', network: 1234567890123456 },
        { name: 'Overlay', type: 'easytier', 'network-name': 'mesh-net', peers: ['tcp://peer.example:11010'] },
        { name: 'Overlay', type: 'easytier', network_name: 'mesh-net', 'no-listener': false }
    ])('accepts a valid $type node without a top-level server', async node => {
        const app = createApp();
        const upstream = 'https://example.com/overlay.yaml';
        const inline = { type: 'inline', payload: [node] };
        const nodes = yaml.dump({ proxies: [node] });
        mockFetchText(nodes);

        const remote = await app.request(`/clash?${new URLSearchParams({ config: upstream })}`);
        expect(remote.status).toBe(200);
        expect(Object.values(yaml.load(await remote.text())['proxy-providers'])).toEqual([
            expect.objectContaining({ type: 'http', url: upstream })
        ]);

        const pasted = await app.request(`/clash?${new URLSearchParams({ config: nodes })}`);
        expect(pasted.status).toBe(200);
        expect(yaml.load(await pasted.text()).proxies).toEqual([node]);

        const embedded = await app.request(`/clash?${new URLSearchParams({ config: yaml.dump({ 'proxy-providers': { overlay: inline } }) })}`);
        expect(embedded.status).toBe(200);
        expect(yaml.load(await embedded.text())['proxy-providers'].overlay).toEqual(inline);
    });

    it.each([
        { name: 'BadWG', type: 'wireguard' },
        { name: 'BadWGNoIp', type: 'wireguard', peers: [{ server: 'wg.example', port: 51820 }] },
        { name: 'BadWGEmptyPeers', type: 'wireguard', ip: '10.0.0.2', peers: [] },
        { name: 'BadZT', type: 'zerotier' },
        { name: 'BadETNoPeers', type: 'easytier', 'network-name': 'mesh-net' },
        { name: 'BadETNoName', type: 'easytier', peers: ['tcp://peer.example:11010'] }
    ])('rejects an incomplete $type node missing required fields', async node => {
        const app = createApp();
        const response = await app.request(`/clash?${new URLSearchParams({
            config: yaml.dump({ 'proxy-providers': { bad: { type: 'inline', payload: [node] } } })
        })}`);
        expect(response.status).toBe(400);
    });

    it('rejects a remote HTTP provider without a named node', async () => {
        mockFetchText(yaml.dump({ proxies: [{ type: 'ss', server: 'proxy.example' }] }));
        const params = new URLSearchParams({ config: 'https://example.com/nameless.yaml' });
        const response = await createApp().request(`/clash?${params}`);
        expect(response.status).toBe(400);
        expect(await response.text()).toContain('missing name');
    });

    it.each([['empty', []], ['direct-only', [{ name: 'Bypass', type: 'direct' }]]])('rejects %s inline payload alongside a valid proxy', async (_name, payload) => {
        const app = createApp();
        const config = yaml.dump({ ...yaml.load(plainClashYaml), 'proxy-providers': { empty: { type: 'inline', payload } } });
        const upstream = 'https://example.com/mixed.yaml';
        mockFetchText(config);
        for (const input of [config, upstream]) {
            const response = await app.request(`/clash?${new URLSearchParams({ config: input })}`);
            expect(response.status).toBe(400);
            expect(await response.text()).toBe('Inline proxy provider "empty" has no valid nodes');
        }
    });
});
