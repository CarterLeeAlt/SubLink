import { afterEach, describe, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';
import { ClashConfigBuilder } from '../src/builders/ClashConfigBuilder.js';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';
import { ProxyParser } from '../src/parsers/ProxyParser.js';
import { parseAnytls } from '../src/parsers/protocols/anytlsParser.js';
import { encodeBase64 } from '../src/utils.js';

const EXTENDED_URI = 'anytls://p%40ss@example.com:8443/?sni=any.example.com&insecure=1&alpn=h2,http%2F1.1&fp=chrome&udp=true&idle-session-check-interval=30&idle_session_timeout=120&min-idle-session=5#ANYTLS%20main';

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

describe('AnyTLS protocol support', () => {
    afterEach(() => {
        vi.unstubAllGlobals();
    });

    it('parses the official URI fields and compatible client extensions', () => {
        expect(parseAnytls(EXTENDED_URI)).toEqual({
            tag: 'ANYTLS main',
            type: 'anytls',
            server: 'example.com',
            server_port: 8443,
            password: 'p@ss',
            udp: true,
            'idle-session-check-interval': 30,
            'idle-session-timeout': 120,
            'min-idle-session': 5,
            tls: {
                enabled: true,
                insecure: true,
                server_name: 'any.example.com',
                alpn: ['h2', 'http/1.1'],
                utls: {
                    enabled: true,
                    fingerprint: 'chrome'
                }
            }
        });
    });

    it('applies the official default port and keeps links without a fragment', () => {
        expect(parseAnytls('anytls://letmein@example.com/?sni=real.example.com&insecure=0')).toEqual({
            tag: 'AnyTLS example.com:443',
            type: 'anytls',
            server: 'example.com',
            server_port: 443,
            password: 'letmein',
            tls: {
                enabled: true,
                insecure: false,
                server_name: 'real.example.com'
            }
        });
    });

    it('parses IPv6 authorities and URL-encoded fragments', () => {
        const result = parseAnytls('anytls://secret@[2409:8a71:6a00:1953::615]:8964/?insecure=1#IPv6%20node');

        expect(result.server).toBe('2409:8a71:6a00:1953::615');
        expect(result.server_port).toBe(8964);
        expect(result.tag).toBe('IPv6 node');
        expect(result.tls.insecure).toBe(true);
    });

    it('registers anytls:// in the generic proxy parser', async () => {
        const result = await ProxyParser.parse(EXTENDED_URI.replace('anytls://', 'ANYTLS://'));

        expect(result.type).toBe('anytls');
        expect(result.tag).toBe('ANYTLS main');
    });

    it('keeps AnyTLS nodes from remote URI subscriptions in Clash output', async () => {
        mockFetchText('anytls://letmein@example.com/?sni=real.example.com');
        const builder = new ClashConfigBuilder(
            'https://subscription.example.com/anytls',
            'minimal',
            [],
            null,
            'zh-CN',
            'mihomo/1.0'
        );
        const config = yaml.load(await builder.build());
        const proxy = config.proxies.find(item => item.type === 'anytls');

        expect(proxy).toMatchObject({
            name: 'AnyTLS example.com:443',
            type: 'anytls',
            server: 'example.com',
            port: 443,
            password: 'letmein',
            udp: true,
            sni: 'real.example.com',
            'skip-cert-verify': false
        });
    });

    it('generates native sing-box AnyTLS fields from Base64 URI subscriptions', async () => {
        const builder = new SingboxConfigBuilder(
            encodeBase64(EXTENDED_URI),
            'minimal',
            [],
            null,
            'zh-CN',
            'sing-box/1.12'
        );
        const config = await builder.build();
        const outbound = config.outbounds.find(item => item.type === 'anytls');

        expect(outbound).toMatchObject({
            tag: 'ANYTLS main',
            type: 'anytls',
            server: 'example.com',
            server_port: 8443,
            password: 'p@ss',
            idle_session_check_interval: '30s',
            idle_session_timeout: '120s',
            min_idle_session: 5,
            tls: {
                enabled: true,
                insecure: true,
                server_name: 'any.example.com',
                alpn: ['h2', 'http/1.1']
            }
        });
        expect(outbound.udp).toBeUndefined();
        expect(outbound).not.toHaveProperty('idle-session-check-interval');
        expect(outbound).not.toHaveProperty('idle-session-timeout');
        expect(outbound).not.toHaveProperty('min-idle-session');
    });

    it('maps sing-box AnyTLS session options into Clash field names', async () => {
        const input = JSON.stringify({
            outbounds: [{
                tag: 'Sing-box AnyTLS',
                type: 'anytls',
                server: 'example.com',
                server_port: 443,
                password: 'secret',
                idle_session_check_interval: 30,
                idle_session_timeout: 120,
                min_idle_session: 5,
                tls: {
                    enabled: true,
                    server_name: 'example.com'
                }
            }]
        });
        const builder = new ClashConfigBuilder(input, 'minimal', [], null, 'zh-CN', 'mihomo/1.0');
        const config = yaml.load(await builder.build());
        const proxy = config.proxies.find(item => item.type === 'anytls');

        expect(proxy).toMatchObject({
            name: 'Sing-box AnyTLS',
            'idle-session-check-interval': 30,
            'idle-session-timeout': 120,
            'min-idle-session': 5
        });
    });
});

// sing-box 1.11 has no AnyTLS outbound and would reject the whole config.
it('drops AnyTLS nodes only for the sing-box 1.11 tier', async () => {
    const input = [
        'anytls://pw@1.2.3.4:443?sni=a.com#ANYTLS',
        `ss://${btoa('aes-128-gcm:pw')}@1.2.3.4:8388#SS`
    ].join('\n');
    const tagsFor = async (version) => {
        const builder = new SingboxConfigBuilder(input, [], [], null, 'en-US', 'test', false, false, undefined, undefined, version);
        const config = await builder.build();
        return config.outbounds.filter(o => o.server).map(o => o.tag);
    };
    expect(await tagsFor('1.11')).toEqual(['SS']);
    expect(await tagsFor('1.12')).toEqual(['ANYTLS', 'SS']);
});

it('drops outbounds whose detour depends on an AnyTLS node filtered out for sing-box 1.11', async () => {
    const input = JSON.stringify({
        outbounds: [
            { type: 'anytls', tag: 'TLS', server: '1.2.3.4', server_port: 443, password: 'pw', tls: { enabled: true, server_name: 'a.com' } },
            { type: 'shadowsocks', tag: 'CHAINED', server: '1.2.3.5', server_port: 8388, method: 'aes-128-gcm', password: 'pw', detour: 'TLS' },
            { type: 'shadowsocks', tag: 'DIRECT_SS', server: '1.2.3.6', server_port: 8388, method: 'aes-128-gcm', password: 'pw' },
        ]
    });
    const config = await new SingboxConfigBuilder(input, [], [], null, 'en-US', 'test', false, false, undefined, undefined, '1.11').build();
    expect(config.outbounds.filter(o => o.server).map(o => o.tag)).toEqual(['DIRECT_SS']);
});

it('keeps detour chains when a duplicate tag survives filtering and skips untagged proxies', async () => {
    const input = JSON.stringify({
        outbounds: [
            { type: 'anytls', tag: 'SHARED', server: '1.2.3.4', server_port: 443, password: 'pw', tls: { enabled: true, server_name: 'a.com' } },
            { type: 'shadowsocks', tag: 'SHARED', server: '1.2.3.5', server_port: 8388, method: 'aes-128-gcm', password: 'pw' },
            { type: 'shadowsocks', tag: 'CHAINED', server: '1.2.3.6', server_port: 8388, method: 'aes-128-gcm', password: 'pw', detour: 'SHARED' },
        ]
    });
    const config = await new SingboxConfigBuilder(input, [], [], null, 'en-US', 'test', false, false, undefined, undefined, '1.11').build();
    expect(config.outbounds.filter(o => o.server).map(o => o.tag)).toEqual(['SHARED', 'CHAINED']);

    await expect(
        new SingboxConfigBuilder('vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=a.com', [], [], null, 'en-US', 'test', false, true, undefined, undefined, '1.14', true).build()
    ).rejects.toThrow(/No valid proxy source/);

    const mixedWithUntagged = [
        'vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=a.com',
        'ss://YWVzLTEyOC1nY206cHc@1.2.3.7:8388#KEPT'
    ].join('\n');
    const kept = await new SingboxConfigBuilder(mixedWithUntagged, [], [], null, 'en-US', 'test', false, false, undefined, undefined, '1.14', true).build();
    expect(kept.outbounds.filter(o => o.server).map(o => o.tag)).toEqual(['KEPT']);
});

it('rejects sing-box 1.11 configs whose DNS server detours through a filtered AnyTLS outbound', async () => {
    const input = JSON.stringify({
        dns: { servers: [{ tag: 'remote', address: 'https://1.1.1.1/dns-query', detour: 'TLS' }] },
        outbounds: [
            { type: 'anytls', tag: 'TLS', server: '1.2.3.4', server_port: 443, password: 'pw', tls: { enabled: true, server_name: 'a.com' } },
            { type: 'shadowsocks', tag: 'SS', server: '1.2.3.6', server_port: 8388, method: 'aes-128-gcm', password: 'pw' },
        ]
    });
    await expect(new SingboxConfigBuilder(input, [], [], null, 'en-US', 'test', false, false, undefined, undefined, '1.11').build()).rejects.toThrow(/detours through filtered outbound "TLS"/);
});

it('prunes indirect group detour chains and dangling route rules when AnyTLS is filtered in 1.11', async () => {
    const input = JSON.stringify({
        outbounds: [
            { type: 'anytls', tag: 'TLS', server: '1.2.3.4', server_port: 443, password: 'pw', tls: { enabled: true, server_name: 'a.com' } },
            { type: 'selector', tag: 'Group', outbounds: ['TLS'] },
            { type: 'shadowsocks', tag: 'ViaGroup', server: '1.2.3.5', server_port: 8388, method: 'aes-128-gcm', password: 'pw', detour: 'Group' },
            { type: 'shadowsocks', tag: 'DirectSS', server: '1.2.3.6', server_port: 8388, method: 'aes-128-gcm', password: 'pw' },
        ],
        route: {
            rules: [{ domain_suffix: ['example.org'], outbound: 'ViaGroup' }]
        }
    });
    const config = await new SingboxConfigBuilder(input, [], [], null, 'en-US', 'test', false, false, undefined, undefined, '1.11').build();
    expect(config.outbounds.filter(o => o.server).map(o => o.tag)).toEqual(['DirectSS']);
    expect(config.outbounds.some(o => o.tag === 'Group')).toBe(false);
    expect(config.route.rules.some(r => r.outbound === 'ViaGroup')).toBe(false);
});

it('rewrites detour chains when a duplicate tag is deduplicated away and rejects broken http_clients detours', async () => {
    const dedupInput = JSON.stringify({
        outbounds: [
            { type: 'shadowsocks', tag: 'Keep', server: '1.2.3.4', server_port: 8388, method: 'aes-128-gcm', password: 'pw' },
            { type: 'anytls', tag: 'Shared', server: '1.2.3.5', server_port: 443, password: 'pw', tls: { enabled: true, server_name: 'a.com' } },
            { type: 'shadowsocks', tag: 'Shared', server: '1.2.3.4', server_port: 8388, method: 'aes-128-gcm', password: 'pw' },
            { type: 'shadowsocks', tag: 'Chain', server: '1.2.3.6', server_port: 8388, method: 'aes-128-gcm', password: 'pw', detour: 'Shared' },
        ]
    });
    const dedupConfig = await new SingboxConfigBuilder(dedupInput, [], [], null, 'en-US', 'test', false, false, undefined, undefined, '1.11').build();
    expect(dedupConfig.outbounds.filter(o => o.server).map(o => o.tag)).toEqual(['Keep', 'Chain']);
    expect(dedupConfig.outbounds.find(o => o.tag === 'Chain').detour).toBe('Keep');

    const httpClientInput = JSON.stringify({
        http_clients: [{ tag: 'rules', detour: 'DROP' }],
        route: { default_http_client: 'rules' },
        outbounds: [
            { type: 'vless', tag: 'DROP', server: '1.2.3.4', server_port: 443, uuid: '11111111-2222-3333-4444-555555555555', encryption: 'mlkem768x25519plus.native.0rtt.AAAA', tls: { enabled: true, server_name: 'a.com' } },
            { type: 'shadowsocks', tag: 'KEEP', server: '1.2.3.6', server_port: 8388, method: 'aes-128-gcm', password: 'pw' },
        ]
    });
    await expect(new SingboxConfigBuilder(httpClientInput, 'minimal', [], null, 'en-US', 'test', false, false, undefined, undefined, '1.14').build()).rejects.toThrow(/HTTP client "rules" detours through filtered outbound "DROP"/);
});

it('builds a valid custom rule group even when its name collided with a pruned detour proxy', async () => {
    const input = JSON.stringify({
        outbounds: [
            { type: 'anytls', tag: 'TLS', server: '1.2.3.4', server_port: 443, password: 'pw', tls: { enabled: true, server_name: 'a.com' } },
            { type: 'shadowsocks', tag: 'Chain', server: '1.2.3.5', server_port: 8388, method: 'aes-128-gcm', password: 'pw', detour: 'TLS' },
            { type: 'shadowsocks', tag: 'Keep', server: '1.2.3.6', server_port: 8388, method: 'aes-128-gcm', password: 'pw' },
        ]
    });
    const customRules = [{ name: 'Chain', domain_suffix: 'example.net' }];
    const config = await new SingboxConfigBuilder(input, 'minimal', customRules, null, 'en-US', 'test', false, false, undefined, undefined, '1.11').build();
    const chainGroup = config.outbounds.find(o => o.tag === 'Chain' && o.type === 'selector');
    expect(chainGroup).toBeDefined();
    expect(chainGroup.outbounds).toContain('Keep');
    expect(config.route.rules.some(r => r.outbound === 'Chain')).toBe(true);
});

it('allows filtered proxies named like system selectors and rejects broken clash_api UI download detours', async () => {
    const colliding = [
        'anytls://pw@1.2.3.4:443?sni=a.com#🚀%20Node%20Select',
        `ss://${btoa('aes-128-gcm:pw')}@1.2.3.6:8388#Keep`
    ].join('\n');
    const okConfig = await new SingboxConfigBuilder(colliding, 'minimal', [], null, 'en-US', 'test', false, false, undefined, undefined, '1.11').build();
    expect(okConfig.outbounds.some(o => o.tag === '🚀 Node Select' && o.type === 'selector')).toBe(true);

    const uiInput = JSON.stringify({
        experimental: { clash_api: { external_ui_download_detour: 'TLS' } },
        outbounds: [
            { type: 'anytls', tag: 'TLS', server: '1.2.3.4', server_port: 443, password: 'pw', tls: { enabled: true, server_name: 'a.com' } },
            { type: 'shadowsocks', tag: 'Keep', server: '1.2.3.6', server_port: 8388, method: 'aes-128-gcm', password: 'pw' },
        ]
    });
    await expect(new SingboxConfigBuilder(uiInput, 'minimal', [], null, 'en-US', 'test', false, undefined, undefined, undefined, '1.11').build()).rejects.toThrow(/Clash API UI download detours through filtered outbound "TLS"/);
});
