import { afterEach, describe, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';
import { createApp } from '../src/app/createApp.jsx';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';
import { SurgeConfigBuilder } from '../src/builders/SurgeConfigBuilder.js';
import { SURGE_CONFIG } from '../src/config/surgeConfig.js';
import { GH_PROXY_PREFIX, SITE_RULE_SET_BASE_URL } from '../src/config/ruleUrls.js';
import { createTranslator } from '../src/i18n/index.js';
import { InvalidConfigError } from '../src/services/errors.js';

const proxy = {
    tag: 'Source-Node', type: 'shadowsocks', server: 'example.com', server_port: 443,
    method: 'aes-128-gcm', password: 'fixture'
};
const nativeClashProxy = {
    name: proxy.tag, type: 'ss', server: proxy.server, port: proxy.server_port,
    cipher: proxy.method, password: proxy.password
};
const surgeLine = `${proxy.tag} = ss, ${proxy.server}, ${proxy.server_port}, encrypt-method=${proxy.method}, password=${proxy.password}`;
const t = createTranslator('en-US');
const noSourceMessage = 'No valid proxy source: refusing a direct-only subscription';
const findOutbound = (config, tag) => config.outbounds.find(outbound => outbound.tag === tag);
const proxyGroups = text => text.split('\n[Proxy Group]\n')[1].split('\n[Rule]\n')[0].trim().split('\n');

function convert(client, config, params = {}) {
    const query = new URLSearchParams({ config, lang: 'en-US', ...params });
    return createApp().request(`http://localhost/${client}?${query}`);
}

async function buildSingbox(subscription, version = '1.12') {
    const response = await convert('singbox', JSON.stringify(subscription), { sb_ver: version });
    expect(response.status).toBe(200);
    return response.json();
}

describe('subscription config boundaries', () => {
    afterEach(() => vi.unstubAllGlobals());

    const clashConfig = yaml.dump({
        'mixed-port': 23456,
        dns: { enable: true, nameserver: ['9.9.9.9'] },
        proxies: [nativeClashProxy],
        'proxy-groups': [{ name: 'Imported', type: 'select', proxies: [proxy.tag] }]
    });
    const surgeConfig = `[General]\nloglevel = warning\n[Proxy]\n${surgeLine}\n[Proxy Group]\nImported = select, ${proxy.tag}`;

    it.each(['inline', 'base64', 'remote'])('isolates Clash YAML settings from sing-box (%s)', async source => {
        const url = 'https://example.com/config.yaml';
        if (source === 'remote') {
            vi.stubGlobal('fetch', vi.fn(async () => new Response(clashConfig)));
        }
        const input = { inline: clashConfig, base64: btoa(clashConfig), remote: url }[source];
        const response = await convert('singbox', input);
        expect(response.status).toBe(200);
        const config = await response.json();
        expect(config).not.toHaveProperty('mixed-port');
        expect(config.dns).not.toHaveProperty('enable');
        expect(config.dns).not.toHaveProperty('nameserver');
        expect(findOutbound(config, proxy.tag)).toMatchObject(proxy);
        expect(findOutbound(config, 'Imported').outbounds).toEqual([proxy.tag]);
    });

    it('isolates Surge INI settings from sing-box', async () => {
        const response = await convert('singbox', surgeConfig);
        expect(response.status).toBe(200);
        const config = await response.json();
        expect(config).not.toHaveProperty('general');
        expect(findOutbound(config, proxy.tag)).toMatchObject(proxy);
        expect(findOutbound(config, 'Imported').outbounds).toEqual([proxy.tag]);
    });

    it('isolates sing-box settings from Clash and Surge while preserving nodes and groups', async () => {
        const input = JSON.stringify({
            inbounds: [{ tag: 'foreign-inbound', type: 'mixed', listen_port: 21999 }],
            route: { final: 'Imported' },
            dns: { servers: [{ tag: 'foreign-dns', type: 'udp', server: '192.0.2.53' }] },
            outbounds: [
                proxy,
                { type: 'direct', tag: 'wan', bind_interface: 'eth0' },
                { tag: 'Imported', type: 'selector', outbounds: [proxy.tag, 'wan'] }
            ]
        });

        const clash = await convert('clash', input);
        expect(clash.status).toBe(200);
        const config = yaml.load(await clash.text());
        expect(config).not.toHaveProperty('inbounds');
        expect(config).not.toHaveProperty('route');
        expect(config).not.toHaveProperty('__directOutbounds');
        expect(config.dns).not.toHaveProperty('servers');
        expect(config.proxies).toContainEqual(expect.objectContaining({ name: proxy.tag }));
        expect(config['proxy-groups']).toContainEqual({ name: 'Imported', type: 'select', proxies: [proxy.tag] });

        const builder = new SurgeConfigBuilder(input, [], [], null, 'en-US');
        const surgeConfig = await builder.build();
        for (const key of ['dns', 'route', 'inbounds', '__directOutbounds']) expect(builder.config).not.toHaveProperty(key);
        expect(surgeConfig).not.toContain('__directOutbounds');
        expect(surgeConfig).toContain(surgeLine);
        expect(proxyGroups(surgeConfig)).toContain(`Imported = select, ${proxy.tag}`);
    });

    it('preserves native and direct-call overrides', async () => {
        const clash = await convert('clash', clashConfig);
        expect(clash.status).toBe(200);
        expect(yaml.load(await clash.text())).toMatchObject({ 'mixed-port': 23456, dns: { nameserver: ['9.9.9.9'] } });

        const builder = new SurgeConfigBuilder(surgeConfig, [], [], null, 'en-US');
        builder.applyConfigOverrides({ replica: { 'hide-apple-request': false } });
        const config = await builder.build();
        expect(config).toContain('loglevel = warning');
        expect(config).toContain('hide-apple-request = false');
    });
});

describe('sing-box DNS server schemas', () => {
    const legacyServer = { tag: 'custom', address: '9.9.9.9' };
    const typedServer = { tag: 'custom', type: 'udp', server: '9.9.9.9' };

    it.each([
        ['1.11', typedServer, 'address', 'type'],
        ['1.12', legacyServer, 'type', 'address'],
        ['1.14', legacyServer, 'type', 'address']
    ])('keeps the target DNS schema for sing-box %s', async (version, server, required, excluded) => {
        const config = await buildSingbox({
            outbounds: [proxy],
            dns: { servers: [server], rules: [], final: 'custom' }
        }, version);
        expect(config.dns.final).toBe('dns_proxy');
        expect(config.dns.rules.length).toBeGreaterThan(0);
        expect(config.dns.servers.map(item => item.tag)).not.toContain('custom');
        for (const item of config.dns.servers) {
            expect(item).toHaveProperty(required);
            expect(item).not.toHaveProperty(excluded);
        }
    });

    it.each([
        ['1.11', legacyServer, { tag: 'dns_proxy', address: 'tls://9.9.9.9' }],
        ['1.12', typedServer, { tag: 'dns_proxy', type: 'tcp', server: '9.9.9.9' }],
        ['1.14', typedServer, { tag: 'dns_proxy', type: 'tcp', server: '9.9.9.9' }]
    ])('keeps DNS policy targets and proxy detour on a partial override for %s', async (version, server, proxyDns) => {
        const config = await buildSingbox({
            outbounds: [proxy], dns: { servers: [proxyDns, server], strategy: 'prefer_ipv4' }
        }, version);
        const tags = config.dns.servers.map(item => item.tag);
        expect(tags).toHaveLength(new Set(tags).size);
        expect(tags).toEqual(expect.arrayContaining([config.dns.final, 'custom', ...config.dns.rules.map(rule => rule.server).filter(Boolean)]));
        expect(config.dns.servers).toContainEqual({ ...proxyDns, detour: t('outboundNames.Node Select') });
        expect(config.dns.strategy).toBe('prefer_ipv4');
    });

    it('replaces a complete DNS policy, preserving explicit detours and referenced base resolvers', async () => {
        const direct = { type: 'udp', tag: 'new-direct', server: '9.9.9.9' };
        const proxied = { type: 'tcp', tag: 'dns_proxy', server: '1.1.1.1', detour: proxy.tag };
        const config = await buildSingbox({
            route: {}, outbounds: [proxy],
            dns: {
                servers: [direct, proxied], final: direct.tag,
                rules: [{ domain_suffix: ['example.test'], server: 'dns_direct' }]
            }
        });
        expect(config.dns.servers.slice(0, 2)).toEqual([direct, proxied]);
        expect(config.dns.servers.map(server => server.tag)).toEqual(['new-direct', 'dns_proxy', 'dns_direct', 'dns_resolver']);
    });

    it.each(['udp', 'tcp'])('uses a safe %s resolver after a complete DNS-only override on 1.14', async type => {
        const server = { type, tag: 'new-direct', server: '9.9.9.9' };
        const other = type === 'udp'
            ? { type: 'tcp', tag: 'other', server: '1.1.1.1' }
            : { type: 'udp', tag: 'proxied', server: '1.1.1.1', detour: proxy.tag };
        const config = await buildSingbox({
            outbounds: [proxy], dns: { servers: [other, server], rules: [], final: server.tag }
        }, '1.14');
        expect(config.dns.servers).toEqual([other, server]);
        expect(config.route.default_domain_resolver).toBe(server.tag);
        expect(findOutbound(config, 'DIRECT').domain_resolver).toBe(server.tag);
    });

    it.each([
        ['proxied dependency', { domain_resolver: { server: 'middle' } }],
        ['indirect cycle', { domain_resolver: 'cycle' }],
        ['self-cycle', { domain_resolver: 'candidate' }],
        ['missing dependency', { domain_resolver: 'missing' }],
        ['implicit route dependency', {}],
        ['direct proxied dependency', { domain_resolver: 'proxied' }]
    ])('skips a DoH bootstrap candidate on 1.14 (%s)', async (_case, fields) => {
        const fallback = { type: 'tcp', tag: 'bootstrap', server: '2001:db8::53' };
        const servers = [
            { type: 'https', tag: 'candidate', server: 'dns.example.test', ...fields },
            fallback,
            { type: 'https', tag: 'middle', server: 'middle.example.test', domain_resolver: 'proxied' },
            { type: 'https', tag: 'cycle', server: 'cycle.example.test', domain_resolver: 'candidate' },
            { type: 'udp', tag: 'proxied', server: '9.9.9.9', detour: proxy.tag }
        ];
        const config = await buildSingbox({ outbounds: [proxy], dns: { servers, rules: [], final: 'proxied' } }, '1.14');
        expect(config.dns.servers).toEqual(servers);
        expect(config.route.default_domain_resolver).toBe(fallback.tag);
        expect(findOutbound(config, 'DIRECT').domain_resolver).toBe(fallback.tag);
    });

    it('prefers dns_resolver when its full direct resolver chain is safe', async () => {
        const servers = [
            { type: 'https', tag: 'dns_resolver', server: 'dns.example.test', domain_resolver: { server: 'middle' } },
            { type: 'tls', tag: 'middle', server: 'middle.example.test', domain_resolver: 'bootstrap' },
            { type: 'udp', tag: 'bootstrap', server: '9.9.9.9' }
        ];
        const config = await buildSingbox({ route: {}, outbounds: [proxy], dns: { servers, rules: [], final: 'bootstrap' } }, '1.14');
        expect(config.route.default_domain_resolver).toBe('dns_resolver');
    });
});

it('merges custom rule sets and remaps references to stripped sing-box direct outbounds', async () => {
    const custom = { type: 'inline', tag: 'custom-site', rules: [{ domain: ['example.test'] }] };
    const config = await buildSingbox({
        route: {
            rules: [{ rule_set: [custom.tag], outbound: 'direct' }],
            final: 'local-bypass',
            rule_set: [custom, { ...custom, tag: 'private' }]
        },
        dns: { servers: [{ tag: 'extra', type: 'udp', server: '9.9.9.9', detour: 'direct' }] },
        http_clients: [{ tag: 'fetcher', detour: 'local-bypass' }],
        experimental: { clash_api: { external_ui_download_detour: 'direct' } },
        outbounds: [
            { ...proxy, detour: 'local-bypass' },
            { type: 'direct', tag: 'direct' },
            { type: 'direct', tag: 'local-bypass' },
            { type: 'selector', tag: 'Imported', outbounds: ['direct', 'local-bypass', proxy.tag] }
        ]
    }, '1.14');
    expect(config.route.rule_set).toContainEqual(custom);
    expect(config.route.rule_set).toContainEqual({ ...custom, tag: 'private' });
    expect(config.route.rule_set).toContainEqual(expect.objectContaining({
        tag: 'sublink-private', type: 'remote', url: `${SITE_RULE_SET_BASE_URL}private.srs`
    }));
    expect(config.dns.rules).toContainEqual({ rule_set: ['sublink-private'], server: 'dns_local' });
    expect(config.route.rules).toContainEqual({ rule_set: ['sublink-private'], outbound: 'DIRECT' });
    expect(config.route.rules).toContainEqual({ rule_set: [custom.tag], outbound: 'DIRECT' });
    expect(config.route.final).toBe('DIRECT');
    expect(config.dns.servers.find(server => server.tag === 'extra').detour).toBe('DIRECT');
    expect(config.http_clients[0].detour).toBe('DIRECT');
    expect(config.experimental.clash_api.external_ui_download_detour).toBe('DIRECT');
    expect(findOutbound(config, 'Imported').outbounds).toEqual(['DIRECT', proxy.tag]);
    expect(findOutbound(config, proxy.tag).detour).toBe('DIRECT');
    expect(config.outbounds.filter(outbound => outbound.type === 'direct').map(outbound => outbound.tag)).toEqual(['DIRECT']);
});

it.each(['1.11', '1.12', '1.14'])('rewrites empty direct aliases and preserves configured direct outbounds on %s', async version => {
    const localDns = version === '1.11' ? { address: '9.9.9.9' } : { type: 'udp', server: '9.9.9.9' };
    const remote = { type: 'remote', tag: 'custom-remote', format: 'binary', url: 'https://example.com/custom.srs', download_detour: 'direct' };
    const wan = { type: 'direct', tag: 'wan', bind_interface: 'eth0' };
    const config = await buildSingbox({
        dns: { servers: [
            { ...localDns, tag: 'custom-dns', detour: 'direct' },
            { ...localDns, tag: 'wan-dns', detour: wan.tag }
        ] },
        route: { rule_set: [remote] },
        outbounds: [
            { ...proxy, detour: 'direct' },
            { ...proxy, tag: 'WAN Node', detour: wan.tag },
            { type: 'direct', tag: 'direct' },
            wan,
            { type: 'selector', tag: 'WAN Select', outbounds: [wan.tag] }
        ]
    }, version);
    expect(config.route.rule_set.find(ruleSet => ruleSet.tag === remote.tag)).toEqual({ ...remote, download_detour: 'DIRECT' });
    const server = config.dns.servers.find(item => item.tag === 'custom-dns');
    const outbound = findOutbound(config, proxy.tag);
    expect(server.detour).toBe('DIRECT');
    expect(outbound.detour).toBe('DIRECT');
    expect(findOutbound(config, 'direct')).toBeUndefined();
    expect(findOutbound(config, wan.tag)).toEqual(wan);
    expect(findOutbound(config, 'WAN Select').outbounds).toEqual([wan.tag]);
    expect(findOutbound(config, 'WAN Node').detour).toBe(wan.tag);
    expect(config.dns.servers.find(item => item.tag === 'wan-dns').detour).toBe(wan.tag);
    expect(config).not.toHaveProperty('__directOutbounds');
});

it('replaces the generated DIRECT outbound when the subscription configures that tag', async () => {
    const direct = { type: 'direct', tag: 'DIRECT', bind_interface: 'eth0' };
    const config = await buildSingbox({ outbounds: [{ ...proxy, detour: direct.tag }, direct] }, '1.14');
    expect(config.outbounds.filter(outbound => outbound.tag === direct.tag)).toEqual([direct]);
    expect(findOutbound(config, proxy.tag).detour).toBe(direct.tag);
});

describe('direct-only subscriptions', () => {
    afterEach(() => vi.unstubAllGlobals());

    it.each(['singbox', 'surge'])('returns HTTP 400 for %s when the upstream returns 503', async client => {
        const upstream = vi.fn(async () => new Response('Unavailable', { status: 503 }));
        vi.stubGlobal('fetch', upstream);
        const response = await convert(client, 'https://example.com/unavailable');
        expect(upstream).toHaveBeenCalledOnce();
        expect(response.status).toBe(400);
        expect(await response.text()).toBe(noSourceMessage);
    });

    it('rejects a sing-box subscription with only a direct outbound', async () => {
        const input = JSON.stringify({ outbounds: [{ type: 'direct', tag: 'direct' }] });
        await expect(new SingboxConfigBuilder(input, [], [], null, 'en-US').build()).rejects.toThrow(InvalidConfigError);
        const response = await convert('singbox', input);
        expect(response.status).toBe(400);
        expect(await response.text()).toBe(noSourceMessage);
    });

    it('rejects a Surge subscription containing only VLESS', async () => {
        const response = await convert('surge', 'vless://00000000-0000-0000-0000-000000000000@example.com:443#VLESS');
        expect(response.status).toBe(400);
        expect(await response.text()).toBe(noSourceMessage);
    });

    it('does not count Surge direct or reject policies as proxy nodes', async () => {
        const base = { ...SURGE_CONFIG, proxies: ['Bypass = direct', 'Block = reject', '   ', '; comment'] };
        await expect(new SurgeConfigBuilder('', [], [], base, 'en-US').build()).rejects.toThrow(InvalidConfigError);
    });
});

describe('Surge configuration output', () => {
    afterEach(() => vi.unstubAllGlobals());

    it.each(['vmess', 'trojan'])('uses nonempty WebSocket Host headers for %s', async type => {
        const input = yaml.dump({ proxies: [
            { name: 'WS-Host', headers: { Host: 'ws.example.test' } },
            { name: 'WS-Mixed', headers: { hOsT: 'mixed.example.test' } },
            { name: 'WS-Empty', headers: { Host: '', Other: 'kept' } },
            { name: 'WS-Missing', headers: { Other: 'kept' } },
            { name: 'WS-Blank', headers: { Host: '' } }
        ].map(({ name, headers }) => ({
            name, type, server: 'example.com', port: 443, network: 'ws', password: name,
            uuid: '00000000-0000-0000-0000-000000000000', 'ws-opts': { path: `/${name}`, headers }
        })) });
        const response = await convert('surge', input);
        expect(response.status).toBe(200);
        const lines = (await response.text()).split('\n');
        expect(lines.find(line => line.startsWith('WS-Host ='))).toContain('ws-headers=Host:ws.example.test');
        expect(lines.find(line => line.startsWith('WS-Mixed ='))).toContain('ws-headers=Host:mixed.example.test');
        for (const name of ['WS-Empty', 'WS-Missing']) {
            const line = lines.find(line => line.startsWith(`${name} =`));
            expect(line).toContain(`ws-path=/${name}`);
            expect(line).toContain('ws-headers=Other:kept');
            expect(line).not.toContain('Host:');
        }
        const blank = lines.find(line => line.startsWith('WS-Blank ='));
        expect(blank).toContain('ws-path=/WS-Blank');
        expect(blank).not.toContain('ws-headers');
    });

    it('uses the first nonempty Host from a sing-box WebSocket headers array', async () => {
        const input = JSON.stringify({ outbounds: [{
            tag: 'Array-Host', type: 'trojan', server: 'example.com', server_port: 443, password: 'fixture',
            transport: { type: 'ws', path: '/ws', headers: { host: ['', 'front.example', 'unused.example'] } }
        }] });
        const response = await convert('surge', input);
        expect(response.status).toBe(200);
        const line = (await response.text()).split('\n').find(item => item.startsWith('Array-Host ='));
        expect(line).toMatch(/ws-headers=Host:front\.example$/);
    });

    it('merges same-name and forward-referenced groups with valid, deduplicated members', async () => {
        const auto = t('outboundNames.Auto Select');
        const input = `[Proxy]\n${surgeLine}\n[Proxy Group]\nParent = select, Child, Missing\n` +
            `Child = select, ${proxy.tag}, DIRECT\n${auto} = url-test, ${proxy.tag}, Child, url=https://health.example.test/, interval=900\n` +
            'Existing = url-test, Parent, REJECT\nMissing = select, Unknown';
        const base = { ...SURGE_CONFIG, 'proxy-groups': [
            { name: 'Existing', type: 'url-test', proxies: ['DIRECT'], url: 'https://base.example.test/', interval: 60 }
        ] };
        const output = await new SurgeConfigBuilder(input, [], [], base, 'en-US', null, false, true).build();
        const groups = proxyGroups(output);
        expect(groups.filter(line => line.startsWith(`${auto} =`))).toEqual([
            `${auto} = url-test, ${proxy.tag}, Child, url=https://health.example.test/, interval=900`
        ]);
        expect(groups).toContain('Parent = select, Child');
        expect(groups).toContain(`Child = select, ${proxy.tag}, DIRECT`);
        expect(groups).toContain('Existing = url-test, DIRECT, Parent, REJECT, url=https://base.example.test/, interval=60');
        expect(groups.some(line => line.startsWith('Missing ='))).toBe(false);
    });

    it('skips group cycles across two Surge imports without losing their valid members', async () => {
        const urlA = 'https://example.com/first';
        const urlB = 'https://example.com/second';
        const source = `[Proxy]\n${surgeLine}\n[Proxy Group]\n`;
        const fetch = vi.fn(async url => new Response(source + (url === urlA
            ? `A = select, B, ${proxy.tag}`
            : 'B = select, A, B')));
        vi.stubGlobal('fetch', fetch);
        const response = await convert('surge', `${urlA}\n${urlB}`);
        expect(response.status).toBe(200);
        expect(fetch).toHaveBeenCalledTimes(2);
        const groups = proxyGroups(await response.text());
        expect(groups.filter(line => /^[AB] =/.test(line))).toEqual([`A = select, ${proxy.tag}`, 'B = select, A']);
    });

    it('preserves a quoted list of Surge include targets and removes targets that are not groups', async () => {
        const input = `[Proxy]\n${surgeLine}\n[Proxy Group]\n` + [
            'Joined = select, include-other-group="GroupA, GroupB", hidden=true',
            `Filtered = select, include-other-group="Missing, ${proxy.tag}, GroupA"`,
            `GroupA = select, ${proxy.tag}`,
            'GroupB = select, DIRECT',
            'Unusable = select, include-other-group=Missing'
        ].join('\n');
        const response = await convert('surge', input);
        expect(response.status).toBe(200);
        const groups = proxyGroups(await response.text());
        expect(groups.filter(line => /^(Joined|Filtered|Unusable) =/.test(line))).toEqual([
            'Joined = select, include-other-group="GroupA, GroupB", hidden=true',
            'Filtered = select, include-other-group=GroupA'
        ]);
    });

    it.each(['include-other-group=A', 'A'])('drops a Surge include cycle across two subscriptions (%s)', async secondMember => {
        const firstUrl = 'https://example.com/first';
        const secondUrl = 'https://example.com/second';
        const source = `[Proxy]\n${surgeLine}\n[Proxy Group]\n`;
        const fetch = vi.fn(async url => new Response(source + (url === firstUrl
            ? `A = select, ${proxy.tag}, include-other-group=B`
            : `B = select, ${secondMember}`)));
        vi.stubGlobal('fetch', fetch);
        const response = await convert('surge', `${firstUrl}\n${secondUrl}`);
        expect(response.status).toBe(200);
        expect(fetch).toHaveBeenCalledTimes(2);
        expect(proxyGroups(await response.text()).filter(line => /^[AB] =/.test(line))).toEqual([
            `A = select, ${proxy.tag}`, `B = select, ${secondMember}`
        ]);
    });

    it('uses base Surge include targets when detecting a cycle with an imported member', async () => {
        const base = { ...SURGE_CONFIG, 'proxy-groups': ['A = select, include-other-group=B'] };
        const input = `[Proxy]\n${surgeLine}\n[Proxy Group]\nB = select, A, DIRECT`;
        const output = await new SurgeConfigBuilder(input, [], [], base, 'en-US').build();
        expect(proxyGroups(output).filter(line => /^[AB] =/.test(line))).toEqual([
            'A = select, include-other-group=B', 'B = select, DIRECT'
        ]);
    });

    it('validates include targets when merging a Surge group into an existing group', async () => {
        const base = { ...SURGE_CONFIG, 'proxy-groups': [
            'A = select, DIRECT, include-other-group="B, Missing"',
            'B = select, DIRECT'
        ] };
        const source = `[Proxy]\n${surgeLine}\n[Proxy Group]\n`;
        const kept = await new SurgeConfigBuilder(`${source}A = select, hidden=true`, [], [], base, 'en-US').build();
        expect(proxyGroups(kept)).toContain('A = select, DIRECT, include-other-group=B, hidden=true');
        const filtered = await new SurgeConfigBuilder(`${source}A = select, include-other-group="Missing, A"`, [], [], base, 'en-US').build();
        expect(proxyGroups(filtered)).toContain('A = select, DIRECT');
    });

    it('keeps Clash fallback health checks on new and existing Surge fallback groups', async () => {
        const url = 'https://example.com/check';
        const sourceGroup = { type: 'fallback', proxies: [proxy.tag], url, interval: 90 };
        const input = yaml.dump({
            proxies: [nativeClashProxy],
            'proxy-groups': [{ name: 'New Fallback', ...sourceGroup }, { name: 'Existing Fallback', ...sourceGroup }]
        });
        const base = { ...SURGE_CONFIG, 'proxy-groups': ['Existing Fallback = fallback, DIRECT'] };
        const output = await new SurgeConfigBuilder(input, [], [], base, 'en-US').build();
        expect(proxyGroups(output).filter(line => /^(New|Existing) Fallback =/.test(line))).toEqual([
            `Existing Fallback = fallback, DIRECT, ${proxy.tag}, url=${url}, interval=90`,
            `New Fallback = fallback, ${proxy.tag}, url=${url}, interval=90`
        ]);
    });

    it('preserves native Surge groups and excludes their metadata from Clash output', async () => {
        const native = `Native = fallback, ${proxy.tag}, url=https://example.com/check, interval=90, tolerance=80`;
        const managed = 'Managed = fallback, policy-path=https://example.com/list, policy-regex-filter=HK';
        const all = 'All = select, include-all-proxies=true';
        const input = `[Proxy]\n${surgeLine}\n[Proxy Group]\n${native}\n${managed}\n${all}\nParent = select, Managed`;
        const response = await convert('surge', input);
        expect(response.status).toBe(200);
        expect(proxyGroups(await response.text())).toEqual(expect.arrayContaining([native, managed, all, 'Parent = select, Managed']));

        const clash = await convert('clash', input);
        expect(clash.status).toBe(200);
        const groups = yaml.load(await clash.text())['proxy-groups'];
        expect(groups.find(group => group.name === 'Native')).toEqual({
            name: 'Native', type: 'fallback', proxies: [proxy.tag], url: 'https://example.com/check', interval: 90
        });
        expect(groups.some(group => ['Managed', 'All', 'Parent'].includes(group.name))).toBe(false);
    });

    it('emits Shadowsocks obfuscation, Hysteria2 Salamander and the mirrored GeoIP URL', async () => {
        const input = yaml.dump({ proxies: [
            { ...nativeClashProxy, name: 'SS-HTTP', plugin: 'simple-obfs', 'plugin-opts': { mode: 'http', host: 'http.example.test', path: '/obfs' } },
            { ...nativeClashProxy, name: 'SS-TLS', plugin: 'obfs', 'plugin-opts': { mode: 'tls', host: 'tls.example.test', path: '/unused' } },
            { name: 'Hy2', type: 'hysteria2', server: 'example.com', port: 443, password: 'proxy-pass', obfs: 'salamander', 'obfs-password': 'obfs-pass' }
        ] });
        const response = await convert('surge', input);
        expect(response.status).toBe(200);
        const output = await response.text();
        expect(output.split('\n').find(line => line.startsWith('SS-HTTP ='))).toContain('obfs=http, obfs-host=http.example.test, obfs-uri=/obfs');
        const tls = output.split('\n').find(line => line.startsWith('SS-TLS ='));
        expect(tls).toContain('obfs=tls, obfs-host=tls.example.test');
        expect(tls).not.toContain('obfs-uri');
        expect(output.split('\n').find(line => line.startsWith('Hy2 ='))).toContain('salamander-password=obfs-pass');
        const mmdb = `${GH_PROXY_PREFIX}https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb`;
        expect(SURGE_CONFIG.general['geoip-maxmind-url']).toBe(mmdb);
        expect(output).toContain(`geoip-maxmind-url = ${mmdb}`);
    });

    it('strips version-incompatible direct outbound fields across sing-box tiers and keeps existing Surge include-other-group on cycle rejection', async () => {
        const direct14 = await buildSingbox({
            outbounds: [proxy, { type: 'direct', tag: 'wan', bind_interface: 'eth0', override_address: '1.1.1.1', override_port: 443 }]
        }, '1.14');
        expect(findOutbound(direct14, 'wan')).toEqual({ type: 'direct', tag: 'wan', bind_interface: 'eth0' });

        const direct11 = await buildSingbox({
            outbounds: [proxy, { type: 'direct', tag: 'wan', bind_interface: 'eth0', domain_resolver: 'dns_resolver' }]
        }, '1.11');
        expect(findOutbound(direct11, 'wan')).toEqual({ type: 'direct', tag: 'wan', bind_interface: 'eth0' });

        const base = {
            ...SURGE_CONFIG,
            'proxy-groups': [
                'C = select, DIRECT',
                'A = select, include-other-group=C',
                'B = select, A'
            ]
        };
        const sub = `[Proxy]\n${surgeLine}\n[Proxy Group]\nA = select, include-other-group=B\nB = select, ${proxy.tag}`;
        const surgeOut = await new SurgeConfigBuilder(sub, [], [], base, 'en-US').build();
        expect(proxyGroups(surgeOut)).toContain('A = select, include-other-group=C');
    });
});
