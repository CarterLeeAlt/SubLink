import { describe, expect, it } from 'vitest';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';
import { SING_BOX_CONFIG, SING_BOX_CONFIG_V1_11 } from '../src/config/singboxConfig.js';
import { generateRuleSets } from '../src/config/ruleGenerators.js';
import { IP_RULE_SET_BASE_URL, SITE_RULE_SET_BASE_URL } from '../src/config/ruleUrls.js';
import { createTranslator } from '../src/i18n/index.js';
import { parseSingboxJson } from '../src/parsers/subscription/subscriptionContentParser.js';
import { InvalidConfigError } from '../src/services/errors.js';

const proxy = {
    type: 'shadowsocks', tag: 'Imported Node', server: 'proxy.example', server_port: 443,
    method: 'aes-128-gcm', password: 'fixture'
};
const anytls = { type: 'anytls', tag: 'Filtered', server: 'tls.example', server_port: 443, password: 'fixture' };
const endpoint = { type: 'wireguard', tag: 'WireGuard Endpoint', address: ['10.0.0.2/32'], private_key: 'A'.repeat(43) + '=' };
const customDns = { type: 'udp', tag: 'custom-dns', server: '9.9.9.9' };
const inlineSet = tag => ({ type: 'inline', tag, rules: [{ domain: ['internal.example'] }] });
const remoteSet = (tag, options) => ({
    type: 'remote', tag, format: 'binary', url: `https://rules.example/${tag}.srs`, ...options
});
const findOutbound = (config, tag) => config.outbounds.find(outbound => outbound.tag === tag);
const findRuleSet = (config, tag) => config.route.rule_set.find(ruleSet => ruleSet.tag === tag);
const t = createTranslator('en-US');

function build(subscription = {}, { version = '1.12', base, selected = [], rules = [], clashUI = false, country = false } = {}) {
    return new SingboxConfigBuilder(JSON.stringify({ outbounds: [proxy], ...subscription }), selected, rules, base,
        'en-US', null, country, clashUI, undefined, undefined, version).build();
}

describe('sing-box inherited route priority', () => {
    it.each(['base', 'subscription'])('puts custom and system rules before the %s rules and predefined rules after them', async origin => {
        const inherited = [{ network: ['tcp', 'udp'], outbound: proxy.tag }, { inbound: ['mixed-in'], outbound: 'DIRECT' }];
        const route = { rules: inherited };
        const config = await build(origin === 'subscription' ? { route } : {}, {
            base: origin === 'base' ? { ...SING_BOX_CONFIG, route } : undefined,
            selected: ['Google'],
            rules: [
                { name: 'REJECT', src_ip_cidr: '192.0.2.0/24', ip_cidr: '10.1.0.0/16', ip: 'private' },
                { name: 'DIRECT', domain: 'exception.example', site: 'my-site', protocol: 'tls' },
                { name: 'REJECT', protocol: 'quic' },
                { name: 'REJECT', protocol: 'dns', domain_suffix: 'blocked.example' }
            ]
        });
        const rules = config.route.rules;
        expect(rules.slice(0, 5)).toEqual([
            { action: 'sniff' },
            { domain_suffix: ['blocked.example'], protocol: ['dns'], action: 'reject' },
            { protocol: 'dns', action: 'hijack-dns' },
            { clash_mode: 'direct', outbound: 'DIRECT' },
            { clash_mode: 'global', outbound: t('outboundNames.Node Select') }
        ]);
        const inheritedIndex = rules.findIndex(rule => rule.network);
        const before = rules.slice(5, inheritedIndex);
        expect(before[0]).toEqual({ source_ip_cidr: ['192.0.2.0/24'], action: 'reject' });
        expect(before).toEqual(expect.arrayContaining([
            { domain: ['exception.example'], protocol: ['tls'], outbound: 'DIRECT' },
            { rule_set: ['my-site'], protocol: ['tls'], outbound: 'DIRECT' },
            { protocol: ['quic'], action: 'reject' },
            { rule_set: ['private'], outbound: 'DIRECT' },
            { ip_cidr: ['10.1.0.0/16'], action: 'reject' },
            { rule_set: ['private-ip'], action: 'reject' }
        ]));
        expect(before.at(-1)).toEqual({ ip_is_private: true, outbound: 'DIRECT' });
        expect(rules.slice(inheritedIndex, inheritedIndex + inherited.length)).toEqual(inherited);
        expect(rules.slice(inheritedIndex + inherited.length)).toEqual([
            { rule_set: ['google'], outbound: t('outboundNames.Google') },
            { rule_set: ['google-ip'], outbound: t('outboundNames.Google') }
        ]);
    });
});

describe('sing-box legacy special outbounds', () => {
    const legacyOutbounds = [{ type: 'block', tag: 'denied' }, { type: 'dns', tag: 'resolver-out' }];
    const rules = [
        { domain: ['blocked.example'], outbound: 'denied' },
        { port: [53], outbound: 'resolver-out' },
        { domain: ['reject.example'], outbound: 'REJECT' }
    ];
    const migrated = [
        { domain: ['blocked.example'], action: 'reject' },
        { port: [53], action: 'hijack-dns' },
        { domain: ['reject.example'], action: 'reject' }
    ];

    it.each(['1.11', '1.14'])('migrates native JSON before pruning on %s', async version => {
        const subscription = {
            outbounds: [proxy, ...legacyOutbounds, { type: 'selector', tag: 'Imported Group', outbounds: ['denied', 'resolver-out', proxy.tag] }],
            route: { rules, final: 'denied' }
        };
        const parsed = parseSingboxJson(JSON.stringify(subscription));
        expect(parsed.config.route).not.toHaveProperty('final');
        expect(parsed.config.route.rules).toEqual(migrated);
        expect(parsed.droppedNames ?? []).toEqual([]);
        const config = await build(subscription, { version });
        expect(config.route.rules.slice(-4)).toEqual([...migrated, { action: 'reject' }]);
        expect(Object.keys(config.route).filter(key => key.startsWith('__'))).toEqual([]);
        expect(config.route.final).toBe(t('outboundNames.Fall Back'));
        expect(findOutbound(config, 'Imported Group').outbounds).toEqual([proxy.tag]);
    });

    it('migrates configured block and DNS tags in the base config', async () => {
        const base = {
            ...SING_BOX_CONFIG,
            outbounds: [...SING_BOX_CONFIG.outbounds, ...legacyOutbounds,
                { type: 'selector', tag: 'Base Group', outbounds: ['denied', 'resolver-out', 'REJECT', 'DIRECT'] }],
            route: { rules, final: 'resolver-out' }
        };
        const config = await build({}, { base });
        expect(config.route.rules.slice(-3)).toEqual(migrated);
        expect(config.route.final).toBe(t('outboundNames.Fall Back'));
        expect(config.outbounds.some(outbound => ['block', 'dns'].includes(outbound.type))).toBe(false);
        expect(findOutbound(config, 'Base Group').outbounds).toEqual(['DIRECT']);
    });

    it('leaves one final reject when the base rule already rejects unconditionally', async () => {
        const base = { ...SING_BOX_CONFIG, outbounds: [...SING_BOX_CONFIG.outbounds, ...legacyOutbounds],
            route: { rules: [{ outbound: 'denied' }], final: 'denied' } };
        const config = await build({}, { base });
        expect(config.route.rules.filter(rule => rule.action === 'reject' && Object.keys(rule).length === 1))
            .toEqual([{ action: 'reject' }]);
        expect(config.route.rules.at(-1)).toEqual({ action: 'reject' });
        expect(config.route.final).toBe(t('outboundNames.Fall Back'));
    });

    it('uses the exact saved fallback tag when legacy final resolves to block', async () => {
        const tag = t('outboundNames.Fall Back').replace(' ', '\u00a0');
        const base = { ...SING_BOX_CONFIG, outbounds: [...SING_BOX_CONFIG.outbounds, ...legacyOutbounds,
            { type: 'selector', tag, outbounds: ['DIRECT'] }], route: { final: 'denied' } };
        const config = await build({}, { base });
        expect(config.route.rules.at(-1)).toEqual({ action: 'reject' });
        expect(config.route.final).toBe(tag);
    });
});

describe('sing-box rule-set ownership', () => {
    it('only downloads sets needed by custom DNS or generated routes', async () => {
        const dns = { servers: [customDns], rules: [{ rule_set: 'cn', server: customDns.tag }], final: customDns.tag };
        const config = await build({ dns });
        expect(config.route.rule_set.map(ruleSet => ruleSet.tag)).toEqual(['cn', 'private']);
        expect(config.route.rules).toContainEqual({ ip_is_private: true, outbound: 'DIRECT' });
        const withCustomIp = await build({ dns }, { rules: [{ name: 'REJECT', ip: 'private' }] });
        expect(findRuleSet(withCustomIp, 'private-ip')).toMatchObject({ url: `${IP_RULE_SET_BASE_URL}private.srs` });
        expect(withCustomIp.route.rules).toContainEqual({ rule_set: ['private-ip'], action: 'reject' });
        const explicit = generateRuleSets([], [], { requiredDnsSites: [], includeSystemPrivateIp: true });
        expect(explicit.site_rule_sets.map(ruleSet => ruleSet.tag)).toEqual(['private']);
        expect(explicit.ip_rule_sets.map(ruleSet => ruleSet.tag)).toEqual(['private-ip']);
    });

    it('reserves user and generated tags and only rewrites generated and template references', async () => {
        const existing = ['private', 'sublink-private', 'geolocation-!cn'].map(inlineSet);
        const inherited = { rule_set: ['private'], outbound: proxy.tag };
        const route = { rules: [inherited], rule_set: existing };
        const rules = [{ name: 'REJECT', site: 'private,sublink-private-2' }];
        const config = await build({ route }, { rules, version: '1.14' });
        expect(config.route.rule_set.slice(0, existing.length)).toEqual(existing);
        expect(findRuleSet(config, 'sublink-private-3')).toMatchObject({ url: `${SITE_RULE_SET_BASE_URL}private.srs` });
        expect(config.route.rules).toContainEqual({ rule_set: ['sublink-private-3', 'sublink-private-2'], action: 'reject' });
        expect(config.route.rules).toContainEqual(inherited);
        expect(config.dns.rules).toContainEqual({ rule_set: ['sublink-private-3'], server: 'dns_local' });
        expect(config.dns.rules.filter(rule => rule.rule_set === 'sublink-geolocation-!cn')).toHaveLength(2);

        const dns = { servers: [customDns], rules: [{ rule_set: 'private', server: customDns.tag }], final: customDns.tag };
        const custom = await build({ route, dns }, { rules });
        expect(custom.dns.rules).toEqual(dns.rules);
        expect(findRuleSet(custom, 'private')).toEqual(existing[0]);
        expect(findRuleSet(custom, 'sublink-geolocation-!cn')).toBeUndefined();
    });

    it('reuses an identical generated definition under its original tag', async () => {
        const definition = { url: `${SITE_RULE_SET_BASE_URL}private.srs`, format: 'binary', tag: 'private', type: 'remote' };
        const config = await build({ route: { rule_set: [definition] } }, { version: '1.14' });
        expect(config.route.rule_set.filter(ruleSet => ruleSet.url === definition.url)).toEqual([definition]);
        expect(config.dns.rules).toContainEqual({ rule_set: ['private'], server: 'dns_local' });
    });
});

it('keeps endpoint references in imported groups, routes and download detours when a proxy with the same tag is filtered', async () => {
    const rule = { domain: ['vpn.example'], outbound: endpoint.tag };
    const remote = remoteSet('vpn-rules', { download_detour: endpoint.tag });
    const config = await build({
        outbounds: [proxy, { ...anytls, tag: endpoint.tag }, { type: 'selector', tag: 'VPN', outbounds: [endpoint.tag] }],
        endpoints: [endpoint], route: { final: endpoint.tag, rules: [rule], rule_set: [remote] }
    }, { version: '1.11' });
    expect(config.endpoints).toEqual([endpoint]);
    expect(findOutbound(config, 'VPN').outbounds).toEqual([endpoint.tag]);
    expect(config.route.rules).toContainEqual(rule);
    expect(config.route.final).toBe(endpoint.tag);
    expect(findRuleSet(config, remote.tag)).toEqual(remote);
});

describe('sing-box rule-set download compatibility', () => {
    it.each(['1.11', '1.12', '1.13'])('downgrades named and inline clients without leaking default_http_client on %s', async version => {
        const remote = [
            remoteSet('named', { http_client: 'fetcher' }),
            remoteSet('named-direct', { http_client: 'direct-fetcher' }),
            remoteSet('inline', { http_client: { detour: proxy.tag } }),
            remoteSet('inline-direct', { http_client: { headers: { 'X-Test': '1' } } }),
            remoteSet('legacy', { http_client: 'fetcher', download_detour: 'DIRECT' }),
            remoteSet('empty-client', { http_client: {} }),
            remoteSet('empty-string', { http_client: '' }),
            remoteSet('inherited', {})
        ];
        const config = await build({
            http_clients: [{ tag: 'fetcher', detour: proxy.tag }, { tag: 'direct-fetcher' }],
            route: { default_http_client: 'fetcher', rule_set: remote }
        }, { version });
        expect(config).not.toHaveProperty('http_clients');
        expect(config.route).not.toHaveProperty('default_http_client');
        expect(config.route.rule_set.slice(0, remote.length).map(ruleSet => ruleSet.download_detour))
            .toEqual([proxy.tag, 'DIRECT', proxy.tag, 'DIRECT', 'DIRECT', 'DIRECT', proxy.tag, proxy.tag]);
        expect(config.route.rule_set.every(ruleSet => !Object.hasOwn(ruleSet, 'http_client'))).toBe(true);
    });

    it.each(['1.11', '1.12', '1.13'])('falls back to the first declared HTTP client when route.default_http_client is unset on %s', async version => {
        const config = await build({
            http_clients: [{ tag: 'first-fetcher', detour: proxy.tag }, { tag: 'second-fetcher' }],
            route: { rule_set: [remoteSet('inherited', {}), remoteSet('explicit-direct', { http_client: 'second-fetcher' })] }
        }, { version });
        expect(config).not.toHaveProperty('http_clients');
        expect(config.route).not.toHaveProperty('default_http_client');
        expect(findRuleSet(config, 'inherited').download_detour).toBe(proxy.tag);
        expect(findRuleSet(config, 'explicit-direct').download_detour).toBe('DIRECT');
    });

    it('inherits the detour from an inline default HTTP client when downgrading', async () => {
        const route = { default_http_client: { detour: proxy.tag }, rule_set: [remoteSet('inherited', {})] };
        const config = await build({ route }, { version: '1.13' });
        expect(findRuleSet(config, 'inherited').download_detour).toBe(proxy.tag);
        expect(config.route).not.toHaveProperty('default_http_client');
    });

    it('rejects an inline default HTTP client that detours through a filtered outbound', async () => {
        const route = { default_http_client: { detour: anytls.tag }, rule_set: [remoteSet('inherited', {})] };
        const result = build({ outbounds: [proxy, anytls], route }, { version: '1.11' });
        await expect(result).rejects.toThrow(InvalidConfigError);
        await expect(result).rejects.toThrow('Default HTTP client detours through filtered outbound "Filtered"');
    });

    it.each([
        ['1.11', { download_detour: anytls.tag }],
        ['1.11', { http_client: { detour: anytls.tag } }],
        ['1.14', { download_detour: anytls.tag }],
        ['1.14', { http_client: { detour: anytls.tag } }]
    ])('rejects downloads through filtered nodes on %s (%j)', async (version, settings) => {
        const filtered = version === '1.11' ? anytls : { ...anytls, type: 'vless', encryption: 'unsupported' };
        const result = build({ outbounds: [proxy, filtered], route: { rule_set: [remoteSet('broken', settings)] } }, { version });
        await expect(result).rejects.toBeInstanceOf(InvalidConfigError);
        await expect(result).rejects.toThrow('Rule set "broken" downloads through filtered outbound "Filtered"');
    });

    it.each(['1.13', '1.14'])('retains base http_clients referenced by retained base DNS rule sets across overrides on %s', async version => {
        const baseProxy = { type: 'direct', tag: 'corp-direct' };
        const baseSet = remoteSet('corp-dns-rules', { http_client: 'corp-http' });
        const base = {
            ...SING_BOX_CONFIG,
            outbounds: [{ type: 'direct', tag: 'DIRECT' }, baseProxy],
            http_clients: [{ tag: 'corp-http', detour: baseProxy.tag }],
            dns: { servers: [customDns], final: customDns.tag, rules: [{ rule_set: [baseSet.tag], server: customDns.tag }] },
            route: { rule_set: [baseSet] }
        };
        const config = await build({
            http_clients: [{ tag: 'sub-http', detour: proxy.tag }],
            route: { rule_set: [remoteSet('sub-rules', {})] }
        }, { version, base });
        if (version === '1.14') {
            expect(config.http_clients.map(client => client.tag)).toEqual(['sub-http', 'corp-http']);
            expect(config.route.default_http_client).toBe('sub-http');
            expect(findRuleSet(config, baseSet.tag).http_client).toBe('corp-http');
        } else {
            expect(findRuleSet(config, baseSet.tag).download_detour).toBe(baseProxy.tag);
            expect(findRuleSet(config, 'sub-rules').download_detour).toBe(proxy.tag);
        }
    });

    it.each(['1.13', '1.14'])('rejects an unknown named http_client instead of silently falling back to DIRECT on %s', async version => {
        const missingOnRuleSet = build({
            route: { rule_set: [remoteSet('broken', { http_client: 'missing-client' })] }
        }, { version });
        await expect(missingOnRuleSet).rejects.toBeInstanceOf(InvalidConfigError);
        await expect(missingOnRuleSet).rejects.toThrow('Rule set "broken" references unknown HTTP client "missing-client"');

        const missingDefault = build({
            route: { default_http_client: 'missing-default', rule_set: [remoteSet('inherited', {})] }
        }, { version });
        await expect(missingDefault).rejects.toBeInstanceOf(InvalidConfigError);
        await expect(missingDefault).rejects.toThrow('Default HTTP client references unknown HTTP client "missing-default"');
    });
});

describe('sing-box DNS reference protection', () => {
    it('restores only base rule sets still used by DNS and gives the imported definition precedence', async () => {
        const retained = inlineSet('base-dns-rules');
        const replacement = { ...inlineSet('shared-rules'), rules: [{ domain: ['override.example'] }] };
        const base = {
            ...SING_BOX_CONFIG,
            dns: { servers: [customDns], final: customDns.tag, rules: [{ type: 'logical', mode: 'or', server: customDns.tag,
                rules: [{ rule_set: [retained.tag, replacement.tag] }] }] },
            route: { rule_set: [retained, inlineSet(replacement.tag), inlineSet('unused-base')] }
        };
        const config = await build({ route: { rule_set: [replacement] } }, { base });
        expect(config.dns.rules).toEqual(base.dns.rules);
        expect(findRuleSet(config, retained.tag)).toEqual(retained);
        expect(findRuleSet(config, replacement.tag)).toEqual(replacement);
        expect(findRuleSet(config, 'unused-base')).toBeUndefined();
    });

    it.each(['base', 'subscription'])('retains DNS resolver servers referenced by %s dialers and route options', async origin => {
        const resolvers = [
            { type: 'https', tag: 'outbound-dns', server: 'dns.example', domain_resolver: 'bootstrap-dns' },
            { type: 'udp', tag: 'endpoint-dns', server: '1.1.1.1' },
            { type: 'udp', tag: 'route-dns', server: '1.0.0.1' },
            { type: 'udp', tag: 'bootstrap-dns', server: '9.9.9.9' }
        ];
        const direct = { type: 'direct', tag: 'wan', domain_resolver: { server: 'outbound-dns' } };
        const endpoints = [{ ...endpoint, domain_resolver: 'endpoint-dns' }];
        const route = { default_domain_resolver: { server: 'route-dns' } };
        const base = { ...SING_BOX_CONFIG, outbounds: [{ type: 'direct', tag: 'DIRECT' }],
            dns: { ...SING_BOX_CONFIG.dns, servers: [...SING_BOX_CONFIG.dns.servers, ...resolvers] } };
        const dns = { servers: [customDns], rules: [], final: customDns.tag };
        const config = origin === 'base'
            ? await build({ dns }, { base: { ...base, outbounds: [...base.outbounds, direct], endpoints, route } })
            : await build({ dns, outbounds: [proxy, direct], endpoints, route }, { base });
        expect(config.dns.servers).toEqual([customDns, ...resolvers]);
        expect(findOutbound(config, direct.tag)).toEqual(direct);
        expect(config.endpoints).toEqual(endpoints);
        expect(config.route.default_domain_resolver).toEqual(route.default_domain_resolver);
    });

    it.each(['1.12', '1.14'])('preserves the direct dns_proxy policy in a complete override on %s', async version => {
        const server = { ...customDns, tag: 'dns_proxy' };
        const config = await build({ dns: { servers: [server], rules: [], final: server.tag } }, { version });
        expect(config.dns.servers).toEqual([server]);
        expect(config.route.rule_set.map(ruleSet => ruleSet.tag)).toEqual(['private']);
    });

    it('rewrites source-owned DNS outbound conditions in sing-box 1.11, preserving the any matcher', async () => {
        const outboundRules = [
            { outbound: 'Copy', server: 'dns_resolver' },
            { outbound: ['any', 'direct', 'Copy'], server: 'dns_resolver' },
            { type: 'logical', mode: 'and', rules: [{ outbound: ['Copy'] }, { domain: ['example.test'] }], server: 'dns_resolver' }
        ];
        const outbounds = [proxy, { ...proxy, tag: 'Copy' }, { type: 'direct', tag: 'direct' }];
        const config = await build({ outbounds, dns: { rules: outboundRules } }, { version: '1.11' });
        expect(config.dns.rules).toEqual([
            { ...outboundRules[0], outbound: proxy.tag },
            { ...outboundRules[1], outbound: ['any', 'DIRECT', proxy.tag] },
            { ...outboundRules[2], rules: [{ outbound: [proxy.tag] }, { domain: ['example.test'] }] }
        ]);

        const base = { ...SING_BOX_CONFIG_V1_11, dns: { ...SING_BOX_CONFIG_V1_11.dns, rules: outboundRules } };
        const inherited = await build({ outbounds, dns: { strategy: 'ipv4_only' } }, { version: '1.11', base });
        expect(inherited.dns.rules).toEqual(outboundRules);
    });
});

it.each(['1.11', '1.12', '1.14'])('uses the lowercase direct outbound for generated references on %s', async version => {
    const defaults = version === '1.11' ? SING_BOX_CONFIG_V1_11 : SING_BOX_CONFIG;
    const direct = { type: 'direct', tag: 'direct' };
    const base = { ...defaults, outbounds: [direct] };
    const route = { final: 'imported-direct', rules: [{ domain: ['origin.example'], outbound: 'imported-direct' }] };
    const config = await build({ route, outbounds: [proxy, { type: 'direct', tag: 'imported-direct' }] }, {
        version, base, selected: ['Location:CN'], rules: [{ name: 'User Group', domain: 'example.test' }], clashUI: true, country: true
    });
    expect(config.route.final).toBe(direct.tag);
    expect(config.route.rules).toContainEqual({ domain: ['origin.example'], outbound: direct.tag });
    expect(config.route.rules).toContainEqual({ clash_mode: 'direct', outbound: direct.tag });
    expect(config.route.rules).toContainEqual({ ip_is_private: true, outbound: direct.tag });
    const selectors = [t('outboundNames.Node Select'), t('outboundNames.Fall Back'), 'User Group'];
    for (const tag of selectors) expect(findOutbound(config, tag).outbounds).toContain(direct.tag);
    expect(findOutbound(config, t('outboundNames.Location:CN')).outbounds[0]).toBe(direct.tag);
    expect(config.outbounds.every(outbound => !outbound.outbounds?.includes('DIRECT'))).toBe(true);
    expect(config.experimental.clash_api).toMatchObject({ external_controller: '0.0.0.0:9090', external_ui_download_detour: direct.tag });
    if (version === '1.14') expect(config.http_clients[0].detour).toBe(direct.tag);
    else expect(config.route.rule_set.every(ruleSet => ruleSet.download_detour === direct.tag)).toBe(true);
    if (version !== '1.11') expect(findOutbound(config, direct.tag).domain_resolver).toBe('dns_resolver');
    else expect(config.dns.servers.find(server => server.tag === 'dns_resolver').detour).toBe(direct.tag);
});

it('creates a DIRECT target when neither the base nor the subscription defines a direct outbound', async () => {
    const config = await build({}, { base: { ...SING_BOX_CONFIG, outbounds: [] } });
    expect(findOutbound(config, 'DIRECT')).toEqual({ type: 'direct', tag: 'DIRECT', domain_resolver: 'dns_resolver' });
    expect(config.route.rules).toContainEqual({ ip_is_private: true, outbound: 'DIRECT' });
    expect(findOutbound(config, t('outboundNames.Node Select')).outbounds).toContain('DIRECT');
});
