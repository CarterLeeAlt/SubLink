import { describe, it, expect } from 'vitest';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';
import { SING_BOX_CONFIG, SING_BOX_CONFIG_V1_11 } from '../src/config/singboxConfig.js';
import { generateRuleSets } from '../src/config/ruleGenerators.js';
import { CONNECTIVITY_CHECK_DOMAINS } from '../src/config/rules.js';
import { SITE_RULE_SET_BASE_URL, IP_RULE_SET_BASE_URL } from '../src/config/ruleUrls.js';

const sampleInput = JSON.stringify({
    outbounds: [
        {
            type: 'vless',
            tag: 'test-proxy',
            server: 'example.com',
            server_port: 443,
            uuid: '00000000-0000-0000-0000-000000000000',
            tls: { enabled: true, server_name: 'example.com' }
        }
    ]
});

const versions = [
    { version: '1.14', baseConfig: SING_BOX_CONFIG },
    { version: '1.12', baseConfig: SING_BOX_CONFIG },
    { version: '1.11', baseConfig: SING_BOX_CONFIG_V1_11 }
];

function buildConfig(version, baseConfig, selectedRules = [], customRules = [], input = sampleInput) {
    return new SingboxConfigBuilder(
        input, selectedRules, customRules, baseConfig, 'zh-CN', null,
        false, false, null, null, version
    ).build();
}

describe.each(versions)('sing-box $version DNS fallback (issue #432)', ({ version, baseConfig }) => {
    const legacy = version === '1.11';
    const emptyResponse = legacy ? { server: 'dns_noerror', disable_cache: true } : { action: 'predefined', rcode: 'NOERROR' };

    it('uses IPv4-only Fake-IP, system DNS for private names and proxy DNS for unmatched queries', async () => {
        const config = await buildConfig(version, baseConfig);
        const dns = config.dns;
        expect(legacy ? dns.rules.slice(1) : dns.rules).toEqual([
            { query_type: ['AAAA'], ...emptyResponse },
            { clash_mode: 'direct', server: 'dns_direct' },
            { rule_set: ['private'], server: 'dns_local' },
            { rule_set: ['geolocation-cn', 'cn'], server: 'dns_direct' },
            { domain: CONNECTIVITY_CHECK_DOMAINS.domain, server: 'dns_direct' },
            { domain_suffix: CONNECTIVITY_CHECK_DOMAINS.domain_suffix, server: 'dns_direct' },
            { rule_set: 'geolocation-!cn', query_type: ['HTTPS', 'SVCB'], ...emptyResponse },
            { rule_set: 'geolocation-!cn', query_type: ['A'], server: 'dns_fakeip' }
        ]);
        expect(dns.strategy).toBe('ipv4_only');
        expect(dns.final).toBe('dns_proxy');
        expect(config.inbounds.find(inbound => inbound.type === 'tun').address).toBe('172.19.0.1/30');
        expect(config.route.rules).not.toContainEqual({ action: 'resolve' });

        const servers = Object.fromEntries(dns.servers.map(server => [server.tag, server]));
        const detour = '🚀 节点选择';
        if (legacy) {
            expect(servers.dns_proxy).toEqual({ tag: 'dns_proxy', address: 'tls://1.1.1.1', detour });
            expect(servers.dns_local).toEqual({ tag: 'dns_local', address: 'local', detour: 'DIRECT' });
            expect(servers.dns_noerror).toEqual({ tag: 'dns_noerror', address: 'rcode://success' });
            expect(dns.fakeip).toEqual({ enabled: true, inet4_range: '198.18.0.0/15' });
        } else {
            expect(servers.dns_proxy).toEqual({ tag: 'dns_proxy', type: 'tls', server: '1.1.1.1', detour });
            expect(servers.dns_local).toEqual({ tag: 'dns_local', type: 'local' });
            expect(servers.dns_fakeip).toEqual({ tag: 'dns_fakeip', type: 'fakeip', inet4_range: '198.18.0.0/15' });
            expect(config.outbounds.find(outbound => outbound.tag === 'DIRECT'))
                .toEqual({ type: 'direct', tag: 'DIRECT', domain_resolver: 'dns_direct' });
        }
    });

    it('pairs selected built-in inline domains with matching empty answers and Fake-IP rules', async () => {
        const config = await buildConfig(version, baseConfig, ['Meta', 'X Corp', 'Financial', 'Location:CN'], [
            { name: 'UserScope', domain_suffix: ['user.example'] }
        ]);
        const index = config.dns.rules.findIndex(rule => rule.server === 'dns_fakeip');
        const inlineRules = config.dns.rules.slice(index + 1);
        const exactDomains = inlineRules[1].domain;
        const domainSuffixes = inlineRules[3].domain_suffix;
        expect(exactDomains).toEqual(expect.arrayContaining(['dquery.sintral.io', 'kastfinance.app.link']));
        expect(domainSuffixes).toEqual(expect.arrayContaining(['ecto1usercontent.com', 'grok-sandbox.com', 'binance.click', 'bitkeep.com']));
        expect(domainSuffixes).not.toContain('user.example');
        expect(new Set(exactDomains).size).toBe(exactDomains.length);
        expect(new Set(domainSuffixes).size).toBe(domainSuffixes.length);
        expect(inlineRules).toEqual([
            { domain: exactDomains, query_type: ['HTTPS', 'SVCB'], ...emptyResponse },
            { domain: exactDomains, query_type: ['A'], server: 'dns_fakeip' },
            { domain_suffix: domainSuffixes, query_type: ['HTTPS', 'SVCB'], ...emptyResponse },
            { domain_suffix: domainSuffixes, query_type: ['A'], server: 'dns_fakeip' }
        ]);
    });

    it.each(['server', 'rule'])('leaves an override without a Fake-IP %s alone', async missing => {
        const override = structuredClone(baseConfig);
        if (missing === 'server') {
            override.dns.servers = override.dns.servers.filter(server => server.tag !== 'dns_fakeip');
        } else {
            override.dns.rules = override.dns.rules.filter(rule => rule.server !== 'dns_fakeip');
        }
        const config = await buildConfig(version, override, ['Meta']);
        expect(config.dns.rules).toEqual(override.dns.rules);
    });

    it('does not inject built-in inline Fake-IP rules into custom or subscription DNS policies named dns_fakeip', async () => {
        const customBase = structuredClone(baseConfig);
        customBase.dns.rules = [{ domain_suffix: ['corp.internal'], query_type: ['A'], server: 'dns_fakeip' }];
        const customResult = await buildConfig(version, customBase, ['Meta', 'X Corp', 'Financial']);
        expect(customResult.dns.rules).toEqual(customBase.dns.rules);

        const subDns = structuredClone(baseConfig.dns);
        subDns.rules = [{ domain_suffix: ['sub.example'], query_type: ['A'], server: 'dns_fakeip' }];
        const subInput = JSON.stringify({ ...JSON.parse(sampleInput), dns: subDns });
        const subResult = await buildConfig(version, baseConfig, ['Meta', 'X Corp', 'Financial'], [], subInput);
        expect(subResult.dns.rules).toEqual(subDns.rules);

        const customGeolocationBase = structuredClone(baseConfig);
        customGeolocationBase.route.rule_set = [
            { tag: 'geolocation-!cn', type: 'inline', rules: [{ domain_suffix: ['team.internal'] }] }
        ];
        const customGeoResult = await buildConfig(version, customGeolocationBase, ['Meta', 'X Corp', 'Financial']);
        expect(customGeoResult.dns.rules).toEqual(customGeolocationBase.dns.rules);

        const explicitDefaultTypeBase = structuredClone(baseConfig);
        const defaultFakeIpRule = explicitDefaultTypeBase.dns.rules.find(entry => entry.server === 'dns_fakeip');
        defaultFakeIpRule.type = 'default';
        const defaultTypeResult = await buildConfig(version, explicitDefaultTypeBase, ['Financial']);
        expect(defaultTypeResult.dns.rules.at(-1)).toMatchObject({
            domain_suffix: expect.arrayContaining(['privy.io']),
            server: 'dns_fakeip'
        });

        const subOverrideGeoInput = JSON.stringify({
            ...JSON.parse(sampleInput),
            route: { rule_set: [{ tag: 'geolocation-!cn', type: 'inline', rules: [{ domain_suffix: ['team.internal'] }] }] }
        });
        const subOverrideGeoResult = await buildConfig(version, explicitDefaultTypeBase, ['Financial'], [], subOverrideGeoInput);
        expect(subOverrideGeoResult.dns.rules).toEqual(explicitDefaultTypeBase.dns.rules);
    });

    it('follows the existing Fake-IP query types, defaulting to A if omitted', async () => {
        const override = structuredClone(baseConfig);
        const rule = override.dns.rules.find(entry => entry.server === 'dns_fakeip');
        rule.query_type = ['A', 'CNAME'];
        const explicit = await buildConfig(version, override, ['Meta']);
        expect(explicit.dns.rules.at(-1).query_type).toEqual(['A', 'CNAME']);
        delete rule.query_type;
        const implicit = await buildConfig(version, override, ['Meta']);
        expect(implicit.dns.rules.at(-1).query_type).toEqual(['A']);
    });

    it('resolves outbound server domains independently of proxied DNS queries', async () => {
        const config = await buildConfig(version, baseConfig);

        if (version === '1.11') {
            expect(config.dns.rules[0]).toEqual({ outbound: 'any', server: 'dns_resolver' });
            expect(config.dns.servers.find(server => server.tag === 'dns_resolver')).toEqual({
                tag: 'dns_resolver', address: '223.5.5.5', detour: 'DIRECT'
            });
        } else {
            expect(config.route.default_domain_resolver).toBe('dns_resolver');
            expect(config.dns.rules.some(rule => rule.outbound)).toBe(false);
        }
    });

    it('preserves bootstrap isolation after a complete subscription overrides route', async () => {
        const routeRule = { domain_suffix: ['internal.example'], outbound: 'DIRECT' };
        const input = JSON.stringify({
            ...JSON.parse(sampleInput),
            route: { rules: [routeRule] }
        });
        const config = await buildConfig(version, baseConfig, ['Private'], [], input);

        expect(config.route.rules).toContainEqual(routeRule);
        if (version === '1.11') {
            expect(config.route).not.toHaveProperty('default_domain_resolver');
            expect(config.dns.rules[0]).toEqual({ outbound: 'any', server: 'dns_resolver' });
        } else {
            expect(config.route.default_domain_resolver).toBe('dns_resolver');
        }
    });

    it('includes every required DNS rule set without Location:CN selected', async () => {
        const config = await buildConfig(version, baseConfig, ['Google']);
        const availableTags = config.route.rule_set.map(ruleSet => ruleSet.tag);
        const referencedTags = config.dns.rules.flatMap(rule => {
            if (Array.isArray(rule.rule_set)) return rule.rule_set;
            return rule.rule_set ? [rule.rule_set] : [];
        });

        expect(availableTags).toEqual(expect.arrayContaining([
            ...referencedTags,
            'geolocation-cn',
            'cn',
            'private',
            'geolocation-!cn'
        ]));
        expect(new Set(availableTags).size).toBe(availableTags.length);
    });

    it('deduplicates DNS dependencies also referenced by custom rules without Location:CN', async () => {
        const config = await buildConfig(version, baseConfig, ['Private'], [
            { name: 'CustomCN', site: 'cn,geolocation-cn,cn,private', ip: 'private,cn,cn' },
            { name: 'OtherCN', site: ['geolocation-cn', 'cn'], ip: ['cn'] }
        ]);
        const tags = config.route.rule_set.map(ruleSet => ruleSet.tag);

        expect(tags).toEqual(['geolocation-cn', 'cn', 'private', 'geolocation-!cn', 'private-ip', 'cn-ip']);
        expect(config.route.rules).toContainEqual({
            rule_set: ['geolocation-cn', 'cn'],
            outbound: 'OtherCN'
        });
    });
});

it('does not attach an inline NOERROR rule to a sing-box 1.11 policy without that server', async () => {
    const baseConfig = structuredClone(SING_BOX_CONFIG_V1_11);
    baseConfig.dns.servers = baseConfig.dns.servers.filter(server => server.tag !== 'dns_noerror');
    baseConfig.dns.rules = baseConfig.dns.rules.filter(rule => rule.server !== 'dns_noerror');
    const config = await buildConfig('1.11', baseConfig, ['Meta']);
    expect(config.dns.rules.slice(baseConfig.dns.rules.length)).toEqual([
        { domain_suffix: expect.arrayContaining(['ecto1usercontent.com']), query_type: ['A'], server: 'dns_fakeip' }
    ]);
});

describe.each(versions.filter(({ version }) => version !== '1.11'))('sing-box $version bootstrap resolver', ({ version, baseConfig }) => {
    it.each([
        'dns_direct',
        { server: 'dns_direct', strategy: 'ipv4_only' }
    ])('preserves an explicit route resolver: %j', async resolver => {
        const input = JSON.stringify({
            ...JSON.parse(sampleInput),
            route: { rules: [], default_domain_resolver: resolver }
        });
        const config = await buildConfig(version, baseConfig, ['Private'], [], input);

        expect(config.route.default_domain_resolver).toEqual(resolver);
    });

    it('preserves an explicit outbound resolver while restoring the route default', async () => {
        const subscription = JSON.parse(sampleInput);
        subscription.outbounds[0].domain_resolver = { server: 'dns_direct', strategy: 'ipv4_only' };
        subscription.route = { rules: [] };
        const config = await buildConfig(version, baseConfig, ['Private'], [], JSON.stringify(subscription));

        expect(config.route.default_domain_resolver).toBe('dns_resolver');
        expect(config.outbounds.find(outbound => outbound.tag === 'test-proxy').domain_resolver)
            .toEqual(subscription.outbounds[0].domain_resolver);
    });

    it.each(['DIRECT', 'bootstrap-direct'])('restores bootstrap through the direct outbound %s', async detour => {
        const customBase = structuredClone(baseConfig);
        const direct = customBase.outbounds.find(outbound => outbound.tag === detour);
        if (direct) {
            direct.domain_resolver = 'dns_resolver';
        } else {
            customBase.outbounds.push({ type: 'direct', tag: detour, domain_resolver: 'dns_resolver' });
        }
        const input = JSON.stringify({
            ...JSON.parse(sampleInput),
            route: { rules: [] },
            dns: {
                servers: baseConfig.dns.servers.map(server =>
                    server.tag === 'dns_resolver' ? { ...server, detour } : server
                )
            }
        });
        const config = await buildConfig(version, customBase, ['Private'], [], input);

        expect(config.route.default_domain_resolver).toBe('dns_resolver');
        expect(config.dns.servers.find(server => server.tag === 'dns_resolver').detour).toBe(detour);
    });

    it('does not trust a proxy outbound named DIRECT', async () => {
        const customBase = structuredClone(baseConfig);
        customBase.outbounds = [{ ...JSON.parse(sampleInput).outbounds[0], tag: 'DIRECT' }];
        const input = JSON.stringify({
            ...JSON.parse(sampleInput),
            route: { rules: [] },
            dns: {
                servers: baseConfig.dns.servers.map(server =>
                    server.tag === 'dns_resolver' ? { ...server, detour: 'DIRECT' } : server
                )
            }
        });
        const config = await buildConfig(version, customBase, ['Private'], [], input);

        expect(config.route).not.toHaveProperty('default_domain_resolver');
    });

    it('does not reference a bootstrap server removed by a DNS override', async () => {
        const input = JSON.stringify({
            ...JSON.parse(sampleInput),
            route: { rules: [] },
            dns: {
                servers: [{ type: 'udp', tag: 'custom-dns', server: '127.0.0.1' }],
                rules: [],
                final: 'custom-dns'
            }
        });
        const config = await buildConfig(version, baseConfig, ['Private'], [], input);

        expect(config.route).not.toHaveProperty('default_domain_resolver');
        expect(config.dns.servers.map(server => server.tag)).toEqual(['custom-dns']);
    });

    it.each([
        { type: 'udp', tag: 'dns_resolver', server: '223.5.5.5', detour: 'test-proxy' },
        { type: 'udp', tag: 'dns_resolver', server: '223.5.5.5', detour: 'missing-outbound' },
        { type: 'udp', tag: 'dns_resolver', server: '223.5.5.5', detour: '🚀 节点选择' },
        { type: 'fakeip', tag: 'dns_resolver', inet4_range: '198.18.0.0/15' }
    ])('does not choose an unsafe bootstrap server: %j', async resolver => {
        const input = JSON.stringify({
            ...JSON.parse(sampleInput),
            route: { rules: [] },
            dns: {
                servers: baseConfig.dns.servers.map(server => server.tag === 'dns_resolver' ? resolver : server)
            }
        });
        const config = await buildConfig(version, baseConfig, ['Private'], [], input);

        expect(config.route).not.toHaveProperty('default_domain_resolver');
    });
});

describe('sing-box rule-set collection', () => {
    it('deduplicates all sources while preserving first-seen order and custom URLs', () => {
        const customRules = [
            { site: 'Google,Custom-Site,CN,custom-site', ip: ['GOOGLE', 'Custom-Net'] },
            { site: ['custom-site', 'second-site'], ip: 'custom-net,second-net' }
        ];
        const originalRules = structuredClone(customRules);
        const { site_rule_sets, ip_rule_sets } = generateRuleSets(['Google'], customRules);

        expect(site_rule_sets.map(rule => rule.tag)).toEqual([
            'google', 'geolocation-cn', 'cn', 'private', 'geolocation-!cn', 'custom-site', 'second-site'
        ]);
        expect(ip_rule_sets.map(rule => rule.tag)).toEqual(['google-ip', 'custom-net-ip', 'second-net-ip']);
        expect(site_rule_sets.map(rule => rule.url)).toEqual(site_rule_sets.map(rule => `${SITE_RULE_SET_BASE_URL}${rule.tag}.srs`));
        expect(ip_rule_sets.map(rule => rule.url)).toEqual([
            `${IP_RULE_SET_BASE_URL}google.srs`,
            `${IP_RULE_SET_BASE_URL}custom-net.srs`,
            `${IP_RULE_SET_BASE_URL}second-net.srs`
        ]);
        expect(customRules).toEqual(originalRules);
    });

    it('continues to reject unsafe custom identifiers before collecting rule sets', () => {
        const unsafeIds = ['../cn', '.hidden', 'a..b', 'https://evil.example/rule', 'cn?x=1', 'cn#fragment', 'a/b', 42, null];
        const { site_rule_sets, ip_rule_sets } = generateRuleSets(['Private'], [{
            site: [...unsafeIds, ' safe-site.example '],
            ip: [...unsafeIds, 'safe-net']
        }]);

        expect(site_rule_sets.map(rule => rule.tag)).toEqual(['geolocation-cn', 'cn', 'private', 'geolocation-!cn', 'safe-site.example']);
        expect(ip_rule_sets.map(rule => rule.tag)).toEqual(['safe-net-ip']);
    });
});
