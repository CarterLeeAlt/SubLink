import { afterEach, describe, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';
import { createApp, parseSelectedRules } from '../src/app/createApp.jsx';
import { MemoryKVAdapter } from '../src/adapters/kv/memoryKv.js';
import { ClashConfigBuilder } from '../src/builders/ClashConfigBuilder.js';
import {
    CLASH_CONFIG, PREDEFINED_RULE_SETS, SING_BOX_CONFIG, SURGE_CONFIG, UNIFIED_RULES,
    generateClashRuleSets, generateRuleSets, generateRules
} from '../src/config/index.js';
import { createTranslator, translations } from '../src/i18n/index.js';

const proxyUri = 'ss://YWVzLTEyOC1nY206dGVzdA@example.com:443#Fixture-Node';
const proxy = {
    name: 'Fixture-Node', type: 'ss', server: 'example.com', port: 443, cipher: 'aes-128-gcm', password: 'test'
};
const t = createTranslator('en-US');
const findGroup = (config, name) => config['proxy-groups'].find(group => group.name === name);

function convert(app, client, params = {}) {
    const query = new URLSearchParams({ config: proxyUri, lang: 'en-US', ...params });
    return app.request(`http://localhost/${client}?${query}`);
}

describe('custom base config IDs', () => {
    const clients = [
        ['singbox', 'b', 'clash', { ...SING_BOX_CONFIG, log: { level: 'debug' } }, '"level":"debug"'],
        ['clash', 'c', 'surge', { ...CLASH_CONFIG, 'mixed-port': 23123 }, 'mixed-port: 23123'],
        ['surge', 's', 'singbox', { ...SURGE_CONFIG, general: { ...SURGE_CONFIG.general, 'test-timeout': 17 } }, 'test-timeout = 17']
    ];

    it.each(clients)('loads a saved %s config and returns 404 after its removal, also via short links', async (client, shortPath, _other, content, marker) => {
        const kv = new MemoryKVAdapter();
        const app = createApp({ kv });
        const response = await app.request('http://localhost/config', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ type: client, content })
        });
        expect(response.status).toBe(200);
        const configId = await response.text();
        expect(configId.startsWith(`${client}_`)).toBe(true);

        const result = await convert(app, client, { configId });
        expect(result.status).toBe(200);
        expect(await result.text()).toContain(marker);

        const source = `http://localhost/${client}?${new URLSearchParams({ config: proxyUri, configId })}`;
        const shortened = await app.request(`http://localhost/shorten-v2?${new URLSearchParams({ url: source })}`);
        expect(shortened.status).toBe(200);
        const shortLink = `http://localhost/${shortPath}/${await shortened.text()}`;
        expect((await app.request(shortLink)).status).toBe(200);

        await kv.delete(`cfg:${configId}`);
        for (const missing of [await convert(app, client, { configId }), await app.request(shortLink)]) {
            expect(missing.status).toBe(404);
            expect(await missing.text()).toBe('Custom base config not found or expired');
        }
    });

    it.each(clients)('skips KV lookup for %s when the ID is absent or has another client prefix', async (client, _shortPath, other) => {
        const app = createApp();
        expect((await convert(app, client)).status).toBe(200);
        expect((await convert(app, client, { configId: `${other}_missing` })).status).toBe(200);
        const matching = await convert(app, client, { configId: `${client}_missing` });
        expect(matching.status).toBe(501);
    });

    it('keeps a malformed stored config distinct from a missing record', async () => {
        const kv = new MemoryKVAdapter();
        await kv.put('cfg:clash_invalid', '{invalid');
        const result = await convert(createApp({ kv }), 'clash', { configId: 'clash_invalid' });
        expect(result.status).toBe(400);
        expect(await result.text()).toBe('Stored config is not valid JSON');
    });
});

describe('Clash proxy groups', () => {
    afterEach(() => vi.unstubAllGlobals());

    it('resolves multi-level forward references to groups backed by nodes or providers', async () => {
        const config = yaml.dump({
            proxies: [proxy],
            'proxy-providers': { fixture: { type: 'http', url: 'https://example.com/provider' } },
            'proxy-groups': [
                { name: 'Parent', type: 'select', proxies: ['Child', 'Empty'] },
                { name: 'Child', type: 'select', proxies: ['Node Child', 'Provider Child'] },
                { name: 'Node Child', type: 'select', proxies: [proxy.name] },
                { name: 'Provider Child', type: 'select', use: ['fixture', 'unknown'] },
                { name: 'Empty', type: 'select', proxies: ['Missing'], use: ['unknown'] }
            ]
        });
        const response = await convert(createApp(), 'clash', { config });
        expect(response.status).toBe(200);
        const output = yaml.load(await response.text());
        expect(findGroup(output, 'Parent').proxies).toEqual(['Child']);
        expect(findGroup(output, 'Child').proxies).toEqual(['Node Child', 'Provider Child']);
        expect(findGroup(output, 'Node Child').proxies).toEqual([proxy.name]);
        expect(findGroup(output, 'Provider Child').use).toEqual(['fixture']);
        expect(findGroup(output, 'Empty')).toBeUndefined();
    });

    it.each([false, true])('keeps provider nodes selectable without a country match (auto-select: %s)', async (includeAutoSelect) => {
        const config = 'https://example.com/clash-provider.yaml';
        vi.stubGlobal('fetch', vi.fn(async () => new Response(yaml.dump({ proxies: [proxy] }))));
        const response = await convert(createApp(), 'clash', {
            config, group_by_country: 'true', include_auto_select: String(includeAutoSelect)
        });
        expect(response.status).toBe(200);
        const output = yaml.load(await response.text());
        const nodeSelect = findGroup(output, t('outboundNames.Node Select'));
        const providerNames = Object.keys(output['proxy-providers']);
        expect(providerNames).toHaveLength(1);
        expect(nodeSelect.use).toEqual(providerNames);
        const autoSelectName = t('outboundNames.Auto Select');
        if (includeAutoSelect) {
            expect(nodeSelect.proxies[0]).toBe(autoSelectName);
        } else {
            expect(nodeSelect).not.toHaveProperty('proxies');
            expect(findGroup(output, autoSelectName)).toBeUndefined();
        }
    });

    it('attaches providers to a preconfigured Node Select before removing its static members', async () => {
        const name = t('outboundNames.Node Select');
        const base = { ...CLASH_CONFIG, 'proxy-groups': [{ name, type: 'select', proxies: ['DIRECT'] }] };
        vi.stubGlobal('fetch', vi.fn(async () => new Response(yaml.dump({ proxies: [proxy] }))));
        const builder = new ClashConfigBuilder('https://example.com/provider.yaml', [], [], base, 'en-US', null, true);
        const output = yaml.load(await builder.build());
        expect(findGroup(output, name).use).toEqual(Object.keys(output['proxy-providers']));
        expect(findGroup(output, name).use).toHaveLength(1);
        expect(findGroup(output, name)).not.toHaveProperty('proxies');
    });

    it.each(['select', 'load-balance'])('rejects empty %s groups from the base configuration', async type => {
        const base = { ...CLASH_CONFIG, 'proxy-groups': [{ name: 'Invalid', type, proxies: [] }] };
        const builder = new ClashConfigBuilder(proxyUri, [], [], base, 'en-US');
        await expect(builder.build()).rejects.toThrow(`Invalid proxy group "Invalid": type "${type}" requires at least one proxy or provider reference`);
    });

    it.each(['include-all', 'include-all-proxies', 'include-all-providers'])('keeps dynamic Mihomo groups using %s', async field => {
        const imported = { name: 'Imported Dynamic', type: 'select', [field]: true };
        const baseGroup = { name: 'Base Dynamic', type: 'select', [field]: true };
        const shared = { name: 'Shared Dynamic', type: 'select' };
        const parent = { name: 'Parent', type: 'select', proxies: [imported.name, baseGroup.name] };
        const base = { ...CLASH_CONFIG, 'proxy-groups': [baseGroup, shared] };
        const input = yaml.dump({
            proxies: [proxy],
            'proxy-providers': { fixture: { type: 'http', url: 'https://example.com/provider' } },
            'proxy-groups': [parent, imported, { ...shared, [field]: true }]
        });
        const output = yaml.load(await new ClashConfigBuilder(input, [], [], base, 'en-US').build());
        expect(findGroup(output, imported.name)).toEqual(imported);
        expect(findGroup(output, baseGroup.name)).toEqual(baseGroup);
        expect(findGroup(output, shared.name)).toEqual({ ...shared, [field]: true });
        expect(findGroup(output, parent.name)).toEqual(parent);
    });

    it('preserves Mihomo dynamic filter options on merge and rejects include-all-providers without providers', async () => {
        const base = { ...CLASH_CONFIG, 'proxy-groups': [{ name: 'HK Group', type: 'select' }] };
        const input = yaml.dump({
            proxies: [proxy],
            'proxy-groups': [{ name: 'HK Group', type: 'select', 'include-all-proxies': true, filter: '^HK', 'exclude-filter': 'test' }]
        });
        const output = yaml.load(await new ClashConfigBuilder(input, [], [], base, 'en-US').build());
        expect(findGroup(output, 'HK Group')).toEqual({
            name: 'HK Group', type: 'select', 'include-all-proxies': true, filter: '^HK', 'exclude-filter': 'test'
        });

        const baseNoProviders = { ...CLASH_CONFIG, 'proxy-groups': [{ name: 'Providers Only', type: 'select', 'include-all-providers': true }] };
        const inputEmptyProviders = yaml.dump({ proxies: [proxy], 'proxy-providers': {} });
        await expect(new ClashConfigBuilder(inputEmptyProviders, [], [], baseNoProviders, 'en-US').build()).rejects.toThrow(
            'Invalid proxy group "Providers Only": type "select" requires at least one proxy or provider reference'
        );
    });

    it('skips group cycles across two Clash imports without losing their valid members', async () => {
        const urlA = 'https://example.com/first';
        const urlB = 'https://example.com/second';
        const source = (name, members) => JSON.stringify({ outbounds: [
            { tag: proxy.name, type: 'shadowsocks', server: proxy.server, server_port: proxy.port, method: proxy.cipher, password: proxy.password },
            { tag: name, type: 'selector', outbounds: members }
        ] });
        const fetch = vi.fn(async url => new Response(url === urlA ? source('A', ['B', proxy.name]) : source('B', ['A', 'B'])));
        vi.stubGlobal('fetch', fetch);
        const response = await convert(createApp(), 'clash', { config: `${urlA}\n${urlB}` });
        expect(response.status).toBe(200);
        expect(fetch).toHaveBeenCalledTimes(2);
        const output = yaml.load(await response.text());
        expect(findGroup(output, 'A').proxies).toEqual([proxy.name]);
        expect(findGroup(output, 'B').proxies).toEqual(['A']);
    });
});

describe('rule generation', () => {
    it('omits the built-in ad blocking and Bilibili rules from definitions, presets, and translations', () => {
        for (const removed of ['Ad Block', 'Bilibili']) {
            expect(UNIFIED_RULES.map(rule => rule.name)).not.toContain(removed);
            expect(Object.values(PREDEFINED_RULE_SETS).flat()).not.toContain(removed);
        }
        const comprehensiveSites = generateRules('comprehensive').flatMap(rule => rule.site_rules);
        expect(comprehensiveSites).not.toContain('category-ads-all');
        expect(comprehensiveSites).not.toContain('bilibili');
        for (const language of ['zh-CN', 'en-US', 'fa', 'ru']) {
            expect(translations[language].outboundNames).not.toHaveProperty('Ad Block');
            expect(translations[language].outboundNames).not.toHaveProperty('Bilibili');
            expect(translations[language].defaultRules).toHaveLength(3);
        }
    });

    it('keeps built-in rule matchers unique across groups and avoids dotted rule keys', () => {
        const names = UNIFIED_RULES.map(rule => rule.name);
        expect(new Set(names).size).toBe(names.length);
        for (const name of names) {
            expect(name).not.toContain('.');
        }

        const assertUniqueAcrossGroups = (field) => {
            const seen = new Map();
            for (const rule of UNIFIED_RULES) {
                for (const value of rule[field] ?? []) {
                    const key = value.toLowerCase();
                    expect(seen.has(key), `duplicate ${field} "${value}" in "${rule.name}" and "${seen.get(key)}"`).toBe(false);
                    seen.set(key, rule.name);
                }
            }
        };

        for (const field of ['site_rules', 'ip_rules', 'domain', 'domain_suffix', 'domain_keyword', 'ip_cidr']) {
            assertUniqueAcrossGroups(field);
        }

        const siteTags = new Set(UNIFIED_RULES.flatMap(rule => rule.site_rules ?? []));
        for (const ipRule of UNIFIED_RULES.flatMap(rule => rule.ip_rules ?? [])) {
            expect(siteTags.has(`${ipRule}-ip`)).toBe(false);
        }

        const byName = Object.fromEntries(UNIFIED_RULES.map(rule => [rule.name, rule]));
        expect(byName.Meta.site_rules).toEqual(['meta']);
        expect(byName['X Corp'].site_rules).toEqual(['x']);
        expect(byName['Social Media'].site_rules).toEqual(['tiktok', 'linkedin']);
    });

    it('keeps upstream rule IDs with ! or @ and drops invalid path characters', () => {
        const valid = ['category-ai-!cn', 'geolocation-!cn', 'google@cn', 'work.example'];
        const invalid = ['.hidden', 'a..b', 'a/b', 'a\\b', 'a?b', 'a#b', 'a%b', 'a b'];
        const customRules = [{ name: 'Test', site: [...valid, ...invalid], ip: [...valid, ...invalid] }];
        expect(generateRules('minimal', customRules)[0]).toMatchObject({ site_rules: valid, ip_rules: valid });

        const { site_rule_sets, ip_rule_sets } = generateRuleSets('minimal', customRules);
        const { site_rule_providers, ip_rule_providers } = generateClashRuleSets('minimal', customRules);
        for (const id of valid) {
            expect(site_rule_sets.find(rule => rule.tag === id).url).toContain(`/${id}.srs`);
            expect(ip_rule_sets.find(rule => rule.tag === `${id}-ip`).url).toContain(`/${id}.srs`);
            expect(site_rule_providers[id].url).toContain(`/${id}.mrs`);
            expect(ip_rule_providers[`${id}-ip`].url).toContain(`/${id}.mrs`);
        }
        for (const id of invalid) {
            expect(site_rule_sets.some(rule => rule.tag === id)).toBe(false);
            expect(ip_rule_sets.some(rule => rule.tag === `${id}-ip`)).toBe(false);
            expect(Object.hasOwn(site_rule_providers, id)).toBe(false);
            expect(Object.hasOwn(ip_rule_providers, `${id}-ip`)).toBe(false);
        }
    });

    it.each(['toString', 'constructor'])('treats %s as an unknown preset', async (name) => {
        expect(parseSelectedRules(name)).toEqual(PREDEFINED_RULE_SETS.minimal);
        for (const generate of [generateRules, generateRuleSets, generateClashRuleSets]) {
            expect(generate(name)).toEqual(generate('unknown-preset'));
        }
        expect(new ClashConfigBuilder(proxyUri, name, []).getOutboundsList()).toEqual([]);

        const app = createApp();
        const response = await convert(app, 'clash', { selectedRules: name });
        expect(response.status).toBe(200);
        expect(yaml.load(await response.text())['rule-providers']).toHaveProperty('private-ip');
        const subconverter = await app.request(`http://localhost/subconverter?selectedRules=${name}`);
        expect(subconverter.status).toBe(400);
        expect(await subconverter.text()).toContain('not a valid preset name');
    });

    it('uses built-in actions and preserves dotted custom names across the three clients', async () => {
        expect(t('outboundNames.work.example')).toBe('work.example');
        const app = createApp();
        const customRules = JSON.stringify([
            { name: 'DIRECT', domain: 'allow.example' },
            { name: 'REJECT', domain: 'deny.example' },
            { name: 'work.example', domain: 'office.example' }
        ]);

        const clash = await convert(app, 'clash', { customRules });
        expect(clash.status).toBe(200);
        const clashConfig = yaml.load(await clash.text());
        expect(clashConfig.rules.slice(0, 3)).toEqual([
            'DOMAIN,allow.example,DIRECT', 'DOMAIN,deny.example,REJECT', 'DOMAIN,office.example,work.example'
        ]);
        expect(findGroup(clashConfig, 'DIRECT')).toBeUndefined();
        expect(findGroup(clashConfig, 'REJECT')).toBeUndefined();
        expect(findGroup(clashConfig, 'work.example')).toBeDefined();

        const surge = await convert(app, 'surge', { customRules });
        expect(surge.status).toBe(200);
        const [groups, rules] = (await surge.text()).split('\n[Proxy Group]\n')[1].split('\n[Rule]\n');
        expect(groups).not.toMatch(/^(DIRECT|REJECT)\s*=/m);
        expect(groups).toMatch(/^work\.example\s*=/m);
        expect(rules.split('\n').slice(0, 3)).toEqual(clashConfig.rules.slice(0, 3));

        const singbox = await convert(app, 'singbox', { customRules });
        expect(singbox.status).toBe(200);
        const singboxConfig = await singbox.json();
        expect(singboxConfig.route.rules.slice(4, 7)).toEqual([
            { domain: ['allow.example'], outbound: 'DIRECT' },
            { domain: ['deny.example'], action: 'reject' },
            { domain: ['office.example'], outbound: 'work.example' }
        ]);
        expect(singboxConfig.outbounds.filter(outbound => outbound.tag === 'DIRECT')).toEqual([
            expect.objectContaining({ type: 'direct' })
        ]);
        expect(singboxConfig.outbounds.map(outbound => outbound.tag)).not.toContain('REJECT');
        expect(singboxConfig.outbounds).toContainEqual(expect.objectContaining({ tag: 'work.example', type: 'selector' }));
    });

    it('keeps built-in custom rule names translated consistently across groups and routes in all three clients', async () => {
        const app = createApp();
        const customRules = JSON.stringify([
            { name: 'Meta', domain_suffix: 'custom-meta.example' },
            { name: 'X Corp', domain_suffix: 'custom-x.example' }
        ]);
        const metaLabel = t('outboundNames.Meta');
        const xCorpLabel = t('outboundNames.X Corp');
        expect(metaLabel).toBe('Ⓜ️ Meta Services');
        expect(xCorpLabel).toBe('𝕏 X Corp.');

        const clash = await convert(app, 'clash', { selectedRules: 'minimal', customRules });
        expect(clash.status).toBe(200);
        const clashConfig = yaml.load(await clash.text());
        expect(findGroup(clashConfig, metaLabel)).toBeDefined();
        expect(findGroup(clashConfig, xCorpLabel)).toBeDefined();
        expect(clashConfig.rules.slice(0, 2)).toEqual([
            `DOMAIN-SUFFIX,custom-meta.example,${metaLabel}`,
            `DOMAIN-SUFFIX,custom-x.example,${xCorpLabel}`
        ]);

        const surge = await convert(app, 'surge', { selectedRules: 'minimal', customRules });
        expect(surge.status).toBe(200);
        const [groups, rules] = (await surge.text()).split('\n[Proxy Group]\n')[1].split('\n[Rule]\n');
        expect(groups).toContain(`${metaLabel} = select,`);
        expect(groups).toContain(`${xCorpLabel} = select,`);
        expect(rules.split('\n').slice(0, 2)).toEqual([
            `DOMAIN-SUFFIX,custom-meta.example,${metaLabel}`,
            `DOMAIN-SUFFIX,custom-x.example,${xCorpLabel}`
        ]);

        const singbox = await convert(app, 'singbox', { selectedRules: 'minimal', customRules });
        expect(singbox.status).toBe(200);
        const singboxConfig = await singbox.json();
        expect(singboxConfig.outbounds).toContainEqual(expect.objectContaining({ tag: metaLabel, type: 'selector' }));
        expect(singboxConfig.outbounds).toContainEqual(expect.objectContaining({ tag: xCorpLabel, type: 'selector' }));
        expect(singboxConfig.route.rules.slice(4, 6)).toEqual([
            { domain_suffix: ['custom-meta.example'], outbound: metaLabel },
            { domain_suffix: ['custom-x.example'], outbound: xCorpLabel }
        ]);
    });

    it('emits protocol-only sing-box rules and lets custom CIDRs override built-in GeoIP', async () => {
        const response = await convert(createApp(), 'singbox', {
            selectedRules: JSON.stringify(['Private', 'Non-China']),
            customRules: JSON.stringify([
                { name: 'REJECT', protocol: ['quic'] },
                { name: 'DIRECT', protocol: 'tls', domain: 'guarded.example' },
                { name: 'REJECT', ip_cidr: ['10.1.0.0/16'] }
            ])
        });
        expect(response.status).toBe(200);
        const { route: { rules } } = await response.json();
        expect(rules.slice(0, 4)).toEqual([
            { action: 'sniff' },
            { protocol: 'dns', action: 'hijack-dns' },
            { clash_mode: 'direct', outbound: 'DIRECT' },
            { clash_mode: 'global', outbound: t('outboundNames.Node Select') }
        ]);
        expect(rules.filter(rule => rule.protocol?.includes('tls'))).toEqual([
            { domain: ['guarded.example'], protocol: ['tls'], outbound: 'DIRECT' }
        ]);
        expect(rules[4]).toEqual({ protocol: ['quic'], action: 'reject' });
        expect(rules.slice(5)).toContainEqual({ rule_set: ['geolocation-!cn'], outbound: t('outboundNames.Non-China') });
        expect(rules.slice(-2)).toEqual([
            { ip_cidr: ['10.1.0.0/16'], action: 'reject' },
            { rule_set: ['private-ip'], outbound: t('outboundNames.Private') }
        ]);
    });

    it('keeps a custom domain exception before a protocol-only rule and both before built-in domains', async () => {
        const response = await convert(createApp(), 'singbox', {
            selectedRules: JSON.stringify(['Non-China']),
            customRules: JSON.stringify([
                { name: 'DIRECT', domain: ['office.example'], protocol: ['tls'] },
                { name: 'REJECT', protocol: ['tls'] }
            ])
        });
        expect(response.status).toBe(200);
        const { route: { rules } } = await response.json();
        expect(rules.slice(4, 6)).toEqual([
            { domain: ['office.example'], protocol: ['tls'], outbound: 'DIRECT' },
            { protocol: ['tls'], action: 'reject' }
        ]);
        expect(rules.slice(6)).toContainEqual({ rule_set: ['geolocation-!cn'], outbound: t('outboundNames.Non-China') });
    });
});
