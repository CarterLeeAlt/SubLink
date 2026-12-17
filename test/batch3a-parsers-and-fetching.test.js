import { afterEach, describe, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';
import { createApp } from '../src/app/createApp.jsx';
import { ClashConfigBuilder } from '../src/builders/ClashConfigBuilder.js';
import { CLASH_CONFIG } from '../src/config/clashConfig.js';
import { generateSubconverterConfig } from '../src/config/subconverterConfig.js';
import { ProxyParser } from '../src/parsers/ProxyParser.js';
import { convertSurgeProxyToObject } from '../src/parsers/convertSurgeProxyToObject.js';
import { convertYamlProxyToObject } from '../src/parsers/convertYamlProxyToObject.js';
import { parseHysteria2 } from '../src/parsers/protocols/hysteria2Parser.js';
import { parseShadowsocks } from '../src/parsers/protocols/shadowsocksParser.js';
import { parseTrojan } from '../src/parsers/protocols/trojanParser.js';
import { parseTuic } from '../src/parsers/protocols/tuicParser.js';
import { fetchSubscription, fetchSubscriptionWithFormat } from '../src/parsers/subscription/httpSubscriptionFetcher.js';
import { parseClashYaml, parseSurgeIni } from '../src/parsers/subscription/subscriptionContentParser.js';
import { InvalidConfigError } from '../src/services/errors.js';
import { buildCountryNameFilter, COUNTRY_DATA, decodeBase64, encodeBase64, groupProxiesByCountry,
    normalizeHysteria2PortRanges, parseBandwidthMbps, parseCountryFromNodeName, parseHysteria2ServerInfo,
    parseServerInfo } from '../src/utils.js';

const SERVER = 'example.com';
const URL = 'https://sub.example.com/list';
const UUID = '00000000-0000-4000-8000-000000000001';
const MLKEM = 'support-x25519mlkem768';
const PLAIN_CLASH = {
    proxies: [{ name: 'HK01', type: 'ss', server: SERVER, port: 443, cipher: 'aes-128-gcm', password: 'p%3A%23%25' }]
};
const REALITY_NODE = { name: 'JP01', type: 'trojan', server: SERVER, port: 443, password: 'reality',
    'reality-opts': { 'public-key': 'sample-key' } };
const PROVIDERS_ONLY = { 'proxy-providers': { nodes: { type: 'inline', payload: [REALITY_NODE] } } };
const AIRPORT_CLASH = {
    ...PLAIN_CLASH, port: 8001, 'socks-port': 8002, 'mixed-port': 8003, 'allow-lan': true, mode: 'global',
    'log-level': 'debug', 'external-controller': '0.0.0.0:9999', 'external-ui': './airport-ui', secret: 'airport-secret',
    tun: { enable: true }, sniffer: { enable: true },
    dns: { enable: true, nameserver: ['114.114.114.114'], 'nameserver-policy': { 'rule-set:airport': '114.114.114.114' } },
    'proxy-groups': [{ name: 'Airport', type: 'select', proxies: ['HK01'] }],
    'rule-providers': { airport: { type: 'http', url: 'https://sub.example.com/rules.yaml' } },
    rules: ['RULE-SET,airport,Airport', 'MATCH,Airport']
};

function toBase64Url(value) {
    return encodeBase64(value).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function mockSubscription(content) {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(content, {
        headers: { 'subscription-userinfo': 'upload=20; download=30' }
    })));
}

async function buildClashFromRemote(content, baseConfig = null) {
    mockSubscription(content);
    const builder = new ClashConfigBuilder(URL, 'minimal', [], baseConfig, 'en-US', 'mihomo-test');
    return yaml.load(await builder.build());
}

describe('shared parser utilities', () => {
    it('decodes both Base64 alphabets with padding and whitespace', () => {
        const value = '密碼࠾࠿🔐';
        const encoded = encodeBase64(value);
        expect(encoded).toContain('+');
        expect(encoded).toContain('/');
        expect(decodeBase64(encoded)).toBe(value);
        expect(decodeBase64(` ${toBase64Url(value).slice(0, 4)}\n${toBase64Url(value).slice(4)}= `)).toBe(value);
    });

    it.each([
        [`${SERVER}:4443`, SERVER], ['[::1]:4443', '::1']
    ])('keeps standard authority %s and extracts a Hysteria 2 hopping list', (address, host) => {
        expect(parseServerInfo(address)).toEqual({ host, port: 4443 });
        expect(parseServerInfo(`${address},5000-5010`)).toEqual({ host, port: null });
        expect(parseHysteria2ServerInfo(address)).toEqual({ host, port: 4443 });
        expect(parseHysteria2ServerInfo(`${address},5000-5010`)).toEqual({ host, port: 4443, ports: '4443,5000-5010' });
    });

    it('normalizes and validates port lists and range-only authorities', () => {
        expect(normalizeHysteria2PortRanges('0443; 5000 - 5010, 6000:6000;443')).toBe('443,5000-5010,6000');
        expect(parseHysteria2ServerInfo(`${SERVER}:5000-5010`)).toEqual({ host: SERVER, port: 5000, ports: '5000-5010' });
        expect(normalizeHysteria2PortRanges('443, 5010-5000')).toBeUndefined();
        expect(normalizeHysteria2PortRanges('0; 65536')).toBeUndefined();
        expect(normalizeHysteria2PortRanges(undefined)).toBeUndefined();
        expect(parseHysteria2ServerInfo('[::1]:bad')).toEqual({ host: null, port: null });
    });

    it.each([
        [200, 200], ['200', 200], ['200 Mbps', 200], ['1 Gbps', 1000], ['500 Kbps', 1],
        ['2000000 bps', 2], ['1000000 Bps', 8], ['0.5 Gbps', 500], [0, undefined],
        [-1, undefined], [Infinity, undefined], ['bad', undefined], ['200 unknown', undefined], [undefined, undefined]
    ])('converts bandwidth %s to %s Mbps', (value, expected) => {
        expect(parseBandwidthMbps(value)).toBe(expected);
    });
});

describe('country name matching', () => {
    it.each([
        ['🇭🇰 01', 'HK'], ['HK_01', 'HK'], ['HK01', 'HK'], ['Japan01', 'JP'], ['日本高速', 'JP'], ['Node=HK_01', 'HK'],
        ['JapanTokyo', 'JP'], ['SingaporeCentral', 'SG'], ['Hong KongCentral', 'HK'], ['US1', 'US'], ['HK_1', 'HK'],
        ['plus', null], ['AUS', null], ['AWJP', null], ['VJP123', null]
    ])('groups %s consistently for node names and remote filters', (name, code) => {
        expect(parseCountryFromNodeName(name)?.code ?? null).toBe(code);
        const matched = Object.entries(COUNTRY_DATA).filter(([, country]) => {
            const filter = buildCountryNameFilter(country);
            expect(filter).not.toMatch(/\(\?(?:[=!]|<[=!])/);
            return new RegExp(filter.slice(4), 'i').test(name);
        }).map(([countryCode]) => countryCode);
        expect(matched).toEqual(code ? [code] : []);
    });

    it('keeps equal signs in extracted names and uses the same filters in subconverter', () => {
        const nodes = [{ tag: 'Node=HK_01' }, { tag: 'HK=02' }, { tag: '🇭🇰 01' }];
        expect(groupProxiesByCountry(nodes)['Hong Kong'].proxies).toEqual(nodes.map(node => node.tag));
        const config = generateSubconverterConfig({ groupByCountry: true });
        for (const code of ['HK', 'JP']) {
            const country = COUNTRY_DATA[code];
            expect(config).toContain(`custom_proxy_group=${country.emoji} ${country.name}\`url-test\`${buildCountryNameFilter(country)}\``);
        }
    });
});

describe('HTTP subscription decoding and provider selection', () => {
    afterEach(() => vi.unstubAllGlobals());

    const escapedUri = `trojan://p%3A%23%25@${SERVER}:443?type=ws&path=%2Fstream%3Fa%3D1%26b%3D2#HK%2301`;
    it.each([
        [escapedUri, escapedUri, 'unknown'],
        [toBase64Url(escapedUri), escapedUri, 'unknown'],
        [encodeURIComponent(escapedUri), escapedUri, 'unknown'],
        [encodeBase64(encodeURIComponent(escapedUri)), escapedUri, 'unknown'],
        [yaml.dump(PLAIN_CLASH), yaml.dump(PLAIN_CLASH).trim(), 'clash'],
        [JSON.stringify({ outbounds: [{ type: 'trojan', server: SERVER, password: 'p%3A%23%25' }] }),
            JSON.stringify({ outbounds: [{ type: 'trojan', server: SERVER, password: 'p%3A%23%25' }] }), 'singbox'],
        ['[Proxy]\nHK01 = trojan, example.com, 443, password=p%3A%23%25',
            '[Proxy]\nHK01 = trojan, example.com, 443, password=p%3A%23%25', 'surge'],
        ['not%20a%20subscription', 'not%20a%20subscription', 'unknown'],
        ['invalid%zz', 'invalid%zz', 'unknown']
    ])('preserves embedded escapes in fetch case %#', async (response, content, format) => {
        mockSubscription(response);
        expect(await fetchSubscriptionWithFormat(URL)).toEqual({
            content, format, url: URL, subscriptionUserinfo: 'upload=20; download=30'
        });
    });

    it('decodes URI fields individually after fetching and keeps literal scheme separators in query values', async () => {
        mockSubscription(`${escapedUri}\n${escapedUri.replace('%2Fstream%3Fa%3D1%26b%3D2', 'https://front.example/path')}`);
        const links = await fetchSubscription(URL);
        expect(await ProxyParser.parse(links[0], undefined, { strict: true })).toMatchObject({
            tag: 'HK#01', password: 'p:#%', transport: { path: '/stream?a=1&b=2' }
        });
        expect((await ProxyParser.parse(links[1], undefined, { strict: true })).transport.path).toBe('https://front.example/path');
    });

    it.each([
        ['plain node list', yaml.dump(PLAIN_CLASH), 'clash'],
        ['Base64', encodeBase64(yaml.dump(PLAIN_CLASH)), 'clash-inline'],
        ['percent-encoded list', encodeURIComponent(yaml.dump(PLAIN_CLASH)), 'clash-inline'],
        ['full airport configuration', yaml.dump(AIRPORT_CLASH), 'clash'],
        ['providers alongside nodes', yaml.dump({ ...PLAIN_CLASH, ...PROVIDERS_ONLY }), 'clash-inline'],
        ['dialer-proxy', yaml.dump({ proxies: [{ ...PLAIN_CLASH.proxies[0], 'dialer-proxy': 'Tunnel' }] }), 'clash-inline'],
        ['Reality with missing ML-KEM', yaml.dump({ proxies: [REALITY_NODE] }), 'clash-inline'],
        ['Reality without a public key', yaml.dump({ proxies: [{ ...REALITY_NODE, 'reality-opts': {} }] }), 'clash'],
        ['no Reality key in XHTTP download settings', yaml.dump({ proxies: [{ ...PLAIN_CLASH.proxies[0],
            'xhttp-opts': { 'download-settings': { 'reality-opts': {} } } }] }), 'clash'],
        ['Reality with explicit false', yaml.dump({ proxies: [{ ...REALITY_NODE, 'reality-opts': { 'public-key': 'key', [MLKEM]: false } }] }), 'clash'],
        ['Reality in XHTTP download settings', yaml.dump({ proxies: [{ ...PLAIN_CLASH.proxies[0],
            'xhttp-opts': { 'download-settings': { 'reality-opts': REALITY_NODE['reality-opts'] } } }] }), 'clash-inline'],
        ['provider-only', yaml.dump(PROVIDERS_ONLY), 'clash-inline'],
        ['Base64 provider-only', toBase64Url(yaml.dump(PROVIDERS_ONLY)), 'clash-inline'],
        ['empty nodes', 'proxies: []', 'unknown'],
        ['invalid provider mapping', 'proxy-providers: []', 'unknown']
    ])('classifies %s as %s for the fetch consumer', async (_name, response, expected) => {
        mockSubscription(response);
        expect((await fetchSubscriptionWithFormat(URL)).format).toBe(expected);
    });

    it('uses HTTP providers for a raw list and inlines an encoded list', async () => {
        const plain = await buildClashFromRemote(yaml.dump(PLAIN_CLASH));
        expect(Object.values(plain['proxy-providers'])).toEqual([expect.objectContaining({ type: 'http', url: URL })]);
        const wrapped = await buildClashFromRemote(encodeBase64(yaml.dump(PLAIN_CLASH)));
        expect(wrapped.proxies).toEqual(PLAIN_CLASH.proxies);
        expect(wrapped['proxy-providers']).toBeUndefined();
    });

    it('uses an HTTP provider for a full airport config without importing its settings or groups', async () => {
        const output = await buildClashFromRemote(yaml.dump(AIRPORT_CLASH));
        expect(Object.values(output['proxy-providers'])).toEqual([expect.objectContaining({ type: 'http', url: URL })]);
        expect(output).toMatchObject({ proxies: [], port: CLASH_CONFIG.port, mode: CLASH_CONFIG.mode, 'allow-lan': CLASH_CONFIG['allow-lan'] });
        expect(output.dns).toEqual(CLASH_CONFIG.dns);
        expect(output['proxy-groups'].map(group => group.name)).not.toContain('Airport');
        expect(output['rule-providers']).not.toHaveProperty('airport');
        for (const key of ['external-controller', 'external-ui', 'secret', 'tun', 'sniffer']) expect(output).not.toHaveProperty(key);
    });

    it('inlines missing Reality defaults without importing airport settings into the default template', async () => {
        const output = await buildClashFromRemote(yaml.dump({ ...AIRPORT_CLASH, proxies: [REALITY_NODE] }));
        expect(output.proxies).toEqual([{ ...REALITY_NODE, 'reality-opts': { ...REALITY_NODE['reality-opts'], [MLKEM]: true } }]);
        expect(output).toMatchObject({ port: CLASH_CONFIG.port, 'socks-port': CLASH_CONFIG['socks-port'], mode: 'rule', 'allow-lan': false });
        expect(output.dns).toEqual(CLASH_CONFIG.dns);
        expect(output['proxy-groups'].map(group => group.name)).not.toContain('Airport');
        for (const key of ['proxy-providers', 'mixed-port', 'external-controller', 'external-ui', 'secret']) expect(output).not.toHaveProperty(key);
    });

    it('retains only recursively referenced remote groups and keeps the user base config', async () => {
        const entry = { name: 'Entry', type: 'select', proxies: ['HK01'] };
        const tunnel = { name: 'Tunnel', type: 'select', proxies: [entry.name] };
        const providerEntry = { name: 'Provider Entry', type: 'select', proxies: ['HK01'] };
        const chained = { ...REALITY_NODE, 'dialer-proxy': tunnel.name };
        const remoteProvider = { type: 'inline', payload: [{ ...REALITY_NODE, name: 'Payload', 'dialer-proxy': providerEntry.name }] };
        const localGroup = { name: 'Local', type: 'select', proxies: ['DIRECT'] };
        const baseProviders = { local: { type: 'file', path: './local.yaml' } };
        const base = {
            ...CLASH_CONFIG, port: 7001, mode: 'direct', 'allow-lan': false,
            dns: { enable: true, nameserver: ['9.9.9.9'] },
            'external-controller': '127.0.0.1:9090', secret: 'local-secret',
            'proxy-providers': baseProviders, 'proxy-groups': [localGroup]
        };
        const output = await buildClashFromRemote(yaml.dump({
            ...AIRPORT_CLASH, proxies: [...PLAIN_CLASH.proxies, chained], 'proxy-providers': { remote: remoteProvider },
            'proxy-groups': [tunnel, entry, providerEntry, ...AIRPORT_CLASH['proxy-groups']]
        }), base);
        expect(output).toMatchObject({ port: 7001, mode: 'direct', 'allow-lan': false,
            'external-controller': '127.0.0.1:9090', secret: 'local-secret' });
        expect(output.dns).toEqual(base.dns);
        expect(output['proxy-groups']).toEqual(expect.arrayContaining([tunnel, entry, providerEntry, localGroup]));
        expect(output['proxy-groups'].map(group => group.name)).not.toContain('Airport');
        expect(output.proxies).toContainEqual({ ...chained, 'reality-opts': { ...chained['reality-opts'], [MLKEM]: true } });
        expect(output['proxy-providers']).toMatchObject({ ...baseProviders, remote: remoteProvider });
        expect(output['proxy-providers'].remote.payload[0]['reality-opts'][MLKEM]).toBe(true);
    });

    it.each(['Local Tunnel', 'Local   Tunnel'])('keeps the base provider and group when the remote defines %s', async remoteName => {
        const localGroup = { name: 'Local Tunnel', type: 'select', proxies: ['DIRECT'] };
        const localProvider = { type: 'file', path: './local.yaml' };
        const base = { ...CLASH_CONFIG, 'proxy-providers': { shared: localProvider }, 'proxy-groups': [localGroup] };
        const remoteGroup = { name: remoteName, type: 'fallback', proxies: ['HK01'], url: 'https://health.example.com' };
        const discardedEntry = { name: 'Discarded', type: 'select', proxies: ['HK01'] };
        const remoteProvider = { type: 'inline', payload: [], 'dialer-proxy': discardedEntry.name };
        const output = await buildClashFromRemote(yaml.dump({
            proxies: [...PLAIN_CLASH.proxies, { ...REALITY_NODE, 'dialer-proxy': remoteName }],
            'proxy-providers': { shared: remoteProvider }, 'proxy-groups': [remoteGroup, discardedEntry]
        }), base);
        expect(output['proxy-providers']).toEqual({ shared: localProvider });
        expect(output['proxy-groups'].filter(group => group.name.startsWith('Local'))).toEqual([localGroup]);
        expect(output['proxy-groups'].map(group => group.name)).not.toContain(discardedEntry.name);
        expect(output.proxies.find(proxy => proxy.name === REALITY_NODE.name)['dialer-proxy']).toBe(localGroup.name);
    });

    it('does not write an empty remote provider mapping', async () => {
        const output = await buildClashFromRemote(yaml.dump({ ...PLAIN_CLASH, 'proxy-providers': {} }));
        expect(output.proxies).toEqual(PLAIN_CLASH.proxies);
        expect(output).not.toHaveProperty('proxy-providers');
    });

    it('allows a later remote subscription to replace an earlier remote provider with the same name', async () => {
        const firstUrl = 'https://sub.example.com/first.yaml';
        const secondUrl = 'https://sub.example.com/second.yaml';
        vi.stubGlobal('fetch', vi.fn(async target => {
            if (target === firstUrl) {
                return new Response(yaml.dump({ 'proxy-providers': { nodes: { type: 'inline', payload: [] } } }));
            }
            if (target === secondUrl) {
                return new Response(yaml.dump({ 'proxy-providers': { nodes: { type: 'inline', payload: PLAIN_CLASH.proxies } } }));
            }
            throw new Error(`Unexpected fetch: ${target}`);
        }));
        const builder = new ClashConfigBuilder(`${firstUrl}\n${secondUrl}`, 'minimal', [], null, 'en-US', 'test');
        const output = yaml.load(await builder.build());
        expect(output['proxy-providers'].nodes.payload).toEqual(PLAIN_CLASH.proxies);
    });

    it('preserves an exact baseConfig group match when another base group collides after whitespace normalization', async () => {
        const exactGroup = { name: 'Local Tunnel', type: 'select', proxies: ['DIRECT'] };
        const wideGroup = { name: 'Local   Tunnel', type: 'select', proxies: ['REJECT'] };
        const base = { ...CLASH_CONFIG, 'proxy-groups': [exactGroup, wideGroup] };
        const output = await buildClashFromRemote(yaml.dump({
            proxies: [...PLAIN_CLASH.proxies, { ...REALITY_NODE, 'dialer-proxy': exactGroup.name }],
            'proxy-groups': [{ name: exactGroup.name, type: 'fallback', proxies: ['HK01'] }]
        }), base);
        expect(output.proxies.find(proxy => proxy.name === REALITY_NODE.name)['dialer-proxy']).toBe(exactGroup.name);
        expect(output['proxy-groups']).toEqual(expect.arrayContaining([exactGroup, wideGroup]));
    });

    it.each([
        { 'dialer-proxy': 'Tunnel' },
        { override: { 'dialer-proxy': 'Tunnel' } }
    ])('keeps groups reached by remote provider settings %j', async dialer => {
        const tunnel = { name: 'Tunnel', type: 'select', proxies: ['Entry'] };
        const entry = { name: 'Entry', type: 'select', proxies: ['HK01'] };
        const provider = { type: 'http', url: 'https://sub.example.com/nodes', ...dialer };
        const output = await buildClashFromRemote(yaml.dump({
            ...PLAIN_CLASH, 'proxy-providers': { nodes: provider }, 'proxy-groups': [tunnel, entry, ...AIRPORT_CLASH['proxy-groups']]
        }));
        expect(output['proxy-providers'].nodes).toEqual(provider);
        expect(output['proxy-groups']).toEqual(expect.arrayContaining([tunnel, entry]));
        expect(output['proxy-groups'].map(group => group.name)).not.toContain('Airport');
    });

    it('removes dangling DNS rule-set matchers while retaining generated sets and domain matchers', async () => {
        const nameservers = ['9.9.9.9'];
        const config = yaml.dump({
            ...AIRPORT_CLASH,
            dns: { 'nameserver-policy': {
                'rule-set:airport': nameservers,
                'rule-set:missing,github,openai': nameservers,
                '+.example.test,rule-set:missing': nameservers,
                '+.github.test,rule-set:github': nameservers
            } }
        });
        const params = new URLSearchParams({ config, selectedRules: '[]', customRules: JSON.stringify([{ name: 'Work', site: ['github', 'openai'] }]) });
        const response = await createApp().request(`/clash?${params}`);
        expect(response.status).toBe(200);
        const output = yaml.load(await response.text());
        expect(Object.keys(output['rule-providers'])).toEqual(['private', 'github', 'openai', 'private-ip']);
        expect(output.dns['nameserver-policy']).toEqual({ ...CLASH_CONFIG.dns['nameserver-policy'],
            'rule-set:github,openai': nameservers, '+.example.test': nameservers, '+.github.test,rule-set:github': nameservers });
    });

    it('parses provider-only YAML directly, from Base64URL, and from a remote response', async () => {
        const plain = yaml.dump(PROVIDERS_ONLY);
        const encoded = toBase64Url(plain);
        const expected = { type: 'yamlConfig', proxies: [], config: PROVIDERS_ONLY };
        expect(parseClashYaml(plain)).toEqual(expected);
        expect(parseClashYaml(encoded)).toEqual(expected);
        expect(parseClashYaml(encoded, { target: 'mihomo' })).toEqual(expected);
        mockSubscription(encoded);
        expect(await fetchSubscription(URL)).toEqual(expected);
        const output = await buildClashFromRemote(encoded);
        expect(Object.keys(output['proxy-providers'])).toEqual(['nodes']);
        expect(output['proxy-providers'].nodes.payload[0]['reality-opts'][MLKEM]).toBe(true);
    });
});

describe('share link parsers', () => {
    it.each([
        ['2022-blake3-aes-128-gcm:base64key==', 'base64key=='],
        ['2022-blake3-aes-128-gcm:abc%2F%2B%3D', 'abc/+='],
        [encodeURIComponent('2022-blake3-aes-128-gcm:abc/+=:key'), 'abc/+=:key']
    ])('parses SIP002 AEAD-2022 credentials %s', (userinfo, password) => {
        expect(parseShadowsocks(`ss://${userinfo}@[::1]:443/#Node%23A`)).toMatchObject({
            tag: 'Node#A', server: '::1', server_port: 443, method: '2022-blake3-aes-128-gcm', password
        });
    });

    it('keeps UTF-8 and embedded separators in Base64URL and legacy Shadowsocks passwords', async () => {
        const password = '密碼🔐࠾࠿:email@example.com';
        const credentials = `aes-128-gcm:${password}`;
        expect(parseShadowsocks(`ss://${toBase64Url(credentials)}@${SERVER}:443#Node`).password).toBe(password);
        expect(parseShadowsocks(`ss://${encodeBase64(`${credentials}@${SERVER}:443`)}`).password).toBe(password);
        expect(parseShadowsocks(`ss://aes-128-gcm:p%ZZ@${SERVER}:443`)).toBeNull();
        await expect(ProxyParser.parse(`ss://not-base64@${SERVER}:443`, undefined, { strict: true })).rejects.toThrow(InvalidConfigError);
    });

    it.each(['mport', 'ports'])('merges Hysteria 2 authority ports with %s and keeps a certificate fingerprint', async option => {
        const proxy = await ProxyParser.parse(`hy2://p%40ss@[::1]:4443,5000-5010?${option}=6000%3B4443&pinSHA256=AA%3Abb-CC&sni=front.example&up=1%20Gbps&downmbps=200&hop_interval=15`, undefined, { strict: true });
        expect(proxy).toMatchObject({ type: 'hysteria2', tag: '::1:4443', server: '::1', server_port: 4443,
            password: 'p@ss', ports: '4443,5000-5010,6000', hop_interval: 15, up: 1000, down: 200,
            tls: { enabled: true, server_name: 'front.example', cert_fingerprint: 'AAbbCC' } });
        expect(proxy.tls).not.toHaveProperty('certificate_public_key_sha256');
    });

    it('supports the default port, auth alias, lowercase pin and invalid hopping rejection', () => {
        expect(parseHysteria2(`hysteria2://${SERVER}?auth=pass&pinsha256=AB-CD#Named`)).toMatchObject({
            tag: 'Named', server_port: 443, password: 'pass', tls: { cert_fingerprint: 'ABCD' }
        });
        expect(() => parseHysteria2(`hy2://p@${SERVER}:443,0`)).toThrow(InvalidConfigError);
        expect(() => parseHysteria2(`hy2://p@${SERVER}:443?mport=65536`)).toThrow(InvalidConfigError);
    });

    it('applies a Trojan Reality fingerprint without changing the ML-KEM tri-state', () => {
        const uri = `trojan://pass@${SERVER}:443?security=reality&pbk=key&sid=abcd`;
        expect(parseTrojan(uri).tls.utls).toEqual({ enabled: true, fingerprint: 'chrome' });
        expect(parseTrojan(uri).tls.reality).not.toHaveProperty('support_x25519mlkem768');
        expect(parseTrojan(`${uri}&fp=firefox&${MLKEM}=false`).tls).toMatchObject({
            utls: { fingerprint: 'firefox' }, reality: { support_x25519mlkem768: false }
        });
        expect(parseTrojan(`trojan://pass@${SERVER}:443`).tls.enabled).toBe(true);
        expect(parseTrojan(`trojan://pass@${SERVER}:443?security=none`).tls.enabled).toBe(false);
    });

    it('parses TUIC parameter aliases and preserves explicit false and omission', () => {
        const uri = `tuic://${UUID}:pass@${SERVER}:443`;
        const fields = ['disable_sni', 'zero_rtt', 'reduce_rtt', 'fast_open'];
        const underscored = fields.map(key => `${key}=true`).join('&');
        const hyphenated = fields.map(key => `${key.replaceAll('_', '-')}=false`).join('&');
        const legacy = parseTuic(`${uri}?congestion_control=bbr&udp_relay_mode=quic&${underscored}`);
        const current = parseTuic(`${uri}?congestion-controller=cubic&udp-relay-mode=native&${underscored}&${hyphenated}`);
        expect(legacy).toMatchObject({ congestion_control: 'bbr', udp_relay_mode: 'quic' });
        expect(current).toMatchObject({ congestion_control: 'cubic', udp_relay_mode: 'native' });
        const omitted = parseTuic(uri);
        for (const field of fields) {
            expect(legacy[field]).toBe(true);
            expect(current[field]).toBe(false);
            expect(omitted[field]).toBeUndefined();
        }
    });
});

describe('Clash YAML cross-format nodes', () => {
    it.each([
        ['ss', 'tcp_fast_open'], ['shadowsocks', 'tcp_fast_open'], ['vmess', 'tcp_fast_open'],
        ['vless', 'tcp_fast_open'], ['trojan', 'tcp_fast_open'], ['hy2', 'fast_open'], ['hysteria2', 'fast_open'],
        ['hysteria', 'tcp_fast_open'], ['tuic', 'fast_open'], ['anytls', 'tcp_fast_open']
    ])('converts %s detours and guards the three %s states', (type, fastOpen) => {
        const node = { name: 'Node', type, server: SERVER, port: 443 };
        expect(convertYamlProxyToObject({ ...node, 'dialer-proxy': '  Hop=01  ', tfo: 'false', 'fast-open': 'true' }))
            .toMatchObject({ detour: '  Hop=01  ', [fastOpen]: false });
        expect(convertYamlProxyToObject({ ...node, 'fast-open': 'true' })[fastOpen]).toBe(true);
        expect(convertYamlProxyToObject({ ...node, 'dialer-proxy': ' ' })).not.toHaveProperty('detour');
        expect(convertYamlProxyToObject({ ...node, 'dialer-proxy': true })).not.toHaveProperty('detour');
        expect(convertYamlProxyToObject(node)[fastOpen]).toBeUndefined();
    });

    it('retains implicit Trojan TLS, explicit TLS disable, Reality data and the native bypass', () => {
        const node = { ...REALITY_NODE, servername: 'front.example', sni: 'fallback.example', 'skip-cert-verify': 'false', alpn: ['h2', 'http/1.1'] };
        const tls = convertYamlProxyToObject(node).tls;
        expect(tls).toMatchObject({ enabled: true, server_name: 'front.example', insecure: false,
            alpn: ['h2', 'http/1.1'], utls: { fingerprint: 'chrome' }, reality: { enabled: true, public_key: 'sample-key' } });
        expect(tls.reality).not.toHaveProperty('support_x25519mlkem768');
        expect(convertYamlProxyToObject({ ...node, tls: false }).tls).toEqual({ enabled: false });
        expect(convertYamlProxyToObject({ type: 'trojan', sni: 'fallback.example' }).tls).toMatchObject({ enabled: true, server_name: 'fallback.example' });
        expect(convertYamlProxyToObject({ type: 'trojan' }).tls.insecure).toBeUndefined();

        const explicit = { ...node, 'client-fingerprint': 'firefox', 'reality-opts': { ...node['reality-opts'], 'short-id': 'abcd', [MLKEM]: false }, 'dialer-proxy': 'Hop' };
        expect(convertYamlProxyToObject(explicit).tls).toMatchObject({
            utls: { fingerprint: 'firefox' }, reality: { short_id: 'abcd', support_x25519mlkem768: false }
        });
        expect(parseClashYaml(yaml.dump({ proxies: [explicit, node] }), { target: 'mihomo' }).proxies).toEqual([
            { tag: explicit.name, type: 'mihomo-native', node: explicit }, { tag: node.name, type: 'mihomo-native', node }
        ]);
    });

    it.each(['vmess', 'vless', 'trojan'])('retains %s uTLS and WebSocket early-data fields', type => {
        const proxy = convertYamlProxyToObject({ type, tls: 'true', network: 'ws', 'client-fingerprint': 'firefox', udp: 'false',
            'ws-opts': { path: '/ws', headers: { Host: 'ws.example' }, 'max-early-data': 0, 'early-data-header-name': 'Sec-WebSocket-Protocol' } });
        expect(proxy.tls.utls).toEqual({ enabled: true, fingerprint: 'firefox' });
        expect(proxy.transport).toEqual({ type: 'ws', path: '/ws', headers: { Host: 'ws.example' },
            max_early_data: 0, early_data_header_name: 'Sec-WebSocket-Protocol' });
        if (type !== 'trojan') expect(proxy.udp).toBe(false);
    });

    it('normalizes Hysteria 2 fields without reclassifying Hysteria 1', () => {
        const node = { name: 'Hysteria', server: SERVER, port: 443, up: '1 Gbps', down: '100 Mbps', ports: '443;5000-5010' };
        const hy2 = convertYamlProxyToObject({ ...node, type: 'hysteria2', fingerprint: 'AB:CD', 'hop-interval': '30s',
            obfs: 'salamander', 'obfs-password': 'secret' });
        expect(hy2).toMatchObject({ type: 'hysteria2', up: 1000, down: 100, ports: '443,5000-5010', hop_interval: '30s',
            tls: { cert_fingerprint: 'ABCD' }, obfs: { type: 'salamander', password: 'secret' } });
        expect(hy2.tls).not.toHaveProperty('certificate_public_key_sha256');
        expect(convertYamlProxyToObject({ ...node, type: 'hysteria', 'auth-str': 'old-secret', protocol: 'udp', 'disable-mtu-discovery': 'false' }))
            .toMatchObject({ type: 'hysteria', auth_str: 'old-secret', protocol: 'udp', up: '1 Gbps', disable_mtu_discovery: false });
    });

    it('reads explicit YAML booleans and leaves omitted values undefined', () => {
        const tuic = convertYamlProxyToObject({ type: 'tuic', 'zero-rtt': 'false', 'reduce-rtt': '1', 'disable-sni': 0 });
        expect(tuic).toMatchObject({ zero_rtt: false, reduce_rtt: true, disable_sni: false });
        expect(convertYamlProxyToObject({ type: 'tuic' }).zero_rtt).toBeUndefined();
        expect(convertYamlProxyToObject({ type: 'anytls', udp: 'false' }).udp).toBe(false);
        expect(convertYamlProxyToObject({ type: 'ss' }).udp).toBeUndefined();
        expect(convertYamlProxyToObject({ type: 'vmess', tls: 'false' }).tls.enabled).toBe(false);
    });
});

describe('Surge proxy and INI parsing', () => {
    it.each([
        ['BBH//wECAwQFBgcICQoLDA==', ' // comment'],
        ['BBH//wECAwQFBgcICQoLDA==;suffix', '\t; comment'],
        ['"BBH//wECAwQFBgcICQoLDA== ;keep //keep"', ' ; comment']
    ])('preserves unquoted and quoted password text %s before a comment', (password, comment) => {
        const line = `Node = ss, example.com, 443, encrypt-method=2022-blake3-aes-128-gcm, password=${password}${comment}`;
        const expected = password.replace(/^"(.*)"$/, '$1');
        expect(convertSurgeProxyToObject(line).password).toBe(expected);
        expect(parseSurgeIni(`[Proxy]\n; skipped\n  // skipped\n${line}`).proxies).toMatchObject([{ tag: 'Node', password: expected }]);
    });

    it('retains URL delimiters, quoted commas and comment characters, and unquoted Hy2 hopping lists', () => {
        const input = `[General] ; comment
url = https://example.com/long//path ; comment
alt-url = http://example.net/path // comment
[Proxy] // comment
// skipped line
VM = vmess, example.com, 443, username=uuid, tls=true, ws=true, ws-path="/a,b;keep//also", alpn="h2,http/1.1", ws-headers=Host:ws.example|X-Token:abc:def // comment
HY = hysteria2, example.org, 443, password="pass;keep//also", port-hopping=4443;5000-5010, port-hopping-interval=20 ; comment
[Proxy Group]
Group = select, VM, HY, url=https://example.com/path // comment`;
        const result = parseSurgeIni(input);
        expect(result.config.general).toEqual({ url: 'https://example.com/long//path', 'alt-url': 'http://example.net/path' });
        expect(result.config['proxy-groups'][0]).toMatchObject({ proxies: ['VM', 'HY'], url: 'https://example.com/path' });
        expect(result.proxies).toHaveLength(2);
        expect(result.proxies[0]).toMatchObject({ tls: { alpn: ['h2', 'http/1.1'] },
            transport: { type: 'ws', path: '/a,b;keep//also', headers: { Host: 'ws.example', 'X-Token': 'abc:def' } } });
        expect(result.proxies[1]).toMatchObject({ password: 'pass;keep//also', ports: '4443,5000-5010', hop_interval: 20 });
    });

    it.each(['ss', 'shadowsocks', 'vmess', 'trojan', 'tuic', 'tuic-v5', 'hysteria2', 'hy2', 'vless', 'anytls'])
        ('preserves %s underlying-proxy names and omits empty ones', type => {
            const line = `Node = ${type}, ${SERVER}, 443, password=secret`;
            expect(convertSurgeProxyToObject(`${line}, underlying-proxy="Hop=01, West"`).detour).toBe('Hop=01, West');
            expect(convertSurgeProxyToObject(`${line}, underlying-proxy=" "`)).not.toHaveProperty('detour');
        });

    it('converts Shadowsocks obfuscation and VMess methods and AEAD settings', () => {
        const ss = `SS = ss, ${SERVER}, 443, encrypt-method=aes-128-gcm, password=secret`;
        expect(convertSurgeProxyToObject(`${ss}, obfs=http, obfs-host=front.example, obfs-uri=/asset`)).toMatchObject({
            method: 'aes-128-gcm', plugin: 'obfs', plugin_opts: { mode: 'http', host: 'front.example', path: '/asset' }
        });
        expect(convertSurgeProxyToObject(`${ss}, obfs=none`)).not.toHaveProperty('plugin');
        const vmess = `VM = vmess, ${SERVER}, 443, username=${UUID}, encrypt-method=chacha20-ietf-poly1305`;
        expect(convertSurgeProxyToObject(`${vmess}, vmess-aead=false`)).toMatchObject({ security: 'chacha20-ietf-poly1305', alter_id: 1 });
        expect(convertSurgeProxyToObject(`${vmess}, vmess-aead=true`).alter_id).toBe(0);
        expect(convertSurgeProxyToObject(vmess).alter_id).toBe(0);
    });

    it.each([
        ['alterId=0, vmess-aead=false', 0], ['alter-id=12, vmess-aead=true', 12], ['alter_id=34', 34],
        ['alterId=-1, vmess-aead=false', 1], ['alterId=1.5, vmess-aead=false', 1], ['alter-id=, vmess-aead=false', 1],
        ['alter_id=invalid, vmess-aead=true', 0], ['alterId=9007199254740993, vmess-aead=false', 1],
        ['alterId=, alter-id=12', 12], ['alterId=-1, alter-id=1.5, alter_id=23', 23],
        ['alterId=0, alter-id=12, alter_id=23', 0], ['alterId=, alter-id=-1, alter_id=invalid, vmess-aead=false', 1]
    ])('resolves VMess alter_id from %s', (options, expected) => {
        const line = `VM = vmess, ${SERVER}, 443, username=${UUID}, ${options}`;
        expect(convertSurgeProxyToObject(line).alter_id).toBe(expected);
    });

    it('reads TLS pins, VLESS Reality and gRPC, AnyTLS, TUIC v5 and Hy2 obfuscation', () => {
        const vless = convertSurgeProxyToObject(`VL = vless, ${SERVER}, 443, username=${UUID}, flow=xtls-rprx-vision, reality-public-key=key, reality-short-id=abcd, grpc=true, grpc-service-name=svc`);
        expect(vless).toMatchObject({ type: 'vless', uuid: UUID, flow: 'xtls-rprx-vision', transport: { type: 'grpc', service_name: 'svc' },
            tls: { enabled: true, utls: { fingerprint: 'chrome' }, reality: { public_key: 'key', short_id: 'abcd' } } });
        expect(vless.tls.reality).not.toHaveProperty('support_x25519mlkem768');
        expect(convertSurgeProxyToObject(`AT = anytls, ${SERVER}, 443, password=secret, sni=front.example, skip-cert-verify=false, server-cert-fingerprint-sha256=AB:CD`))
            .toMatchObject({ type: 'anytls', password: 'secret', tls: { enabled: true, server_name: 'front.example', insecure: false, cert_fingerprint: 'ABCD' } });
        expect(convertSurgeProxyToObject(`T = tuic-v5, ${SERVER}, 443, uuid=${UUID}, password=secret, congestion-controller=bbr, udp-relay-mode=native`))
            .toMatchObject({ type: 'tuic', uuid: UUID, password: 'secret', congestion_control: 'bbr', udp_relay_mode: 'native' });

        const hy2 = `HY = hysteria2, ${SERVER}, 443, password=secret, server-cert-fingerprint-sha256=AA-BB, download-bandwidth=100, port-hopping="443;5000-5010", port-hopping-interval=30`;
        const salamander = convertSurgeProxyToObject(`${hy2}, salamander-password=obfs-secret`);
        expect(salamander).toMatchObject({ down: 100, ports: '443,5000-5010', hop_interval: 30,
            tls: { cert_fingerprint: 'AABB' }, obfs: { type: 'salamander', password: 'obfs-secret' } });
        expect(salamander.tls).not.toHaveProperty('certificate_public_key_sha256');
        expect(convertSurgeProxyToObject(`${hy2}, obfs=gecko, obfs-password=old-secret`).obfs).toEqual({ type: 'gecko', password: 'old-secret' });
    });
});
