import { createHash } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import yaml from 'js-yaml';
import { ClashConfigBuilder } from '../src/builders/ClashConfigBuilder.js';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';
import { SurgeConfigBuilder } from '../src/builders/SurgeConfigBuilder.js';
import { uniqueNames } from '../src/builders/helpers/groupBuilder.js';
import { addProxyWithDedup } from '../src/builders/helpers/proxyHelpers.js';
import { createTranslator } from '../src/i18n/index.js';
import { parseSurgeProxyGroupLine } from '../src/parsers/subscription/subscriptionContentParser.js';
import { InvalidConfigError } from '../src/services/errors.js';
import { convertSurgeIniToJson } from '../src/utils/surgeConfigParser.js';
import { generateClashRuleSets } from '../src/config/index.js';

const uuid = '11111111-2222-4333-8444-555555555555';
const password = 'fixture';
const fp = 'ab'.repeat(32);
const translator = createTranslator('en-US');
const socksCipher = 'aes-128-gcm';
const clashSS = (name, server, detour) => ({
    name, server, type: 'ss', port: 443, cipher: socksCipher, password,
    ...(detour ? { 'dialer-proxy': detour } : {})
});
const singboxSS = (tag, server, detour) => ({
    tag, server, type: 'shadowsocks', server_port: 443, method: socksCipher, password,
    ...(detour ? { detour } : {})
});
const surgeSS = (name, server, detour) => `${name} = ss, ${server}, 443, encrypt-method=${socksCipher}, password=${password}` +
    (detour ? `, underlying-proxy=${detour}` : '');
const clashGroup = (name, ...proxies) => ({ name, type: 'select', proxies });
const singboxGroup = (tag, ...outbounds) => ({ tag, type: 'selector', outbounds });
const clients = ['clash', 'singbox', 'surge'];

function stubSubscriptions(responses) {
    vi.stubGlobal('fetch', vi.fn(async url => {
        if (!Object.hasOwn(responses, url)) throw new Error(`Unexpected fetch: ${url}`);
        return new Response(responses[url]);
    }));
    return Object.keys(responses).join('\n');
}

async function build(client, input, {
    groupByCountry = false, version = '1.14', includeAutoSelect = false, customRules = [], baseConfig = null, selectedRules = 'minimal'
} = {}) {
    const args = [input, selectedRules, customRules, baseConfig, 'en-US', 'test', groupByCountry];
    if (client === 'clash') {
        const text = await new ClashConfigBuilder(...args, false, undefined, undefined, includeAutoSelect).build();
        const config = yaml.load(text);
        return { config, text, proxies: config.proxies, groups: config['proxy-groups'] };
    }
    if (client === 'singbox') {
        const config = await new SingboxConfigBuilder(...args, undefined, undefined, undefined, version, includeAutoSelect).build();
        return { config, text: JSON.stringify(config), proxies: config.outbounds.filter(node => node.server),
            groups: config.outbounds.filter(node => node.outbounds) };
    }
    const text = await new SurgeConfigBuilder(...args, includeAutoSelect).build();
    const config = convertSurgeIniToJson(text);
    return { config, text, proxies: config.proxies.filter(line => line !== 'DIRECT = direct'),
        groups: config['proxy-groups'].map(parseSurgeProxyGroupLine) };
}

function findProxy(result, name) {
    return result.proxies.find(node => typeof node === 'string' ? node.startsWith(`${name} =`) || node.startsWith(`${name}=`) : (node.name ?? node.tag) === name);
}

function expectChain(result, exit, entry) {
    const proxy = findProxy(result, exit);
    if (typeof proxy === 'string') expect(proxy).toMatch(new RegExp(`, underlying-proxy=${entry}$`));
    else expect(proxy?.detour ?? proxy?.['dialer-proxy']).toBe(entry);
}

function expectMembers(result, name, members) {
    const group = result.groups.find(candidate => (candidate.name ?? candidate.tag) === name);
    expect(group?.proxies ?? group?.outbounds).toEqual(members);
}

function expectNoSourceMetadata(result) {
    expect(result.text).not.toMatch(/sourceId|sourceType|renameMap|proxySources|droppedNames/);
}

afterEach(() => vi.unstubAllGlobals());

describe('batch 3B source-bound chains and groups', () => {
    const inputs = {
        clash: yaml.dump({ proxies: [clashSS('Exit', 'exit.example', 'Entry'), clashSS('Entry', 'entry.example')],
            'proxy-groups': [clashGroup('Imported', 'Exit')] }),
        singbox: JSON.stringify({ outbounds: [singboxSS('Exit', 'exit.example', 'Entry'), singboxSS('Entry', 'entry.example'), singboxGroup('Imported', 'Exit')] }),
        surge: `[Proxy]\n${surgeSS('Exit', 'exit.example', 'Entry')}\n${surgeSS('Entry', 'entry.example')}\n[Proxy Group]\nImported = select, Exit`
    };

    it.each(clients.flatMap(source => clients.map(target => [source, target])))('%s to %s retains the chain and group', async (source, target) => {
        const result = await build(target, inputs[source]);
        expectChain(result, 'Exit', 'Entry');
        expect(findProxy(result, 'Entry')).toBeDefined();
        expectMembers(result, 'Imported', ['Exit']);
        expectNoSourceMetadata(result);
    });

    it.each(clients)('%s rewrites deduped aliases and colliding names within their own subscription', async client => {
        const first = [singboxSS('Exit', 'exit.example', 'Entry'), singboxSS('Entry', 'first.example'), singboxGroup('First', 'Entry')];
        const second = [singboxSS('Exit', 'exit.example', 'Entry'), singboxSS('ByAlias', 'alias-exit.example', 'Alias'),
            singboxSS('Entry', 'second.example'), singboxSS('Alias', 'second.example'), singboxGroup('Second', 'Entry', 'Alias', 'Exit')];
        const third = [singboxSS('ByOriginal', 'original-exit.example', 'Entry'), singboxSS('Entry', 'first.example'), singboxGroup('Third', 'Entry')];
        const input = stubSubscriptions({
            'https://first.example/config': JSON.stringify({ outbounds: first }),
            'https://second.example/config': JSON.stringify({ outbounds: second }),
            'https://third.example/config': JSON.stringify({ outbounds: third })
        });
        const result = await build(client, input);
        expectChain(result, 'Exit', 'Entry');
        expectChain(result, 'Exit 2', 'Entry 2');
        expectChain(result, 'ByAlias', 'Entry 2');
        expectChain(result, 'ByOriginal', 'Entry');
        expect(findProxy(result, 'Alias')).toBeUndefined();
        expectMembers(result, 'First', ['Entry']);
        expectMembers(result, 'Second', ['Entry 2', 'Exit 2']);
        expectMembers(result, 'Third', ['Entry']);
        expect(result.proxies[0]).toBe(findProxy(result, 'Exit'));
        expectNoSourceMetadata(result);
    });

    it.each(clients)('%s keeps the first equivalent entry when an earlier exit references its alias', async client => {
        const outbounds = [singboxSS('Exit', 'exit.example', 'Alias'), singboxSS('Canonical', 'entry.example'),
            singboxSS('Alias', 'entry.example'), singboxGroup('Imported', 'Alias')];
        const result = await build(client, btoa(JSON.stringify({ outbounds })).replace(/=+$/, ''));
        expectChain(result, 'Exit', 'Canonical');
        expect(findProxy(result, 'Alias')).toBeUndefined();
        expectMembers(result, 'Imported', ['Canonical']);
    });

    it.each(clients)('%s serializes chained references for all of its supported protocols', async client => {
        const protocols = ['shadowsocks', 'vmess', 'vless', 'trojan', 'hysteria2', 'tuic', 'anytls'];
        const nodes = protocols.map(type => ({
            type, tag: type, server: `${type}.example`, server_port: 443, method: socksCipher, password, uuid,
            security: 'auto', tls: { enabled: true }, detour: 'Entry'
        }));
        const result = await build(client, JSON.stringify({ outbounds: [...nodes, singboxSS('Entry', 'entry.example')] }));
        for (const type of protocols) {
            if (client === 'surge' && ['vless', 'anytls'].includes(type)) {
                expect(result.text).toContain(`# ${type} - Unsupported proxy type: ${type}`);
            } else {
                expectChain(result, type, 'Entry');
            }
        }
    });

    it('binds merged DNS servers, HTTP clients, route rules and final to their original sources', async () => {
        const input = stubSubscriptions({
            'https://first.example/config': JSON.stringify({
                outbounds: [singboxSS('Entry', 'first.example')],
                dns: { servers: [{ type: 'https', tag: 'first', server: '1.1.1.1', detour: 'Entry' }] },
                route: { rules: [{ domain: ['first.example'], outbound: 'Entry' }], final: 'Entry' }
            }),
            'https://second.example/config': JSON.stringify({
                outbounds: [singboxSS('Entry', 'second.example'), singboxSS('Alias', 'second.example')],
                dns: { servers: [
                    { type: 'https', tag: 'second', server: '9.9.9.9', detour: 'Entry' },
                    { type: 'https', tag: 'dns_proxy', server: '8.8.8.8', detour: 'Alias' }
                ] },
                route: { rules: [{ domain: ['second.example'], outbound: 'Alias' }], final: 'Entry' },
                http_clients: [{ tag: 'rules', detour: 'Alias' }]
            }),
            'https://third.example/config': JSON.stringify({
                outbounds: [singboxSS('Entry', 'third.example')],
                dns: { servers: [{ type: 'https', tag: 'dns_proxy', server: '8.8.4.4' }] }
            })
        });
        const { config } = await build('singbox', input);
        expect(config.route.final).toBe('Entry 2');
        expect(config.route.rules).toContainEqual({ domain: ['second.example'], outbound: 'Entry 2' });
        expect(config.route.rules).not.toContainEqual({ domain: ['first.example'], outbound: 'Entry' });
        expect(config.dns.servers).toEqual(expect.arrayContaining([
            expect.objectContaining({ tag: 'first', detour: 'Entry' }),
            expect.objectContaining({ tag: 'second', detour: 'Entry 2' }),
            expect.objectContaining({ tag: 'dns_proxy', server: '8.8.4.4', detour: 'Entry 2' })
        ]));
        expect(config.http_clients).toEqual([{ tag: 'rules', detour: 'Entry 2' }]);
    });

    it('rewrites rule-set and UI download detours from the source that owns each override', async () => {
        const ruleSet = { tag: 'Imported', type: 'remote', format: 'binary', url: 'https://rules.example/list.srs', download_detour: 'Alias' };
        const input = stubSubscriptions({
            'https://first.example/config': JSON.stringify({
                outbounds: [singboxSS('Entry', 'first.example')],
                experimental: { clash_api: { external_ui_download_detour: 'Entry' } }
            }),
            'https://second.example/config': JSON.stringify({
                outbounds: [singboxSS('Entry', 'second.example'), singboxSS('Alias', 'second.example')],
                route: { rule_set: [ruleSet] }
            }),
            'https://third.example/config': JSON.stringify({
                outbounds: [singboxSS('Entry', 'third.example')],
                experimental: { clash_api: { external_ui_download_detour: 'Entry' } }
            })
        });
        const { config } = await build('singbox', input, { version: '1.12' });
        expect(config.route.rule_set).toContainEqual({ ...ruleSet, download_detour: 'Entry 2' });
        expect(config.experimental.clash_api.external_ui_download_detour).toBe('Entry 3');
    });

    it.each(clients)('%s prunes multihop chains when their source parser skips the entry', async client => {
        const input = stubSubscriptions({
            'https://first.example/config': `[Proxy]\n${surgeSS('Entry', 'first.example')}`,
            'https://second.example/config': `[Proxy]
${surgeSS('Exit', 'exit.example', 'Middle')}
${surgeSS('Middle', 'middle.example', 'Entry')}
${surgeSS('Dangling', 'other-exit.example', 'Missing')}
Entry = socks5, unsupported.example, 1080
Missing = http, unsupported.example, 8080
${surgeSS('Keep', 'second.example')}`
        });
        const result = await build(client, input);
        expect(findProxy(result, 'Entry')).toBeDefined();
        expect(findProxy(result, 'Keep')).toBeDefined();
        for (const name of ['Exit', 'Middle', 'Dangling']) expect(findProxy(result, name)).toBeUndefined();
        expectNoSourceMetadata(result);
    });

    it.each(['singbox', 'surge'])('%s prunes a chain when its converter skips a same-name AnyTLS entry', async client => {
        const input = stubSubscriptions({
            'https://first.example/config': JSON.stringify({ outbounds: [singboxSS('Entry', 'first.example')] }),
            'https://second.example/config': JSON.stringify({ outbounds: [
                singboxSS('Exit', 'exit.example', 'Entry'),
                { type: 'anytls', tag: 'Entry', server: 'second.example', server_port: 443, password, tls: { enabled: true } },
                singboxSS('Keep', 'keep.example')
            ] })
        });
        const result = await build(client, input, { version: '1.11' });
        expect(findProxy(result, 'Entry')).toBeDefined();
        expect(findProxy(result, 'Keep')).toBeDefined();
        expect(findProxy(result, 'Exit')).toBeUndefined();
    });

    it.each(clients)('%s prunes source groups through multiple hops without borrowing a same-name node', async client => {
        const surgeInput = `[Proxy]
${surgeSS('Exit', 'exit.example', 'ChainGroup')}
${surgeSS('Outer Exit', 'outer-exit.example', 'OuterGroup')}
${surgeSS('Mixed Exit', 'mixed-exit.example', 'MixedGroup')}
${surgeSS('Middle', 'first.example', 'Entry')}
${surgeSS('Keep', 'keep.example')}
Entry = socks5, unsupported.example, 1080
[Proxy Group]
OuterGroup = select, ChainGroup
ChainGroup = url-test, Middle
MixedGroup = select, Middle, Keep`;
        const singboxInput = JSON.stringify({
            outbounds: [singboxSS('Exit', 'exit.example', 'ChainGroup'), singboxSS('Outer Exit', 'outer-exit.example', 'OuterGroup'),
                singboxSS('Mixed Exit', 'mixed-exit.example', 'MixedGroup'), singboxSS('Middle', 'first.example', 'Entry'),
                singboxSS('Keep', 'keep.example'), { type: 'anytls', tag: 'Entry', server: 'unsupported.example', server_port: 443, password },
                singboxGroup('OuterGroup', 'ChainGroup'), singboxGroup('ChainGroup', 'Middle'), singboxGroup('MixedGroup', 'Middle', 'Keep')],
            route: { rules: [{ domain: ['filtered.example'], outbound: 'OuterGroup' }] }
        });
        const input = stubSubscriptions({
            'https://first.example/config': client === 'singbox' ? singboxInput : surgeInput,
            'https://second.example/config': JSON.stringify({ outbounds: [singboxSS('Middle', 'second.example')] })
        });
        const result = await build(client, input, { version: '1.11' });
        expect(result.text).not.toMatch(/ChainGroup|OuterGroup|Outer Exit/);
        expect(findProxy(result, 'Exit')).toBeUndefined();
        expect(result.text).not.toContain('first.example');
        expect(result.text).toContain('second.example');
        expect(findProxy(result, 'Middle')).toBeDefined();
        expectChain(result, 'Mixed Exit', 'MixedGroup');
        expectMembers(result, 'MixedGroup', ['Keep']);
    });

    it.each(clients)('%s preserves detours with a surviving group of the same name', async client => {
        const fallback = translator('outboundNames.Fall Back');
        const input = JSON.stringify({ outbounds: [
            singboxSS('Exit', 'exit.example', 'Shared'),
            singboxSS('Fallback Exit', 'fallback-exit.example', fallback),
            singboxSS('Keep', 'keep.example'),
            { type: 'shadowsocks', tag: 'Entry' },
            singboxGroup('Shared', 'Entry'),
            singboxGroup('Shared', 'Keep'),
            singboxGroup(fallback, 'Entry')
        ] });
        const result = await build(client, input);
        expectChain(result, 'Exit', 'Shared');
        expectChain(result, 'Fallback Exit', fallback);
        expectMembers(result, 'Shared', ['Keep']);
        expect(result.groups.map(group => group.name ?? group.tag)).toContain(fallback);
    });

    it('reports a sing-box DNS detour through a group pruned with its last member', async () => {
        const input = JSON.stringify({
            outbounds: [singboxSS('Keep', 'keep.example'), { type: 'shadowsocks', tag: 'Entry' }, singboxGroup('Broken', 'Entry')],
            dns: { servers: [{ tag: 'custom', address: 'tls://1.1.1.1', detour: 'Broken' }] }
        });
        await expect(build('singbox', input, { version: '1.11' }))
            .rejects.toThrow('DNS server "custom" detours through filtered outbound "Broken"');
    });

    it('prunes Surge include-other-group targets while keeping groups with remaining or external members', async () => {
        const input = `[Proxy]
${surgeSS('Exit', 'exit.example', 'Included')}
${surgeSS('Keep', 'keep.example')}
Entry = socks5, unsupported.example, 1080
[Proxy Group]
Included = select, include-other-group=Broken
Mixed = select, include-other-group="Broken, Good"
External = select, Entry, policy-path=https://provider.example/list
Broken = select, Entry
Good = select, Keep`;
        const result = await build('surge', input);
        expect(findProxy(result, 'Exit')).toBeUndefined();
        expect(result.text).not.toMatch(/Included|Broken/);
        expect(result.groups.find(group => group.name === 'Mixed')?.surgeOptions['include-other-group']).toBe('Good');
        expect(result.groups.find(group => group.name === 'External')?.surgeOptions['policy-path']).toBe('https://provider.example/list');
    });

    it('prunes a chain to a native Clash entry filtered out during cross-format parsing', async () => {
        const input = yaml.dump({ proxies: [clashSS('Exit', 'exit.example', 'Entry'), clashSS('Keep', 'keep.example'),
            { name: 'Entry', type: 'socks5', server: 'socks.example', port: 1080 }] });
        const result = await build('singbox', input);
        expect(result.proxies.map(node => node.tag)).toEqual(['Keep']);
    });

    it.each(clients)('%s prunes a chain to a sing-box entry with no server', async client => {
        const { server, ...skippedEntry } = singboxSS('Entry', 'unused.example');
        const input = JSON.stringify({ outbounds: [singboxSS('Exit', 'exit.example', 'Entry'),
            singboxSS('Keep', 'keep.example'), skippedEntry] });
        const result = await build(client, input);
        expect(findProxy(result, 'Keep')).toBeDefined();
        expect(findProxy(result, 'Exit')).toBeUndefined();
    });

    it('keeps the exact Clash dialer name when converting to sing-box', async () => {
        const input = yaml.dump({ proxies: [clashSS('Exit', 'exit.example', 'Entry '),
            clashSS('Entry', 'bare.example'), clashSS('Entry ', 'space.example')] });
        const result = await build('singbox', input);
        expectChain(result, 'Exit', 'Entry ');
        expect(findProxy(result, 'Entry ').server).toBe('space.example');
    });

    it('keeps an exit when an unsupported outbound shares the tag of a deduped alias', async () => {
        const input = JSON.stringify({ outbounds: [
            singboxSS('Keep', 'entry.example'),
            { type: 'anytls', tag: 'Shared', server: 'legacy.example', server_port: 443, password, tls: { enabled: true } },
            singboxSS('Shared', 'entry.example'),
            singboxSS('Chain', 'exit.example', 'Shared')
        ] });
        const result = await build('singbox', input, { version: '1.11' });
        expect(result.proxies.map(node => node.tag)).toEqual(['Keep', 'Chain']);
        expectChain(result, 'Chain', 'Keep');
    });

    it('still rejects an HTTP client detour whose outbound was filtered without a replacement', async () => {
        const input = JSON.stringify({
            outbounds: [singboxSS('Keep', 'entry.example'),
                { type: 'vless', tag: 'Dropped', server: 'other.example', server_port: 443, uuid, encryption: 'unsupported' }],
            route: { default_http_client: 'rules' },
            http_clients: [{ tag: 'rules', detour: 'Dropped' }]
        });
        await expect(build('singbox', input)).rejects.toThrow(/HTTP client "rules" detours through filtered outbound "Dropped"/);
    });

    it.each(clients)('%s excludes direct and indirect country-group cycles', async client => {
        const japan = '🇯🇵 Japan';
        const input = JSON.stringify({ outbounds: [
            singboxSS('JP Direct', 'japan-direct.example', japan),
            singboxSS('JP Indirect', 'japan-indirect.example', 'Transit'),
            singboxSS('JP Via Proxy', 'japan-chain.example', 'JP Indirect'),
            singboxSS('JP Safe', 'japan-safe.example'),
            singboxSS('HK Only', 'hong-kong.example', '🇭🇰 Hong Kong'),
            singboxGroup('Transit', japan)
        ] });
        const result = await build(client, input, { groupByCountry: true });
        expectChain(result, 'JP Direct', japan);
        expectChain(result, 'JP Indirect', 'Transit');
        expectChain(result, 'JP Via Proxy', 'JP Indirect');
        expectMembers(result, 'Transit', [japan]);
        expectMembers(result, japan, ['JP Safe']);
        expectMembers(result, '🇭🇰 Hong Kong', ['DIRECT']);
    });

    it.each(clients.flatMap(client => [false, true].map(auto => [client, auto])))
        ('%s excludes mixed country-group cycles with Auto Select=%s', async (client, includeAutoSelect) => {
            const nodeSelect = translator('outboundNames.Node Select');
            const fallback = translator('outboundNames.Fall Back');
            const japan = '🇯🇵 Japan';
            const input = JSON.stringify({ outbounds: [
                singboxSS('JP Exit', 'exit.example', nodeSelect),
                singboxSS('JP Relay Exit', 'relay-exit.example', 'Transit'),
                singboxSS('JP Route Exit', 'route-exit.example', fallback),
                singboxSS('JP Safe', 'safe.example'),
                singboxGroup('Transit', 'DIRECT', nodeSelect)
            ] });
            const result = await build(client, input, { groupByCountry: true, includeAutoSelect });
            expectChain(result, 'JP Exit', nodeSelect);
            expectChain(result, 'JP Relay Exit', 'Transit');
            expectChain(result, 'JP Route Exit', fallback);
            expectMembers(result, 'Transit', ['DIRECT']);
            expectMembers(result, japan, ['JP Relay Exit', 'JP Safe']);
            const nodeGroup = result.groups.find(group => (group.name ?? group.tag) === nodeSelect);
            const members = nodeGroup.proxies ?? nodeGroup.outbounds;
            expect(members).toContain(japan);
            expect(members.includes(translator('outboundNames.Auto Select'))).toBe(includeAutoSelect);
        });

    it.each(clients)('%s excludes country members that dial through a custom or preset rule group', async client => {
        const nodeSelect = translator('outboundNames.Node Select');
        const streaming = translator('outboundNames.Streaming');
        const nonChina = translator('outboundNames.Non-China');
        const japan = '🇯🇵 Japan';
        const input = JSON.stringify({ outbounds: [
            singboxSS('JP Exit', 'exit.example', streaming),
            singboxSS('JP Preset Exit', 'preset-exit.example', nonChina),
            singboxSS('JP Safe', 'safe.example')
        ] });
        const result = await build(client, input, {
            groupByCountry: true,
            customRules: [{ name: 'Streaming', domain: ['streaming.example'] }]
        });
        expectChain(result, 'JP Exit', streaming);
        expectChain(result, 'JP Preset Exit', nonChina);
        expectMembers(result, japan, ['JP Safe']);
        for (const name of [streaming, nonChina]) {
            const group = result.groups.find(candidate => (candidate.name ?? candidate.tag) === name);
            const members = group?.proxies ?? group?.outbounds;
            expect(members).toContain(nodeSelect);
            expect(members).not.toContain(name === streaming ? 'JP Exit' : 'JP Preset Exit');
        }
    });

    it.each(clients)('%s omits cyclic proxies from rule groups even without country grouping', async client => {
        const streaming = translator('outboundNames.Streaming');
        const nonChina = translator('outboundNames.Non-China');
        const input = JSON.stringify({ outbounds: [
            singboxSS('Exit', 'exit.example', streaming),
            singboxSS('Preset Exit', 'preset.example', nonChina),
            singboxSS('Safe', 'safe.example')
        ] });
        const result = await build(client, input, {
            customRules: [{ name: 'Streaming', domain: ['streaming.example'] }]
        });
        const streamingGroup = result.groups.find(candidate => (candidate.name ?? candidate.tag) === streaming);
        const nonChinaGroup = result.groups.find(candidate => (candidate.name ?? candidate.tag) === nonChina);
        expect(streamingGroup?.proxies ?? streamingGroup?.outbounds).not.toContain('Exit');
        expect(streamingGroup?.proxies ?? streamingGroup?.outbounds).toContain('Safe');
        expect(nonChinaGroup?.proxies ?? nonChinaGroup?.outbounds).not.toContain('Preset Exit');
        expect(nonChinaGroup?.proxies ?? nonChinaGroup?.outbounds).toContain('Safe');
    });

    it.each(clients)('%s excludes country members whose user group disappears after cycle pruning', async client => {
        const input = JSON.stringify({ outbounds: [
            singboxSS('JP Exit', 'exit.example', 'Transit'),
            singboxSS('JP Safe', 'safe.example'),
            singboxGroup('Transit', translator('outboundNames.Node Select'))
        ] });
        const result = await build(client, input, { groupByCountry: true });
        expect(result.groups.find(group => (group.name ?? group.tag) === 'Transit')).toBeUndefined();
        expectMembers(result, '🇯🇵 Japan', ['JP Safe']);
    });

    it.each(clients)('%s keeps proxies dialing a surviving system country group when a same-name source group is pruned', async client => {
        const japan = '🇯🇵 Japan';
        const input = `[Proxy]
Entry = socks5, entry.example, 1080
${surgeSS('JP Safe', 'jp-safe.example')}
${surgeSS('Other Exit', 'other.example', japan)}
[Proxy Group]
${japan} = select, Entry`;
        const result = await build(client, input, { groupByCountry: true });
        expectChain(result, 'Other Exit', japan);
        expectMembers(result, japan, ['JP Safe']);
    });

    it.each(['singbox', 'surge'])('%s prunes groups from a provider-backed subscription whose inline nodes were all filtered', async client => {
        const input = stubSubscriptions({
            'https://sub-a.example/list': yaml.dump({ proxies: [clashSS('Entry', 'sub-a.example')] }),
            'https://sub-b.example/list': yaml.dump({
                proxies: [{ name: 'Entry', type: 'socks5', server: 'sub-b.example', port: 1080 }],
                'proxy-providers': { remote: { type: 'http', url: 'https://provider.example/sub' } },
                'proxy-groups': [clashGroup('Source B', 'Entry'), clashGroup('Source B Outer', 'Source B')]
            })
        });
        const result = await build(client, input);
        expect(findProxy(result, 'Entry')).toBeDefined();
        expect(result.groups.find(group => (group.name ?? group.tag) === 'Source B')).toBeUndefined();
        expect(result.groups.find(group => (group.name ?? group.tag) === 'Source B Outer')).toBeUndefined();
    });

    it.each(clients)('%s keeps country members whose user group drops a cyclic member', async client => {
        const input = JSON.stringify({ outbounds: [
            singboxSS('JP Exit', 'exit.example', 'Transit'),
            singboxGroup('Transit', 'DIRECT', translator('outboundNames.Node Select'))
        ] });
        const result = await build(client, input, { groupByCountry: true });
        expectChain(result, 'JP Exit', 'Transit');
        expectMembers(result, '🇯🇵 Japan', ['JP Exit']);
        expectMembers(result, 'Transit', ['DIRECT']);
    });

    it.each(clients)('%s excludes a cycle crossing two country groups through a user group', async client => {
        const japan = '🇯🇵 Japan';
        const hongKong = '🇭🇰 Hong Kong';
        const input = JSON.stringify({ outbounds: [
            singboxSS('JP Exit', 'exit.example', 'Transit'),
            singboxSS('HK Exit', 'hk.example', japan),
            singboxGroup('Transit', hongKong)
        ] });
        const result = await build(client, input, { groupByCountry: true });
        expectChain(result, 'JP Exit', 'Transit');
        expectChain(result, 'HK Exit', japan);
        expectMembers(result, 'Transit', [hongKong]);
        expectMembers(result, hongKong, ['HK Exit']);
        expectMembers(result, japan, ['DIRECT']);
    });

    it('uses effective Surge includes and group detours to check country membership', async () => {
        const japan = '🇯🇵 Japan';
        const input = `[Proxy]
${surgeSS('JP Exit', 'exit.example', 'Transit')}
[Proxy Group]
Transit = select, DIRECT, underlying-proxy=Next
Next = select, DIRECT, include-other-group="Transit, ${japan}"`;
        const result = await build('surge', input, { groupByCountry: true });
        expectChain(result, 'JP Exit', 'Transit');
        expectMembers(result, japan, ['JP Exit']);
        expect(result.groups.find(group => group.name === 'Transit')?.surgeOptions?.['underlying-proxy']).toBeUndefined();
        expect(result.groups.find(group => group.name === 'Next')?.surgeOptions['include-other-group']).toBe(`"Transit, ${japan}"`);
    });

    it('validates Surge group underlying-proxy against members, chains and other group detours', async () => {
        const input = `[Proxy]
${surgeSS('Entry', 'first.example')}
${surgeSS('Alias', 'first.example')}
${surgeSS('Exit', 'exit.example', 'MixedCycle')}
[Proxy Group]
Valid = select, DIRECT, underlying-proxy=Alias
Missing = select, DIRECT, underlying-proxy=MissingTarget
Self = select, DIRECT, underlying-proxy=Self
MixedCycle = select, DIRECT, underlying-proxy=Exit
First = select, DIRECT, underlying-proxy=Second
Second = select, DIRECT, underlying-proxy=First
Membership = select, DIRECT, underlying-proxy=Selector
Selector = select, Membership`;
        const result = await build('surge', input);
        const targets = Object.fromEntries(result.groups.map(group => [group.name, group.surgeOptions?.['underlying-proxy']]));
        expect(targets.Valid).toBe('Entry');
        expect(targets.First).toBe('Second');
        for (const name of ['Missing', 'Self', 'MixedCycle', 'Second', 'Membership']) expect(targets[name]).toBeUndefined();
        expectChain(result, 'Exit', 'MixedCycle');
    });

    it.each([{ members: ['Entry'] }, { members: ['Missing'] }, { members: [] }])('rejects even a relay group that cannot be merged ($members)', async ({ members }) => {
        const input = yaml.dump({ proxies: [clashSS('Entry', 'entry.example')],
            'proxy-groups': [{ name: 'Obsolete', type: 'relay', proxies: members }] });
        await expect(build('clash', input)).rejects.toThrow(InvalidConfigError);
        await expect(build('clash', input)).rejects.toThrow(/Obsolete.*relay/);
    });

    it('preserves a same-name fallback group and its probe settings', async () => {
        const name = translator('outboundNames.Fall Back');
        const input = yaml.dump({ proxies: [clashSS('Entry', 'entry.example')], 'proxy-groups': [
            { name, type: 'fallback', proxies: ['Entry'], url: 'https://health.example/check', interval: 81 }
        ] });
        const result = await build('clash', input);
        expect(result.groups.filter(group => group.name === name)).toEqual([
            expect.objectContaining({ type: 'fallback', url: 'https://health.example/check', interval: 81, proxies: expect.arrayContaining(['Entry']) })
        ]);
    });

    it.each(['clash', 'singbox'])('%s keeps exact trailing spaces in actual selector members', async client => {
        const input = JSON.stringify({ outbounds: [singboxSS('Entry ', 'space.example'), singboxSS('Entry', 'bare.example'), singboxGroup('Imported', 'Entry ', 'Entry')] });
        const result = await build(client, input);
        expect(findProxy(result, 'Entry ')).toBeDefined();
        expect(findProxy(result, 'Entry')).toBeDefined();
        expectMembers(result, 'Imported', ['Entry ', 'Entry']);
        const systemGroup = result.groups.find(group => (group.name ?? group.tag) === translator('outboundNames.Node Select'));
        expect((systemGroup.proxies ?? systemGroup.outbounds).slice(0, 2)).toEqual(['Entry ', 'Entry']);
    });

    it('returns the existing name for a removed alias and retains original nonblank names', () => {
        const nodes = [];
        const isSame = (a, b) => a.server === b.server;
        expect(addProxyWithDedup(nodes, { name: 'Entry', server: 'first.example' }, { isSame }))
            .toEqual({ action: 'added', originalName: 'Entry', finalName: 'Entry' });
        expect(addProxyWithDedup(nodes, { name: 'Entry', server: 'second.example' }, { isSame }))
            .toEqual({ action: 'renamed', originalName: 'Entry', finalName: 'Entry 2' });
        expect(addProxyWithDedup(nodes, { name: 'Alias', server: 'second.example' }, { isSame }))
            .toEqual({ action: 'deduped', originalName: 'Alias', finalName: 'Entry 2' });
        expect(uniqueNames(['Entry', 'Entry ', ' ', null, 'Entry '])).toEqual(['Entry', 'Entry ']);
    });
});

describe('Clash base configuration and generated selectors', () => {
    const nodeName = translator('outboundNames.Node Select');
    const autoName = translator('outboundNames.Auto Select');
    const manualName = translator('outboundNames.Manual Switch');
    const fallbackName = translator('outboundNames.Fall Back');
    const baseProvider = { type: 'file', path: './base.yaml' };
    const entry = clashSS('JP Entry', 'entry.example');

    function expectAcyclic({ config, groups, proxies = [] }) {
        const providerKey = name => `\0${name}`;
        const providersMap = config['proxy-providers'] ?? {};
        const providerNames = Object.keys(providersMap);
        const compilePatterns = raw => String(raw ?? '').split('`').filter(Boolean).map(pattern => {
            const flagMatch = /^\(\?([ims]+)\)/.exec(pattern);
            const flags = flagMatch ? [...new Set(flagMatch[1])].join('') : '';
            const body = flagMatch ? pattern.slice(flagMatch[0].length) : pattern;
            return new RegExp(body, flags);
        });
        const effectiveProviderDialers = provider => {
            if (typeof provider?.override?.['dialer-proxy'] === 'string') {
                return provider.override['dialer-proxy'].trim() ? [provider.override['dialer-proxy']] : [];
            }
            if (provider?.['dialer-proxy']) return [provider['dialer-proxy']];
            return (provider?.payload ?? []).map(node => node?.['dialer-proxy']).filter(Boolean);
        };
        const matchesGroup = (group, proxy) => {
            const excludedTypes = new Set((group['exclude-type'] ?? '').split('|').map(t => t.trim().toLowerCase()).filter(Boolean));
            const typeAlias = { ss: 'shadowsocks', ssr: 'shadowsocksr', 'gost-relay': 'gostrelay' };
            const adapterType = typeAlias[proxy.type?.toLowerCase()] ?? proxy.type?.toLowerCase();
            if (excludedTypes.has(adapterType)) return false;
            const filters = compilePatterns(group.filter);
            if (filters.length > 0 && !filters.some(regex => regex.test(proxy.name))) return false;
            const excludeFilters = compilePatterns(group['exclude-filter']);
            if (excludeFilters.length > 0 && excludeFilters.some(regex => regex.test(proxy.name))) return false;
            return true;
        };
        const dynamicMembers = group => {
            const targets = [];
            const hasCriteria = Boolean(group.filter || group['exclude-filter'] || group['exclude-type']);
            if (group['include-all'] || group['include-all-providers']) {
                for (const name of providerNames) {
                    const provider = providersMap[name];
                    if (hasCriteria && provider?.type === 'inline' && Array.isArray(provider.payload)) {
                        const matched = provider.payload.filter(node => matchesGroup(group, node));
                        if (matched.length > 0) targets.push(...effectiveProviderDialers({ ...provider, payload: matched }));
                    } else {
                        targets.push(providerKey(name));
                    }
                }
            }
            if (group['include-all'] || group['include-all-proxies']) {
                for (const proxy of proxies) {
                    if (matchesGroup(group, proxy)) targets.push(proxy.name);
                }
            }
            return targets;
        };
        const edges = new Map([
            ...groups.map(group => [group.name, [...(group.proxies ?? []), ...(group.use ?? []).map(providerKey), ...dynamicMembers(group)]]),
            ...proxies.map(proxy => [proxy.name, [proxy['dialer-proxy']].filter(Boolean)]),
            ...Object.entries(providersMap).map(([name, provider]) => [providerKey(name), effectiveProviderDialers(provider)])
        ]);
        const checked = new Set();
        const check = (name, ancestors) => {
            expect(ancestors.has(name), [...ancestors, name].join(' -> ')).toBe(false);
            if (checked.has(name)) return;
            const next = new Set([...ancestors, name]);
            for (const target of edges.get(name) ?? []) check(target, next);
            checked.add(name);
        };
        for (const name of edges.keys()) check(name, new Set());
    }

    it.each([false, true])('filters loops through Fall Back with country grouping=%s', async groupByCountry => {
        const input = yaml.dump({ proxies: [entry, clashSS('JP Exit', 'exit.example', fallbackName)] });
        const result = await build('clash', input, { groupByCountry, includeAutoSelect: true });
        expectChain(result, 'JP Exit', fallbackName);
        for (const name of [nodeName, autoName, ...(groupByCountry ? [manualName, '🇯🇵 Japan'] : [])]) {
            expect(result.groups.find(group => group.name === name).proxies).not.toContain('JP Exit');
        }
        expect(result.groups.find(group => group.name === fallbackName).proxies).toContain(nodeName);
        expectAcyclic(result);
    });

    it('filters system group references that would loop through a saved group', async () => {
        const preset = translator('outboundNames.Github');
        const baseConfig = { 'proxy-groups': [clashGroup(nodeName, 'Transit'), clashGroup('Transit', preset, 'Work', fallbackName)] };
        const result = await build('clash', yaml.dump({ proxies: [entry] }), {
            baseConfig, selectedRules: ['Github'], customRules: [{ name: 'Work', domain: ['work.example'] }]
        });
        expectMembers(result, nodeName, ['Transit']);
        for (const name of [preset, 'Work', fallbackName]) {
            expectMembers(result, name, [entry.name, 'DIRECT', 'REJECT']);
        }
        expectAcyclic(result);
    });

    it.each(['provider', 'override', 'payload'])('filters generated and imported use edges through a %s dialer', async location => {
        const provider = location === 'provider' ? { ...baseProvider, 'dialer-proxy': 'Entry Group' }
            : location === 'override' ? { ...baseProvider, override: { 'dialer-proxy': 'Entry Group' } }
                : { type: 'inline', payload: [clashSS('Provider Node', 'provider.example', 'Entry Group')] };
        const input = yaml.dump({ proxies: [entry], 'proxy-providers': { cyclic: provider, safe: baseProvider },
            'proxy-groups': [{ ...clashGroup('Entry Group', nodeName), use: ['cyclic'] }] });
        const result = await build('clash', input, { groupByCountry: true, includeAutoSelect: true });
        expect(result.groups.find(group => group.name === 'Entry Group')).toEqual(clashGroup('Entry Group', nodeName));
        expect(result.groups.find(group => group.name === nodeName).use).toEqual(['safe']);
        expectAcyclic(result);
    });

    it.each(['override', 'override-empty', 'provider'])('honors %s dialer-proxy precedence over stale inline payload dialers', async level => {
        const provider = {
            type: 'inline',
            ...(level === 'provider'
                ? { 'dialer-proxy': 'DIRECT' }
                : level === 'override-empty'
                    ? { 'dialer-proxy': nodeName, override: { 'dialer-proxy': '' } }
                    : { 'dialer-proxy': nodeName, override: { 'dialer-proxy': 'DIRECT' } }),
            payload: [clashSS('Provider Node', 'provider.example', nodeName)]
        };
        const input = yaml.dump({ proxies: [entry], 'proxy-providers': { overridden: provider } });
        const result = await build('clash', input);
        expect(result.groups.find(group => group.name === nodeName).use).toEqual(['overridden']);
        expectAcyclic(result);
    });

    it('keeps exact proxy names isolated from whitespace-normalized group names in cycle checks', async () => {
        const nbspProxy = clashSS('Entry\u00a0Group', 'nbsp.example');
        const safeInput = yaml.dump({
            proxies: [entry, nbspProxy],
            'proxy-providers': { chained: { ...baseProvider, 'dialer-proxy': nbspProxy.name } },
            'proxy-groups': [{ name: 'Entry Group', type: 'select', use: ['chained'] }]
        });
        const safe = await build('clash', safeInput);
        expect(safe.groups.find(group => group.name === 'Entry Group').use).toEqual(['chained']);
        expect(safe.groups.find(group => group.name === nodeName).use).toEqual(['chained']);
        expectAcyclic(safe);

        const cyclicInput = yaml.dump({
            proxies: [entry, clashSS(nbspProxy.name, 'nbsp.example', 'Entry Group')],
            'proxy-providers': { chained: { ...baseProvider, 'dialer-proxy': nbspProxy.name } },
            'proxy-groups': [{ ...clashGroup('Entry Group', entry.name), use: ['chained'] }]
        });
        const cyclic = await build('clash', cyclicInput);
        expect(cyclic.groups.find(group => group.name === 'Entry Group')).toEqual(clashGroup('Entry Group', entry.name));
        expectAcyclic(cyclic);
    });

    it('includes dynamic Mihomo group targets when detecting provider dialer cycles', async () => {
        const relay = clashSS('Relay', 'relay.example', nodeName);
        const cyclicInput = yaml.dump({
            proxies: [entry, relay],
            'proxy-providers': { viaDynamic: { ...baseProvider, 'dialer-proxy': 'Dynamic Entry' }, safe: baseProvider },
            'proxy-groups': [{ name: 'Dynamic Entry', type: 'select', 'include-all-proxies': true, filter: '^Relay$' }]
        });
        const cyclic = await build('clash', cyclicInput);
        expect(cyclic.groups.find(group => group.name === nodeName).use).toEqual(['safe']);
        expectAcyclic(cyclic);

        const excludedInput = yaml.dump({
            proxies: [entry, relay],
            'proxy-providers': { viaDynamic: { ...baseProvider, 'dialer-proxy': 'Dynamic Entry' } },
            'proxy-groups': [{ name: 'Dynamic Entry', type: 'select', 'include-all-proxies': true, 'exclude-type': 'Shadowsocks' }]
        });
        const excluded = await build('clash', excludedInput);
        expect(excluded.groups.find(group => group.name === nodeName).use).toEqual(['viaDynamic']);
        expectAcyclic(excluded);
    });

    it('registers imported dynamic group dependencies before filtering system selector proxies without country grouping', async () => {
        const relay = clashSS('Relay', 'relay.example', nodeName);
        const exit = clashSS('Exit', 'exit.example', 'Dynamic');
        const input = yaml.dump({
            proxies: [entry, relay, exit],
            'proxy-groups': [{ name: 'Dynamic', type: 'select', 'include-all-proxies': true, filter: '^Relay$' }]
        });
        const result = await build('clash', input, { groupByCountry: false });
        expect(result.groups.find(group => group.name === nodeName).proxies).not.toContain('Exit');
        expect(result.groups.find(group => group.name === nodeName).proxies).toContain(entry.name);
        expectAcyclic(result);
    });

    it('rejects an unbreakable cycle formed between an include-all-providers base group and an imported dialer provider', async () => {
        const baseConfig = {
            'proxy-groups': [{ name: 'Entry', type: 'select', 'include-all-providers': true }]
        };
        const input = yaml.dump({
            proxies: [entry],
            'proxy-providers': {
                chain: { type: 'inline', 'dialer-proxy': 'Entry', payload: [clashSS('Chain Node', 'chain.example')] }
            },
            'proxy-groups': [clashGroup('Entry', entry.name)]
        });
        await expect(build('clash', input, { baseConfig })).rejects.toThrow(InvalidConfigError);
        await expect(build('clash', input, { baseConfig })).rejects.toThrow(/circular dialer-proxy dependency/);
    });

    it('replaces stale dynamic edges on same-name merge and supports multi-flag and safe regex filters', async () => {
        const relay = clashSS('Relay', 'relay.example', nodeName);
        const safe = clashSS('Safe', 'safe.example');
        const baseConfig = {
            'proxy-groups': [{ name: 'Dynamic', type: 'select', 'include-all-proxies': true, filter: '^Relay$' }]
        };
        const narrowed = await build('clash', yaml.dump({
            proxies: [safe, relay],
            'proxy-providers': { viaDynamic: { ...baseProvider, 'dialer-proxy': 'Dynamic' } },
            'proxy-groups': [{ name: 'Dynamic', type: 'select', filter: '(?m)^Safe$', 'exclude-filter': '(?m)^Relay$' }]
        }), { baseConfig });
        expect(narrowed.groups.find(group => group.name === nodeName).use).toEqual(['viaDynamic']);
        expectAcyclic(narrowed);

        const disabled = await build('clash', yaml.dump({
            proxies: [safe, relay],
            'proxy-providers': { viaDynamic: { ...baseProvider, 'dialer-proxy': 'Dynamic' } },
            'proxy-groups': [{ name: 'Dynamic', type: 'select', 'include-all-proxies': false, proxies: ['Safe'] }]
        }), { baseConfig });
        expect(disabled.groups.find(group => group.name === nodeName).use).toEqual(['viaDynamic']);
        expectAcyclic(disabled);

        const redosInput = yaml.dump({
            proxies: [clashSS(`${'a'.repeat(32)}!`, 'slow.example', nodeName), safe],
            'proxy-providers': { viaSlow: { ...baseProvider, 'dialer-proxy': 'SlowDynamic' }, other: baseProvider },
            'proxy-groups': [{ name: 'SlowDynamic', type: 'select', 'include-all-proxies': true, filter: '(a+)+$' }]
        });
        const redosResult = await build('clash', redosInput);
        expect(redosResult.groups.find(group => group.name === nodeName).use).toEqual(['other']);

        const optionalRedosInput = yaml.dump({
            proxies: [clashSS(`${'a'.repeat(28)}!`, 'opt.example', nodeName), safe],
            'proxy-providers': { viaOpt: { ...baseProvider, 'dialer-proxy': 'OptDynamic' }, other: baseProvider },
            'proxy-groups': [{ name: 'OptDynamic', type: 'select', 'include-all-proxies': true, filter: `${'a?'.repeat(16)}${'a'.repeat(16)}$` }]
        });
        const optionalRedosResult = await build('clash', optionalRedosInput);
        expect(optionalRedosResult.groups.find(group => group.name === nodeName).use).toEqual(['other']);

        const nestedOptionalInput = yaml.dump({
            proxies: [clashSS(`${'a'.repeat(28)}!`, 'nested-opt.example', nodeName), safe],
            'proxy-providers': { viaNestedOpt: { ...baseProvider, 'dialer-proxy': 'NestedOptDynamic' }, other: baseProvider },
            'proxy-groups': [{ name: 'NestedOptDynamic', type: 'select', 'include-all-proxies': true, filter: '(a?)+$' }]
        });
        const nestedOptionalResult = await build('clash', nestedOptionalInput);
        expect(nestedOptionalResult.groups.find(group => group.name === nodeName).use).toEqual(['other']);

        const longNameInput = yaml.dump({
            proxies: [clashSS('x'.repeat(300), 'long.example', nodeName), safe],
            'proxy-providers': { viaLong: { ...baseProvider, 'dialer-proxy': 'LongDynamic' }, other: baseProvider },
            'proxy-groups': [{ name: 'LongDynamic', type: 'select', 'include-all-proxies': true, filter: '^Safe$' }]
        });
        const longNameResult = await build('clash', longNameInput);
        expect(longNameResult.groups.find(group => group.name === nodeName).use).toEqual(['other']);

        for (const [label, filter] of [
            ['poly', 'a*a*a*a*a*a*a*a*b'],
            ['chained-alt', `${'(?:a|ab)'.repeat(12)}c`],
            ['nested-alt', '((a|aa))+$'],
            ['huge-repeat', 'a{0,100}b']
        ]) {
            const polyInput = yaml.dump({
                proxies: [clashSS(`${'a'.repeat(120)}!`, `${label}.example`, nodeName), safe],
                'proxy-providers': { viaPoly: { ...baseProvider, 'dialer-proxy': 'PolyDynamic' }, other: baseProvider },
                'proxy-groups': [{ name: 'PolyDynamic', type: 'select', 'include-all-proxies': true, filter }]
            });
            const polyResult = await build('clash', polyInput);
            expect(polyResult.groups.find(group => group.name === nodeName).use).toEqual(['other']);
        }

        for (const benignFilter of ['.*HK.*', '^.*(?:HK|香港).*$', '(?i)(?:HK|香港).*(?:IEPL|专线)']) {
            const benignPatternResult = await build('clash', yaml.dump({
                proxies: [clashSS('HK IEPL 01', 'hk.example'), clashSS('JP Relay', 'jp.example', 'HkDynamic')],
                'proxy-providers': { viaHk: { ...baseProvider, 'dialer-proxy': 'HkDynamic' } },
                'proxy-groups': [{ name: 'HkDynamic', type: 'select', 'include-all-proxies': true, filter: benignFilter }]
            }));
            expect(benignPatternResult.groups.find(group => group.name === nodeName).use).toEqual(['viaHk']);
            expectAcyclic(benignPatternResult);
        }
    });

    it('evaluates inline provider payload filters for dynamic groups and binds dynamic proxies directly to proxy vertices', async () => {
        const inlineFiltered = await build('clash', yaml.dump({
            proxies: [entry],
            'proxy-providers': {
                mixed: {
                    type: 'inline',
                    payload: [
                        clashSS('Allowed', 'allowed.example'),
                        clashSS('Blocked', 'blocked.example', 'DynamicProviders')
                    ]
                }
            },
            'proxy-groups': [{ name: 'DynamicProviders', type: 'select', 'include-all-providers': true, filter: '^Allowed$' }]
        }));
        expect(inlineFiltered.groups.find(group => group.name === nodeName).use).toEqual(['mixed']);
        expectAcyclic(inlineFiltered);

        const nbspRelay = clashSS('Entry\u00a0Group', 'nbsp.example', nodeName);
        const baseConfig = { 'proxy-groups': [clashGroup('Entry Group', entry.name)] };
        const dynamicShadow = await build('clash', yaml.dump({
            proxies: [entry, nbspRelay],
            'proxy-providers': { viaDynamic: { ...baseProvider, 'dialer-proxy': 'Dynamic' }, safe: baseProvider },
            'proxy-groups': [
                clashGroup('Entry\u00a0Group', entry.name),
                { name: 'Dynamic', type: 'select', 'include-all-proxies': true, filter: '^Entry\u00a0Group$' }
            ]
        }), { baseConfig });
        expect(dynamicShadow.groups.find(group => group.name === nodeName).use).toEqual(['safe']);
        expectAcyclic(dynamicShadow);
    });

    it('uses DIRECT when a provider-only system group would loop through a saved provider group', async () => {
        const baseConfig = {
            'proxy-groups': [{ name: 'Saved Entry', type: 'select', use: ['entry-provider'] }],
            'proxy-providers': {
                'entry-provider': { ...baseProvider, 'dialer-proxy': nodeName },
                'exit-provider': { ...baseProvider, 'dialer-proxy': 'Saved Entry' }
            }
        };
        const result = await build('clash', '', { baseConfig });
        expectMembers(result, nodeName, ['DIRECT']);
        expect(result.groups.find(group => group.name === nodeName)).not.toHaveProperty('use');
        expectAcyclic(result);
    });

    it('keeps an enabled Auto Select and Manual Switch valid when every node dials through Fall Back', async () => {
        const input = yaml.dump({ proxies: [clashSS('JP Exit', 'exit.example', fallbackName)] });
        const result = await build('clash', input, { groupByCountry: true, includeAutoSelect: true });
        for (const name of [autoName, manualName, '🇯🇵 Japan']) expectMembers(result, name, ['DIRECT']);
        expectAcyclic(result);
    });

    it.each([
        [['9.9.9.9'], ['1.1.1.1', '1.1.1.1'], ['1.1.1.1'], []],
        [['9.9.9.9'], [], ['9.9.9.9'], []],
        [undefined, [], undefined, ['8.8.8.8']]
    ])('clears fallback only when the merged nameserver is nonempty (%j + %j)', async (existing, incoming, nameserver, fallback) => {
        const baseConfig = { dns: { nameserver: existing, fallback: ['8.8.8.8'] } };
        const input = yaml.dump({ proxies: [entry], dns: { nameserver: incoming, fallback: [] } });
        const { config } = await build('clash', input, { baseConfig });
        expect(config.dns.nameserver).toEqual(nameserver);
        expect(config.dns.fallback).toEqual(fallback);
    });

    it('preserves a base DNS rule provider and renames only a conflicting generated name', async () => {
        const github = { type: 'file', path: './github-local.yaml', behavior: 'domain' };
        const { site_rule_providers: { gitlab } } = generateClashRuleSets(['Github'], []);
        const baseConfig = {
            'rule-providers': { github, gitlab: Object.fromEntries(Object.entries(gitlab).reverse()), local: baseProvider, unused: baseProvider },
            dns: {
                'nameserver-policy': { 'rule-set:github,local,gitlab': '9.9.9.9', '+.local.test,rule-set:github': 'system' },
                'proxy-server-nameserver-policy': { 'rule-set:github,unknown': '1.0.0.1', '+.bootstrap.test': 'system' },
                'fake-ip-filter': ['rule-set:github,local,missing', 'rule-set:unknown', '+.base.test']
            }
        };
        const input = yaml.dump({ proxies: [entry], dns: { 'nameserver-policy': { 'rule-set:github-dns': '1.1.1.1' } } });
        const { config } = await build('clash', input, { baseConfig, selectedRules: ['Github'] });
        const providers = config['rule-providers'];
        expect(providers).toMatchObject({ 'github-dns-2': github, local: baseProvider, gitlab });
        expect(providers.github).not.toEqual(github);
        expect(providers).not.toHaveProperty('gitlab-dns');
        expect(providers).not.toHaveProperty('unused');
        expect(config.dns['nameserver-policy']).toEqual({
            'rule-set:github-dns-2,local,gitlab': '9.9.9.9', '+.local.test,rule-set:github-dns-2': 'system'
        });
        expect(config.dns['proxy-server-nameserver-policy']).toEqual({ 'rule-set:github-dns-2': '1.0.0.1', '+.bootstrap.test': 'system' });
        expect(config.dns['fake-ip-filter']).toEqual(['rule-set:github-dns-2,local', '+.base.test']);
        expect(config.rules).toContain(`RULE-SET,github,${translator('outboundNames.Github')}`);
    });

    it('isolates the cache path of a renamed HTTP base DNS rule provider', async () => {
        const customGithub = {
            type: 'http',
            behavior: 'domain',
            format: 'mrs',
            url: 'https://custom.example/github.mrs',
            path: './ruleset/github.mrs',
            interval: 86400
        };
        const baseConfig = {
            'rule-providers': { github: customGithub },
            dns: { 'fake-ip-filter': ['rule-set:github'] }
        };
        const { config } = await build('clash', yaml.dump({ proxies: [entry] }), { baseConfig, selectedRules: ['Github'] });
        expect(config['rule-providers'].github.path).toBe('./ruleset/github.mrs');
        expect(config['rule-providers']['github-dns']).toEqual({ ...customGithub, path: './ruleset/github-dns.mrs' });
        expect(config.dns['fake-ip-filter']).toEqual(['rule-set:github-dns']);

        const dotSegmentAndColonBase = {
            'rule-providers': {
                'DNS: Private': { ...customGithub, path: './ruleset/./github.mrs' }
            },
            dns: { 'fake-ip-filter': ['rule-set:DNS: Private'] }
        };
        const { config: isolated } = await build('clash', yaml.dump({ proxies: [entry] }), {
            baseConfig: dotSegmentAndColonBase, selectedRules: ['Github']
        });
        expect(isolated['rule-providers'].github.path).toBe('./ruleset/github.mrs');
        expect(isolated['rule-providers']['DNS: Private'].path).toBe('./ruleset/DNS_ Private.mrs');
        expect(isolated['rule-providers']['DNS: Private'].path).not.toContain(':');

        const fileAndCaseBase = {
            'rule-providers': {
                localPrivate: { type: 'file', behavior: 'domain', format: 'mrs', path: './ruleset/Private.mrs' },
                upperGithub: { ...customGithub, path: './RULESET/GITHUB.MRS' }
            },
            dns: { 'fake-ip-filter': ['rule-set:localPrivate', 'rule-set:upperGithub'] }
        };
        const { config: protectedPaths } = await build('clash', yaml.dump({ proxies: [entry] }), {
            baseConfig: fileAndCaseBase, selectedRules: ['Github']
        });
        expect(protectedPaths['rule-providers'].localPrivate.path).toBe('./ruleset/Private.mrs');
        expect(protectedPaths['rule-providers'].private.path).not.toBe('./ruleset/private.mrs');
        expect(protectedPaths['rule-providers'].private.path.toLowerCase()).not.toBe('./ruleset/private.mrs');
        expect(protectedPaths['rule-providers'].github.path).toBe('./ruleset/github.mrs');
        expect(protectedPaths['rule-providers'].upperGithub.path.toLowerCase()).not.toBe('./ruleset/github.mrs');

        const implicitUrl = 'https://custom.example/implicit-cache.mrs';
        const implicitCachePath = `./rules/${createHash('md5').update(implicitUrl).digest('hex')}`;
        const implicitCollisionBase = {
            'rule-providers': {
                localCached: { type: 'file', behavior: 'domain', format: 'mrs', path: implicitCachePath },
                remoteImplicit: { type: 'http', behavior: 'domain', format: 'mrs', url: implicitUrl, interval: 86400 }
            },
            dns: { 'fake-ip-filter': ['rule-set:localCached', 'rule-set:remoteImplicit'] }
        };
        const { config: isolatedImplicit } = await build('clash', yaml.dump({ proxies: [entry] }), {
            baseConfig: implicitCollisionBase, selectedRules: ['Github']
        });
        expect(isolatedImplicit['rule-providers'].localCached.path).toBe(implicitCachePath);
        expect(isolatedImplicit['rule-providers'].remoteImplicit.path).toBe('./rules/remoteImplicit');

        for (const absPath of [
            `/etc/mihomo/rules/${createHash('md5').update(implicitUrl).digest('hex')}`,
            `/rules/${createHash('md5').update(implicitUrl).digest('hex')}`,
            `C:\\mihomo\\rules\\${createHash('md5').update(implicitUrl).digest('hex')}`
        ]) {
            const { config: isolatedAbs } = await build('clash', yaml.dump({ proxies: [entry] }), {
                baseConfig: {
                    'rule-providers': {
                        localAbs: { type: 'file', behavior: 'domain', format: 'mrs', path: absPath },
                        remoteImplicit: { type: 'http', behavior: 'domain', format: 'mrs', url: implicitUrl, interval: 86400 }
                    },
                    dns: { 'fake-ip-filter': ['rule-set:localAbs', 'rule-set:remoteImplicit'] }
                },
                selectedRules: ['Github']
            });
            expect(isolatedAbs['rule-providers'].localAbs.path).toBe(absPath);
            expect(isolatedAbs['rule-providers'].remoteImplicit.path).toBe('./rules/remoteImplicit');
        }

        const { config: distinctAbs } = await build('clash', yaml.dump({ proxies: [entry] }), {
            baseConfig: {
                'rule-providers': {
                    localAbs: { type: 'file', behavior: 'domain', format: 'mrs', path: '/etc/mihomo/local/rules/site.mrs' },
                    remoteAbs: { type: 'http', behavior: 'domain', format: 'mrs', url: implicitUrl, path: '/etc/mihomo/cache/rules/site.mrs', interval: 86400 }
                },
                dns: { 'fake-ip-filter': ['rule-set:localAbs', 'rule-set:remoteAbs'] }
            },
            selectedRules: ['Github']
        });
        expect(distinctAbs['rule-providers'].localAbs.path).toBe('/etc/mihomo/local/rules/site.mrs');
        expect(distinctAbs['rule-providers'].remoteAbs.path).toBe('/etc/mihomo/cache/rules/site.mrs');

        const { config: crossHttpAlias } = await build('clash', yaml.dump({ proxies: [entry] }), {
            baseConfig: {
                'rule-providers': {
                    localRel: { type: 'file', behavior: 'domain', format: 'mrs', path: './rules/shared.mrs' },
                    existingAbsHttp: { type: 'http', behavior: 'domain', format: 'mrs', url: 'https://custom.example/other.mrs', path: '/etc/mihomo/rules/remote.mrs', interval: 86400 },
                    remote: { type: 'http', behavior: 'domain', format: 'mrs', url: implicitUrl, path: './rules/shared.mrs', interval: 86400 }
                },
                dns: { 'fake-ip-filter': ['rule-set:localRel', 'rule-set:existingAbsHttp', 'rule-set:remote'] }
            },
            selectedRules: ['Github']
        });
        expect(crossHttpAlias['rule-providers'].existingAbsHttp.path).toBe('/etc/mihomo/rules/remote.mrs');
        expect(crossHttpAlias['rule-providers'].remote.path).toBe('./rules/remote-2.mrs');
    });

    it('handles Mihomo fake-ip-filter-mode: rule without leaking blacklist entries and tracks RULE-SET providers', async () => {
        const subRuleMode = yaml.dump({
            proxies: [entry],
            'rule-providers': { blocked: baseProvider },
            dns: {
                'fake-ip-filter-mode': 'rule',
                'fake-ip-filter': ['RULE-SET,blocked,real-ip', 'DOMAIN-SUFFIX,lan,real-ip', 'MATCH,fake-ip']
            }
        });
        const { config: fromDefault } = await build('clash', subRuleMode, { selectedRules: ['Github'] });
        expect(fromDefault.dns['fake-ip-filter-mode']).toBe('rule');
        expect(fromDefault.dns['fake-ip-filter']).toEqual(['DOMAIN-SUFFIX,lan,real-ip', 'MATCH,fake-ip']);
        expect(fromDefault.dns['fake-ip-filter']).not.toContain('localhost');

        const modeOnlySub = yaml.dump({ proxies: [entry], dns: { 'fake-ip-filter-mode': 'rule' } });
        const { config: clearedFilter } = await build('clash', modeOnlySub, { selectedRules: ['Github'] });
        expect(clearedFilter.dns['fake-ip-filter-mode']).toBe('rule');
        expect(clearedFilter.dns['fake-ip-filter']).toEqual([]);

        const nullFilterSub = yaml.dump({ proxies: [entry], dns: { 'fake-ip-filter-mode': 'rule', 'fake-ip-filter': null } });
        const { config: clearedNullFilter } = await build('clash', nullFilterSub, { selectedRules: ['Github'] });
        expect(clearedNullFilter.dns['fake-ip-filter-mode']).toBe('rule');
        expect(clearedNullFilter.dns['fake-ip-filter']).toEqual([]);

        const baseRuleMode = {
            'rule-providers': { github: baseProvider },
            dns: {
                'fake-ip-filter-mode': 'rule',
                'fake-ip-filter': ['RULE-SET,github,real-ip', 'MATCH,fake-ip']
            }
        };
        const { config: retainedRuleSet } = await build('clash', yaml.dump({ proxies: [entry] }), {
            baseConfig: baseRuleMode, selectedRules: ['Github']
        });
        expect(retainedRuleSet['rule-providers']['github-dns']).toEqual(baseProvider);
        expect(retainedRuleSet.dns['fake-ip-filter']).toEqual(['RULE-SET,github-dns,real-ip', 'MATCH,fake-ip']);

        const subOverrideRuleMode = yaml.dump({
            proxies: [entry],
            dns: { 'fake-ip-filter-mode': 'rule', 'fake-ip-filter': ['RULE-SET,github,real-ip', 'MATCH,fake-ip'] }
        });
        const { config: replacedRuleMode } = await build('clash', subOverrideRuleMode, {
            baseConfig: baseRuleMode, selectedRules: ['Github']
        });
        expect(replacedRuleMode['rule-providers']).not.toHaveProperty('github-dns');
        expect(replacedRuleMode.dns['fake-ip-filter']).toEqual(['RULE-SET,github,real-ip', 'MATCH,fake-ip']);
    });

    it('drops only pasted DNS matchers referring to blocked rule providers', async () => {
        const baseConfig = { 'rule-providers': { local: baseProvider }, dns: {
            'nameserver-policy': { 'rule-set:local': 'system' }, 'fake-ip-filter': ['rule-set:local']
        } };
        const input = yaml.dump({ proxies: [entry], 'rule-providers': { github: baseProvider, local: baseProvider },
            dns: { 'nameserver-policy': { 'rule-set:github': '1.1.1.1', 'rule-set:local': '1.1.1.1',
                'rule-set:github,gitlab': '9.9.9.9', '+.example.test,rule-set:github': '9.9.9.9' },
                'proxy-server-nameserver-policy': { 'rule-set:github,gitlab': '4.4.4.4', 'rule-set:local': '8.8.8.8' },
                'fake-ip-filter': ['rule-set:github', 'rule-set:local,gitlab,unknown', '+.incoming.test'] } });
        const { config } = await build('clash', input, { baseConfig, selectedRules: ['Github'] });
        expect(config['rule-providers'].github).not.toEqual(baseProvider);
        expect(config.dns['nameserver-policy']).toEqual({
            'rule-set:local': 'system', 'rule-set:gitlab': '9.9.9.9', '+.example.test': '9.9.9.9'
        });
        expect(config.dns['proxy-server-nameserver-policy']).toEqual({ 'rule-set:gitlab': '4.4.4.4' });
        expect(config.dns['fake-ip-filter']).toEqual(['rule-set:local', 'rule-set:gitlab', '+.incoming.test']);
    });

    it('does not rename DNS keys replaced by a subscription or newly appended to the base filter', async () => {
        const baseConfig = { 'rule-providers': { github: baseProvider }, dns: {
            'nameserver-policy': { 'rule-set:github': 'system' },
            'proxy-server-nameserver-policy': { 'rule-set:github': 'system' },
            'fake-ip-filter': ['rule-set:github']
        } };
        const dns = {
            'nameserver-policy': { 'rule-set:github': '1.1.1.1' },
            'proxy-server-nameserver-policy': { 'rule-set:github': '1.0.0.1' },
            'fake-ip-filter': ['rule-set:github,gitlab']
        };
        const input = yaml.dump({ proxies: [entry], dns });
        const { config } = await build('clash', input, { baseConfig, selectedRules: ['Github'] });
        expect(config['rule-providers']['github-dns']).toEqual(baseProvider);
        expect(config.dns).toEqual({ ...dns, 'fake-ip-filter': ['rule-set:github-dns', 'rule-set:github,gitlab'] });
    });

    it('merges pasted providers, rewrites their same-source dialers, and sanitizes use', async () => {
        const baseConfig = { 'proxy-providers': { base: baseProvider, shared: { ...baseProvider, 'dialer-proxy': 'Alias' } },
            proxies: [clashSS('Alias', 'base.example')],
            'proxy-groups': [{ name: 'Saved', type: 'select', use: ['missing', 'base'], proxies: ['Provider Node'] },
                { ...clashGroup('Static', 'JP Entry', 'Missing Node'), use: ['missing'] }] };
        const provider = { type: 'inline', 'dialer-proxy': 'Alias', override: { 'dialer-proxy': 'Alias' },
            payload: [clashSS('Provider Node', 'provider.example', 'Alias')] };
        const input = yaml.dump({ proxies: [entry, clashSS('Alias', entry.server)], 'proxy-providers': { shared: provider, imported: provider } });
        const { config, groups } = await build('clash', input, { baseConfig });
        expect(config['proxy-providers']).toEqual({ ...baseConfig['proxy-providers'], imported: {
            ...provider, 'dialer-proxy': entry.name, override: { 'dialer-proxy': entry.name },
            payload: [clashSS('Provider Node', 'provider.example', entry.name)]
        } });
        expect(groups.find(group => group.name === 'Saved')).toMatchObject({ use: ['base'], proxies: ['Provider Node'] });
        expect(groups.find(group => group.name === 'Static')).toEqual(clashGroup('Static', 'JP Entry'));
    });

    it('keeps remote provider rewrites bound to their own subscription across merges', async () => {
        const firstProvider = { type: 'file', path: './first.yaml', override: { 'dialer-proxy': 'Alias' } };
        const secondProvider = { type: 'file', path: './second.yaml', override: { 'dialer-proxy': 'Alias' } };
        const input = stubSubscriptions({
            'https://first.example/config': yaml.dump({ proxies: [entry, clashSS('Alias', entry.server)],
                'proxy-providers': { first: firstProvider } }),
            'https://second.example/config': yaml.dump({ proxies: [clashSS('Alias', 'second.example')],
                'proxy-providers': { second: secondProvider } })
        });
        const { config } = await build('clash', input);
        expect(config['proxy-providers']).toEqual({ first: { ...firstProvider, override: { 'dialer-proxy': entry.name } }, second: secondProvider });
    });

    it.each(['saved', 'pasted'])('rejects a %s group left empty by dangling use entries', async source => {
        const groups = { 'proxy-groups': [{ name: 'Missing Provider', type: 'select', use: ['missing'] }] };
        const input = yaml.dump({ proxies: [entry], ...(source === 'pasted' ? groups : {}) });
        await expect(build('clash', input, { baseConfig: source === 'saved' ? groups : null })).rejects.toThrow(InvalidConfigError);
        await expect(build('clash', input, { baseConfig: source === 'saved' ? groups : null })).rejects.toThrow(/"Missing Provider".*requires/);
    });

    it('uses exact saved group names for MATCH, rule targets, and system member references', async () => {
        const exactFallback = fallbackName.replace(' ', '\u00a0');
        const exactAuto = autoName.replace(' ', '\u00a0');
        const exactManual = manualName.replace(' ', '\u00a0');
        const exactCountry = '🇯🇵\u00a0Japan';
        const baseConfig = { 'proxy-groups': [clashGroup(exactFallback, nodeName),
            ...[exactAuto, exactManual, exactCountry].map(name => clashGroup(name, 'REJECT'))] };
        const result = await build('clash', yaml.dump({ proxies: [entry] }), {
            baseConfig, groupByCountry: true, includeAutoSelect: true, customRules: [{ name: 'Fall Back', domain: ['target.example'] }]
        });
        expect(result.config.rules).toContain(`DOMAIN,target.example,${exactFallback}`);
        expect(result.config.rules.at(-1)).toBe(`MATCH,${exactFallback}`);
        expectMembers(result, nodeName, [exactAuto, exactManual, exactCountry, 'DIRECT', 'REJECT']);
        expect(result.groups.some(group => group.name === fallbackName)).toBe(false);
    });

    it('rewrites imported members to the exact names of saved and imported groups', async () => {
        const savedName = nodeName.replace(' ', '\u00a0');
        const importedName = 'Imported\u00a0Entry';
        const baseConfig = { 'proxy-groups': [clashGroup(savedName, 'DIRECT')] };
        const input = yaml.dump({ proxies: [entry], 'proxy-groups': [
            clashGroup('Imported Exit', 'Imported Entry', nodeName), clashGroup(importedName, nodeName)
        ] });
        const result = await build('clash', input, { baseConfig });
        expectMembers(result, importedName, [savedName]);
        expectMembers(result, 'Imported Exit', [importedName, savedName]);
        expectAcyclic(result);
    });

    it.each([
        ['load-balance', { strategy: 'consistent-hashing', timeout: 1500, 'max-failed-times': 2 }],
        ['url-test', { url: 'https://health.example/check', interval: 37, lazy: false, tolerance: 50, 'expected-status': 204 }],
        ['select', {}]
    ])('merges a same-name %s group and its applicable probe options', async (type, settings) => {
        const priorSettings = { url: 'https://old.example/check', interval: 300, lazy: true, tolerance: 20 };
        const baseConfig = { 'proxy-groups': [{ name: autoName, type: 'url-test', proxies: ['REJECT'], ...priorSettings }] };
        const input = yaml.dump({ proxies: [entry], 'proxy-groups': [{ name: autoName, type, proxies: [entry.name], ...settings }] });
        const { groups } = await build('clash', input, { baseConfig });
        expect(groups.filter(group => group.name === autoName)).toEqual([
            { name: autoName, type, proxies: ['REJECT', entry.name], ...(type === 'select' ? {} : priorSettings), ...settings }
        ]);
    });

    it('preserves an explicit Node Select in inline country mode', async () => {
        const nodeSelect = clashGroup(nodeName.replace(' ', '\u00a0'), 'REJECT', entry.name);
        const result = await build('clash', yaml.dump({ proxies: [entry] }), {
            baseConfig: { 'proxy-groups': [nodeSelect] }, groupByCountry: true, includeAutoSelect: true
        });
        expectMembers(result, nodeSelect.name, nodeSelect.proxies);
        expect(result.groups.find(group => group.name === fallbackName).proxies).toContain(nodeSelect.name);
        expect(result.groups.find(group => group.name === fallbackName).proxies).not.toContain(nodeName);
    });
});

describe('batch 3B protocol serialization', () => {
    it.each(['trojan', 'vmess', 'vless', 'tuic', 'anytls'])('strips only the whole-certificate fingerprint from %s TLS', async type => {
        const input = JSON.stringify({ outbounds: [{ tag: 'Node', type, server: 'node.example', server_port: 443, password, uuid,
            security: 'auto', tls: { enabled: true, server_name: 'front.example', insecure: true, cert_fingerprint: fp } }] });
        const result = await build('singbox', input);
        expect(findProxy(result, 'Node').tls).toEqual({ enabled: true, server_name: 'front.example', insecure: true });
    });

    it.each([true, false])('handles a Hy2 certificate fingerprint with insecure=%s', async insecure => {
        const input = `hy2://fixture@hy.example:443?pinSHA256=${fp}&insecure=${Number(insecure)}&fast-open=false#Hy2`;
        const [clash, singbox, surge] = await Promise.all(clients.map(client => build(client, input)));
        expect(findProxy(clash, 'Hy2')).toMatchObject({ fingerprint: fp, 'skip-cert-verify': insecure });
        expect(findProxy(singbox, 'Hy2').tls).toMatchObject({ insecure });
        expect(findProxy(singbox, 'Hy2').tls).not.toHaveProperty('cert_fingerprint');
        expect(findProxy(surge, 'Hy2')).toContain(`server-cert-fingerprint-sha256=${fp}`);
        expect(findProxy(surge, 'Hy2').includes('skip-cert-verify=true')).toBe(insecure);
    });

    it.each(['AA:BB', 'a'.repeat(63), 'g'.repeat(64), 'a'.repeat(65)])('omits invalid Surge Hy2 certificate SHA-256 %s', async pin => {
        const result = await build('surge', `hy2://fixture@hy.example:443?pinSHA256=${encodeURIComponent(pin)}#Hy2`);
        expect(findProxy(result, 'Hy2')).toContain('hysteria2, hy.example, 443');
        expect(findProxy(result, 'Hy2')).not.toContain('server-cert-fingerprint-sha256');
    });

    it.each(['fast-open=true', 'recv_window_conn=1000'])('rejects Hy2 %s for Mihomo conversion', async parameter => {
        await expect(build('clash', `hy2://fixture@hy.example:443?${parameter}#Hy2`)).rejects.toThrow(/recv_window_conn\/fast-open/);
    });

    it('keeps native public-key pinning and explicit network on 1.14 and skips incompatible nodes on 1.11', async () => {
        const input = JSON.stringify({ outbounds: [
            { tag: 'Pinned', type: 'hysteria2', server: 'hy.example', server_port: 443, password,
                tls: { enabled: true, certificate_public_key_sha256: [btoa('a'.repeat(32))] }, network: 'udp' },
            { ...singboxSS('TCP', 'tcp.example'), network: 'tcp' }
        ] });
        const modern = await build('singbox', input);
        expect(findProxy(modern, 'Pinned')).toMatchObject({ network: 'udp', tls: { certificate_public_key_sha256: [btoa('a'.repeat(32))] } });
        const legacy = await build('singbox', input, { version: '1.11' });
        expect(findProxy(legacy, 'Pinned')).toBeUndefined();
        expect(findProxy(legacy, 'TCP').network).toBe('tcp');
        const clash = await build('singbox', yaml.dump({ proxies: [clashSS('TCP', 'tcp.example')] }));
        expect(findProxy(clash, 'TCP')).not.toHaveProperty('network');
    });

    it('round-trips Hy2 single ports, ranges, bandwidth and durations', async () => {
        const input = yaml.dump({ proxies: [
            { name: 'Hy2', type: 'hysteria2', server: 'hy.example', port: 443, password, ports: '443,5000-5010',
                up: '1.5 Gbps', down: 'invalid', 'hop-interval': 15 },
            { name: 'Invalid', type: 'hysteria2', server: 'alt.example', port: 443, password, up: 'NaN', down: '9.6 Mbps' }
        ] });
        const singbox = await build('singbox', input);
        expect(findProxy(singbox, 'Hy2')).toMatchObject({ server_ports: ['443:443', '5000:5010'], up_mbps: 1500, hop_interval: '15s' });
        expect(findProxy(singbox, 'Hy2')).not.toHaveProperty('down_mbps');
        expect(findProxy(singbox, 'Invalid')).toMatchObject({ down_mbps: 10 });
        expect(findProxy(singbox, 'Invalid')).not.toHaveProperty('up_mbps');
        findProxy(singbox, 'Hy2').hop_interval = '2m';
        const clash = await build('clash', JSON.stringify(singbox.config));
        expect(findProxy(clash, 'Hy2')).toMatchObject({ ports: '443,5000-5010', up: 1500, 'hop-interval': 120 });
        expect(findProxy(clash, 'Invalid')).toMatchObject({ down: 10 });
    });

    it('emits Surge hopping only on unchained Hy2 nodes', async () => {
        const hy2 = { type: 'hysteria2', server: 'hy.example', password, tls: { enabled: true, cert_fingerprint: fp },
            server_ports: ['443:443', '5000:5010'], hop_interval: '2m' };
        const input = JSON.stringify({ outbounds: [singboxSS('Entry', 'entry.example'),
            { ...hy2, tag: 'Hopping' }, { ...hy2, tag: 'Chained', detour: 'Entry' }] });
        const result = await build('surge', input);
        expect(findProxy(result, 'Hopping')).toContain('hysteria2, hy.example, 443');
        expect(findProxy(result, 'Hopping')).toContain('port-hopping=443;5000-5010, port-hopping-interval=120');
        expect(findProxy(result, 'Chained')).not.toContain('port-hopping');
        expectChain(result, 'Chained', 'Entry');
    });

    it.each([
        [{ down_mbps: 250 }, 250], [{ down_mbps: '0.25 Gbps' }, 250], [{ down: '250' }, 250],
        [{ down: 1, down_mbps: 250 }, 1], [{ down_mbps: 0 }, undefined], [{ down_mbps: -1 }, undefined],
        [{ down_mbps: 'invalid' }, undefined], [{}, undefined]
    ])('normalizes Surge Hy2 download bandwidth from %j', async (bandwidth, expected) => {
        const input = JSON.stringify({ outbounds: [{ type: 'hysteria2', tag: 'Hy2', server: 'hy.example', server_port: 443, password, ...bandwidth }] });
        const result = await build('surge', input);
        const proxy = findProxy(result, 'Hy2');
        if (expected !== undefined) expect(proxy).toMatch(new RegExp(`, download-bandwidth=${expected}$`));
        else expect(proxy).not.toContain('download-bandwidth');
    });

    it('uses each target’s native TUIC v5 fields', async () => {
        const uri = `tuic://${uuid}:${password}@tuic.example:443?sni=quic.example&alpn=h3,h3-29&insecure=1&congestion_control=bbr&udp_relay_mode=native&zero-rtt=true&disable-sni=false&fast-open=true&flow=legacy#TUIC`;
        const [clash, singbox, surge] = await Promise.all(clients.map(client => build(client, uri)));
        expect(findProxy(clash, 'TUIC')).toMatchObject({ 'reduce-rtt': true, 'disable-sni': false, 'fast-open': true });
        expect(findProxy(clash, 'TUIC')).not.toHaveProperty('zero-rtt');
        const node = findProxy(singbox, 'TUIC');
        expect(node).toMatchObject({ zero_rtt_handshake: true, tls: { disable_sni: false, alpn: ['h3', 'h3-29'] } });
        for (const field of ['disable_sni', 'zero_rtt', 'reduce_rtt', 'fast_open', 'flow']) expect(node).not.toHaveProperty(field);
        expect(findProxy(surge, 'TUIC')).toBe(`TUIC = tuic-v5, tuic.example, 443, password=${password}, uuid=${uuid}, sni=quic.example, skip-cert-verify=true, congestion-controller=bbr, udp-relay-mode=native, alpn="h3,h3-29"`);
        const mihomoRoundTrip = await build('clash', JSON.stringify(singbox.config));
        expect(findProxy(mihomoRoundTrip, 'TUIC')).toMatchObject({ 'reduce-rtt': true, 'disable-sni': false });
    });

    it.each([{ token: 'v4-token' }, { uuid, password: '' }, { uuid: '', password }])('prunes Surge TUIC without v5 credentials %j', async credentials => {
        const input = JSON.stringify({ outbounds: [
            { type: 'tuic', tag: 'Invalid', server: 'tuic.example', server_port: 443, ...credentials },
            singboxGroup('Imported', 'Invalid'), singboxSS('Dependent', 'exit.example', 'Imported'),
            singboxSS('Keep', 'keep.example')
        ] });
        const result = await build('surge', input);
        expect(result.text).toContain('# Invalid - Unsupported proxy type: tuic');
        expect(findProxy(result, 'Invalid')).toBeUndefined();
        expect(findProxy(result, 'Dependent')).toBeUndefined();
        expect(result.groups.some(group => group?.name === 'Imported')).toBe(false);
        expect(findProxy(result, 'Keep')).toBeDefined();
    });

    it('emits integer AnyTLS durations for Mihomo and serializes v2ray-plugin mux for sing-box', async () => {
        const input = JSON.stringify({ outbounds: [
            { type: 'anytls', tag: 'AnyTLS', server: 'anytls.example', server_port: 443, password,
                tls: { enabled: true }, idle_session_check_interval: '30s', idle_session_timeout: '2m', min_idle_session: 2 },
            { type: 'anytls', tag: 'Hourly', server: 'hourly.example', server_port: 443, password,
                tls: { enabled: true }, idle_session_check_interval: '1h' }
        ] });
        const clash = await build('clash', input);
        expect(findProxy(clash, 'AnyTLS')).toMatchObject({ 'idle-session-check-interval': 30, 'idle-session-timeout': 120, 'min-idle-session': 2 });
        expect(findProxy(clash, 'Hourly')).toMatchObject({ 'idle-session-check-interval': 3600 });
        const ss = yaml.dump({ proxies: [{ ...clashSS('WebSocket', 'ss.example'), plugin: 'v2ray-plugin', 'plugin-opts': { mux: true, tls: true } }] });
        const singbox = await build('singbox', ss);
        expect(findProxy(singbox, 'WebSocket').plugin_opts).toBe('mux=1;tls');
    });

    it('skips Hysteria v1 without mapping it to Hysteria 2', async () => {
        const input = yaml.dump({ proxies: [clashSS('Keep', 'keep.example'),
            { name: 'Old', type: 'hysteria', server: 'old.example', port: 443, auth: 'fixture' }] });
        const singbox = await build('singbox', input);
        expect(singbox.proxies.map(node => node.tag)).toEqual(['Keep']);
        const surge = await build('surge', input);
        expect(surge.text).toContain('# Old - Unsupported proxy type: hysteria');
        expect(surge.proxies).toHaveLength(1);
    });

    it('writes all nonblank Surge WebSocket headers and formats ALPN without fake path values', async () => {
        const input = JSON.stringify({ outbounds: [
            { type: 'trojan', tag: 'WebSocket', server: 'ws.example', server_port: 443, password, alpn: ['h2', 'http/1.1'],
                transport: { type: 'ws', headers: { host: ['', 'front.example', 'unused.example'], 'X-Token': 'abc:def', 'X-Count': 0, Empty: ' ', ' ': 'ignored' } } },
            { type: 'trojan', tag: 'Single', server: 'single.example', server_port: 443, password, tls: { enabled: true, alpn: ['h2'] }, alpn: ['h3'] }
        ] });
        const result = await build('surge', input);
        expect(findProxy(result, 'WebSocket')).toContain('ws=true, ws-headers=Host:front.example|X-Token:abc:def|X-Count:0, alpn="h2,http/1.1"');
        expect(findProxy(result, 'WebSocket')).not.toContain('ws-path');
        expect(findProxy(result, 'Single')).toMatch(/, alpn=h2$/);
    });

    it('preserves pasted Reality nodes through deduplication and user group merging', async () => {
        const option = 'support-x25519mlkem768';
        const reality = { name: 'Default', type: 'vless', server: 'reality.example', port: 443, uuid, tls: true,
            'reality-opts': { 'public-key': 'fixture-key' } };
        const explicit = (name, value) => ({ ...reality, name, 'reality-opts': { ...reality['reality-opts'], [option]: value } });
        const input = yaml.dump({
            proxies: [reality, explicit('Explicit', true), explicit('Disabled', false)],
            'proxy-groups': [clashGroup('User Reality', 'Explicit', 'Disabled')],
            'proxy-providers': { local: { type: 'inline', payload: [{ ...reality, name: 'Payload' }] } }
        });
        const result = await build('clash', input);
        expect(result.proxies.map(node => [node.name, node['reality-opts'][option]])).toEqual([
            ['Default', true], ['Explicit', true], ['Disabled', false]
        ]);
        expectMembers(result, 'User Reality', ['Explicit', 'Disabled']);
        expect(Object.keys(result.config['proxy-providers'])).toEqual(['local']);
        expect(result.config['proxy-providers'].local.payload[0]['reality-opts'][option]).toBe(true);
        expectNoSourceMetadata(result);
    });

    it('inlines a remote proxy-only YAML solely because a Reality node needs the default', async () => {
        const input = stubSubscriptions({ 'https://reality.example/proxies': yaml.dump({ proxies: [
            { name: 'Remote', type: 'vless', server: 'reality.example', port: 443, uuid, tls: true,
                'reality-opts': { 'public-key': 'fixture-key' } }
        ] }) });
        const result = await build('clash', input);
        expect(result.config).not.toHaveProperty('proxy-providers');
        expect(findProxy(result, 'Remote')['reality-opts']['support-x25519mlkem768']).toBe(true);
    });
});
