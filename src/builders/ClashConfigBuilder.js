import { createHash } from 'node:crypto';
import yaml from 'js-yaml';
import { CLASH_CONFIG, generateClashRuleSets, getOutbounds, normalizeCustomRules, DIRECT_DEFAULT_RULES } from '../config/index.js';
import { BaseConfigBuilder } from './BaseConfigBuilder.js';
import { deepCopy, groupProxiesByCountry, buildCountryNameFilter, normalizeHysteria2PortRanges } from '../utils.js';
import { addProxyWithDedup, durationSeconds } from './helpers/proxyHelpers.js';
import { buildSelectorMembers, buildNodeSelectMembers, buildCustomRuleMembers, uniqueNames } from './helpers/groupBuilder.js';
import { emitClashRules, getClashDnsRuleSetReferences, getClashDynamicMemberTargets, getClashFakeIpFilterMergeState, getClashProviderDialers, hasUsableClashProvider, isConfigMapping, isValidClashProxy, mapClashDnsRuleSets, pruneClashNameserverPolicy, rewriteClashProviderDialers, sanitizeClashProxyGroups } from './helpers/clashConfigUtils.js';
import { addCycleFreeMembers, findGroupByName, normalizeGroupName, findGroupIndexByName } from './helpers/groupNameUtils.js';
import { hasSurgeDynamicMembers } from '../parsers/subscription/subscriptionContentParser.js';
import { InvalidConfigError } from '../services/errors.js';
import { DEFAULT_UI_DOWNLOAD_URL } from '../config/ruleUrls.js';
import { hasCustomRuleMatcher, hasProtocolCondition } from '../config/ruleGenerators.js';
import mihomoContract from '../config/mihomo-contract.json' with { type: 'json' };

function getClashUdpValue(proxy, defaultEnabled = true) {
    if (typeof proxy?.udp !== 'undefined') {
        return proxy.udp;
    }
    return defaultEnabled;
}

const MIHOMO_DYNAMIC_MEMBER_FIELDS = ['include-all', 'include-all-proxies', 'include-all-providers'];
const MIHOMO_DYNAMIC_FILTER_FIELDS = ['filter', 'exclude-filter', 'exclude-type'];
const MIHOMO_DYNAMIC_FIELDS = [...MIHOMO_DYNAMIC_MEMBER_FIELDS, ...MIHOMO_DYNAMIC_FILTER_FIELDS];
const VALID_CLASH_GROUP_TYPES = new Set(['select', 'url-test', 'fallback', 'load-balance']);
const CLASH_GROUP_TEST_FIELDS = ['url', 'interval', 'lazy', 'tolerance', 'strategy', 'timeout', 'max-failed-times', 'expected-status'];
const providerGraphKey = name => `\0provider:${encodeURIComponent(name)}`;
const proxyGraphKey = name => `\0proxy:${encodeURIComponent(name)}`;
const WINDOWS_RESERVED_FILENAME = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;

function normalizeRuleProviderPath(rawPath) {
    const normalized = rawPath.trim().replaceAll('\\', '/');
    const leadingSlash = normalized.startsWith('/');
    const parts = [];
    for (const segment of normalized.split('/')) {
        if (!segment || segment === '.') continue;
        if (segment === '..' && parts.length > 0 && parts.at(-1) !== '..') parts.pop();
        else parts.push(segment);
    }
    return `${leadingSlash ? '/' : ''}${parts.join('/')}`;
}

function sanitizeRuleProviderFilename(name) {
    const cleaned = String(name ?? '')
        .replace(/[<>:"/\\|?*\x00-\x1f]/g, '_')
        .replace(/[. ]+$/g, '')
        .trim();
    if (!cleaned || WINDOWS_RESERVED_FILENAME.test(cleaned)) {
        return cleaned ? `${cleaned}_` : 'rule-provider';
    }
    return cleaned;
}

function getClashHttpRuleProviderPath(provider) {
    if (provider?.type !== 'http') return null;
    if (typeof provider.path === 'string' && provider.path.trim()) return provider.path;
    if (typeof provider.url === 'string' && provider.url) {
        // Mihomo stores path-less HTTP rule-providers under <HomeDir>/rules/<md5(url)>.
        return `./rules/${createHash('md5').update(provider.url).digest('hex')}`;
    }
    return null;
}

function hasMihomoDynamicMembers(group, { hasProxies = true, hasProviders = true } = {}) {
    if (group?.['include-all'] && (hasProxies || hasProviders)) return true;
    if (group?.['include-all-proxies'] && hasProxies) return true;
    if (group?.['include-all-providers'] && hasProviders) return true;
    return false;
}

const COMMON_TRANSPORTS = ['tcp', 'ws', 'grpc', 'http', 'h2'];
const TROJAN_TRANSPORTS = ['tcp', 'ws', 'grpc'];
const VLESS_TRANSPORTS = [...COMMON_TRANSPORTS, 'xhttp'];

function assertMihomoConvertible(proxy) {
    if (proxy.type === 'hysteria2' && (proxy.recv_window_conn !== undefined || proxy.fast_open === true)) {
        throw new InvalidConfigError('Hysteria2 recv_window_conn/fast-open URI options are not supported by the pinned Mihomo contract; use native current-format options');
    }

    const transport = proxy.transport?.type;
    const allowed = proxy.type === 'trojan' ? TROJAN_TRANSPORTS : proxy.type === 'vless' ? VLESS_TRANSPORTS : COMMON_TRANSPORTS;
    if (transport && !allowed.includes(transport)) {
        throw new InvalidConfigError(`Unsupported URI transport: ${transport}; use native Mihomo YAML`);
    }
}

function ensureRealityMlkemDefault(realityOpts) {
    if (
        realityOpts &&
        typeof realityOpts === 'object' &&
        !Array.isArray(realityOpts) &&
        realityOpts['public-key'] &&
        realityOpts['support-x25519mlkem768'] == null
    ) {
        // Modern Xray-core Reality servers reject handshakes without X25519MLKEM768 unless explicitly disabled.
        realityOpts['support-x25519mlkem768'] = true;
    }
}

function applyRealityMlkemDefaultToProxy(proxy) {
    if (!proxy || typeof proxy !== 'object') return;
    ensureRealityMlkemDefault(proxy['reality-opts']);
    ensureRealityMlkemDefault(proxy['xhttp-opts']?.['download-settings']?.['reality-opts']);
}

function applyRealityMlkemDefaults(config) {
    // Apply after deduplication and group merging so nodes differing only in an explicit true keep distinct group references.
    if (Array.isArray(config.proxies)) {
        config.proxies.forEach(applyRealityMlkemDefaultToProxy);
    }
    const providers = config['proxy-providers'];
    if (providers && typeof providers === 'object' && !Array.isArray(providers)) {
        const updatedProviders = { ...providers };
        for (const [name, provider] of Object.entries(providers)) {
            if (provider?.type === 'inline' && Array.isArray(provider.payload)) {
                const copiedProvider = deepCopy(provider);
                copiedProvider.payload.forEach(applyRealityMlkemDefaultToProxy);
                updatedProviders[name] = copiedProvider;
            }
        }
        config['proxy-providers'] = updatedProviders;
    }
}

function buildClashRealityOpts(reality) {
    if (!reality?.enabled) return undefined;
    return {
        'public-key': reality.public_key,
        'short-id': reality.short_id,
        'support-x25519mlkem768': reality.support_x25519mlkem768,
    };
}

function toClashHttpOpts(transport) {
    const { method = 'GET', path, headers, host } = transport;
    const httpHeaders = { ...headers };
    if (host?.length && !Object.keys(httpHeaders).some(key => key.toLowerCase() === 'host')) {
        httpHeaders.Host = host;
    }
    return {
        method,
        path: Array.isArray(path) ? path : [path || '/'],
        ...(Object.keys(httpHeaders).length ? { headers: httpHeaders } : {}),
    };
}

const MIHOMO_XHTTP_EXTRA_FIELDS = {
    noGRPCHeader: 'no-grpc-header',
    xPaddingBytes: 'x-padding-bytes',
    scMaxEachPostBytes: 'sc-max-each-post-bytes',
    scMinPostsIntervalMs: 'sc-min-posts-interval-ms',
    headers: 'headers',
};

function toClashXhttpOpts({ type, extra, ...options }) {
    const opts = Object.fromEntries(Object.entries(options).filter(([, value]) => value !== undefined));
    if (extra !== undefined) {
        for (const [key, value] of Object.entries(extra)) {
            if (!Object.hasOwn(MIHOMO_XHTTP_EXTRA_FIELDS, key)) {
                throw new InvalidConfigError(`Unsupported XHTTP extra field: ${key}; use native Mihomo YAML`);
            }
            opts[MIHOMO_XHTTP_EXTRA_FIELDS[key]] = value;
        }
    }
    return opts;
}

export class ClashConfigBuilder extends BaseConfigBuilder {
    proxyDetourField = 'dialer-proxy';

    constructor(inputString, selectedRules = undefined, customRules, baseConfig, lang, userAgent, groupByCountry = false, enableClashUI, externalController, externalUiDownloadUrl, includeAutoSelect = false) {
        if (!baseConfig) {
            baseConfig = CLASH_CONFIG;
        }
        super(inputString, baseConfig, lang, userAgent, groupByCountry, includeAutoSelect, selectedRules);
        this.strictInput = true;
        this.subscriptionTarget = 'mihomo';
        this.customRules = normalizeCustomRules(customRules);
        this.countryGroupNames = [];
        this.manualGroupName = null;
        this.createdNodeSelectGroup = false;
        this.baseRuleProviders = deepCopy(this.config['rule-providers'] ?? {});
        this.baseDnsReferences = getClashDnsRuleSetReferences(this.config.dns);
        this.enableClashUI = enableClashUI;
        this.externalController = externalController;
        this.externalUiDownloadUrl = externalUiDownloadUrl;
    }

    getSupportedConfigFormat() {
        return 'yamlConfig';
    }

    applyConfigOverrides(overrides, sourceType = null, source) {
        if (!overrides || (sourceType != null && sourceType !== this.getSupportedConfigFormat())) {
            super.applyConfigOverrides(overrides, sourceType, source);
            return;
        }

        const dns = overrides.dns;
        const blockedRuleProviders = overrides['rule-providers'];
        if (isConfigMapping(dns) && isConfigMapping(blockedRuleProviders)) {
            // A DNS matcher must not bind to an unrelated generated provider with the same name.
            overrides = { ...overrides, dns: mapClashDnsRuleSets(dns, name =>
                Object.hasOwn(blockedRuleProviders, name) ? undefined : name) };
        }
        if (Object.hasOwn(overrides, 'dns')) {
            const incomingDns = overrides.dns;
            if (!isConfigMapping(incomingDns)) this.baseDnsReferences.clear();
            else {
                const { modeChanged, replaceFilter } = getClashFakeIpFilterMergeState(this.config.dns, incomingDns);
                if (modeChanged) this.baseDnsReferences.get('fake-ip-filter')?.clear();
                for (const [field, references] of this.baseDnsReferences) {
                    if (!Object.hasOwn(incomingDns, field)) continue;
                    const incoming = incomingDns[field];
                    if (field === 'fake-ip-filter' && Array.isArray(incoming) && !replaceFilter) continue;
                    if (field === 'nameserver-policy' && (isConfigMapping(incoming) || incoming === null)) {
                        for (const key of Object.keys(incoming ?? {})) references.delete(key);
                    } else {
                        references.clear();
                    }
                }
            }
        }

        const previousProviders = this.config['proxy-providers'];
        super.applyConfigOverrides(overrides, sourceType, source);
        if (source && isConfigMapping(overrides['proxy-providers'])) {
            const accepted = this.config['proxy-providers'];
            source.providers = Object.keys(overrides['proxy-providers']).flatMap(name => {
                const provider = accepted[name];
                return isConfigMapping(provider) && provider !== previousProviders?.[name] ? [provider] : [];
            });
        }
    }

    rewriteSourceReferences(source, resolveName) {
        super.rewriteSourceReferences(source, resolveName);
        for (const provider of source.providers ?? []) rewriteClashProviderDialers(provider, resolveName);
    }

    /**
     * Check if subscription format is compatible for use as Clash proxy-provider
     * @param {'clash'|'singbox'|'unknown'} format - Detected subscription format
     * @returns {boolean} - True if format is Clash YAML
     */
    isCompatibleProviderFormat(format) {
        return format === 'clash';
    }

    /**
     * Generate proxy-providers configuration from collected URLs
     * @returns {object} - proxy-providers object
     */
    generateProxyProviders() {
        const providers = {};
        const existingProviders = this.getExistingProviderNames();
        this.getAutoProviderDescriptors(existingProviders).forEach(({ name, url }) => {
            providers[name] = {
                type: 'http',
                url: url,
                path: `./proxy_providers/${name}.yaml`,
                interval: 3600,
                header: { 'User-Agent': [this.userAgent || `mihomo/${mihomoContract.version}`] },
                'health-check': {
                    enable: true,
                    url: 'https://www.gstatic.com/generate_204',
                    interval: 300,
                    timeout: 5000,
                    lazy: true
                }
            };
        });
        return providers;
    }

    /**
     * Get list of provider names
     * @returns {string[]} - Array of provider names
     */
    getProviderNames() {
        return this.getAutoProviderDescriptors(this.getExistingProviderNames()).map(provider => provider.name);
    }

    getExistingProviderNames() {
        return this.config?.['proxy-providers'] && typeof this.config['proxy-providers'] === 'object'
            ? Object.keys(this.config['proxy-providers'])
            : [];
    }

    /**
     * Get all provider names (user-defined + auto-generated)
     * @returns {string[]} - Array of provider names
     */
    getAllProviderNames() {
        const existingProviders = this.getExistingProviderNames();
        const autoProviders = this.getProviderNames();
        return [...new Set([...existingProviders, ...autoProviders])];
    }

    hasSourceGroupDynamicMembers(group) {
        const providerNames = this.getAllProviderNames();
        return (Array.isArray(group.use) && group.use.some(name => providerNames.includes(name))) ||
            hasMihomoDynamicMembers(group, { hasProviders: providerNames.length > 0 });
    }

    getProxies() {
        return this.config.proxies || [];
    }

    getProxyName(proxy) {
        return proxy.name;
    }

    convertProxy(proxy) {
        if (proxy.type === 'mihomo-native') return deepCopy(proxy.node);
        assertMihomoConvertible(proxy);
        const transport = proxy.transport;
        const identity = {
            name: proxy.tag,
            ...(typeof proxy.detour === 'string' && proxy.detour.trim() ? { 'dialer-proxy': proxy.detour } : {})
        };
        switch (proxy.type) {
            case 'shadowsocks':
                return {
                    ...identity,
                    type: 'ss',
                    server: proxy.server,
                    port: proxy.server_port,
                    cipher: proxy.method,
                    password: proxy.password,
                    udp: getClashUdpValue(proxy),
                    ...(proxy.plugin ? { plugin: proxy.plugin } : {}),
                    ...(proxy.plugin_opts ? { 'plugin-opts': proxy.plugin_opts } : {})
                };
            case 'vmess':
                return {
                    ...identity,
                    type: proxy.type,
                    server: proxy.server,
                    port: proxy.server_port,
                    uuid: proxy.uuid,
                    alterId: proxy.alter_id ?? 0,
                    cipher: proxy.security,
                    tls: proxy.tls?.enabled || false,
                    'client-fingerprint': proxy.tls?.utls?.fingerprint,
                    servername: proxy.tls?.server_name || '',
                    ...(proxy.alpn || proxy.tls?.alpn ? { alpn: proxy.alpn || proxy.tls.alpn } : {}),
                    ...(proxy.packet_encoding ? { 'packet-encoding': proxy.packet_encoding } : {}),
                    tfo: proxy.tcp_fast_open,
                    'skip-cert-verify': !!proxy.tls?.insecure,
                    network: proxy.transport?.type || proxy.network || 'tcp',
                    'ws-opts': proxy.transport?.type === 'ws'
                        ? {
                            path: proxy.transport.path,
                            headers: proxy.transport.headers
                        }
                        : undefined,
                    'http-opts': transport?.type === 'http' ? toClashHttpOpts(transport) : undefined,
                    'grpc-opts': proxy.transport?.type === 'grpc'
                        ? {
                            'grpc-service-name': proxy.transport.service_name
                        }
                        : undefined,
                    'h2-opts': proxy.transport?.type === 'h2'
                        ? {
                            path: proxy.transport.path,
                            host: proxy.transport.host
                        }
                        : undefined,
                    udp: getClashUdpValue(proxy)
                };
            case 'vless':
                return {
                    ...identity,
                    type: proxy.type,
                    server: proxy.server,
                    port: proxy.server_port,
                    uuid: proxy.uuid,
                    ...(proxy.encryption ? { encryption: proxy.encryption } : {}),
                    tls: proxy.tls?.enabled || false,
                    'client-fingerprint': proxy.tls?.utls?.fingerprint,
                    servername: proxy.tls?.server_name || '',
                    network: proxy.transport?.type || 'tcp',
                    'http-opts': transport?.type === 'http' ? toClashHttpOpts(transport) : undefined,
                    'h2-opts': transport?.type === 'h2' ? { path: transport.path, host: transport.host } : undefined,
                    'xhttp-opts': transport?.type === 'xhttp' ? toClashXhttpOpts(transport) : undefined,
                    'ws-opts': proxy.transport?.type === 'ws' ? {
                        path: proxy.transport.path,
                        headers: proxy.transport.headers
                    } : undefined,
                    'reality-opts': buildClashRealityOpts(proxy.tls?.reality),
                    'grpc-opts': proxy.transport?.type === 'grpc' ? {
                        'grpc-service-name': proxy.transport.service_name,
                    } : undefined,
                    tfo: proxy.tcp_fast_open,
                    'skip-cert-verify': !!proxy.tls?.insecure,
                    udp: getClashUdpValue(proxy),
                    ...(proxy.alpn || proxy.tls?.alpn ? { alpn: proxy.alpn || proxy.tls.alpn } : {}),
                    ...(proxy.packet_encoding ? { 'packet-encoding': proxy.packet_encoding } : {}),
                    'flow': proxy.flow ?? undefined,
                };
            case 'hysteria2': {
                const ports = normalizeHysteria2PortRanges(proxy.ports ?? proxy.server_ports);
                const hopInterval = durationSeconds(proxy.hop_interval);
                return {
                    ...identity,
                    type: proxy.type,
                    server: proxy.server,
                    port: proxy.server_port ?? (ports ? Number(ports.split(/[-,]/, 1)[0]) : undefined),
                    ...(ports ? { ports } : {}),
                    obfs: proxy.obfs?.type,
                    'obfs-password': proxy.obfs?.password,
                    password: proxy.password,
                    up: proxy.up ?? proxy.up_mbps,
                    down: proxy.down ?? proxy.down_mbps,
                    sni: proxy.tls?.server_name || '',
                    'skip-cert-verify': !!proxy.tls?.insecure,
                    ...(proxy.tls?.cert_fingerprint ? { fingerprint: proxy.tls.cert_fingerprint } : {}),
                    ...(hopInterval !== undefined ? { 'hop-interval': hopInterval } : {}),
                    ...(proxy.alpn || proxy.tls?.alpn ? { alpn: proxy.alpn || proxy.tls.alpn } : {}),
                };
            }
            case 'trojan':
                return {
                    ...identity,
                    type: proxy.type,
                    server: proxy.server,
                    port: proxy.server_port,
                    password: proxy.password,
                    cipher: proxy.security,
                    tls: proxy.tls?.enabled || false,
                    'client-fingerprint': proxy.tls?.utls?.fingerprint,
                    sni: proxy.tls?.server_name || '',
                    network: proxy.transport?.type || 'tcp',
                    'ws-opts': proxy.transport?.type === 'ws' ? {
                        path: proxy.transport.path,
                        headers: proxy.transport.headers
                    } : undefined,
                    'reality-opts': buildClashRealityOpts(proxy.tls?.reality),
                    'grpc-opts': proxy.transport?.type === 'grpc' ? {
                        'grpc-service-name': proxy.transport.service_name,
                    } : undefined,
                    tfo: proxy.tcp_fast_open,
                    'skip-cert-verify': !!proxy.tls?.insecure,
                    ...(proxy.alpn || proxy.tls?.alpn ? { alpn: proxy.alpn || proxy.tls.alpn } : {}),
                    'flow': proxy.flow ?? undefined,
                    udp: getClashUdpValue(proxy),
                };
            case 'tuic': {
                const disableSni = proxy.tls?.disable_sni ?? proxy.disable_sni;
                const reduceRtt = proxy.reduce_rtt ?? proxy.zero_rtt_handshake ?? proxy.zero_rtt;
                return {
                    ...identity,
                    type: proxy.type,
                    server: proxy.server,
                    port: proxy.server_port,
                    uuid: proxy.uuid,
                    password: proxy.password,
                    'congestion-controller': proxy.congestion_control,
                    'skip-cert-verify': !!proxy.tls?.insecure,
                    ...(disableSni !== undefined ? { 'disable-sni': disableSni } : {}),
                    ...(proxy.tls?.alpn ? { alpn: proxy.tls.alpn } : {}),
                    'sni': proxy.tls?.server_name,
                    'udp-relay-mode': proxy.udp_relay_mode || 'native',
                    ...(reduceRtt !== undefined ? { 'reduce-rtt': reduceRtt } : {}),
                    ...(proxy.fast_open !== undefined ? { 'fast-open': proxy.fast_open } : {}),
                };
            }
            case 'anytls': {
                const idleSessionCheckInterval = durationSeconds(proxy['idle-session-check-interval'] ?? proxy.idle_session_check_interval);
                const idleSessionTimeout = durationSeconds(proxy['idle-session-timeout'] ?? proxy.idle_session_timeout);
                const minIdleSession = proxy['min-idle-session'] ?? proxy.min_idle_session;
                return {
                    ...identity,
                    type: 'anytls',
                    server: proxy.server,
                    port: proxy.server_port,
                    password: proxy.password,
                    udp: getClashUdpValue(proxy),
                    ...(proxy.tls?.utls?.fingerprint ? { 'client-fingerprint': proxy.tls.utls.fingerprint } : {}),
                    ...(proxy.tls?.server_name ? { sni: proxy.tls.server_name } : {}),
                    ...(proxy.tls?.insecure !== undefined ? { 'skip-cert-verify': !!proxy.tls.insecure } : {}),
                    ...(proxy.tls?.alpn ? { alpn: proxy.tls.alpn } : {}),
                    ...(idleSessionCheckInterval !== undefined ? { 'idle-session-check-interval': idleSessionCheckInterval } : {}),
                    ...(idleSessionTimeout !== undefined ? { 'idle-session-timeout': idleSessionTimeout } : {}),
                    ...(minIdleSession !== undefined ? { 'min-idle-session': minIdleSession } : {}),
                };
            }
            default:
                throw new InvalidConfigError(`Protocol ${proxy.type} has no verified Mihomo conversion`);
        }
    }

    addProxyToConfig(proxy) {
        this.config.proxies = this.config.proxies || [];
        return addProxyWithDedup(this.config.proxies, proxy, {
            getName: (item) => item?.name,
            setName: (item, name) => {
                if (item) item.name = name;
            },
            isSame: (a = {}, b = {}) => {
                const { name: _name, ...restOfProxy } = b;
                const { name: __name, ...restOfExisting } = a;
                return JSON.stringify(restOfProxy) === JSON.stringify(restOfExisting);
            }
        });
    }

    hasProxyGroup(name) {
        return Boolean(findGroupByName(this.config['proxy-groups'], name));
    }

    resolveGroupName(name) {
        const groups = this.config['proxy-groups'];
        if (groups?.some(group => group?.name === name)) return name;
        return findGroupByName(groups, name)?.name ?? name;
    }

    hasSelectableSources(proxyList = []) {
        return uniqueNames(proxyList).length > 0 || this.getAllProviderNames().length > 0;
    }

    shouldIncludeAutoSelectGroup(proxyList = []) {
        return this.includeAutoSelect && this.hasSelectableSources(proxyList);
    }

    resolveClashGraphTarget(name, groups = this.config['proxy-groups'] ?? []) {
        if (typeof name !== 'string') return name;
        if (groups.some(group => group?.name === name)) return normalizeGroupName(name);
        if (this.getProxies().some(proxy => proxy?.name === name)) return proxyGraphKey(name);
        return normalizeGroupName(name);
    }

    addProxyDependencies(graph, groups = this.config['proxy-groups'] ?? []) {
        for (const proxy of this.getProxies()) {
            const detour = this.getProxyDetour(proxy);
            if (!detour) continue;
            const key = proxyGraphKey(this.getProxyName(proxy));
            if (!graph.has(key)) graph.set(key, new Set());
            graph.get(key).add(this.resolveClashGraphTarget(detour, groups));
        }
        return graph;
    }

    addDynamicGroupDependencies(graph, group, groups = this.config['proxy-groups'] ?? []) {
        if (!group?.name) return;
        const { proxies, providers, dialers } = getClashDynamicMemberTargets(
            group,
            this.getProxies(),
            this.getAllProviderNames(),
            this.config['proxy-providers'] ?? {}
        );
        if (proxies.length === 0 && providers.length === 0 && dialers.length === 0) return;
        const source = normalizeGroupName(group.name);
        const edges = graph.get(source) ?? new Set();
        graph.set(source, edges);
        // Dynamic proxy targets come directly from config.proxies and must always bind to proxy vertices.
        for (const proxyName of proxies) edges.add(proxyGraphKey(proxyName));
        for (const providerName of providers) edges.add(providerGraphKey(providerName));
        for (const dialerTarget of dialers) edges.add(this.resolveClashGraphTarget(dialerTarget, groups));
    }

    rebuildGroupGraphEdges(graph, group, groups = this.config['proxy-groups'] ?? []) {
        if (!group?.name) return;
        const source = normalizeGroupName(group.name);
        const edges = new Set(Array.isArray(group.proxies)
            ? group.proxies.map(name => this.resolveClashGraphTarget(name, groups))
            : []);
        const providerNames = new Set(this.getAllProviderNames());
        if (Array.isArray(group.use)) {
            for (const name of group.use) {
                if (providerNames.has(name)) edges.add(providerGraphKey(name));
            }
        }
        graph.set(source, edges);
        this.addDynamicGroupDependencies(graph, group, groups);
    }

    buildClashDependencyGraph(groups) {
        const graph = new Map();
        const allGroups = [...(this.config['proxy-groups'] ?? []), ...groups];
        this.addProxyDependencies(graph, allGroups);
        const providers = this.config['proxy-providers'] ?? {};
        for (const [name, provider] of Object.entries(providers)) {
            graph.set(providerGraphKey(name), new Set(
                getClashProviderDialers(provider).map(target => this.resolveClashGraphTarget(target, allGroups))
            ));
        }
        for (const group of groups) {
            this.rebuildGroupGraphEdges(graph, group, allGroups);
        }
        return graph;
    }

    selectCycleFreeTargets(graph, groupName, candidates, groups = this.config['proxy-groups'] ?? [], droppedGroups = new Set()) {
        const entries = candidates.map(name => ({ name, key: this.resolveClashGraphTarget(name, groups) }));
        const allowedKeys = new Set(this.selectCountryGroupMembers(graph, groupName, entries.map(({ key }) => key), droppedGroups));
        return entries.filter(({ key }) => allowedKeys.has(key)).map(({ name }) => name);
    }

    selectCycleFreeProviders(graph, groupName, candidates) {
        const namesByKey = new Map(candidates.map(name => [providerGraphKey(name), name]));
        return addCycleFreeMembers(graph, groupName, [...namesByKey.keys()]).map(key => namesByKey.get(key));
    }

    addSelectors() {
        const baseGroups = new Set(this.config['proxy-groups'] ?? []);
        this.addSystemGroups();
        const groups = this.config['proxy-groups'];
        const generated = groups.filter(group => !baseGroups.has(group));
        const graph = this.buildClashDependencyGraph([...baseGroups]);
        const groupNames = new Set(groups.map(group => group?.name));
        const generatedProviders = new Map(generated.map(group => [group, group.use ?? []]));
        for (const group of generated) delete group.use;

        // Register mandatory dynamic edges from pending imported groups before system selectors accept chained nodes.
        const dynamicOpts = {
            hasProxies: this.getProxies().length > 0,
            hasProviders: this.getAllProviderNames().length > 0
        };
        const allKnownGroups = [...groups, ...(this.pendingUserProxyGroups ?? [])];
        const previewDynamicState = new Map();
        for (const baseGroup of baseGroups) {
            const norm = normalizeGroupName(baseGroup?.name);
            if (norm) previewDynamicState.set(norm, { ...baseGroup });
        }
        for (const userGroup of this.pendingUserProxyGroups ?? []) {
            const norm = normalizeGroupName(userGroup?.name);
            if (!norm) continue;
            const hasDynamicUpdate = MIHOMO_DYNAMIC_FIELDS.some(field => Object.hasOwn(userGroup, field));
            if (previewDynamicState.has(norm)) {
                if (hasDynamicUpdate) {
                    const updated = { ...previewDynamicState.get(norm) };
                    for (const field of MIHOMO_DYNAMIC_FIELDS) {
                        if (Object.hasOwn(userGroup, field)) updated[field] = userGroup[field];
                    }
                    previewDynamicState.set(norm, updated);
                    this.rebuildGroupGraphEdges(graph, updated, allKnownGroups);
                }
            } else if (!groups.some(group => normalizeGroupName(group?.name) === norm) && hasMihomoDynamicMembers(userGroup, dynamicOpts)) {
                previewDynamicState.set(norm, { ...userGroup });
                this.addDynamicGroupDependencies(graph, userGroup, allKnownGroups);
            }
        }

        // Reserve the system selectors' group-to-group paths before accepting nodes that dial through them.
        const allowedGroupMembers = new Map(generated.map(group => [group,
            new Set(this.selectCycleFreeTargets(graph, group.name, (group.proxies ?? []).filter(name => groupNames.has(name)), groups))
        ]));
        const addMembers = (group, dependencyGraph = graph, droppedGroups) => {
            if (!Array.isArray(group.proxies)) return;
            const nodes = group.proxies.filter(name => !groupNames.has(name));
            const allowed = allowedGroupMembers.get(group);
            for (const name of this.selectCycleFreeTargets(dependencyGraph, group.name, nodes, groups, droppedGroups)) allowed.add(name);
            group.proxies = group.proxies.filter(name => allowed.has(name));
        };

        const countryNames = new Set(this.countryGroupNames);
        const countryGroups = new Set(generated.filter(group => countryNames.has(group.name)));
        for (const group of generated) {
            if (!countryGroups.has(group)) addMembers(group);
        }
        if (countryGroups.size > 0) {
            const previewGroups = groups.map(group => countryGroups.has(group) ? { ...group, proxies: [] } : group);
            const preview = new Map([...graph].map(([name, members]) => [name, new Set(members)]));
            const { graph: previewGraph, droppedGroups } = this.addCountryUserGroupDependencies(preview, previewGroups,
                new Set([...groupNames].map(normalizeGroupName)), this.countryGroupNames);
            for (const group of countryGroups) {
                addMembers(group, previewGraph, droppedGroups);
                this.selectCycleFreeTargets(graph, group.name, group.proxies, groups);
            }
        }

        this.mergeUserProxyGroups(this.pendingUserProxyGroups ?? [], { graph });
        // Imported dialer groups need their original paths before system selectors can use their providers.
        for (const group of generated) {
            const candidates = [...(group.use ?? []), ...generatedProviders.get(group)];
            const providers = this.selectCycleFreeProviders(graph, group.name, candidates);
            if (providers.length > 0) group.use = providers;
            else delete group.use;
            if (!group.proxies?.length && !group.use?.length) group.proxies = ['DIRECT'];
        }
    }

    addAutoSelectGroup(proxyList) {
        if (!this.includeAutoSelect) return;
        this.config['proxy-groups'] = this.config['proxy-groups'] || [];
        const autoName = this.t('outboundNames.Auto Select');
        if (this.hasProxyGroup(autoName)) return;
        const providerNames = this.getAllProviderNames();
        if (uniqueNames(proxyList).length === 0 && providerNames.length === 0) return;

        const group = {
            name: autoName,
            type: 'url-test',
            proxies: deepCopy(uniqueNames(proxyList)),
            url: 'https://www.gstatic.com/generate_204',
            interval: 300,
            lazy: false
        };

        if (providerNames.length > 0) {
            group.use = providerNames;
        }

        this.config['proxy-groups'].push(group);
    }

    addNodeSelectGroup(proxyList) {
        this.config['proxy-groups'] = this.config['proxy-groups'] || [];
        const nodeName = this.t('outboundNames.Node Select');
        if (this.hasProxyGroup(nodeName)) return;

        const providerNames = this.getAllProviderNames();
        const includeAutoSelect = this.shouldIncludeAutoSelectGroup(proxyList);
        const providerOnly = providerNames.length > 0 && uniqueNames(proxyList).length === 0;
        const group = { type: 'select', name: nodeName };

        // Static members precede provider nodes, so DIRECT would become the default.
        if (!providerOnly || this.groupByCountry || includeAutoSelect) {
            group.proxies = buildNodeSelectMembers({
                proxyList,
                translator: key => this.resolveGroupName(this.t(key)),
                groupByCountry: this.groupByCountry,
                manualGroupName: this.manualGroupName,
                countryGroupNames: this.countryGroupNames,
                includeAutoSelect
            });
        }
        if (providerNames.length > 0) {
            group.use = providerNames;
        }

        this.config['proxy-groups'].unshift(group);
        this.createdNodeSelectGroup = true;
    }

    buildSelectGroupMembers(proxyList = []) {
        return buildSelectorMembers({
            proxyList,
            translator: key => this.resolveGroupName(this.t(key)),
            groupByCountry: this.groupByCountry,
            manualGroupName: this.manualGroupName,
            countryGroupNames: this.countryGroupNames,
            includeAutoSelect: this.shouldIncludeAutoSelectGroup(proxyList)
        });
    }

    addOutboundGroups(outbounds, proxyList) {
        outbounds.forEach(outbound => {
            if (outbound !== this.t('outboundNames.Node Select')) {
                const name = this.t(`outboundNames.${outbound}`);
                if (!this.hasProxyGroup(name)) {
                    let proxies = this.buildSelectGroupMembers(proxyList);
                    // For rules that should default to DIRECT, move DIRECT to the front
                    if (DIRECT_DEFAULT_RULES.has(outbound)) {
                        proxies = ['DIRECT', ...proxies.filter(p => p !== 'DIRECT')];
                    }
                    const group = {
                        type: "select",
                        name,
                        proxies
                    };
                    // Add 'use' field if we have proxy-providers
                    const providerNames = this.getAllProviderNames();
                    if (providerNames.length > 0) {
                        group.use = providerNames;
                    }
                    this.config['proxy-groups'].push(group);
                }
            }
        });
    }

    getCustomRuleGroupNames() {
        return this.customRules
            .filter(rule => !hasProtocolCondition(rule) && hasCustomRuleMatcher(rule))
            .filter(({ name }) => !['DIRECT', 'REJECT'].includes(name))
            .map(({ name }) => this.t(`outboundNames.${name}`));
    }

    addCustomRuleGroups(proxyList) {
        for (const name of this.getCustomRuleGroupNames()) {
            if (this.hasProxyGroup(name)) continue;
            const proxies = buildCustomRuleMembers({
                proxyList,
                translator: key => this.resolveGroupName(this.t(key)),
                manualGroupName: this.manualGroupName,
                includeAutoSelect: this.shouldIncludeAutoSelectGroup(proxyList)
            });
            const group = { type: 'select', name, proxies };
            const providerNames = this.getAllProviderNames();
            if (providerNames.length > 0) group.use = providerNames;
            this.config['proxy-groups'].push(group);
        }
    }

    addFallBackGroup(proxyList) {
        const name = this.t('outboundNames.Fall Back');
        if (this.hasProxyGroup(name)) return;
        const proxies = this.buildSelectGroupMembers(proxyList);
        const group = {
            type: "select",
            name,
            proxies
        };
        // Add 'use' field if we have proxy-providers
        const providerNames = this.getAllProviderNames();
        if (providerNames.length > 0) {
            group.use = providerNames;
        }
        this.config['proxy-groups'].push(group);
    }

    addCountryGroups() {
        const proxies = this.getProxies();
        const countryGroups = groupProxiesByCountry(proxies, {
            getName: proxy => this.getProxyName(proxy)
        });

        // Provider mode leaves no inline proxies, but mihomo can filter provider
        // members per group (`use` + `filter`), so enumerate countries from the
        // names collected at fetch time and reference the providers instead.
        const providerNames = this.getAllProviderNames();
        if (providerNames.length > 0 && this.providerNodeNames.length > 0) {
            const providerCountryGroups = groupProxiesByCountry(this.providerNodeNames, {
                getName: name => name
            });
            Object.keys(providerCountryGroups).forEach(country => {
                if (!countryGroups[country]) {
                    countryGroups[country] = { ...providerCountryGroups[country], proxies: [] };
                }
            });
        }

        const existingNames = new Set((this.config['proxy-groups'] || []).map(g => normalizeGroupName(g?.name)).filter(Boolean));

        const manualProxyNames = proxies.map(p => p?.name).filter(Boolean);
        const manualGroupName = manualProxyNames.length > 0 ? this.resolveGroupName(this.t('outboundNames.Manual Switch')) : null;
        if (manualGroupName) {
            const manualNorm = normalizeGroupName(manualGroupName);
            if (!existingNames.has(manualNorm)) {
                const group = {
                    name: manualGroupName,
                    type: 'select',
                    proxies: manualProxyNames
                };
                // Add 'use' field if we have proxy-providers
                if (providerNames.length > 0) {
                    group.use = providerNames;
                }
                this.config['proxy-groups'].push(group);
                existingNames.add(manualNorm);
            }
        }

        const countries = Object.keys(countryGroups).sort((a, b) => a.localeCompare(b)).map(country => countryGroups[country]);
        const countryGroupNames = countries.map(({ emoji, name }) => this.resolveGroupName(`${emoji} ${name}`));
        if (this.createdNodeSelectGroup) {
            const nodeName = this.resolveGroupName(this.t('outboundNames.Node Select'));
            const nodeSelectGroup = this.config['proxy-groups'].find(group => group?.name === nodeName);
            const providerOnly = providerNames.length > 0 && proxies.length === 0;
            const includeAutoSelect = this.shouldIncludeAutoSelectGroup(this.getProxyList());
            if (providerOnly && countryGroupNames.length === 0 && !manualGroupName && !includeAutoSelect) {
                // With no selectable group, a static DIRECT entry would take priority over provider nodes.
                nodeSelectGroup.use = [...new Set([...(nodeSelectGroup.use ?? []), ...providerNames])];
                delete nodeSelectGroup.proxies;
            } else if (Array.isArray(nodeSelectGroup.proxies)) {
                nodeSelectGroup.proxies = buildNodeSelectMembers({
                    proxyList: [],
                    translator: key => this.resolveGroupName(this.t(key)),
                    groupByCountry: true,
                    manualGroupName,
                    countryGroupNames,
                    includeAutoSelect
                });
            }
        }

        countries.forEach(({ emoji, aliases, proxies }, index) => {
            const groupName = countryGroupNames[index];
            const norm = normalizeGroupName(groupName);
            if (!existingNames.has(norm)) {
                const group = {
                    name: groupName,
                    type: 'url-test',
                    proxies,
                    url: 'https://www.gstatic.com/generate_204',
                    interval: 300,
                    lazy: false
                };
                // Add 'use' field if we have proxy-providers, narrowed to this
                // country so provider members don't leak into every group
                if (providerNames.length > 0) {
                    group.use = providerNames;
                    const filter = buildCountryNameFilter({ emoji, aliases });
                    if (filter) {
                        group.filter = filter;
                    }
                }
                this.config['proxy-groups'].push(group);
                existingNames.add(norm);
            }
        });

        this.countryGroupNames = countryGroupNames;
        this.manualGroupName = manualGroupName;
    }

    /**
     * Merge user-defined proxy groups with system-generated ones
     * Handles same-name groups by merging proxies/use fields and preserving user settings
     * @param {Array} userGroups - User-defined proxy groups from input config
     */
    mergeUserProxyGroups(userGroups, { groups = this.config['proxy-groups'], graph } = {}) {
        if (!userGroups?.length) return;

        const proxyList = this.getProxyList();
        const allProviderNames = new Set(this.getAllProviderNames());

        const validRefs = new Map();
        const groupRefs = [...groups.map(group => group?.name).filter(Boolean), 'DIRECT', 'REJECT'];
        const exactRefs = new Set([...groupRefs, ...proxyList]);
        for (const name of groupRefs) {
            const normalized = normalizeGroupName(name);
            if (normalized && !validRefs.has(normalized)) validRefs.set(normalized, name);
        }
        graph ??= this.buildClashDependencyGraph(groups);
        const getMembers = group => Array.isArray(group.proxies) ? group.proxies : [];
        const getProviders = group => Array.isArray(group.use) ? group.use : [];
        const resolveMembers = group => getMembers(group)
            .map(name => exactRefs.has(name) ? name : validRefs.get(normalizeGroupName(name))).filter(Boolean);
        const resolveProviders = group => this.selectCycleFreeProviders(graph, group.name,
            getProviders(group).filter(name => allProviderNames.has(name)));
        const dynamicOpts = { hasProxies: proxyList.length > 0, hasProviders: allProviderNames.size > 0 };

        const allKnownGroups = [...groups, ...userGroups];
        const previewDynamicState = new Map();
        for (const userGroup of userGroups) {
            const existing = findGroupByName(groups, userGroup?.name);
            if (!existing || !MIHOMO_DYNAMIC_FIELDS.some(field => Object.hasOwn(userGroup, field))) continue;
            const norm = normalizeGroupName(existing.name);
            const updated = { ...(previewDynamicState.get(norm) ?? existing) };
            for (const field of MIHOMO_DYNAMIC_FIELDS) {
                if (Object.hasOwn(userGroup, field)) updated[field] = userGroup[field];
            }
            previewDynamicState.set(norm, updated);
            this.rebuildGroupGraphEdges(graph, updated, allKnownGroups);
        }
        // Keep each group's path to an existing source before accepting optional forward references.
        let previousSize;
        do {
            previousSize = validRefs.size;
            for (const group of userGroups) {
                const name = normalizeGroupName(group?.name);
                if (!name || validRefs.has(name)) continue;

                const hasProxy = this.selectCycleFreeTargets(graph, name, resolveMembers(group), allKnownGroups).length > 0;
                const hasProvider = resolveProviders(group).length > 0;
                const hasDynamic = hasMihomoDynamicMembers(group, dynamicOpts);
                if (hasDynamic) this.addDynamicGroupDependencies(graph, group, allKnownGroups);
                if (hasProxy || hasProvider || hasDynamic) {
                    validRefs.set(name, group.name);
                    exactRefs.add(group.name);
                }
            }
        } while (validRefs.size > previousSize);

        userGroups.forEach(userGroup => {
            if (!userGroup?.name) return;
            const validProxies = this.selectCycleFreeTargets(graph, userGroup.name, resolveMembers(userGroup), allKnownGroups);
            const validProviders = resolveProviders(userGroup);

            const existingIndex = findGroupIndexByName(groups, userGroup.name);

            if (existingIndex >= 0) {
                // Merge with existing system group
                const existing = groups[existingIndex];

                // Merge 'use' field (provider references)
                if (validProviders.length > 0) {
                    existing.use = [...new Set([
                        ...(existing.use || []),
                        ...validProviders
                    ])];
                }

                // Merge 'proxies' field - validate references first
                if (validProxies.length > 0) {
                    existing.proxies = [...new Set([
                        ...(existing.proxies || []),
                        ...validProxies
                    ])];
                }

                if (VALID_CLASH_GROUP_TYPES.has(userGroup.type)) {
                    if (userGroup.type === 'select' && existing.type !== 'select') {
                        for (const field of CLASH_GROUP_TEST_FIELDS) delete existing[field];
                    }
                    existing.type = userGroup.type;
                }
                for (const field of CLASH_GROUP_TEST_FIELDS) {
                    if (Object.hasOwn(userGroup, field)) existing[field] = userGroup[field];
                }
                for (const field of MIHOMO_DYNAMIC_FIELDS) {
                    if (Object.hasOwn(userGroup, field)) existing[field] = userGroup[field];
                }
                this.rebuildGroupGraphEdges(graph, existing, allKnownGroups);
            } else {
                const { surgeType, surgeOptions, ...newGroup } = userGroup;
                if (Array.isArray(newGroup.proxies)) newGroup.proxies = validProxies;
                if (Array.isArray(newGroup.use)) newGroup.use = validProviders;

                const declaredEmptyTestGroup = ['url-test', 'fallback'].includes(newGroup.type) &&
                    getMembers(userGroup).length === 0 && getProviders(userGroup).length === 0 &&
                    !hasSurgeDynamicMembers(userGroup) && !hasMihomoDynamicMembers(userGroup, dynamicOpts);
                // Keep a declared provider-only group so validation can report its broken references.
                const declaresProviders = getProviders(userGroup).length > 0 && VALID_CLASH_GROUP_TYPES.has(newGroup.type);
                if (validProxies.length > 0 || validProviders.length > 0 || hasMihomoDynamicMembers(newGroup, dynamicOpts) ||
                    declaredEmptyTestGroup || declaresProviders) {
                    this.addDynamicGroupDependencies(graph, newGroup, allKnownGroups);
                    groups.push(newGroup);
                }
            }
        });
        return graph;
    }

    /**
     * Reject invalid proxy groups before final output.
     * Why: empty groups make Clash reject the whole config, so we should fail fast
     * instead of masking the upstream merge/parsing problem.
     */
    validateProxyGroups() {
        const relay = [...(this.pendingUserProxyGroups ?? []), ...(this.config['proxy-groups'] ?? [])]
            .find(group => group?.type === 'relay');
        if (relay) throw new InvalidConfigError(`Invalid proxy group "${relay.name}": type "relay" is unsupported by Mihomo`);
        const providers = this.config['proxy-providers'] ?? {};
        const dynamicOpts = {
            hasProxies: this.getProxies().length > 0,
            hasProviders: Object.keys(providers).length > 0
        };
        (this.config['proxy-groups'] || []).forEach(group => {
            const requiresMembers = VALID_CLASH_GROUP_TYPES.has(group?.type);
            if (!requiresMembers) {
                return;
            }

            const hasProxyRefs = Array.isArray(group.proxies) && group.proxies.length > 0;
            const hasProviderRefs = Array.isArray(group.use) && group.use.some(name => typeof name === 'string' && Object.hasOwn(providers, name));
            if (hasProxyRefs || hasProviderRefs || hasMihomoDynamicMembers(group, dynamicOpts)) {
                return;
            }

            const groupName = group?.name || '(unnamed group)';
            throw new InvalidConfigError(
                `Invalid proxy group "${groupName}": type "${group.type}" requires at least one proxy or provider reference`
            );
        });

        const finalGroups = this.config['proxy-groups'] || [];
        const dynamicGroups = finalGroups.filter(group => hasMihomoDynamicMembers(group, dynamicOpts));
        if (dynamicGroups.length > 0) {
            const finalGraph = this.buildClashDependencyGraph(finalGroups);
            for (const group of dynamicGroups) {
                const source = normalizeGroupName(group.name);
                const pending = [...(finalGraph.get(source) ?? [])];
                const visited = new Set();
                while (pending.length > 0) {
                    const current = pending.pop();
                    if (current === source) {
                        throw new InvalidConfigError(
                            `Invalid proxy group "${group.name}": dynamic membership creates a circular dialer-proxy dependency`
                        );
                    }
                    if (visited.has(current)) continue;
                    visited.add(current);
                    for (const next of finalGraph.get(current) ?? []) pending.push(next);
                }
            }
        }
    }

    retainBaseDnsRuleProviders() {
        const dns = this.config.dns;
        if (!isConfigMapping(dns) || this.baseDnsReferences.size === 0) return;

        const providers = this.config['rule-providers'];
        const pathKey = rawPath => normalizeRuleProviderPath(rawPath).toLowerCase();
        const allocateIsolatedHttpPath = (rawPath, preferredName, isPathUsed) => {
            const normalizedPath = normalizeRuleProviderPath(rawPath);
            const slash = normalizedPath.lastIndexOf('/');
            const isAbsolute = normalizedPath.startsWith('/') || /^[a-z]:\//i.test(normalizedPath);
            const dir = slash >= 0
                ? `${isAbsolute ? '' : './'}${normalizedPath.slice(0, slash + 1)}`
                : './ruleset/';
            const file = slash >= 0 ? normalizedPath.slice(slash + 1) : normalizedPath;
            const dot = file.lastIndexOf('.');
            const ext = dot > 0 ? file.slice(dot) : '';
            const safeBase = sanitizeRuleProviderFilename(preferredName);
            let isolatedPath = `${dir}${safeBase}${ext}`;
            for (let suffix = 2; isPathUsed(isolatedPath); suffix++) {
                isolatedPath = `${dir}${safeBase}-${suffix}${ext}`;
            }
            return isolatedPath;
        };

        const reservedNames = new Set([...Object.keys(providers), ...Object.keys(this.baseRuleProviders)]);
        for (const references of getClashDnsRuleSetReferences(dns).values()) {
            for (const names of references.values()) names.forEach(name => reservedNames.add(name));
        }

        // Track exact paths separately from cross-kind (absolute vs relative) suffix aliases so two distinct absolute paths never collide.
        const usedExactPaths = new Set();
        const usedRelativePaths = new Set();
        const usedAbsoluteSuffixes = new Set();
        const describePath = (rawPath) => {
            const key = pathKey(rawPath);
            const isPosixAbsolute = key.startsWith('/');
            const isWindowsAbsolute = /^[a-z]:\//.test(key);
            if (!isPosixAbsolute && !isWindowsAbsolute) return { key, isAbsolute: false, suffixes: [] };
            const segments = key.replace(/^\/+/, '').split('/').filter(Boolean);
            const startIndex = isWindowsAbsolute ? 1 : 0;
            const suffixes = [];
            for (let i = startIndex; i < segments.length; i++) {
                suffixes.push(segments.slice(i).join('/'));
            }
            return { key, isAbsolute: true, suffixes };
        };
        const collidesWithUsedPath = (rawPath) => {
            const { key, isAbsolute, suffixes } = describePath(rawPath);
            if (usedExactPaths.has(key)) return true;
            return isAbsolute
                ? suffixes.some(suffix => usedRelativePaths.has(suffix))
                : usedAbsoluteSuffixes.has(key);
        };
        const recordUsedPath = (rawPath) => {
            const { key, isAbsolute, suffixes } = describePath(rawPath);
            usedExactPaths.add(key);
            if (isAbsolute) {
                for (const suffix of suffixes) usedAbsoluteSuffixes.add(suffix);
            } else {
                usedRelativePaths.add(key);
            }
        };
        for (const [field, references] of getClashDnsRuleSetReferences(dns)) {
            const baseKeys = this.baseDnsReferences.get(field);
            if (!baseKeys) continue;
            for (const [key, names] of references) {
                if (!baseKeys.has(key)) continue;
                for (const name of names) {
                    const baseProvider = Object.hasOwn(this.baseRuleProviders, name) ? this.baseRuleProviders[name] : null;
                    if (baseProvider?.type === 'file' && typeof baseProvider.path === 'string' && baseProvider.path.trim()) {
                        recordUsedPath(baseProvider.path);
                    }
                }
            }
        }

        for (const [name, provider] of Object.entries(providers)) {
            const effectivePath = getClashHttpRuleProviderPath(provider);
            if (!effectivePath) continue;
            if (collidesWithUsedPath(effectivePath)) {
                // Move the generated HTTP cache path instead of altering a user's on-disk type:file path.
                provider.path = allocateIsolatedHttpPath(effectivePath, name, collidesWithUsedPath);
            }
            recordUsedPath(provider.path || effectivePath);
        }

        const resolvedNames = new Map();
        this.config.dns = mapClashDnsRuleSets(dns, (name, key, field) => {
            if (!this.baseDnsReferences.get(field)?.has(key) || !Object.hasOwn(this.baseRuleProviders, name)) return name;
            const baseProvider = this.baseRuleProviders[name];
            if (!isConfigMapping(baseProvider)) return name;
            if (resolvedNames.has(name)) return resolvedNames.get(name);
            let resolvedName = name;
            if (Object.hasOwn(providers, name)) {
                const generated = providers[name];
                const sameDefinition = Object.keys(baseProvider).length === Object.keys(generated).length &&
                    Object.entries(generated).every(([field, value]) => Object.hasOwn(baseProvider, field) && baseProvider[field] === value);
                if (sameDefinition) return name;

                resolvedName = `${name}-dns`;
                for (let suffix = 2; reservedNames.has(resolvedName); suffix++) resolvedName = `${name}-dns-${suffix}`;
                reservedNames.add(resolvedName);
            }
            const providerCopy = deepCopy(baseProvider);
            const effectivePath = getClashHttpRuleProviderPath(providerCopy);
            if (effectivePath) {
                if (collidesWithUsedPath(effectivePath)) {
                    // Mihomo reads and writes HTTP rule-provider cache at explicit or implicit ./rules/<md5(url)>.
                    providerCopy.path = allocateIsolatedHttpPath(effectivePath, resolvedName, collidesWithUsedPath);
                }
                recordUsedPath(providerCopy.path || effectivePath);
            }
            Object.defineProperty(providers, resolvedName, { value: providerCopy, enumerable: true });
            resolvedNames.set(name, resolvedName);
            return resolvedName;
        });
    }

    formatConfig() {
        if (this.providerUrls.length > 0) {
            this.config['proxy-providers'] = {
                ...this.config['proxy-providers'],
                ...this.generateProxyProviders()
            };
        }
        const providers = Object.entries(this.config['proxy-providers'] ?? {});
        if (!this.getProxies().some(isValidClashProxy) && !providers.some(([, provider]) => hasUsableClashProvider(provider))) {
            throw new InvalidConfigError('No valid proxy source: refusing a direct-only subscription');
        }
        for (const [name, provider] of providers) {
            if (provider?.type === 'inline' && !hasUsableClashProvider(provider)) {
                throw new InvalidConfigError(`Inline proxy provider "${name}" has no valid nodes`);
            }
        }
        this.config['x-sublink-contract'] = mihomoContract.contract;
        this.config['x-mihomo-version'] = mihomoContract.version;
        const rules = this.generateRules();
        // The declared target version, not a client-name heuristic, defines the output format.
        const useMrs = true;
        const { site_rule_providers, ip_rule_providers } = generateClashRuleSets(this.selectedRules, this.customRules, useMrs);
        this.config['rule-providers'] = {
            ...site_rule_providers,
            ...ip_rule_providers
        };
        this.retainBaseDnsRuleProviders();
        pruneClashNameserverPolicy(this.config.dns, this.config['rule-providers']);
        const ruleResults = emitClashRules(rules, this.t, name => this.resolveGroupName(name));

        sanitizeClashProxyGroups(this.config);
        this.validateProxyGroups();

        this.config.rules = [
            ...ruleResults,
            `MATCH,${this.resolveGroupName(this.t('outboundNames.Fall Back'))}`
        ];

        if (this.enableClashUI === false) {
            // Explicit opt-out also takes precedence over settings supplied by the user config.
            for (const key of Object.keys(this.config)) {
                if (/^external-(?:controller|ui)(?:-|$)/.test(key) || key === 'secret') delete this.config[key];
            }
        } else if (this.enableClashUI || this.externalController || this.externalUiDownloadUrl) {
            const defaultController = '0.0.0.0:9090';
            const defaultUiPath = './ui';
            const defaultUiName = 'zashboard';
            const defaultSecret = '';

            const controller = this.externalController || this.config['external-controller'] || defaultController;
            const uiPath = this.config['external-ui'] || defaultUiPath;
            const uiName = this.config['external-ui-name'] || defaultUiName;
            const uiUrl = this.externalUiDownloadUrl || this.config['external-ui-url'] || DEFAULT_UI_DOWNLOAD_URL;
            const secret = this.config['secret'] ?? defaultSecret;

            this.config['external-controller'] = controller;
            this.config['external-ui'] = uiPath;
            this.config['external-ui-name'] = uiName;
            this.config['external-ui-url'] = uiUrl;
            this.config['secret'] = secret;
        }

        applyRealityMlkemDefaults(this.config);

        return yaml.dump(this.config);
    }
}
