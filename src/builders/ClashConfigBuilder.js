import yaml from 'js-yaml';
import { CLASH_CONFIG, generateRules, generateClashRuleSets, getOutbounds, PREDEFINED_RULE_SETS, DIRECT_DEFAULT_RULES } from '../config/index.js';
import { BaseConfigBuilder } from './BaseConfigBuilder.js';
import { deepCopy, groupProxiesByCountry, buildCountryNameFilter, normalizeHysteria2PortRanges } from '../utils.js';
import { addProxyWithDedup, durationSeconds } from './helpers/proxyHelpers.js';
import { buildSelectorMembers, buildNodeSelectMembers, buildCustomRuleMembers, uniqueNames } from './helpers/groupBuilder.js';
import { emitClashRules, hasUsableClashProvider, isValidClashProxy, pruneClashNameserverPolicy, sanitizeClashProxyGroups } from './helpers/clashConfigUtils.js';
import { addCycleFreeMembers, buildGroupMemberGraph, normalizeGroupName, findGroupIndexByName } from './helpers/groupNameUtils.js';
import { hasSurgeDynamicMembers } from '../parsers/subscription/subscriptionContentParser.js';
import { InvalidConfigError } from '../services/errors.js';
import { DEFAULT_UI_DOWNLOAD_URL } from '../config/ruleUrls.js';
import mihomoContract from '../config/mihomo-contract.json' with { type: 'json' };

function getClashUdpValue(proxy, defaultEnabled = true) {
    if (typeof proxy?.udp !== 'undefined') {
        return proxy.udp;
    }
    return defaultEnabled;
}

const MIHOMO_DYNAMIC_MEMBER_FIELDS = ['include-all', 'include-all-proxies', 'include-all-providers'];
const MIHOMO_DYNAMIC_FILTER_FIELDS = ['filter', 'exclude-filter', 'exclude-type'];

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
        this.customRules = customRules;
        this.countryGroupNames = [];
        this.manualGroupName = null;
        this.enableClashUI = enableClashUI;
        this.externalController = externalController;
        this.externalUiDownloadUrl = externalUiDownloadUrl;
    }

    getSupportedConfigFormat() {
        return 'yamlConfig';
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
        const target = normalizeGroupName(name);
        return (this.config['proxy-groups'] || []).some(group => group && normalizeGroupName(group.name) === target);
    }

    hasSelectableSources(proxyList = []) {
        return uniqueNames(proxyList).length > 0 || this.getAllProviderNames().length > 0;
    }

    shouldIncludeAutoSelectGroup(proxyList = []) {
        return this.includeAutoSelect && this.hasSelectableSources(proxyList);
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
                translator: this.t,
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
    }

    buildSelectGroupMembers(proxyList = [], groupName) {
        return buildSelectorMembers({
            proxyList: groupName ? this.filterCyclicGroupMembers(groupName, proxyList) : proxyList,
            translator: this.t,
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
                    let proxies = this.buildSelectGroupMembers(proxyList, name);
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
        return super.getCustomRuleGroupNames().map(name => this.t(`outboundNames.${name}`));
    }

    addCustomRuleGroups(proxyList) {
        for (const name of this.getCustomRuleGroupNames()) {
            if (this.hasProxyGroup(name)) continue;
            const proxies = buildCustomRuleMembers({
                proxyList: this.filterCyclicGroupMembers(name, proxyList),
                translator: this.t,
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
        const proxies = this.buildSelectGroupMembers(proxyList, name);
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
        const manualGroupName = manualProxyNames.length > 0 ? this.t('outboundNames.Manual Switch') : null;
        if (manualGroupName) {
            const manualNorm = normalizeGroupName(manualGroupName);
            if (!existingNames.has(manualNorm)) {
                const group = {
                    name: manualGroupName,
                    type: 'select',
                    proxies: manualProxyNames
                };
                // Add 'use' field if we have proxy-providers
                const providerNames = this.getAllProviderNames();
                if (providerNames.length > 0) {
                    group.use = providerNames;
                }
                this.config['proxy-groups'].push(group);
                existingNames.add(manualNorm);
            }
        }

        const countries = Object.keys(countryGroups).sort((a, b) => a.localeCompare(b)).map(country => countryGroups[country]);
        const countryGroupNames = countries.map(({ emoji, name }) => `${emoji} ${name}`);
        const nodeSelectGroup = this.config['proxy-groups'].find(g => g && g.name === this.t('outboundNames.Node Select'));
        if (nodeSelectGroup) {
            const providerOnly = providerNames.length > 0 && proxies.length === 0;
            const includeAutoSelect = this.shouldIncludeAutoSelectGroup(this.getProxyList());
            if (providerOnly && countryGroupNames.length === 0 && !manualGroupName && !includeAutoSelect) {
                // With no selectable group, a static DIRECT entry would take priority over provider nodes.
                nodeSelectGroup.use = [...new Set([...(nodeSelectGroup.use ?? []), ...providerNames])];
                delete nodeSelectGroup.proxies;
            } else if (Array.isArray(nodeSelectGroup.proxies)) {
                nodeSelectGroup.proxies = buildNodeSelectMembers({
                    proxyList: [],
                    translator: this.t,
                    groupByCountry: true,
                    manualGroupName,
                    countryGroupNames,
                    includeAutoSelect
                });
            }
        }

        const groups = this.config['proxy-groups'];
        const { graph, droppedGroups } = this.addCountryUserGroupDependencies(buildGroupMemberGraph(groups), groups, existingNames, countryGroupNames);

        countries.forEach(({ emoji, aliases, proxies }, index) => {
            const groupName = countryGroupNames[index];
            const norm = normalizeGroupName(groupName);
            if (!existingNames.has(norm)) {
                const members = this.selectCountryGroupMembers(graph, groupName, proxies, droppedGroups);
                const group = {
                    name: groupName,
                    type: 'url-test',
                    proxies: members.length === 0 && providerNames.length === 0 ? ['DIRECT'] : members,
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

        const normalizeRef = name => typeof name === 'string' ? name.trim() : undefined;
        const groupNames = groups.map(group => group?.name);
        const validRefs = new Set(['DIRECT', 'REJECT', ...proxyList, ...groupNames].map(normalizeRef).filter(Boolean));
        const isValidProxyRef = name => validRefs.has(normalizeRef(name));
        graph ??= this.addProxyDependencies(buildGroupMemberGraph(groups));
        const getMembers = group => Array.isArray(group.proxies) ? group.proxies : [];
        const getProviders = group => Array.isArray(group.use) ? group.use : [];
        const dynamicOpts = { hasProxies: proxyList.length > 0, hasProviders: allProviderNames.size > 0 };

        // Keep each group's path to an existing source before accepting optional forward references.
        let previousSize;
        do {
            previousSize = validRefs.size;
            for (const group of userGroups) {
                const name = normalizeRef(group?.name);
                if (!name || validRefs.has(name)) continue;

                const hasProxy = addCycleFreeMembers(graph, name, getMembers(group).filter(isValidProxyRef)).length > 0;
                const hasProvider = getProviders(group).some(provider => allProviderNames.has(provider));
                if (hasProxy || hasProvider || hasMihomoDynamicMembers(group, dynamicOpts)) validRefs.add(name);
            }
        } while (validRefs.size > previousSize);

        userGroups.forEach(userGroup => {
            if (!userGroup?.name) return;
            const validProxies = addCycleFreeMembers(graph, userGroup.name, getMembers(userGroup).filter(isValidProxyRef));
            const validProviders = getProviders(userGroup).filter(provider => allProviderNames.has(provider));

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

                if (userGroup.type === 'fallback') existing.type = 'fallback';
                // Preserve user's custom settings (url, interval)
                if (userGroup.url) existing.url = userGroup.url;
                if (typeof userGroup.interval === 'number') existing.interval = userGroup.interval;
                if (typeof userGroup.lazy === 'boolean') existing.lazy = userGroup.lazy;
                for (const field of [...MIHOMO_DYNAMIC_MEMBER_FIELDS, ...MIHOMO_DYNAMIC_FILTER_FIELDS]) {
                    if (Object.hasOwn(userGroup, field)) existing[field] = userGroup[field];
                }
            } else {
                const { surgeType, surgeOptions, ...newGroup } = userGroup;
                if (Array.isArray(newGroup.proxies)) newGroup.proxies = validProxies;
                if (Array.isArray(newGroup.use)) newGroup.use = validProviders;

                const declaredEmptyTestGroup = ['url-test', 'fallback'].includes(newGroup.type) &&
                    getMembers(userGroup).length === 0 && getProviders(userGroup).length === 0 &&
                    !hasSurgeDynamicMembers(userGroup) && !hasMihomoDynamicMembers(userGroup, dynamicOpts);
                if (validProxies.length > 0 || validProviders.length > 0 || hasMihomoDynamicMembers(newGroup, dynamicOpts) || declaredEmptyTestGroup) {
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
        const dynamicOpts = {
            hasProxies: this.getProxies().length > 0,
            hasProviders: this.getAllProviderNames().length > 0
        };
        (this.config['proxy-groups'] || []).forEach(group => {
            const requiresMembers = ['select', 'url-test', 'fallback', 'load-balance'].includes(group?.type);
            if (!requiresMembers) {
                return;
            }

            const hasProxyRefs = Array.isArray(group.proxies) && group.proxies.length > 0;
            const hasProviderRefs = Array.isArray(group.use) && group.use.length > 0;
            if (hasProxyRefs || hasProviderRefs || hasMihomoDynamicMembers(group, dynamicOpts)) {
                return;
            }

            const groupName = group?.name || '(unnamed group)';
            throw new InvalidConfigError(
                `Invalid proxy group "${groupName}": type "${group.type}" requires at least one proxy or provider reference`
            );
        });
    }

    // 生成规则
    generateRules() {
        return generateRules(this.selectedRules, this.customRules);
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
        pruneClashNameserverPolicy(this.config.dns, this.config['rule-providers']);
        const ruleResults = emitClashRules(rules, this.t);

        sanitizeClashProxyGroups(this.config);
        this.validateProxyGroups();

        this.config.rules = [
            ...ruleResults,
            `MATCH,${this.t('outboundNames.Fall Back')}`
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
