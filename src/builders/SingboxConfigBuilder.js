import { isIP } from 'node:net';
import { SING_BOX_CONFIG, SING_BOX_CONFIG_V1_11, generateRuleSets, generateRules, getRuleBatches, normalizeCustomRules, DIRECT_DEFAULT_RULES } from '../config/index.js';
import { DEFAULT_DNS_RULE_SET_TAGS, SYSTEM_DIRECT_RULE, toCidr } from '../config/ruleGenerators.js';
import { BaseConfigBuilder } from './BaseConfigBuilder.js';
import { deepCopy, groupProxiesByCountry, normalizeHysteria2PortRanges, parseBandwidthMbps } from '../utils.js';
import { addProxyWithDedup } from './helpers/proxyHelpers.js';
import { buildSelectorMembers as buildSelectorMemberList, buildNodeSelectMembers, buildCustomRuleMembers, uniqueNames } from './helpers/groupBuilder.js';
import { addCycleFreeMembers, buildGroupMemberGraph, normalizeGroupName } from './helpers/groupNameUtils.js';
import { DEFAULT_UI_DOWNLOAD_URL, SITE_RULE_SET_BASE_URL } from '../config/ruleUrls.js';
import { UNIFIED_RULES } from '../config/rules.js';
import { InvalidConfigError } from '../services/errors.js';
import { getLegacySingboxOutboundActions, isEmptyDirectOutbound, migrateLegacySingboxRoutes, rewriteSingboxDnsOutbound, visitSingboxRules } from '../parsers/subscription/subscriptionContentParser.js';

const RULE_SET_HTTP_CLIENT_TAG = 'rule-set-download';
const ANYTLS_OPTION_KEYS = {
    'idle-session-check-interval': 'idle_session_check_interval',
    'idle-session-timeout': 'idle_session_timeout',
    'min-idle-session': 'min_idle_session'
};

// sing-box V2Ray transports and the fields each accepts; sing-box rejects
// unknown types and fields, so one stray value would fail the whole config.
const SINGBOX_TRANSPORT_FIELDS = {
    http: ['host', 'path', 'method', 'headers', 'idle_timeout', 'ping_timeout'],
    ws: ['path', 'headers', 'max_early_data', 'early_data_header_name'],
    quic: [],
    grpc: ['service_name', 'idle_timeout', 'ping_timeout', 'permit_without_stream'],
    httpupgrade: ['host', 'path', 'headers']
};
const SINGBOX_TRANSPORT_ALIASES = { h2: 'http' };

// Returns null when sing-box has no equivalent (xhttp, kcp, ...): dropping
// that node keeps the rest of the config loadable.
function toSingboxTransport(transport) {
    if (!transport?.type) return undefined;
    const type = Object.hasOwn(SINGBOX_TRANSPORT_ALIASES, transport.type) ? SINGBOX_TRANSPORT_ALIASES[transport.type] : transport.type;
    if (!Object.hasOwn(SINGBOX_TRANSPORT_FIELDS, type)) return null;
    const fields = SINGBOX_TRANSPORT_FIELDS[type];
    // sing-box can express a single HTTP path.
    if (type === 'http' && Array.isArray(transport.path) && transport.path.length > 1) return null;
    const result = { type };
    fields.forEach((key) => {
        if (transport[key] !== undefined) result[key] = transport[key];
    });
    if (type === 'http' && Array.isArray(result.path)) {
        [result.path] = result.path;
    }
    return result;
}

// sing-box bundles only these SIP003 plugins, keyed by the IR's Clash names.
const SINGBOX_SS_PLUGINS = {
    obfs: { name: 'obfs-local', keys: { mode: 'obfs', host: 'obfs-host', path: 'obfs-uri' } },
    'v2ray-plugin': { name: 'v2ray-plugin', keys: {} }
};

// SIP003 reserves these as separators inside the options string.
const escapeSip003 = (value) => String(value).replace(/[\\=;]/g, '\\$&');

// sing-box reads plugin options as a SIP003 string ("obfs=http;obfs-host=a.com")
// where a bare key is a flag, and fails the whole config on an object. Returns
// null when sing-box lacks the plugin, so only that node is dropped.
function toSingboxPlugin(plugin, opts) {
    const spec = Object.hasOwn(SINGBOX_SS_PLUGINS, plugin) ? SINGBOX_SS_PLUGINS[plugin] : null;
    if (!spec) return null;
    const pluginOpts = Object.entries(opts ?? {}).flatMap(([key, value]) => {
        const name = Object.hasOwn(spec.keys, key) ? spec.keys[key] : key;
        const escapedName = escapeSip003(name);
        // TLS is a presence flag, whereas mux takes a numeric concurrency limit.
        if (name === 'mux' && typeof value === 'boolean') return [`mux=${Number(value)}`];
        if (value === true) return [escapedName];
        if (value === false) return [];
        if (value == null || typeof value === 'object') return [];
        return [`${escapedName}=${escapeSip003(value)}`];
    }).join(';');
    return { plugin: spec.name, ...(pluginOpts ? { plugin_opts: pluginOpts } : {}) };
}

function isDirectDnsServer(server, outbounds = []) {
    if (!server?.tag || server.type === 'fakeip') return false;
    if (!server.detour) return true;

    // A detour is proxy-independent only when its actual target is direct.
    const target = outbounds.find(outbound => outbound?.tag === server.detour);
    return target?.type === 'direct' && !target.detour;
}

function getDnsResolverTag(server) {
    return getResolverTag(server.domain_resolver) ?? server.address_resolver;
}

function getResolverTag(resolver) {
    return typeof resolver === 'string' ? resolver : resolver?.server;
}

function getDnsRuleSetTags(rules) {
    const tags = new Set();
    visitSingboxRules(rules, rule => {
        for (const tag of [rule.rule_set].flat()) {
            if (tag) tags.add(tag);
        }
    });
    return tags;
}

function isBootstrapSafeDirectDnsServer(server, servers, outbounds, visited = new Set()) {
    if (!isDirectDnsServer(server, outbounds) || visited.has(server.tag)) return false;

    const resolverTag = getDnsResolverTag(server);
    if (resolverTag) {
        visited.add(server.tag);
        const next = servers.find(candidate => candidate?.tag === resolverTag);
        return isBootstrapSafeDirectDnsServer(next, servers, outbounds, visited);
    }

    // A resolver hostname without its own resolver would use the route default we are choosing.
    return !server.server || isIP(server.server) !== 0;
}

function pickDirectDnsResolverTag(servers, outbounds, allowFallback = true) {
    const candidates = servers.filter(server => isBootstrapSafeDirectDnsServer(server, servers, outbounds));
    const preferred = candidates.find(server => server.tag === 'dns_resolver');
    if (preferred || !allowFallback) return preferred?.tag;
    return (candidates.find(server => server.type === 'udp') ?? candidates[0])?.tag;
}

function isBuiltInFakeIpRule(rule) {
    if (!rule || typeof rule !== 'object' || rule.server !== 'dns_fakeip') return false;
    if (rule.type !== undefined && rule.type !== '' && rule.type !== 'default') return false;
    const isGeolocationNonCn = rule.rule_set === 'geolocation-!cn' ||
        (Array.isArray(rule.rule_set) && rule.rule_set.length === 1 && rule.rule_set[0] === 'geolocation-!cn');
    if (!isGeolocationNonCn) return false;
    return Object.keys(rule).every(key => ['type', 'rule_set', 'query_type', 'server', 'action', 'disable_cache', 'rewrite_ttl', 'client_subnet'].includes(key));
}

export class SingboxConfigBuilder extends BaseConfigBuilder {
    proxyDetourField = 'detour';

    constructor(inputString, selectedRules = undefined, customRules, baseConfig, lang, userAgent, groupByCountry = false, enableClashUI, externalController, externalUiDownloadUrl, singboxVersion = '1.12', includeAutoSelect = false) {
        const defaultBaseConfig = singboxVersion === '1.11' ? SING_BOX_CONFIG_V1_11 : SING_BOX_CONFIG;
        super(inputString, baseConfig ?? defaultBaseConfig, lang, userAgent, groupByCountry, includeAutoSelect, selectedRules);

        this.customRules = normalizeCustomRules(customRules);
        this.countryGroupNames = [];
        this.manualGroupName = null;
        this.enableClashUI = enableClashUI;
        this.externalController = externalController;
        this.externalUiDownloadUrl = externalUiDownloadUrl;
        this.singboxVersion = singboxVersion;
        this.droppedOutboundTags = new Set();
        this.dnsDetourSources = new WeakMap();
        this.preferDirectDefaultHttpClient = false;
        const usesDefaultTemplate = baseConfig == null || baseConfig === defaultBaseConfig;
        this.baseDnsRules = new Set(Array.isArray(this.config.dns?.rules) ? this.config.dns.rules : []);
        this.templateDnsRules = new Set(usesDefaultTemplate ? this.config.dns.rules : []);
        this.templateDirectOutbound = usesDefaultTemplate ? this.config.outbounds[0] : undefined;
        this.templateRoute = usesDefaultTemplate ? this.config.route : undefined;

        const proxyDns = this.config.dns?.servers?.find(server => server?.tag === 'dns_proxy');
        const defaultProxyDns = defaultBaseConfig.dns.servers.find(server => server.tag === 'dns_proxy');
        if (proxyDns?.detour === defaultProxyDns.detour) {
            proxyDns.detour = this.t('outboundNames.Node Select');
        }
    }

    getSupportedConfigFormat() {
        return 'singboxConfig';
    }

    applyConfigOverrides(overrides, sourceType = null, source) {
        if (!overrides || (sourceType != null && sourceType !== this.getSupportedConfigFormat())) {
            super.applyConfigOverrides(overrides, sourceType, source);
            return;
        }

        const previousRuleSets = this.config.route?.rule_set;
        const previousDefaultHttpClient = this.config.route?.default_http_client;
        const previousHttpClients = this.config.http_clients;
        const { dns, ...otherOverrides } = overrides;
        // Install route and dialers first so DNS merging sees their final resolver references.
        super.applyConfigOverrides(otherOverrides, sourceType, source);
        if (Array.isArray(overrides.__directOutbounds)) {
            const outbounds = this.config.outbounds ??= [];
            for (const outbound of overrides.__directOutbounds) {
                const copy = deepCopy(outbound);
                if (this.singboxVersion === '1.14') {
                    // sing-box 1.14 removed legacy override_address/override_port fields on direct outbounds.
                    delete copy.override_address;
                    delete copy.override_port;
                } else if (this.singboxVersion === '1.11') {
                    // sing-box 1.11 does not accept the 1.12+ domain_resolver dial field.
                    delete copy.domain_resolver;
                }
                const index = outbounds.findIndex(existing => existing?.tag === copy.tag);
                if (index < 0) outbounds.push(copy);
                else outbounds[index] = copy;
                if (source && copy.detour) (source.dialers ??= []).push(copy);
            }
        }
        const previousDnsRules = this.config.dns?.rules;
        if (Object.hasOwn(overrides, 'dns')) super.applyConfigOverrides({ dns }, sourceType, source);

        const overridesRoute = Object.hasOwn(overrides, 'route');
        const overridesHttpClients = Object.hasOwn(overrides, 'http_clients');
        if (source) {
            if (overridesRoute) {
                source.route = this.config.route;
                source.ruleSets = this.config.route?.rule_set;
            }
            if (Object.hasOwn(overrides, 'dns')) {
                source.dns = this.config.dns;
                if (source.dns?.rules !== previousDnsRules) source.dnsRules = source.dns?.rules;
            }
            if (Array.isArray(overrides.endpoints)) source.endpoints = this.config.endpoints;
            if (Array.isArray(overrides.http_clients)) source.httpClients = this.config.http_clients;
            if (Object.hasOwn(overrides, 'experimental')) source.clashApi = this.config.experimental?.clash_api;
        }
        const hasPreviousDefault = previousDefaultHttpClient != null && previousDefaultHttpClient !== '';
        const firstPreviousClient = Array.isArray(previousHttpClients) ? previousHttpClients[0] : undefined;
        const baseDefaultClient = hasPreviousDefault
            ? previousDefaultHttpClient
            : (firstPreviousClient?.tag || (firstPreviousClient && typeof firstPreviousClient === 'object' && !Array.isArray(firstPreviousClient) ? firstPreviousClient : undefined));
        const bindImplicitBaseClient = (ruleSet) => {
            if (baseDefaultClient !== undefined && ruleSet?.type === 'remote' &&
                !ruleSet.download_detour && (ruleSet.http_client == null || ruleSet.http_client === '')) {
                // Preserve the base config's effective HTTP client when a subscription replaces route or http_clients.
                ruleSet.http_client = deepCopy(baseDefaultClient);
            }
            return ruleSet;
        };

        let baseOwnedRuleSets = [];
        if (overridesRoute && Array.isArray(previousRuleSets)) {
            const ruleSets = Array.isArray(this.config.route?.rule_set) ? this.config.route.rule_set : [];
            const keptTags = new Set(ruleSets.map(ruleSet => ruleSet?.tag));
            const dnsTags = getDnsRuleSetTags(this.config.dns?.rules);
            baseOwnedRuleSets = previousRuleSets
                .filter(ruleSet => dnsTags.has(ruleSet?.tag) && !keptTags.has(ruleSet.tag))
                .map(bindImplicitBaseClient);
            if (baseOwnedRuleSets.length > 0) {
                this.config.route ??= {};
                this.config.route.rule_set = [...ruleSets, ...baseOwnedRuleSets];
            }
        } else if (!overridesRoute && overridesHttpClients && Array.isArray(this.config.route?.rule_set)) {
            baseOwnedRuleSets = this.config.route.rule_set;
            const hasExplicitCurrentDefault = this.config.route.default_http_client != null && this.config.route.default_http_client !== '';
            if (!hasExplicitCurrentDefault) {
                baseOwnedRuleSets.forEach(bindImplicitBaseClient);
            }
        }

        if (overridesHttpClients && Array.isArray(previousHttpClients)) {
            const currentClients = Array.isArray(this.config.http_clients) ? this.config.http_clients : [];
            const currentByTag = new Map(currentClients.filter(client => client?.tag).map(client => [client.tag, client]));
            const previousByTag = new Map(previousHttpClients.filter(client => client?.tag).map(client => [client.tag, client]));
            const occupiedTags = new Set([...currentByTag.keys(), ...previousByTag.keys()]);
            const resolvedTags = new Map();
            const retainedClients = [];
            const retainBaseClientTag = (tag) => {
                if (!previousByTag.has(tag)) return tag;
                if (resolvedTags.has(tag)) return resolvedTags.get(tag);
                const prevClient = previousByTag.get(tag);
                const currClient = currentByTag.get(tag);
                if (!currClient) {
                    occupiedTags.add(tag);
                    retainedClients.push(prevClient);
                    resolvedTags.set(tag, tag);
                    return tag;
                }
                // Never alias a base-owned client onto an incoming source's client, whose detour may later be rewritten on dedup.
                let renamed = `${tag}-base`;
                for (let suffix = 2; occupiedTags.has(renamed); suffix++) renamed = `${tag}-base-${suffix}`;
                occupiedTags.add(renamed);
                prevClient.tag = renamed;
                retainedClients.push(prevClient);
                resolvedTags.set(tag, renamed);
                return renamed;
            };

            if (typeof this.config.route?.default_http_client === 'string' && this.config.route.default_http_client) {
                const defaultTag = this.config.route.default_http_client;
                if (!overridesRoute) {
                    this.config.route.default_http_client = retainBaseClientTag(defaultTag);
                } else if (!currentByTag.has(defaultTag)) {
                    retainBaseClientTag(defaultTag);
                }
            }
            const baseOwnedSet = new Set(baseOwnedRuleSets);
            for (const ruleSet of this.config.route?.rule_set ?? []) {
                if (ruleSet?.type !== 'remote' || typeof ruleSet.http_client !== 'string' || !ruleSet.http_client) continue;
                if (baseOwnedSet.has(ruleSet)) {
                    ruleSet.http_client = retainBaseClientTag(ruleSet.http_client);
                } else if (!currentByTag.has(ruleSet.http_client)) {
                    retainBaseClientTag(ruleSet.http_client);
                }
            }
            if (overridesRoute && this.config.route?.default_http_client != null && this.config.route.default_http_client !== '') {
                this.preferDirectDefaultHttpClient = false;
            }
            if (currentClients.length > 0) {
                this.preferDirectDefaultHttpClient = false;
            }
            if (retainedClients.length > 0) {
                // Keep incoming clients first so implicit http_clients[0] stays bound to the override.
                this.config.http_clients = [...currentClients, ...retainedClients];
                if (currentClients.length === 0 && !(this.config.route?.default_http_client != null && this.config.route.default_http_client !== '')) {
                    // An explicit empty http_clients override should keep unannotated rule sets on DIRECT instead of promoting a retained named client to index 0.
                    this.preferDirectDefaultHttpClient = true;
                }
            }
        } else if (overridesRoute && this.config.route?.default_http_client != null && this.config.route.default_http_client !== '') {
            this.preferDirectDefaultHttpClient = false;
        }
    }

    mergeDnsConfig(existing, incoming, source) {
        const incomingServers = incoming.servers;
        const legacy = this.singboxVersion === '1.11';
        const compatible = server => legacy
            ? typeof server?.address === 'string' && !Object.hasOwn(server, 'type') && !Object.hasOwn(server, 'server')
            : typeof server?.type === 'string' && !Object.hasOwn(server, 'address');
        if (Object.hasOwn(incoming, 'servers') &&
            (!Array.isArray(incomingServers) || incomingServers.some(server => !compatible(server)))) {
            return existing;
        }

        const result = { ...existing, ...deepCopy(incoming) };
        if (!incomingServers?.length) {
            if (existing?.servers) result.servers = existing.servers;
            return result;
        }

        const baseServers = new Map((existing?.servers ?? []).filter(compatible).map(server => [server.tag, server]));
        const replacesPolicy = Object.hasOwn(incoming, 'rules') && Object.hasOwn(incoming, 'final');
        const servers = replacesPolicy ? new Map() : new Map(baseServers);
        for (const server of result.servers) {
            let detourSource = source;
            const previous = baseServers.get(server.tag);
            if (!replacesPolicy && server.tag === 'dns_proxy' && !Object.hasOwn(server, 'detour') && previous?.detour) {
                server.detour = previous.detour;
                detourSource = this.dnsDetourSources.get(previous);
            }
            if (server.detour && detourSource) {
                this.dnsDetourSources.set(server, detourSource);
                (detourSource.dialers ??= []).push(server);
            }
            servers.set(server.tag, server);
        }

        // A full policy can drop unused defaults, but its rules and resolvers still need their targets.
        const referencedTags = [result.final];
        visitSingboxRules(result.rules, rule => referencedTags.push(rule.server));
        for (const dialer of [...(this.config.outbounds ?? []), ...(this.config.endpoints ?? [])]) {
            if (dialer !== this.templateDirectOutbound) referencedTags.push(getResolverTag(dialer?.domain_resolver));
        }
        if (this.config.route !== this.templateRoute) referencedTags.push(getResolverTag(this.config.route?.default_domain_resolver));
        for (const tag of referencedTags) {
            if (tag && !servers.has(tag) && baseServers.has(tag)) servers.set(tag, baseServers.get(tag));
        }
        for (const server of servers.values()) {
            const resolver = getDnsResolverTag(server);
            if (resolver && !servers.has(resolver) && baseServers.has(resolver)) servers.set(resolver, baseServers.get(resolver));
        }
        result.servers = [...servers.values()];
        return result;
    }

    rewriteSourceReferences(source, resolveName) {
        super.rewriteSourceReferences(source, resolveName);
        const rewrite = (record, field) => {
            if (record?.[field]) record[field] = resolveName(record[field]);
        };
        rewrite(source.route, 'final');
        rewrite(source.route?.default_http_client, 'detour');
        if (Array.isArray(source.route?.rules)) source.route.rules.forEach(rule => rewrite(rule, 'outbound'));
        if (Array.isArray(source.ruleSets)) source.ruleSets.forEach(ruleSet => {
            rewrite(ruleSet, 'download_detour');
            rewrite(ruleSet?.http_client, 'detour');
        });
        visitSingboxRules(source.dnsRules, rule => rewriteSingboxDnsOutbound(rule, resolveName));
        rewrite(source.clashApi, 'external_ui_download_detour');
        for (const record of [...(source.dialers ?? []), ...(source.httpClients ?? []), ...(source.endpoints ?? [])]) rewrite(record, 'detour');
    }

    getProxyCollection() {
        return this.config.outbounds;
    }

    skipProxy(tag) {
        this.droppedOutboundTags.add(tag);
    }

    getProxies() {
        return this.config.outbounds.filter(outbound => outbound?.server != undefined);
    }

    getProxyName(proxy) {
        return proxy.tag;
    }

    convertProxy(proxy, sourceType) {
        // sing-box has no VLESS encryption option and the server rejects clients
        // without it, so emitting the node would only add a dead outbound.
        if (proxy.type === 'vless' && proxy.encryption) return null;
        // AnyTLS arrived in sing-box 1.12; 1.11 rejects the unknown outbound
        // type and with it the whole config.
        if (proxy.type === 'anytls' && this.singboxVersion === '1.11') return null;
        if (proxy.type === 'hysteria' && sourceType !== 'singboxConfig') return null;
        // certificate_public_key_sha256 was introduced in sing-box 1.13; 1.11 and 1.12 reject the unknown field.
        if (sourceType === 'singboxConfig' && ['1.11', '1.12'].includes(this.singboxVersion) &&
            proxy.tls?.certificate_public_key_sha256 !== undefined) return null;

        // Create a shallow copy to avoid mutating the original
        const sanitized = { ...proxy };

        // URI and Clash inputs use Mihomo's kebab-case names, while sing-box
        // rejects those keys and requires its native snake_case options.
        if (sanitized.type === 'anytls') {
            Object.entries(ANYTLS_OPTION_KEYS).forEach(([sourceKey, targetKey]) => {
                if (sanitized[sourceKey] !== undefined && sanitized[targetKey] === undefined) {
                    sanitized[targetKey] = sanitized[sourceKey];
                }
                delete sanitized[sourceKey];
            });
            // sing-box types the two idle intervals as Duration strings ("30s"),
            // while share links and Mihomo carry plain seconds
            ['idle_session_check_interval', 'idle_session_timeout'].forEach((key) => {
                if (typeof sanitized[key] === 'number') {
                    sanitized[key] = `${sanitized[key]}s`;
                }
            });
        }

        // Strip Clash-only / mis-typed fields that conflict with sing-box semantics.
        // `udp` is Clash-only. Top-level `network` in sing-box is a TCP/UDP allowlist
        // (NetworkList in option/types.go); a stray "tcp" silently disables UDP for
        // every group that selects this node — including DNS hijack and fakeip.
        delete sanitized.udp;
        if (sourceType !== 'singboxConfig') delete sanitized.network;

        if (sanitized.plugin) {
            const plugin = toSingboxPlugin(sanitized.plugin, sanitized.plugin_opts);
            if (!plugin) return null;
            delete sanitized.plugin_opts;
            Object.assign(sanitized, plugin);
        }

        const transport = toSingboxTransport(sanitized.transport);
        if (transport === null) return null;
        if (transport) sanitized.transport = transport;
        else delete sanitized.transport;

        // This Mihomo-only Reality option is not part of the sing-box TLS schema.
        if (sanitized.tls?.reality?.support_x25519mlkem768 !== undefined) {
            sanitized.tls = { ...sanitized.tls, reality: { ...sanitized.tls.reality } };
            delete sanitized.tls.reality.support_x25519mlkem768;
        }

        if (Object.hasOwn(sanitized.tls ?? {}, 'cert_fingerprint')) {
            // A whole-certificate pin cannot be represented by a public-key pin.
            sanitized.tls = { ...sanitized.tls };
            delete sanitized.tls.cert_fingerprint;
        }

        // Remove 'alpn' from root level - it should only exist inside 'tls' object for sing-box
        // For protocols like vless/vmess, alpn belongs inside the tls configuration
        if (sanitized.alpn && sanitized.tls) {
            // Move alpn into tls if tls exists and doesn't have alpn
            if (!sanitized.tls.alpn) {
                sanitized.tls = { ...sanitized.tls, alpn: sanitized.alpn };
            }
            delete sanitized.alpn;
        } else if (sanitized.alpn && !sanitized.tls) {
            // No TLS, remove alpn entirely
            delete sanitized.alpn;
        }

        // Remove packet_encoding for now - it's version-specific in sing-box
        // xudp is default in newer versions
        delete sanitized.packet_encoding;

        if (sanitized.type === 'hysteria2') {
            // sing-box names port-hopping/bandwidth fields differently from the
            // share-link shape, and rejects unknown fields outright
            const ports = normalizeHysteria2PortRanges(sanitized.ports);
            if (ports) {
                sanitized.server_ports = ports.split(',').map(range => {
                    const [first, last = first] = range.split('-');
                    return `${first}:${last}`;
                });
            }
            delete sanitized.ports;
            if (typeof sanitized.hop_interval === 'number') {
                sanitized.hop_interval = `${sanitized.hop_interval}s`;
            }
            for (const direction of ['up', 'down']) {
                const field = `${direction}_mbps`;
                const mbps = parseBandwidthMbps(sanitized[field] ?? sanitized[direction]);
                if (mbps === undefined) delete sanitized[field];
                else sanitized[field] = mbps;
                delete sanitized[direction];
            }
            delete sanitized.auth;
            delete sanitized.recv_window_conn;
            delete sanitized.fast_open;
        }

        if (sanitized.type === 'tuic') {
            if (sanitized.disable_sni !== undefined && sanitized.tls?.disable_sni === undefined) {
                sanitized.tls = { ...sanitized.tls, disable_sni: sanitized.disable_sni };
            }
            const zeroRtt = sanitized.zero_rtt_handshake ?? sanitized.reduce_rtt ?? sanitized.zero_rtt;
            if (zeroRtt !== undefined) sanitized.zero_rtt_handshake = zeroRtt;
            delete sanitized.disable_sni;
            delete sanitized.zero_rtt;
            delete sanitized.reduce_rtt;
            delete sanitized.fast_open;
            delete sanitized.flow;
        }

        return sanitized;
    }

    addCustomItems(customItems) {
        const outbounds = this.config.outbounds ??= [];
        const directTag = this.getDirectOutboundTag();
        if (directTag === 'DIRECT' && !outbounds.some(outbound => outbound?.tag === directTag)) {
            outbounds.push({ type: 'direct', tag: directTag });
        }
        if (directTag !== 'DIRECT') {
            // Native imports normalize empty direct aliases before the builder chooses its direct outbound.
            const resolveDirect = tag => tag === 'DIRECT' ? directTag : tag;
            for (const source of this.configSources) this.rewriteSourceReferences(source, resolveDirect);
            for (const proxy of customItems) {
                if (this.proxySources.get(proxy)?.type === 'singboxConfig') {
                    this.rewriteProxyDetour(proxy, resolveDirect(this.getProxyDetour(proxy)));
                }
            }
        }
        super.addCustomItems(customItems);
        // Prune broken proxy detour chains after dedup so selector and custom-rule group creation sees the true proxy set.
        this.pruneDroppedOutboundReferences({ validateExternal: false });
    }

    pruneSourceChains(proxies, source, otherProxyNames) {
        for (const tag of this.getEndpointTags()) source.droppedNames?.delete(tag);
        return super.pruneSourceChains(proxies, source, otherProxyNames);
    }

    addProxyToConfig(proxy) {
        this.config.outbounds = this.config.outbounds || [];
        return addProxyWithDedup(this.config.outbounds, proxy, {
            getName: (item) => item?.tag,
            setName: (item, name) => {
                if (item) item.tag = name;
            },
            isSame: (existing = {}, incoming = {}) => {
                const { tag: _incomingTag, ...restIncoming } = incoming;
                const { tag: _existingTag, ...restExisting } = existing;
                return JSON.stringify(restIncoming) === JSON.stringify(restExisting);
            }
        });
    }

    hasOutboundTag(tag) {
        const target = normalizeGroupName(tag);
        return (this.config.outbounds || []).some(outbound => normalizeGroupName(outbound?.tag) === target);
    }

    getDirectOutboundTag() {
        const outbounds = this.config.outbounds ?? [];
        if (outbounds.some(outbound => outbound?.tag === 'DIRECT')) return 'DIRECT';
        return outbounds.find(outbound => outbound?.type === 'direct' && outbound.tag)?.tag ?? 'DIRECT';
    }

    getEndpointTags() {
        return (this.config.endpoints ?? []).map(endpoint => endpoint?.tag).filter(Boolean);
    }

    useDirectOutbound(members) {
        const directTag = this.getDirectOutboundTag();
        return uniqueNames(members.map(member => member === 'DIRECT' ? directTag : member));
    }

    hasAutoSelectCandidates(proxyList = this.getProxyList()) {
        return Array.isArray(proxyList) && proxyList.length > 0;
    }

    addAutoSelectGroup(proxyList) {
        if (!this.includeAutoSelect) return;
        this.config.outbounds = this.config.outbounds || [];
        const tag = this.t('outboundNames.Auto Select');
        if (this.hasOutboundTag(tag)) return;
        const autoSelectMembers = deepCopy(uniqueNames(proxyList));
        if (autoSelectMembers.length === 0) return;

        const group = {
            type: "urltest",
            tag,
            outbounds: autoSelectMembers
        };

        this.config.outbounds.unshift(group);
    }

    addNodeSelectGroup(proxyList) {
        this.config.outbounds = this.config.outbounds || [];
        const tag = this.t('outboundNames.Node Select');
        if (this.hasOutboundTag(tag)) return;
        const includeAutoSelect = this.includeAutoSelect && this.hasAutoSelectCandidates(proxyList);
        const members = buildNodeSelectMembers({
            proxyList,
            translator: this.t,
            groupByCountry: this.groupByCountry,
            manualGroupName: this.manualGroupName,
            countryGroupNames: this.countryGroupNames,
            includeAutoSelect,
            includeReject: false
        });

        const group = {
            type: "selector",
            tag,
            outbounds: this.useDirectOutbound(members)
        };

        this.config.outbounds.unshift(group);
    }

    buildSelectorMembers(proxyList = [], groupName) {
        return this.useDirectOutbound(buildSelectorMemberList({
            proxyList: groupName ? this.filterCyclicGroupMembers(groupName, proxyList) : proxyList,
            translator: this.t,
            groupByCountry: this.groupByCountry,
            manualGroupName: this.manualGroupName,
            countryGroupNames: this.countryGroupNames,
            includeAutoSelect: this.includeAutoSelect && this.hasAutoSelectCandidates(proxyList),
            includeReject: false
        }));
    }

    addOutboundGroups(outbounds, proxyList) {
        outbounds.forEach(outbound => {
            if (outbound !== this.t('outboundNames.Node Select')) {
                if (outbound === 'REJECT') return;
                const tag = this.t(`outboundNames.${outbound}`);
                if (this.hasOutboundTag(tag)) {
                    return;
                }
                let selectorMembers = this.buildSelectorMembers(proxyList, tag);
                // For rules that should default to DIRECT, move DIRECT to the front
                if (DIRECT_DEFAULT_RULES.has(outbound)) {
                    const directTag = this.getDirectOutboundTag();
                    selectorMembers = [directTag, ...selectorMembers.filter(member => member !== directTag)];
                }
                this.config.outbounds.push({
                    type: "selector",
                    tag,
                    outbounds: selectorMembers
                });
            }
        });
    }

    addCustomRuleGroups(proxyList) {
        for (const tag of this.getCustomRuleGroupNames()) {
            if (this.hasOutboundTag(tag)) continue;
            const includeAutoSelect = this.includeAutoSelect && this.hasAutoSelectCandidates(proxyList);
            const outbounds = buildCustomRuleMembers({
                proxyList: this.filterCyclicGroupMembers(tag, proxyList),
                translator: this.t,
                manualGroupName: this.manualGroupName,
                includeAutoSelect,
                includeReject: false
            });
            this.config.outbounds.push({ type: 'selector', tag, outbounds: this.useDirectOutbound(outbounds) });
        }
    }

    addFallBackGroup(proxyList) {
        const tag = this.t('outboundNames.Fall Back');
        if (this.hasOutboundTag(tag)) return;
        const selectorMembers = this.buildSelectorMembers(proxyList, tag);
        this.config.outbounds.push({
            type: "selector",
            tag,
            outbounds: selectorMembers
        });
    }

    addCountryGroups() {
        const proxies = this.getProxies();
        const countryGroups = groupProxiesByCountry(proxies, {
            getName: proxy => this.getProxyName(proxy)
        });

        const existingTags = new Set((this.config.outbounds || []).map(o => normalizeGroupName(o?.tag)).filter(Boolean));

        const manualProxyNames = proxies.map(p => p?.tag).filter(Boolean);
        const manualGroupName = manualProxyNames.length > 0 ? this.t('outboundNames.Manual Switch') : null;
        if (manualGroupName) {
            const manualNorm = normalizeGroupName(manualGroupName);
            if (!existingTags.has(manualNorm)) {
                this.config.outbounds.push({
                    type: 'selector',
                    tag: manualGroupName,
                    outbounds: manualProxyNames
                });
                existingTags.add(manualNorm);
            }
        }

        const countries = Object.keys(countryGroups).sort((a, b) => a.localeCompare(b)).map(country => countryGroups[country]);
        const countryGroupNames = countries.map(({ emoji, name }) => `${emoji} ${name}`);
        const nodeSelectTag = this.t('outboundNames.Node Select');
        const nodeSelectGroup = this.config.outbounds.find(o => normalizeGroupName(o?.tag) === normalizeGroupName(nodeSelectTag));
        if (Array.isArray(nodeSelectGroup?.outbounds)) {
            nodeSelectGroup.outbounds = this.useDirectOutbound(buildNodeSelectMembers({
                proxyList: [],
                translator: this.t,
                groupByCountry: true,
                manualGroupName,
                countryGroupNames,
                includeAutoSelect: this.includeAutoSelect && this.hasAutoSelectCandidates(),
                includeReject: false
            }));
        }

        const { graph, droppedGroups } = this.addCountryUserGroupDependencies(
            this.buildOutboundGroupGraph(this.config.outbounds), this.config.outbounds, existingTags, countryGroupNames,
            ({ name, proxies }) => ({ type: 'selector', tag: name, outbounds: proxies })
        );

        countries.forEach(({ proxies: countryProxies }, index) => {
            const groupName = countryGroupNames[index];
            const norm = normalizeGroupName(groupName);
            if (!existingTags.has(norm)) {
                const members = this.selectCountryGroupMembers(graph, groupName, countryProxies, droppedGroups);
                this.config.outbounds.push({
                    tag: groupName,
                    type: 'urltest',
                    outbounds: members.length ? members : [this.getDirectOutboundTag()]
                });
                existingTags.add(norm);
            }
        });

        this.countryGroupNames = countryGroupNames;
        this.manualGroupName = manualGroupName;
    }

    buildOutboundGroupGraph(outbounds) {
        return buildGroupMemberGraph(outbounds.filter(outbound => Array.isArray(outbound.outbounds))
            .map(outbound => ({ name: outbound.tag, proxies: outbound.outbounds })));
    }

    /**
     * Merge user-defined proxy groups (selector/urltest outbounds) with system-generated ones
     * Handles same-tag groups by merging outbound references
     * @param {Array} userGroups - User-defined proxy groups from input config (converted to Clash format)
     */
    mergeUserProxyGroups(userGroups, { groups = this.config.outbounds, graph } = {}) {
        if (!userGroups?.length) return;

        const proxyList = this.getProxyList();

        // Build valid reference set (proxy tags, group tags, special names)
        const existingRefs = groups
            .filter(o => ['selector', 'urltest', 'direct'].includes(o?.type))
            .map(o => o.type === 'direct' ? o.tag : normalizeGroupName(o.tag))
            .filter(Boolean);
        const validRefs = new Set([this.getDirectOutboundTag(), ...proxyList, ...existingRefs, ...this.getEndpointTags()]);
        graph ??= this.addProxyDependencies(this.buildOutboundGroupGraph(groups));

        // Resolve forward references without retaining groups backed only by unsupported providers.
        let resolvedGroup = true;
        while (resolvedGroup) {
            resolvedGroup = false;
            userGroups.forEach(group => {
                if (group?.name && !validRefs.has(group.name) &&
                    Array.isArray(group.proxies) && group.proxies.some(name => validRefs.has(name))) {
                    validRefs.add(group.name);
                    resolvedGroup = true;
                }
            });
        }

        userGroups.forEach(userGroup => {
            if (!userGroup?.name) return;

            const existingIndex = groups.findIndex(o =>
                normalizeGroupName(o?.tag) === normalizeGroupName(userGroup.name)
            );
            const outbound = existingIndex >= 0 ? groups[existingIndex] : {
                type: userGroup.type === 'url-test' ? 'urltest' : 'selector',
                tag: userGroup.name,
                outbounds: []
            };

            if (Array.isArray(userGroup.proxies)) {
                const validUserOutbounds = addCycleFreeMembers(graph, userGroup.name, userGroup.proxies.filter(p => validRefs.has(p)));
                outbound.outbounds = [...new Set([
                    ...(outbound.outbounds || []),
                    ...validUserOutbounds
                ])];
            }

            if (outbound.type === 'urltest') {
                if (userGroup.url) outbound.url = userGroup.url;
                if (typeof userGroup.interval === 'number') {
                    outbound.interval = `${userGroup.interval}s`;
                }
            }

            if (existingIndex < 0 && outbound.outbounds?.length > 0) {
                groups.push(outbound);
            } else if (groups === this.config.outbounds && existingIndex < 0 && userGroup.proxies?.length > 0) {
                this.droppedOutboundTags.add(userGroup.name);
            }
        });
        return graph;
    }

    /**
     * Validate outbounds before final output
     * Ensures urltest groups have outbounds, fills empty ones with all proxy tags
     */
    validateOutbounds() {
        const proxyList = this.getProxyList();
        const invalidTags = new Set();

        (this.config.outbounds || []).forEach(outbound => {
            if (outbound.type === 'urltest' &&
                (!outbound.outbounds || outbound.outbounds.length === 0)) {
                outbound.outbounds = [...proxyList];
                if (outbound.outbounds.length === 0) {
                    invalidTags.add(normalizeGroupName(outbound.tag));
                }
            }
        });

        if (invalidTags.size > 0) {
            this.config.outbounds = (this.config.outbounds || [])
                .filter(outbound => !invalidTags.has(normalizeGroupName(outbound?.tag)))
                .map(outbound => {
                    if (Array.isArray(outbound.outbounds)) {
                        outbound.outbounds = outbound.outbounds.filter(tag => !invalidTags.has(normalizeGroupName(tag)));
                    }
                    return outbound;
                });
        }
    }

    sanitizeLegacySpecialOutbounds() {
        const actions = getLegacySingboxOutboundActions(this.config.outbounds ?? []);
        migrateLegacySingboxRoutes(this.config.route, actions);
        const legacyTags = new Set([...actions.keys()].map(normalizeGroupName));

        this.config.outbounds = (this.config.outbounds || [])
            .filter(outbound => !legacyTags.has(normalizeGroupName(outbound?.tag)))
            .map(outbound => {
                if (Array.isArray(outbound.outbounds)) {
                    outbound.outbounds = outbound.outbounds.filter(tag => !legacyTags.has(normalizeGroupName(tag)));
                }
                return outbound;
            })
            .filter(outbound => {
                if (outbound?.type !== 'selector' && outbound?.type !== 'urltest') return true;
                return outbound.outbounds?.length > 0;
            });
    }

    pruneDroppedOutboundReferences({ validateExternal = true } = {}) {
        if (this.droppedOutboundTags.size === 0) return;

        const outbounds = this.config.outbounds || [];
        const tagCounts = new Map();
        outbounds.forEach((outbound) => {
            if (outbound?.tag) {
                tagCounts.set(outbound.tag, (tagCounts.get(outbound.tag) || 0) + 1);
            }
        });

        const endpointTags = new Set(this.getEndpointTags());
        const dropped = new Set([...this.droppedOutboundTags].filter(tag => !tagCounts.has(tag) && !endpointTags.has(tag)));
        const dropTag = (tag) => {
            if (!tag) return;
            const next = (tagCounts.get(tag) || 1) - 1;
            if (next <= 0) {
                tagCounts.delete(tag);
                if (!endpointTags.has(tag)) dropped.add(tag);
            } else {
                tagCounts.set(tag, next);
            }
        };

        let remaining = outbounds;
        let changed = dropped.size > 0;
        while (changed) {
            changed = false;
            remaining = remaining.filter((outbound) => {
                if (outbound?.detour && dropped.has(outbound.detour)) {
                    changed = true;
                    dropTag(outbound.tag);
                    return false;
                }
                if (Array.isArray(outbound?.outbounds)) {
                    const filtered = outbound.outbounds.filter(tag => !dropped.has(tag));
                    if (filtered.length !== outbound.outbounds.length) {
                        outbound.outbounds = filtered;
                        changed = true;
                    }
                    if ((outbound.type === 'selector' || outbound.type === 'urltest') && outbound.outbounds.length === 0) {
                        changed = true;
                        dropTag(outbound.tag);
                        return false;
                    }
                }
                return true;
            });
        }
        this.config.outbounds = remaining;
        dropped.forEach(tag => this.droppedOutboundTags.add(tag));

        if (Array.isArray(this.config.route?.rules) && dropped.size > 0) {
            this.config.route.rules = this.config.route.rules.filter(rule => !rule?.outbound || !dropped.has(rule.outbound));
        }

        if (!validateExternal) return;

        for (const server of this.config.dns?.servers || []) {
            if (server?.detour && dropped.has(server.detour)) {
                throw new InvalidConfigError(`DNS server "${server.tag || 'unnamed'}" detours through filtered outbound "${server.detour}"`);
            }
        }

        for (const client of this.config.http_clients || []) {
            if (client?.detour && dropped.has(client.detour)) {
                throw new InvalidConfigError(`HTTP client "${client.tag || 'unnamed'}" detours through filtered outbound "${client.detour}"`);
            }
        }

        const defaultClientDetour = this.config.route?.default_http_client?.detour;
        if (defaultClientDetour && dropped.has(defaultClientDetour)) {
            throw new InvalidConfigError(`Default HTTP client detours through filtered outbound "${defaultClientDetour}"`);
        }

        for (const ruleSet of this.config.route?.rule_set ?? []) {
            if (ruleSet?.type !== 'remote') continue;
            for (const detour of [ruleSet.download_detour, ruleSet.http_client?.detour]) {
                if (detour && dropped.has(detour)) {
                    throw new InvalidConfigError(`Rule set "${ruleSet.tag || 'unnamed'}" downloads through filtered outbound "${detour}"`);
                }
            }
        }

        const uiDetour = this.config.experimental?.clash_api?.external_ui_download_detour;
        if (uiDetour && dropped.has(uiDetour)) {
            throw new InvalidConfigError(`Clash API UI download detours through filtered outbound "${uiDetour}"`);
        }
    }

    buildRouteTarget(rule) {
        if (rule?.outbound === 'DIRECT') {
            return { outbound: this.getDirectOutboundTag() };
        }
        if (rule?.outbound === 'REJECT') {
            return { action: 'reject' };
        }
        return { outbound: this.t(`outboundNames.${rule.outbound}`) };
    }

    /**
     * Pin remote rule-set downloads to DIRECT so fetching never depends on a
     * proxy that may not be up yet (issue #408). sing-box 1.14 deprecates both
     * the implicit default HTTP client and the download_detour field (removed
     * in 1.16, issue #401), so >=1.14 gets an explicit shared HTTP client
     * while older versions get the legacy per-rule-set field.
     */
    configureRuleSetDownload(directTag) {
        const ruleSets = this.config.route.rule_set;
        const clients = this.config.http_clients ?? [];
        const resolveClient = client => typeof client === 'string' ? clients.find(entry => entry?.tag === client) : client;
        const resolveNamedClient = (client, contextLabel) => {
            if (typeof client !== 'string') return client;
            const found = clients.find(entry => entry?.tag === client);
            if (!found) throw new InvalidConfigError(`${contextLabel} references unknown HTTP client "${client}"`);
            return found;
        };
        if (this.singboxVersion === '1.14') {
            if (!this.config.route.default_http_client) {
                if (clients.length === 0 || this.preferDirectDefaultHttpClient) {
                    const usedTags = new Set(clients.map(client => client?.tag).filter(Boolean));
                    let defaultTag = RULE_SET_HTTP_CLIENT_TAG;
                    for (let suffix = 2; usedTags.has(defaultTag); suffix++) defaultTag = `${RULE_SET_HTTP_CLIENT_TAG}-${suffix}`;
                    this.config.http_clients = [{ tag: defaultTag, detour: directTag }, ...clients];
                }
                this.config.route.default_http_client = this.config.http_clients[0].tag;
            } else if (typeof this.config.route.default_http_client === 'string') {
                resolveNamedClient(this.config.route.default_http_client, 'Default HTTP client');
            }
            for (const ruleSet of ruleSets) {
                if (ruleSet?.type === 'remote' && !ruleSet.download_detour && typeof ruleSet.http_client === 'string' && ruleSet.http_client !== '') {
                    resolveNamedClient(ruleSet.http_client, `Rule set "${ruleSet.tag || 'unnamed'}"`);
                }
            }
        } else {
            // sing-box 1.14 falls back to the first declared HTTP client when route.default_http_client is unset.
            const hasDefaultClient = this.config.route.default_http_client != null && this.config.route.default_http_client !== '';
            const defaultClient = hasDefaultClient
                ? resolveNamedClient(this.config.route.default_http_client, 'Default HTTP client')
                : (this.preferDirectDefaultHttpClient ? undefined : clients[0]);
            for (const ruleSet of ruleSets) {
                if (ruleSet?.type === 'remote' && !ruleSet.download_detour) {
                    const hasExplicitClient = ruleSet.http_client != null && ruleSet.http_client !== '';
                    const effectiveClient = hasExplicitClient
                        ? resolveNamedClient(ruleSet.http_client, `Rule set "${ruleSet.tag || 'unnamed'}"`)
                        : defaultClient;
                    ruleSet.download_detour = effectiveClient?.detour || directTag;
                }
                delete ruleSet.http_client;
            }
            delete this.config.route.default_http_client;
            delete this.config.http_clients;
        }

        if (this.singboxVersion !== '1.11') {
            const downloadTags = new Set((this.config.http_clients ?? []).map(client => client?.detour));
            downloadTags.add(resolveClient(this.config.route.default_http_client)?.detour);
            for (const ruleSet of ruleSets) {
                if (ruleSet?.type === 'remote') {
                    downloadTags.add(ruleSet.download_detour);
                    downloadTags.add(resolveClient(ruleSet.http_client)?.detour);
                }
            }
            this.ensureDownloadTargetsHaveResolvers(downloadTags);
        }
    }

    /**
     * sing-box >=1.12 rejects a detour targeting an empty direct outbound
     * ("detour to an empty direct outbound makes no sense"), which kills every
     * remote rule-set download on the 1.14 tier. Give the detour target a
     * domain_resolver so it is no longer empty; mirroring
     * route.default_domain_resolver keeps this a no-op.
     */
    ensureDownloadTargetsHaveResolvers(downloadTags) {
        const targets = this.config.outbounds.filter(outbound => downloadTags.has(outbound?.tag) && isEmptyDirectOutbound(outbound));
        if (targets.length === 0) return;
        const resolver = getResolverTag(this.config.route.default_domain_resolver) ??
            pickDirectDnsResolverTag(this.config.dns?.servers ?? [], this.config.outbounds);
        if (resolver) {
            for (const target of targets) target.domain_resolver = resolver;
        }
    }

    mergeRuleSets() {
        const existingRuleSets = Array.isArray(this.config.route.rule_set) ? this.config.route.rule_set : [];
        const dnsRules = this.config.dns?.rules;
        const templateDnsRules = Array.isArray(dnsRules) ? dnsRules.filter(rule => this.templateDnsRules.has(rule)) : [];
        const dnsTags = getDnsRuleSetTags(dnsRules);
        const templateTags = getDnsRuleSetTags(templateDnsRules);
        const existingByTag = new Map(existingRuleSets.map(ruleSet => [ruleSet.tag, ruleSet]));
        const requiredDnsSites = DEFAULT_DNS_RULE_SET_TAGS.filter(tag =>
            dnsTags.has(tag) && (templateTags.has(tag) || !existingByTag.has(tag)));
        const { site_rule_sets, ip_rule_sets } = generateRuleSets(this.selectedRules, this.customRules, { requiredDnsSites });
        const generated = [...site_rule_sets, ...ip_rule_sets];
        const occupied = new Set([...existingByTag.keys(), ...generated.map(ruleSet => ruleSet.tag)]);
        const renamed = new Map();
        const merged = [...existingRuleSets];
        for (const ruleSet of generated) {
            const existing = existingByTag.get(ruleSet.tag);
            if (!existing) {
                merged.push(ruleSet);
                continue;
            }
            if (Object.keys(existing).length === Object.keys(ruleSet).length &&
                Object.entries(ruleSet).every(([key, value]) => existing[key] === value)) continue;

            const prefix = `sublink-${ruleSet.tag}`;
            let tag = prefix;
            for (let suffix = 2; occupied.has(tag); suffix++) tag = `${prefix}-${suffix}`;
            occupied.add(tag);
            renamed.set(ruleSet.tag, tag);
            merged.push({ ...ruleSet, tag });
        }

        this.config.route.rule_set = merged;
        const resolveTag = tag => renamed.get(tag) ?? tag;
        visitSingboxRules(templateDnsRules, rule => {
            if (typeof rule.rule_set === 'string') rule.rule_set = resolveTag(rule.rule_set);
            if (Array.isArray(rule.rule_set)) rule.rule_set = rule.rule_set.map(resolveTag);
        });
        return resolveTag;
    }

    addInlineFakeIpDnsRules(dnsServers) {
        const dnsRules = this.config.dns?.rules;
        if (!Array.isArray(dnsRules) ||
            !dnsServers.some(server => server?.tag === 'dns_fakeip' && (server.type === 'fakeip' || server.address === 'fakeip'))) return;
        const fakeIpIndex = dnsRules.findIndex(rule => this.baseDnsRules.has(rule) && isBuiltInFakeIpRule(rule));
        if (fakeIpIndex === -1) return;
        const fakeIpRule = dnsRules[fakeIpIndex];
        if (!this.templateDnsRules.has(fakeIpRule)) {
            const existingGeoNonCn = Array.isArray(this.config.route?.rule_set)
                ? this.config.route.rule_set.find(ruleSet => ruleSet?.tag === 'geolocation-!cn')
                : undefined;
            if (existingGeoNonCn && !(existingGeoNonCn.type === 'remote' && existingGeoNonCn.url === `${SITE_RULE_SET_BASE_URL}geolocation-!cn.srs`)) {
                return;
            }
        }

        const selected = new Set(this.getOutboundsList());
        const proxyRules = UNIFIED_RULES.filter(({ name }) => selected.has(name) && !DIRECT_DEFAULT_RULES.has(name));
        const queryType = dnsRules[fakeIpIndex].query_type ?? ['A'];
        const noerror = this.singboxVersion !== '1.11'
            ? { action: 'predefined', rcode: 'NOERROR' }
            : dnsServers.some(server => server?.tag === 'dns_noerror')
                ? { server: 'dns_noerror', disable_cache: true }
                : null;
        const inlineRules = [];
        for (const field of ['domain', 'domain_suffix']) {
            const values = [...new Set(proxyRules.flatMap(rule => rule[field] ?? []))];
            if (values.length === 0) continue;
            // Keep the empty response and Fake-IP scopes identical for this matcher.
            if (noerror) inlineRules.push({ [field]: values, query_type: ['HTTPS', 'SVCB'], ...noerror });
            inlineRules.push({ [field]: values, query_type: queryType, server: 'dns_fakeip' });
        }
        dnsRules.splice(fakeIpIndex + 1, 0, ...inlineRules);
    }

    formatConfig() {
        const rules = generateRules(this.selectedRules, this.customRules);

        // Upstream configs can define route options without supplying any rules.
        this.config.route ??= {};

        // Official sing-box rejects provider extensions, including those in custom templates.
        delete this.config.outbound_providers;
        this.config.outbounds.forEach(outbound => {
            delete outbound.providers;
        });
        this.validateOutbounds();
        this.sanitizeLegacySpecialOutbounds();
        const inheritedRules = Array.isArray(this.config.route.rules) ? [...this.config.route.rules] : [];
        this.config.route.rules = [];
        const directTag = this.getDirectOutboundTag();

        const dnsServers = this.config.dns?.servers ?? [];
        if (directTag !== 'DIRECT') {
            for (const server of dnsServers) {
                if (server?.detour === 'DIRECT') server.detour = directTag;
            }
        }
        this.addInlineFakeIpDnsRules(dnsServers);
        if (this.singboxVersion !== '1.11') {
            const direct = this.templateDirectOutbound;
            if (direct?.domain_resolver && this.hasConfigOverride('dns') &&
                !dnsServers.some(server => server?.tag === direct.domain_resolver)) {
                // A complete DNS override can remove the resolver used by the inherited DIRECT outbound.
                delete direct.domain_resolver;
            }
            const emptyDirectTags = new Set(this.config.outbounds.filter(isEmptyDirectOutbound).map(outbound => outbound.tag));
            // With no dial options on the direct target, omitting the detour gives the same direct connection.
            for (const dialer of [...dnsServers, ...this.config.outbounds]) {
                if (dialer?.detour && emptyDirectTags.has(dialer.detour)) delete dialer.detour;
            }
        }

        const routeResolver = this.config.route.default_domain_resolver;
        const resolverTag = getResolverTag(routeResolver);
        const removedInheritedResolver = this.config.route === this.templateRoute && Boolean(resolverTag) && this.hasConfigOverride('dns') &&
            !dnsServers.some(server => server?.tag === resolverTag);
        if (removedInheritedResolver) {
            // A complete DNS override can remove the server used by the inherited route.
            delete this.config.route.default_domain_resolver;
        }

        // Subscription route overrides must not make node bootstrap depend on proxy DNS.
        if (this.singboxVersion !== '1.11' && !this.config.route.default_domain_resolver) {
            const bootstrapResolver = pickDirectDnsResolverTag(dnsServers, this.config.outbounds, removedInheritedResolver);
            if (bootstrapResolver) {
                this.config.route.default_domain_resolver = bootstrapResolver;
            }
        }

        const resolveRuleSetTag = this.mergeRuleSets();

        // Only generated custom rules carry protocol conditions. Keep their input order across matcher types.
        const isDns = protocol => protocol.toLowerCase() === 'dns';
        const preHijackDnsRules = new Map(rules
            .filter(rule => rule.protocol?.some(isDns))
            .map(rule => [rule, []]));
        const addRoute = (rule, matcher, targetRules = this.config.route.rules) => {
            const dnsRules = preHijackDnsRules.get(rule);
            const entry = { ...matcher, ...this.buildRouteTarget(rule) };
            if (dnsRules) {
                dnsRules.push({ ...entry, protocol: ['dns'] });
                const otherProtocols = rule.protocol.filter(protocol => !isDns(protocol));
                if (otherProtocols.length > 0) targetRules.push({ ...entry, protocol: otherProtocols });
                return;
            }
            if (rule.protocol?.length) {
                entry.protocol = rule.protocol;
            }
            targetRules.push(entry);
        };

        const hasMatchValues = (value) => {
            if (Array.isArray(value)) return value.length > 0;
            if (typeof value === 'string') return value.trim() !== '';
            return false;
        };

        rules.filter(rule => Array.isArray(rule.src_ip_cidr) && rule.src_ip_cidr.length > 0).map(rule => {
            addRoute(rule, { source_ip_cidr: rule.src_ip_cidr.map(toCidr) });
        });

        const batches = getRuleBatches(rules);
        const predefinedRules = [];
        const rulesForBatch = batch => inheritedRules.length > 0 && batch === batches.at(-1)
            ? predefinedRules : this.config.route.rules;
        for (const batch of batches) {
            const targets = rulesForBatch(batch);
            for (const field of ['domain', 'domain_suffix', 'domain_keyword']) {
                batch.filter(rule => hasMatchValues(rule[field])).forEach(rule => {
                    addRoute(rule, { [field]: rule[field] }, targets);
                });
            }

            batch.filter(rule => rule.site_rules[0]).forEach(rule => {
                const ruleSetTags = rule.site_rules.map(resolveRuleSetTag);
                if (rule === SYSTEM_DIRECT_RULE && dnsServers.some(server => server?.tag === 'dns_local')) {
                    // Resolve private hostnames via dns_local so mixed-in connections do not bypass dns.rules through DIRECT.domain_resolver.
                    targets.push({ rule_set: ruleSetTags, action: 'resolve', server: 'dns_local' });
                }
                addRoute(rule, { rule_set: ruleSetTags }, targets);
            });

            for (const rule of batch) {
                const hasOtherMatcher = [rule.src_ip_cidr, rule.domain, rule.domain_suffix, rule.domain_keyword,
                    rule.site_rules, rule.ip_rules, rule.ip_cidr].some(hasMatchValues);
                if (hasMatchValues(rule.protocol) && !hasOtherMatcher) {
                    addRoute(rule, {}, targets);
                }
            }
        }

        // Custom IP rules must be able to override predefined GeoIP matches.
        for (const batch of batches) {
            const targets = rulesForBatch(batch);
            batch.filter(rule => hasMatchValues(rule.ip_cidr)).forEach(rule => {
                addRoute(rule, { ip_cidr: rule.ip_cidr }, targets);
            });

            batch.filter(rule => rule.ip_rules[0]).forEach(rule => {
                const matcher = rule === SYSTEM_DIRECT_RULE
                    ? { ip_is_private: true }
                    : { rule_set: rule.ip_rules.map(ip => resolveRuleSetTag(`${ip}-ip`)) };
                addRoute(rule, matcher, targets);
            });
        }
        this.config.route.rules.push(...inheritedRules, ...predefinedRules);

        // Order matters: sniff first so downstream rules can match on protocol;
        // hijack-dns before clash_mode so DNS never escapes into a selector when
        // the user toggles global mode (selectors only support TCP+UDP if the
        // currently selected node does, which is fragile).
        this.config.route.rules.unshift(
            { action: 'sniff' },
            ...Array.from(preHijackDnsRules.values()).flat(),
            { protocol: 'dns', action: 'hijack-dns' },
            { clash_mode: 'direct', outbound: directTag },
            { clash_mode: 'global', outbound: this.t('outboundNames.Node Select') }
        );

        this.config.route.auto_detect_interface = true;
        // 如果启用了 Clash UI，添加配置
        // 如果启用 Clash UI 或传入了自定义参数，添加/覆盖 Clash API 配置
        if (this.enableClashUI === false) {
            // Explicit opt-out also removes inherited clash_api settings from base or imported configs.
            if (this.config.experimental && typeof this.config.experimental === 'object' && !Array.isArray(this.config.experimental)) {
                delete this.config.experimental.clash_api;
            }
        } else if (this.enableClashUI || this.externalController || this.externalUiDownloadUrl) {
            const defaultExternalController = "0.0.0.0:9090";
            const defaultExternalUi = "./ui";
            const defaultSecret = "";
            const defaultClashMode = "rule";

            this.config.experimental = this.config.experimental || {};
            const existingClashApi = this.config.experimental.clash_api || {};

            const externalController = this.externalController || existingClashApi.external_controller || defaultExternalController;
            const externalUiDownloadUrl = this.externalUiDownloadUrl || existingClashApi.external_ui_download_url || DEFAULT_UI_DOWNLOAD_URL;
            const externalUi = existingClashApi.external_ui || defaultExternalUi;
            const secret = existingClashApi.secret ?? defaultSecret;
            const externalUiDownloadDetour = existingClashApi.external_ui_download_detour || directTag;
            const clashMode = existingClashApi.default_mode || defaultClashMode;

            this.config.experimental.clash_api = {
                ...existingClashApi,
                external_controller: externalController,
                external_ui: externalUi,
                external_ui_download_url: externalUiDownloadUrl,
                external_ui_download_detour: externalUiDownloadDetour,
                secret,
                default_mode: clashMode
            };
        }
        this.pruneDroppedOutboundReferences();
        if (this.config.route.__finalReject) {
            const lastRule = this.config.route.rules.at(-1);
            if (lastRule?.action !== 'reject' || Object.keys(lastRule).length !== 1) {
                this.config.route.rules.push({ action: 'reject' });
            }
        }
        delete this.config.route.__finalReject;
        this.configureRuleSetDownload(directTag);
        if (this.getProxies().length === 0) {
            throw new InvalidConfigError('No valid proxy source: refusing a direct-only subscription');
        }
        const finalOutbound = this.config.route.final;
        if (!finalOutbound || (!this.config.outbounds.some(outbound => outbound?.tag === finalOutbound) &&
            !this.getEndpointTags().includes(finalOutbound))) {
            const fallback = normalizeGroupName(this.t('outboundNames.Fall Back'));
            this.config.route.final = this.config.outbounds.find(outbound => normalizeGroupName(outbound?.tag) === fallback)?.tag
                ?? directTag;
        }
        return this.config;
    }
}
