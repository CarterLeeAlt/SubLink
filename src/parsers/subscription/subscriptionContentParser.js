import yaml from 'js-yaml';
import { deepCopy, tryDecodeBase64 } from '../../utils.js';
import { convertYamlProxyToObject } from '../convertYamlProxyToObject.js';
import { convertSurgeProxyToObject } from '../convertSurgeProxyToObject.js';
import { convertSurgeIniToJson, splitSurgeParts } from '../../utils/surgeConfigParser.js';
import { InvalidConfigError } from '../../services/errors.js';
import { parsePluginString } from '../protocols/shadowsocksParser.js';

export function hasClashProxyProviders(parsed) {
    const providers = parsed?.['proxy-providers'];
    return providers != null && typeof providers === 'object' && !Array.isArray(providers);
}

const MIHOMO_TYPES = new Set(['ss', 'ssr', 'socks5', 'http', 'vmess', 'vless', 'snell', 'trojan', 'hysteria', 'hysteria2', 'wireguard', 'tuic', 'shadowquic', 'gost-relay', 'direct', 'dns', 'reject', 'rematch', 'ssh', 'mieru', 'anytls', 'sudoku', 'masque', 'trusttunnel', 'openvpn', 'tailscale', 'zerotier', 'easytier']);

/**
 * Non-proxy outbound types in Sing-Box that should be filtered out from proxies list
 */
const SINGBOX_NON_PROXY_TYPES = new Set(['direct', 'block', 'dns', 'selector', 'urltest']);

/**
 * Sing-Box outbound types that represent proxy groups (should be converted to proxy-groups)
 */
const SINGBOX_GROUP_TYPES = new Set(['selector', 'urltest']);

export function isEmptyDirectOutbound(outbound) {
    return outbound?.type === 'direct' && Object.keys(outbound).every(key => key === 'type' || key === 'tag');
}

export function getLegacySingboxOutboundActions(outbounds) {
    const actions = new Map([['REJECT', 'reject']]);
    for (const outbound of outbounds) {
        if (!outbound?.tag) continue;
        if (outbound.type === 'block') actions.set(outbound.tag, 'reject');
        if (outbound.type === 'dns') actions.set(outbound.tag, 'hijack-dns');
    }
    return actions;
}

export function migrateLegacySingboxRoutes(route, actions) {
    if (Array.isArray(route?.rules)) {
        for (const rule of route.rules) {
            const action = actions.get(rule?.outbound);
            if (!action) continue;
            delete rule.outbound;
            rule.action = action;
        }
    }
    const finalAction = actions.get(route?.final);
    if (finalAction === 'reject') route.__finalReject = true;
    if (finalAction) delete route.final;
}

export function visitSingboxRules(rules, visit) {
    if (!Array.isArray(rules)) return;
    for (const rule of rules) {
        if (!rule) continue;
        visit(rule);
        if (rule.type === 'logical') visitSingboxRules(rule.rules, visit);
    }
}

export function rewriteSingboxDnsOutbound(rule, resolveName) {
    const resolve = tag => tag === 'any' ? tag : resolveName(tag);
    if (typeof rule.outbound === 'string') rule.outbound = resolve(rule.outbound);
    if (Array.isArray(rule.outbound)) rule.outbound = rule.outbound.map(resolve);
}

// sing-box spells SS plugins the SIP003 way ("obfs-local", "obfs=http;..."),
// while the IR and every builder expect Clash's name and plugin-opts map.
function normalizeSingboxOutbound(outbound) {
    if (outbound.type !== 'shadowsocks' || !outbound.plugin) return outbound;
    if (typeof outbound.plugin !== 'string') return outbound;
    if (outbound.plugin_opts !== undefined && typeof outbound.plugin_opts !== 'string') return outbound;
    const parsed = parsePluginString(`${outbound.plugin};${outbound.plugin_opts ?? ''}`);
    if (!parsed) return outbound;
    return { ...outbound, plugin: parsed.plugin, plugin_opts: parsed.plugin_opts };
}

/**
 * Try to parse content as Sing-Box JSON format
 * @param {string} content - The content to parse
 * @returns {object|null} - Parsed result or null if not Sing-Box format
 */
export function parseSingboxJson(content) {
    try {
        const parsed = JSON.parse(content);
        if (parsed && typeof parsed === 'object' && Array.isArray(parsed.outbounds)) {
            const aliasDirectTags = new Set(parsed.outbounds
                .filter(outbound => isEmptyDirectOutbound(outbound) && typeof outbound.tag === 'string' && outbound.tag !== 'DIRECT')
                .map(outbound => outbound.tag));
            const proxyOutbounds = parsed.outbounds.filter(o =>
                o && typeof o === 'object' &&
                o.server && o.type &&
                !SINGBOX_NON_PROXY_TYPES.has(o.type)
            );
            const proxies = proxyOutbounds.map(normalizeSingboxOutbound);
            if (proxies.length > 0) {
                const configOverrides = deepCopy(parsed);
                const directOutbounds = configOverrides.outbounds.filter(outbound => outbound?.type === 'direct' && !isEmptyDirectOutbound(outbound));
                const legacyActions = getLegacySingboxOutboundActions(configOverrides.outbounds);
                migrateLegacySingboxRoutes(configOverrides.route, legacyActions);
                delete configOverrides.outbounds;
                delete configOverrides.__directOutbounds;
                if (directOutbounds.length > 0) configOverrides.__directOutbounds = directOutbounds;

                // Extract selector/urltest outbounds and convert to Clash proxy-groups format
                const groupOutbounds = parsed.outbounds.filter(o => o && SINGBOX_GROUP_TYPES.has(o.type));
                const proxyGroups = groupOutbounds
                    .map(o => convertSingboxGroupToClashFormat(o))
                    .filter(g => g != null);

                if (proxyGroups.length > 0) {
                    configOverrides['proxy-groups'] = proxyGroups;
                }

                if (aliasDirectTags.size > 0) {
                    // Empty direct aliases have no dial options to preserve under their original tags.
                    const rewrite = (record, field) => {
                        if (aliasDirectTags.has(record?.[field])) record[field] = 'DIRECT';
                    };
                    for (const group of proxyGroups) {
                        if (Array.isArray(group.proxies)) {
                            group.proxies = group.proxies.map(tag => aliasDirectTags.has(tag) ? 'DIRECT' : tag);
                        }
                    }
                    const route = configOverrides.route;
                    rewrite(route, 'final');
                    rewrite(route?.default_http_client, 'detour');
                    if (Array.isArray(route?.rules)) route.rules.forEach(rule => rewrite(rule, 'outbound'));
                    if (Array.isArray(route?.rule_set)) route.rule_set.forEach(ruleSet => {
                        rewrite(ruleSet, 'download_detour');
                        rewrite(ruleSet?.http_client, 'detour');
                    });
                    visitSingboxRules(configOverrides.dns?.rules, rule =>
                        rewriteSingboxDnsOutbound(rule, tag => aliasDirectTags.has(tag) ? 'DIRECT' : tag));
                    const dnsServers = configOverrides.dns?.servers;
                    if (Array.isArray(dnsServers)) dnsServers.forEach(server => rewrite(server, 'detour'));
                    if (Array.isArray(configOverrides.http_clients)) {
                        configOverrides.http_clients.forEach(client => rewrite(client, 'detour'));
                    }
                    rewrite(configOverrides.experimental?.clash_api, 'external_ui_download_detour');
                    proxies.forEach(proxy => rewrite(proxy, 'detour'));
                    directOutbounds.forEach(outbound => rewrite(outbound, 'detour'));
                    if (Array.isArray(configOverrides.endpoints)) configOverrides.endpoints.forEach(endpoint => rewrite(endpoint, 'detour'));
                }

                const retained = new Set([...proxyOutbounds, ...groupOutbounds]);
                const droppedNames = parsed.outbounds.filter(outbound => outbound?.tag && !retained.has(outbound) &&
                    outbound.type !== 'direct' && !legacyActions.has(outbound.tag)).map(outbound => outbound.tag);
                return {
                    type: 'singboxConfig',
                    proxies,
                    ...(droppedNames.length > 0 ? { droppedNames } : {}),
                    config: Object.keys(configOverrides).length > 0 ? configOverrides : null
                };
            }
        }
    } catch (e) {
        // Not valid JSON
    }
    return null;
}

/**
 * Convert Sing-Box selector/urltest outbound to Clash proxy-group format
 * @param {object} outbound - Sing-Box outbound object
 * @returns {object|null} - Clash proxy-group object
 */
function convertSingboxGroupToClashFormat(outbound) {
    if (!outbound || !outbound.tag || !outbound.type) {
        return null;
    }

    const group = {
        name: outbound.tag,
        type: outbound.type === 'selector' ? 'select' : 'url-test',
        proxies: outbound.outbounds || []
    };

    // Add url-test specific fields
    if (outbound.type === 'urltest') {
        group.url = outbound.url || 'http://www.gstatic.com/generate_204';
        // Handle interval - could be string like "5m" or number
        if (outbound.interval) {
            group.interval = parseInterval(outbound.interval);
        } else {
            group.interval = 300;
        }
    }

    return group;
}

/**
 * Parse interval string to seconds
 * @param {string|number} interval - Interval value (e.g., "5m", "300", 300)
 * @returns {number} - Interval in seconds
 */
function parseInterval(interval) {
    if (typeof interval === 'number') {
        return interval;
    }
    if (typeof interval === 'string') {
        const match = interval.match(/^(\d+)(s|m|h)?$/);
        if (match) {
            const value = parseInt(match[1]);
            const unit = match[2] || 's';
            switch (unit) {
                case 'h': return value * 3600;
                case 'm': return value * 60;
                default: return value;
            }
        }
        return parseInt(interval) || 300;
    }
    return 300;
}

/**
 * Try to parse content as Clash YAML format
 * @param {string} content - The content to parse
 * @returns {object|null} - Parsed result or null if not Clash format
 */
export function parseClashYaml(content, { target } = {}) {
    let parsed;
    try {
        parsed = yaml.load(content);
        if (typeof parsed === 'string') {
            const decoded = tryDecodeBase64(content);
            if (decoded !== undefined) parsed = yaml.load(decoded);
        }
    } catch {
        return null;
    }
    if (target === 'mihomo') {
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || (!('proxies' in parsed) && !('proxy-providers' in parsed))) return null;
        if (parsed.proxies !== undefined && !Array.isArray(parsed.proxies)) throw new InvalidConfigError('Mihomo proxies must be an array');
        if (parsed['proxy-providers'] !== undefined && (!parsed['proxy-providers'] || typeof parsed['proxy-providers'] !== 'object' || Array.isArray(parsed['proxy-providers']))) throw new InvalidConfigError('Mihomo proxy-providers must be a mapping');
        const proxies = (parsed.proxies || []).map((node, index) => {
            if (!node?.name || !MIHOMO_TYPES.has(node.type)) throw new InvalidConfigError(`Mihomo node ${index + 1}: missing name or unsupported protocol`);
            // Same-format output must preserve fields unknown to the cross-format model.
            return { tag: node.name, type: 'mihomo-native', node: deepCopy(node) };
        });
        const config = deepCopy(parsed);
        delete config.proxies;
        return { type: 'yamlConfig', proxies, config };
    }
    const proxies = [];
    const droppedNames = [];
    for (const node of Array.isArray(parsed?.proxies) ? parsed.proxies : []) {
        const proxy = convertYamlProxyToObject(node);
        if (proxy) proxies.push(proxy);
        else if (node?.name || node?.tag) droppedNames.push(node.name || node.tag);
    }
    if (proxies.length === 0 && !hasClashProxyProviders(parsed)) return null;

    const config = deepCopy(parsed);
    delete config.proxies;
    return { type: 'yamlConfig', proxies, ...(droppedNames.length > 0 ? { droppedNames } : {}),
        config: Object.keys(config).length > 0 ? config : null };
}

/**
 * Try to parse content as Surge INI format
 * @param {string} content - The content to parse
 * @returns {object|null} - Parsed result or null if not Surge format
 */
export function parseSurgeIni(content) {
    // Quick heuristic: Surge configs have [Proxy] or [General] sections
    const hasSurgeSection = /\[Proxy\]/i.test(content) ||
        (/\[General\]/i.test(content) && /\[Rule\]/i.test(content));
    if (!hasSurgeSection) {
        return null;
    }

    try {
        const parsed = convertSurgeIniToJson(content);
        if (parsed && Array.isArray(parsed.proxies) && parsed.proxies.length > 0) {
            const proxies = [];
            const droppedNames = [];
            for (const line of parsed.proxies) {
                const proxy = convertSurgeProxyToObject(line);
                if (proxy?.tag) {
                    proxies.push(proxy);
                } else {
                    const equals = line.indexOf('=');
                    if (equals < 0) continue;
                    const name = line.slice(0, equals).trim();
                    const type = line.slice(equals + 1).trim().toLowerCase();
                    if (name && !(name === 'DIRECT' && type === 'direct') && !(name === 'REJECT' && type === 'reject')) {
                        droppedNames.push(name);
                    }
                }
            }
            if (proxies.length > 0) {
                const configOverrides = deepCopy(parsed);
                // Remove fields that are handled separately
                delete configOverrides.proxies;

                // Convert Surge proxy-group strings to Clash-compatible objects
                if (Array.isArray(parsed['proxy-groups']) && parsed['proxy-groups'].length > 0) {
                    const proxyGroups = parsed['proxy-groups']
                        .map(line => parseSurgeProxyGroupLine(line))
                        .filter(g => g != null);
                    if (proxyGroups.length > 0) {
                        configOverrides['proxy-groups'] = proxyGroups;
                    } else {
                        delete configOverrides['proxy-groups'];
                    }
                } else {
                    delete configOverrides['proxy-groups'];
                }

                return {
                    type: 'surgeConfig',
                    proxies,
                    ...(droppedNames.length > 0 ? { droppedNames } : {}),
                    config: Object.keys(configOverrides).length > 0 ? configOverrides : null
                };
            }
        }
    } catch (e) {
        // Not valid Surge INI
        console.warn('Surge INI parsing failed:', e?.message || e);
    }
    return null;
}

export function parseSurgeGroupListOption(value) {
    if (typeof value !== 'string') return [];
    return value.trim().replace(/^"(.*)"$/, '$1').split(',').map(name => name.trim()).filter(Boolean);
}

export function formatSurgeGroupListOption(names) {
    const value = names.join(', ');
    return /[,"]/.test(value) ? `"${value}"` : value;
}

/**
 * Parse Surge proxy-group line into Clash-compatible object
 * Format: "GroupName = type, Node1, Node2, key=value, ..."
 * @param {string} line - Surge proxy-group line
 * @returns {object|null} - Clash proxy-group object
 */
export function parseSurgeProxyGroupLine(line) {
    if (!line || typeof line !== 'string') {
        return null;
    }

    // Format: "GroupName = select, Node1, Node2, ..." or "GroupName = url-test, Node1, url=..., interval=..."
    const match = line.match(/^(.+?)\s*=\s*(\w+[-\w]*)(?:,\s*(.*))?$/);
    if (!match) {
        return null;
    }

    const [, name, type, rest] = match;
    const parts = splitSurgeParts(rest ?? '');

    // Separate proxy list from extra parameters
    const proxies = [];
    const extras = {};

    for (const part of parts) {
        const trimmed = part.trim();
        if (trimmed.includes('=')) {
            const eqIndex = trimmed.indexOf('=');
            const key = trimmed.slice(0, eqIndex).trim();
            const value = trimmed.slice(eqIndex + 1).trim();
            extras[key] = value;
        } else if (trimmed) {
            proxies.push(trimmed);
        }
    }

    const surgeType = type.toLowerCase();
    const group = {
        name: name.trim(),
        type: ['url-test', 'fallback'].includes(surgeType) ? surgeType : 'select',
        proxies,
        surgeType,
        ...(Object.keys(extras).length > 0 ? { surgeOptions: extras } : {})
    };

    // Add url-test specific fields
    if (extras.url) {
        group.url = extras.url;
    }
    if (extras.interval) {
        group.interval = parseInt(extras.interval) || 300;
    }

    return group;
}

export function hasSurgeExternalMembers(group) {
    const options = group.surgeOptions;
    return Boolean(options?.['policy-path'] || [true, 'true', '1'].includes(options?.['include-all-proxies']));
}

export function hasSurgeDynamicMembers(group) {
    return hasSurgeExternalMembers(group) || parseSurgeGroupListOption(group.surgeOptions?.['include-other-group']).length > 0;
}

/**
 * Parse subscription content and extract proxies
 * Tries multiple formats in order: Sing-Box JSON -> Clash YAML -> Surge INI -> Line-by-line
 * 
 * @param {string} content - The decoded subscription content
 * @returns {object|string[]} - Parsed config object or array of lines
 */
export function parseSubscriptionContent(content, options = {}) {
    if (!content || typeof content !== 'string') {
        return [];
    }

    const trimmed = content.trim();
    if (!trimmed) {
        return [];
    }

    // Try Sing-Box JSON first
    const singboxResult = parseSingboxJson(trimmed);
    if (singboxResult) {
        return singboxResult;
    }

    // Try Clash YAML
    const clashResult = parseClashYaml(trimmed, options);
    if (clashResult) {
        return clashResult;
    }

    // Try Surge INI
    const surgeResult = parseSurgeIni(trimmed);
    if (surgeResult) {
        return surgeResult;
    }

    // Fallback: split by lines (for URI lists)
    return trimmed.split('\n').filter(line => line.trim() !== '');
}
