import { getRuleBatches, hasProtocolCondition, toCidr } from '../../config/ruleGenerators.js';
import { uniqueNames } from './groupBuilder.js';
import { normalizeGroupName } from './groupNameUtils.js';

const hasNonEmptyString = value => typeof value === 'string' && value.trim() !== '';
const ruleSetPrefix = /^rule-set:/i;
const CLASH_DNS_POLICY_FIELDS = ['nameserver-policy', 'proxy-server-nameserver-policy'];
const CLASH_DNS_FILTER_FIELD = 'fake-ip-filter';

export function isConfigMapping(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function isValidClashProxy(proxy) {
    if (!hasNonEmptyString(proxy?.name) || typeof proxy.type !== 'string') return false;
    const type = proxy.type.trim().toLowerCase();
    if (!type || ['direct', 'reject', 'dns'].includes(type)) return false;
    switch (type) {
        case 'tailscale':
            return true;
        case 'wireguard':
            return (hasNonEmptyString(proxy.ip) || hasNonEmptyString(proxy.ipv6)) &&
                (hasNonEmptyString(proxy.server) ||
                    (Array.isArray(proxy.peers) && proxy.peers.some(peer => hasNonEmptyString(peer?.server))));
        case 'zerotier':
            return hasNonEmptyString(proxy.network) ||
                (typeof proxy.network === 'number' && Number.isSafeInteger(proxy.network) && proxy.network >= 0);
        case 'easytier':
            return hasNonEmptyString(proxy['network-name'] ?? proxy.network_name) &&
                ((Array.isArray(proxy.peers) && proxy.peers.length > 0) ||
                    (proxy['no-listener'] ?? proxy.no_listener) === false ||
                    (Array.isArray(proxy.listeners) && proxy.listeners.length > 0));
        default:
            return hasNonEmptyString(proxy.server);
    }
}

export function hasUsableClashProvider(provider) {
    switch (provider?.type) {
        case 'inline':
            return Array.isArray(provider.payload) && provider.payload.some(isValidClashProxy);
        case 'http':
            return typeof provider.url === 'string' && /^https?:\/\//i.test(provider.url.trim()) && URL.canParse(provider.url);
        case 'file':
            return typeof provider.path === 'string' && Boolean(provider.path.trim());
        default:
            return false;
    }
}

function getClashProviderDialerEntries(provider) {
    const nodes = provider?.type === 'inline' && Array.isArray(provider.payload) ? provider.payload : [];
    return [provider, provider?.override, ...nodes].filter(entry => hasNonEmptyString(entry?.['dialer-proxy']));
}

export function getClashProviderDialers(provider) {
    // Mihomo applies provider dialer-proxy first and override dialer-proxy last;
    // an explicit override string (including "" to clear) replaces outer and per-node dialers.
    if (typeof provider?.override?.['dialer-proxy'] === 'string') {
        return hasNonEmptyString(provider.override['dialer-proxy']) ? [provider.override['dialer-proxy']] : [];
    }
    if (hasNonEmptyString(provider?.['dialer-proxy'])) return [provider['dialer-proxy']];
    if (provider?.type !== 'inline' || !Array.isArray(provider.payload)) return [];
    return uniqueNames(provider.payload.map(node => node?.['dialer-proxy']).filter(hasNonEmptyString));
}

const MAX_MIHOMO_FILTER_LENGTH = 512;
const MAX_MIHOMO_FILTER_QUANTIFIERS = 8;

function isSafeRegExpBody(body) {
    if (body.length > MAX_MIHOMO_FILTER_LENGTH) return false;
    const frames = [{ hasQuantifier: false, hasAlternation: false }];
    let inCharClass = false;
    let quantifiers = 0;
    let lastToken = 'none'; // 'none' | 'atom' | 'group' | 'quantifier'
    let lastGroup = null;

    const consumeQuantifier = (repeats) => {
        if (lastToken === 'quantifier' || lastToken === 'none') return false;
        if (repeats) {
            quantifiers += 1;
            if (quantifiers > MAX_MIHOMO_FILTER_QUANTIFIERS) return false;
            if (lastToken === 'group' && (lastGroup?.hasQuantifier || lastGroup?.hasAlternation)) return false;
            frames.at(-1).hasQuantifier = true;
        }
        lastToken = 'quantifier';
        lastGroup = null;
        return true;
    };

    for (let i = 0; i < body.length; i++) {
        const ch = body[i];
        if (ch === '\\') {
            if (i + 1 >= body.length) return false;
            const next = body[i + 1];
            if (!inCharClass && ((next >= '1' && next <= '9') || next === 'k')) return false;
            i += 1;
            if (!inCharClass) {
                lastToken = 'atom';
                lastGroup = null;
            }
            continue;
        }
        if (inCharClass) {
            if (ch === ']') {
                inCharClass = false;
                lastToken = 'atom';
                lastGroup = null;
            }
            continue;
        }
        if (ch === '[') {
            inCharClass = true;
            continue;
        }
        if (ch === '(') {
            if (body[i + 1] === '?') {
                // Only allow plain non-capturing groups; lookarounds and inline modifiers fall back conservatively.
                if (body[i + 2] !== ':') return false;
                i += 2;
            }
            frames.push({ hasQuantifier: false, hasAlternation: false });
            lastToken = 'none';
            lastGroup = null;
            continue;
        }
        if (ch === ')') {
            if (frames.length <= 1) return false;
            const closed = frames.pop();
            if (closed.hasQuantifier) frames.at(-1).hasQuantifier = true;
            lastToken = 'group';
            lastGroup = closed;
            continue;
        }
        if (ch === '|') {
            frames.at(-1).hasAlternation = true;
            lastToken = 'none';
            lastGroup = null;
            continue;
        }
        if (ch === '*' || ch === '+') {
            if (!consumeQuantifier(true)) return false;
            if (body[i + 1] === '?') i += 1;
            continue;
        }
        if (ch === '?') {
            if (!consumeQuantifier(false)) return false;
            if (body[i + 1] === '?') i += 1;
            continue;
        }
        if (ch === '{') {
            const match = /^\{(\d+)(?:,(\d*))?\}/.exec(body.slice(i));
            if (match) {
                const min = Number(match[1]);
                const max = match[2] === undefined ? min : (match[2] === '' ? Infinity : Number(match[2]));
                if (!consumeQuantifier(max > 1)) return false;
                i += match[0].length - 1;
                if (body[i + 1] === '?') i += 1;
                continue;
            }
        }
        lastToken = 'atom';
        lastGroup = null;
    }
    return !inCharClass && frames.length === 1;
}

function compileMihomoFilterPatterns(raw) {
    if (!hasNonEmptyString(raw)) return [];
    return raw.split('`').filter(Boolean).map(pattern => {
        const flagMatch = /^\(\?([ims]+)\)/.exec(pattern);
        const flags = flagMatch ? [...new Set(flagMatch[1])].join('') : '';
        const body = flagMatch ? pattern.slice(flagMatch[0].length) : pattern;
        if (!isSafeRegExpBody(body)) return null;
        try {
            return new RegExp(body, flags);
        } catch {
            return null;
        }
    });
}

const MIHOMO_ADAPTER_TYPE_NAMES = {
    ss: 'shadowsocks',
    ssr: 'shadowsocksr',
    'gost-relay': 'gostrelay',
};

function getMihomoAdapterTypeName(type) {
    const normalized = String(type ?? '').trim().toLowerCase();
    return MIHOMO_ADAPTER_TYPE_NAMES[normalized] ?? normalized;
}

function createMihomoGroupMatcher(group) {
    const excludedTypes = new Set(hasNonEmptyString(group?.['exclude-type'])
        ? group['exclude-type'].split('|').map(type => type.trim().toLowerCase()).filter(Boolean)
        : []);
    const filters = compileMihomoFilterPatterns(group?.filter);
    const excludeFilters = compileMihomoFilterPatterns(group?.['exclude-filter']);
    const hasCriteria = excludedTypes.size > 0 || filters.length > 0 || excludeFilters.length > 0;
    const matches = proxy => {
        if (!hasNonEmptyString(proxy?.name)) return false;
        if (excludedTypes.size > 0 && excludedTypes.has(getMihomoAdapterTypeName(proxy.type))) return false;
        if (filters.length > 0 && !filters.some(regex => regex === null || regex.test(proxy.name))) return false;
        if (excludeFilters.length > 0 && excludeFilters.some(regex => regex !== null && regex.test(proxy.name))) return false;
        return true;
    };
    return { hasCriteria, matches };
}

export function getClashDynamicMemberTargets(group, proxies = [], providerNames = [], providersMap = {}) {
    const includeProxies = Boolean(group?.['include-all'] || group?.['include-all-proxies']);
    const includeProviders = Boolean(group?.['include-all'] || group?.['include-all-providers']);
    if (!includeProxies && !includeProviders) return { proxies: [], providers: [], dialers: [] };

    const matcher = createMihomoGroupMatcher(group);
    const matchedProxies = includeProxies ? proxies.filter(matcher.matches).map(proxy => proxy.name) : [];
    const providers = [];
    const dialers = [];

    if (includeProviders) {
        for (const name of providerNames) {
            const provider = providersMap?.[name];
            if (matcher.hasCriteria && provider?.type === 'inline' && Array.isArray(provider.payload)) {
                const matchedPayload = provider.payload.filter(matcher.matches);
                if (matchedPayload.length === 0) continue;
                dialers.push(...getClashProviderDialers({ ...provider, payload: matchedPayload }));
            } else {
                providers.push(name);
            }
        }
    }

    return { proxies: matchedProxies, providers, dialers: uniqueNames(dialers) };
}

export function rewriteClashProviderDialers(provider, resolveName) {
    for (const entry of getClashProviderDialerEntries(provider)) {
        entry['dialer-proxy'] = resolveName(entry['dialer-proxy']);
    }
}

export function getRemoteClashOverrides(
    { config, proxies },
    { protectedProviderNames = new Set(), protectedProxyGroupNames = [] } = {}
) {
    const overrides = {};
    const providers = config?.['proxy-providers'] ?? {};
    const providerEntries = Object.entries(providers).filter(([name]) => !protectedProviderNames.has(name));
    if (providerEntries.length) {
        overrides['proxy-providers'] = Object.fromEntries(providerEntries);
    }

    const groups = config?.['proxy-groups'];
    if (!Array.isArray(groups) || !groups.length) return overrides;

    // Only keep groups needed to resolve dialer-proxy references in this subscription.
    const groupsByName = new Map(groups.filter(group => typeof group?.name === 'string')
        .map(group => [group.name.trim(), group]));
    const exactProtectedGroups = new Set(protectedProxyGroupNames);
    const normalizedProtectedGroups = new Map();
    for (const name of protectedProxyGroupNames) {
        const normalized = normalizeGroupName(name);
        if (!normalizedProtectedGroups.has(normalized)) normalizedProtectedGroups.set(normalized, name);
    }
    const pending = [];
    const trackGroupReference = (name) => {
        if (typeof name !== 'string') return name;
        if (exactProtectedGroups.has(name)) return name;
        const group = groupsByName.get(name.trim());
        if (!group) return name;
        if (exactProtectedGroups.has(group.name)) return group.name;
        // A protected group may use different whitespace, but Mihomo resolves its exact name.
        const baseName = normalizedProtectedGroups.get(normalizeGroupName(group.name));
        if (baseName !== undefined) return baseName;
        pending.push(group);
        return name;
    };
    const trackDialerProxy = (node) => {
        if (typeof node?.['dialer-proxy'] === 'string') {
            node['dialer-proxy'] = trackGroupReference(node['dialer-proxy']);
        }
    };
    for (const { node } of proxies) trackDialerProxy(node);
    for (const [, provider] of providerEntries) rewriteClashProviderDialers(provider, trackGroupReference);
    const reachable = new Set();
    while (pending.length) {
        const group = pending.pop();
        if (reachable.has(group)) continue;
        reachable.add(group);
        if (Array.isArray(group.proxies)) {
            group.proxies = group.proxies.map(trackGroupReference);
        }
    }
    overrides['proxy-groups'] = groups.filter(group => reachable.has(group));
    return overrides;
}

function parseClashDnsPolicyKey(key) {
    const parts = key.split(',').map(part => part.trim());
    // Mihomo applies a leading rule-set prefix to all names in the key.
    const sharedPrefix = ruleSetPrefix.test(parts[0]);
    const matches = parts.map(part => {
        const isRuleSet = sharedPrefix || ruleSetPrefix.test(part);
        return { isRuleSet, name: isRuleSet ? part.replace(ruleSetPrefix, '').trim() : part };
    });
    return { sharedPrefix, matches };
}

function getClashDnsRuleSetNames(key) {
    return parseClashDnsPolicyKey(key).matches.filter(match => match.isRuleSet).map(match => match.name);
}

export function getClashDnsRuleSetReferences(dns) {
    const references = new Map();
    for (const field of CLASH_DNS_POLICY_FIELDS) {
        const policy = dns?.[field];
        if (isConfigMapping(policy)) {
            references.set(field, new Map(Object.keys(policy)
                .map(key => [key, getClashDnsRuleSetNames(key)]).filter(([, names]) => names.length > 0)));
        }
    }
    const filter = dns?.[CLASH_DNS_FILTER_FIELD];
    if (Array.isArray(filter)) {
        references.set(CLASH_DNS_FILTER_FIELD, new Map(filter
            .filter(key => typeof key === 'string' && ruleSetPrefix.test(key.trim()))
            .map(key => [key, getClashDnsRuleSetNames(key)])));
    }
    return references;
}

function mapClashDnsRuleSetKey(key, resolveRuleSet) {
    const { sharedPrefix, matches } = parseClashDnsPolicyKey(key);
    if (!matches.some(match => match.isRuleSet)) return key;
    const parts = matches.flatMap(({ isRuleSet, name }) => {
        if (!isRuleSet) return [name];
        const resolved = resolveRuleSet(name);
        if (resolved === undefined) return [];
        return [sharedPrefix ? resolved : `rule-set:${resolved}`];
    });
    if (parts.length > 0) return `${sharedPrefix ? 'rule-set:' : ''}${parts.join(',')}`;
}

export function mapClashDnsRuleSets(dns, resolveRuleSet) {
    const result = { ...dns };
    const mapKey = (field, key) => mapClashDnsRuleSetKey(key, name => resolveRuleSet(name, key, field));
    for (const field of CLASH_DNS_POLICY_FIELDS) {
        const policy = dns[field];
        if (!isConfigMapping(policy)) continue;
        result[field] = Object.fromEntries(Object.entries(policy).flatMap(([key, nameservers]) => {
            const mapped = mapKey(field, key);
            return mapped === undefined ? [] : [[mapped, nameservers]];
        }));
    }
    const filter = dns[CLASH_DNS_FILTER_FIELD];
    if (Array.isArray(filter)) {
        result[CLASH_DNS_FILTER_FIELD] = [...new Set(filter.map(key =>
            typeof key === 'string' && ruleSetPrefix.test(key.trim()) ? mapKey(CLASH_DNS_FILTER_FIELD, key) : key)
            .filter(key => key !== undefined))];
    }
    return result;
}

export function pruneClashNameserverPolicy(dns, ruleProviders) {
    if (!isConfigMapping(dns)) return;
    Object.assign(dns, mapClashDnsRuleSets(dns, name => Object.hasOwn(ruleProviders, name) ? name : undefined));
}

export function emitClashRules(rules = [], translator, resolveGroupName = name => name) {
    if (!translator) {
        throw new Error('emitClashRules requires a translator function');
    }
    const results = [];
    const getOutbound = rule => rule.outbound === 'DIRECT' || rule.outbound === 'REJECT'
        ? rule.outbound
        : resolveGroupName(translator(`outboundNames.${rule.outbound}`));
    const supportedRules = rules.filter(rule => !hasProtocolCondition(rule));

    supportedRules
        .filter(rule => Array.isArray(rule.src_ip_cidr) && rule.src_ip_cidr.length > 0)
        .forEach(rule => {
            rule.src_ip_cidr.forEach(cidr => {
                if (!cidr) return;
                results.push(`SRC-IP-CIDR,${toCidr(cidr)},${getOutbound(rule)}`);
            });
        });

    const domainMatchers = [
        ['domain', 'DOMAIN'],
        ['domain_suffix', 'DOMAIN-SUFFIX'],
        ['domain_keyword', 'DOMAIN-KEYWORD'],
        ['site_rules', 'RULE-SET']
    ];
    const batches = getRuleBatches(supportedRules);
    for (const batch of batches) {
        for (const [field, type] of domainMatchers) {
            batch.filter(rule => Array.isArray(rule[field]) && rule[field][0]).forEach(rule => {
                rule[field].forEach(value => results.push(`${type},${value},${getOutbound(rule)}`));
            });
        }
    }

    // IP rule sets match on the resolved address, so without `no-resolve` the
    // client has to resolve the domain first and that lookup goes to whatever
    // upstream DNS is configured. Names covered by no domain rule would then be
    // resolved locally instead of being handed to the proxy as a hostname.
    for (const batch of batches) {
        batch.filter(rule => Array.isArray(rule.ip_cidr)).forEach(rule => {
            rule.ip_cidr.forEach(cidr => {
                results.push(`IP-CIDR,${cidr},${getOutbound(rule)},no-resolve`);
            });
        });
        batch.filter(rule => Array.isArray(rule.ip_rules) && rule.ip_rules[0]).forEach(rule => {
            rule.ip_rules.forEach(ip => {
                results.push(`RULE-SET,${ip}-ip,${getOutbound(rule)},no-resolve`);
            });
        });
    }

    return results;
}

export function sanitizeClashProxyGroups(config) {
    const groups = config['proxy-groups'] || [];
    if (!Array.isArray(groups) || groups.length === 0) {
        return;
    }
    const validNames = new Set(['DIRECT', 'REJECT', ...(config.proxies ?? []).map(proxy => proxy?.name),
        ...groups.map(group => group?.name)]);
    const providers = config['proxy-providers'] ?? {};

    for (const group of groups) {
        if (Array.isArray(group?.use)) {
            group.use = group.use.filter(name => typeof name === 'string' && Object.hasOwn(providers, name));
            if (group.use.length === 0) delete group.use;
        }
        if (!Array.isArray(group?.proxies)) continue;
        const members = uniqueNames(group.proxies);
        // If group uses providers, we cannot validate provider node names at build time.
        group.proxies = Array.isArray(group.use) && group.use.length > 0 ? members : uniqueNames(members.map(name => {
            if (validNames.has(name)) return name;
            return validNames.has(name.trim()) ? name.trim() : undefined;
        }));
    }
}
