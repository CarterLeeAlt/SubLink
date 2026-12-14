import { getDomainRuleBatches } from '../../config/ruleGenerators.js';
import { uniqueNames } from './groupBuilder.js';
import { normalizeGroupName } from './groupNameUtils.js';

const hasNonEmptyString = value => typeof value === 'string' && value.trim() !== '';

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

export function getRemoteClashOverrides(
    { config, proxies },
    { currentProviders = {}, protectedProviderNames = new Set(), protectedProxyGroupNames = [] } = {}
) {
    const overrides = {};
    const providers = config?.['proxy-providers'] ?? {};
    const providerEntries = Object.entries(providers);
    if (providerEntries.length) {
        const mergedProviders = { ...currentProviders };
        for (const [name, provider] of providerEntries) {
            if (!protectedProviderNames.has(name)) mergedProviders[name] = provider;
        }
        overrides['proxy-providers'] = mergedProviders;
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
    for (const [name, provider] of providerEntries) {
        if (protectedProviderNames.has(name)) continue;
        trackDialerProxy(provider);
        trackDialerProxy(provider?.override);
        if (provider?.type === 'inline' && Array.isArray(provider.payload)) {
            provider.payload.forEach(trackDialerProxy);
        }
    }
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

export function pruneClashNameserverPolicy(dns, ruleProviders) {
    const policy = dns?.['nameserver-policy'];
    if (!policy || typeof policy !== 'object' || Array.isArray(policy)) return;

    const prefix = /^rule-set:/i;
    dns['nameserver-policy'] = Object.fromEntries(Object.entries(policy).flatMap(([key, nameservers]) => {
        const matches = key.split(',').map(match => match.trim());
        if (!matches.some(match => prefix.test(match))) return [[key, nameservers]];

        // Mihomo applies a leading rule-set prefix to all names in the key.
        const sharedPrefix = prefix.test(matches[0]);
        const retained = matches.filter(match => {
            if (!sharedPrefix && !prefix.test(match)) return true;
            return Object.hasOwn(ruleProviders, match.replace(prefix, ''));
        });
        if (retained.length === 0) return [];
        const filteredKey = sharedPrefix
            ? `rule-set:${retained.map(match => match.replace(prefix, '')).join(',')}`
            : retained.join(',');
        return [[filteredKey, nameservers]];
    }));
}

export function emitClashRules(rules = [], translator) {
    if (!translator) {
        throw new Error('emitClashRules requires a translator function');
    }
    const results = [];
    const getOutbound = rule => rule.outbound === 'DIRECT' || rule.outbound === 'REJECT'
        ? rule.outbound
        : translator(`outboundNames.${rule.outbound}`);

    rules
        .filter(rule => Array.isArray(rule.src_ip_cidr) && rule.src_ip_cidr.length > 0)
        .forEach(rule => {
            rule.src_ip_cidr.forEach(cidr => {
                if (!cidr) return;
                results.push(`SRC-IP-CIDR,${cidr},${getOutbound(rule)}`);
            });
        });

    const domainMatchers = [
        ['domain', 'DOMAIN'],
        ['domain_suffix', 'DOMAIN-SUFFIX'],
        ['domain_keyword', 'DOMAIN-KEYWORD'],
        ['site_rules', 'RULE-SET']
    ];
    for (const batch of getDomainRuleBatches(rules)) {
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
    rules
        .filter(rule => Array.isArray(rule.ip_rules) && rule.ip_rules[0])
        .forEach(rule => {
            rule.ip_rules.forEach(ip => {
                const outbound = getOutbound(rule);
                results.push(`RULE-SET,${ip}-ip,${outbound},no-resolve`);
            });
        });

    rules
        .filter(rule => Array.isArray(rule.ip_cidr) && rule.ip_cidr.length > 0)
        .forEach(rule => {
            rule.ip_cidr.forEach(cidr => {
                results.push(`IP-CIDR,${cidr},${getOutbound(rule)},no-resolve`);
            });
        });

    return results;
}

export function sanitizeClashProxyGroups(config) {
    const groups = config['proxy-groups'] || [];
    if (!Array.isArray(groups) || groups.length === 0) {
        return;
    }
    const validNames = new Set(['DIRECT', 'REJECT', ...(config.proxies ?? []).map(proxy => proxy?.name),
        ...groups.map(group => group?.name)]);

    for (const group of groups) {
        if (!Array.isArray(group?.proxies)) continue;
        const members = uniqueNames(group.proxies);
        // If group uses providers, we cannot validate provider node names at build time.
        group.proxies = Array.isArray(group.use) && group.use.length > 0 ? members : uniqueNames(members.map(name => {
            if (validNames.has(name)) return name;
            return validNames.has(name.trim()) ? name.trim() : undefined;
        }));
    }
}
