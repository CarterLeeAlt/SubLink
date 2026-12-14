import { getDomainRuleBatches } from '../../config/ruleGenerators.js';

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

const normalize = (s) => typeof s === 'string' ? s.trim() : s;

export function sanitizeClashProxyGroups(config) {
    const groups = config['proxy-groups'] || [];
    if (!Array.isArray(groups) || groups.length === 0) {
        return;
    }
    const proxyNames = new Set((config.proxies || []).map(p => normalize(p?.name)).filter(Boolean));
    const groupNames = new Set(groups.map(g => normalize(g?.name)).filter(Boolean));
    const validNames = new Set(['DIRECT', 'REJECT'].map(normalize));
    proxyNames.forEach(n => validNames.add(n));
    groupNames.forEach(n => validNames.add(n));

    config['proxy-groups'] = groups.map(group => {
        if (!group || !Array.isArray(group.proxies)) return group;
        const normalizedProxies = group.proxies
            .map(x => typeof x === 'string' ? x.trim() : x)
            .filter(x => typeof x === 'string');
        const seen = new Set();
        const deduped = normalizedProxies.filter(value => {
            if (seen.has(value)) return false;
            seen.add(value);
            return true;
        });

        // If group uses providers, we cannot validate provider node names at build time.
        // Skip filtering to avoid incorrectly removing valid provider nodes.
        if (Array.isArray(group.use) && group.use.length > 0) {
            return { ...group, proxies: deduped };
        }

        const filtered = deduped.filter(x => validNames.has(normalize(x)));
        return { ...group, proxies: filtered };
    });
}
