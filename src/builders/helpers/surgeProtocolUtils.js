import { getRuleBatches } from '../../config/ruleGenerators.js';
import { SURGE_SITE_RULE_SET_BASEURL, SURGE_IP_RULE_SET_BASEURL } from '../../config/ruleUrls.js';

const SURGE_PROTOCOL_MAP = new Map([
    ['http', 'HTTP'], ['https', 'HTTPS'], ['tls', 'HTTPS'], ['quic', 'QUIC'],
    ['tcp', 'TCP'], ['udp', 'UDP'], ['stun', 'STUN'], ['mtproto', 'MTProto'],
    ['doh', 'DOH'], ['doh3', 'DOH3'], ['doq', 'DOQ'], ['dot', 'DOT']
]);

const DOMAIN_MATCHERS = [
    ['domain', 'DOMAIN'], ['domain_suffix', 'DOMAIN-SUFFIX'], ['domain_keyword', 'DOMAIN-KEYWORD']
];

function resolveSurgeProtocols(protocols = []) {
    const mapped = new Set();
    const unsupported = new Set();
    for (const protocol of protocols) {
        const keyword = SURGE_PROTOCOL_MAP.get(protocol.toLowerCase());
        if (keyword) mapped.add(keyword);
        else unsupported.add(protocol);
    }
    return unsupported.size > 0
        ? { supported: false, unsupported: [...unsupported] }
        : { supported: true, protocols: [...mapped] };
}

export function hasUnsupportedSurgeProtocol(rule) {
    return !resolveSurgeProtocols(rule.protocol).supported;
}

function formatSurgeProtocolCondition(protocols) {
    return protocols.length === 1
        ? `PROTOCOL,${protocols[0]}`
        : `OR,(${protocols.map(protocol => `(PROTOCOL,${protocol})`).join(',')})`;
}

function formatSurgeRule(matcher, protocols, outbound, options, inline) {
    // Subconverter inserts the policy for simple [] rules and passes AND/OR through verbatim.
    if (protocols.length === 0) return `${matcher}${inline ? '' : `,${outbound}`}${options}`;
    const condition = formatSurgeProtocolCondition(protocols);
    if (matcher) return `AND,((${matcher}${options}),(${condition})),${outbound}`;
    return inline && protocols.length === 1 ? condition : `${condition},${outbound}`;
}

export function emitSurgeRules(rules, getOutbound, emit, { inline = false, onUnsupported, afterSystemDomain } = {}) {
    const mappedProtocols = new Map();
    const supportedRules = rules.filter(rule => {
        const result = resolveSurgeProtocols(rule.protocol);
        if (!result.supported) {
            onUnsupported?.(rule, result.unsupported);
            return false;
        }
        mappedProtocols.set(rule, result.protocols);
        return true;
    });
    const add = (rule, matcher, options = '') => {
        const outbound = getOutbound(rule);
        emit(rule, outbound, formatSurgeRule(matcher, mappedProtocols.get(rule), outbound, options, inline));
    };

    for (const rule of supportedRules) {
        for (const cidr of rule.src_ip_cidr ?? []) {
            const value = cidr.replace(/[\r\n]+/g, '').trim();
            if (value) add(rule, `SRC-IP,${value}`);
        }
    }

    const batches = getRuleBatches(supportedRules);
    const predefinedIndex = batches.length - 1;
    const systemDirectIndex = predefinedIndex - 1;
    const emitIpBatch = batch => {
        for (const rule of batch) {
            rule.ip_cidr?.forEach(cidr => {
                const type = cidr.includes(':') ? 'IP-CIDR6' : 'IP-CIDR';
                add(rule, `${type},${cidr}`, ',no-resolve');
            });
        }
        for (const rule of batch) {
            rule.ip_rules.forEach(ip => add(rule, `RULE-SET,${SURGE_IP_RULE_SET_BASEURL}${ip}.txt`, ',no-resolve'));
        }
    };
    for (const [index, batch] of batches.entries()) {
        if (afterSystemDomain && index === predefinedIndex) {
            // Custom IP matches use no-resolve, so they can precede the inherited rules without triggering DNS.
            batches.slice(0, systemDirectIndex).forEach(emitIpBatch);
            afterSystemDomain();
        }
        for (const [field, type] of DOMAIN_MATCHERS) {
            for (const rule of batch) {
                rule[field]?.forEach(value => add(rule, `${type},${value}`));
            }
        }
        for (const rule of batch) {
            rule.site_rules.forEach(site => add(rule, `RULE-SET,${SURGE_SITE_RULE_SET_BASEURL}${site}.conf`));
            const hasOtherMatcher = [rule.src_ip_cidr, rule.domain, rule.domain_suffix, rule.domain_keyword,
                rule.site_rules, rule.ip_cidr, rule.ip_rules].some(values => values?.length);
            if (mappedProtocols.get(rule).length && !hasOtherMatcher) add(rule, '');
        }
    }

    batches.slice(afterSystemDomain ? systemDirectIndex : 0).forEach(emitIpBatch);
}
