/**
 * Rule Generators
 * Functions for generating rules and rule sets
 */

import { isIP } from 'node:net';
import { UNIFIED_RULES, PREDEFINED_RULE_SETS, SYSTEM_DIRECT_DOMAINS, SYSTEM_REJECT_DOMAINS } from './rules.js';
import { SITE_RULE_SET_BASE_URL, IP_RULE_SET_BASE_URL, CLASH_SITE_RULE_SET_BASE_URL, CLASH_IP_RULE_SET_BASE_URL } from './ruleUrls.js';
import { InvalidPayloadError } from '../services/errors.js';

export const SYSTEM_DIRECT_RULE = {
	site_rules: ['private'],
	ip_rules: ['private'],
	...SYSTEM_DIRECT_DOMAINS,
	outbound: 'DIRECT'
};

const SYSTEM_REJECT_RULE = {
	site_rules: [],
	ip_rules: [],
	...SYSTEM_REJECT_DOMAINS,
	outbound: 'REJECT'
};

export const DEFAULT_DNS_RULE_SET_TAGS = ['geolocation-cn', 'cn', ...SYSTEM_DIRECT_RULE.site_rules, 'geolocation-!cn'];

function toStringArray(value) {
	if (Array.isArray(value)) {
		return value
			.filter(x => typeof x === 'string').map(x => x.trim())
			.filter(Boolean);
	}
	if (typeof value === 'string') {
		return value.split(',').map(x => x.trim()).filter(Boolean);
	}
	return [];
}

// Rule identifiers are interpolated into rule-set download URLs (e.g. `${BASE}${site}.srs`).
// To prevent SSRF / URL-injection (CWE-918) via user-supplied customRules, restrict
// site/ip identifiers to a conservative charset matching upstream rule-set filenames:
// letters, digits, hyphen, underscore, dot, `!`, and `@`. Leading dots and `..`
// are rejected to prevent path traversal within the base URL path.
const SAFE_RULE_ID_RE = /^[A-Za-z0-9_!@-]+(?:\.[A-Za-z0-9_!@-]+)*$/;

function sanitizeRuleIds(values) {
	return toStringArray(values)
		.map(value => value.toLowerCase())
		.filter(value => SAFE_RULE_ID_RE.test(value) && !value.includes('..'));
}

const BUILT_IN_IP_TAGS = new Set([SYSTEM_DIRECT_RULE, ...UNIFIED_RULES]
	.flatMap(rule => rule.ip_rules.map(ip => `${ip}-ip`)));
const BUILT_IN_SITE_TAGS = new Set([SYSTEM_DIRECT_RULE, ...UNIFIED_RULES]
	.flatMap(rule => rule.site_rules));

function validateCidr(value, { allowSingleIp = false } = {}) {
	const [address, prefix, extra] = value.split('/');
	const family = isIP(address);
	if (!family || address.includes('%')) return false;
	if (prefix === undefined) return allowSingleIp;
	return extra === undefined && /^(?:0|[1-9]\d*)$/.test(prefix) && Number(prefix) <= (family === 4 ? 32 : 128);
}

export function toCidr(value) {
	return value.includes('/') ? value : `${value}/${isIP(value) === 6 ? 128 : 32}`;
}

export function normalizeCustomRules(customRules, { requireName = true } = {}) {
	if (customRules == null) return [];
	if (!Array.isArray(customRules)) {
		throw new InvalidPayloadError('Invalid customRules: expected an array of rule objects');
	}

	const normalizedRules = [];
	for (const [index, rule] of customRules.entries()) {
		const ruleLabel = `Invalid customRules: rule ${index + 1}`;
		if (rule == null || typeof rule !== 'object' ||
			![Object.prototype, null].includes(Object.getPrototypeOf(rule))) {
			throw new InvalidPayloadError(`${ruleLabel} must be an object`);
		}
		if (rule.name != null && typeof rule.name !== 'string') {
			throw new InvalidPayloadError(`${ruleLabel} name must be a string`);
		}
		const name = rule.name?.trim() ?? '';
		const matchers = {
			site: sanitizeRuleIds(rule.site),
			ip: sanitizeRuleIds(rule.ip),
			domain: toStringArray(rule.domain),
			domain_suffix: toStringArray(rule.domain_suffix),
			domain_keyword: toStringArray(rule.domain_keyword),
			ip_cidr: toStringArray(rule.ip_cidr),
			src_ip_cidr: toStringArray(rule.src_ip_cidr),
			protocol: toStringArray(rule.protocol)
		};
		for (const field of ['ip_cidr', 'src_ip_cidr']) {
			const raw = rule[field];
			if (raw != null && typeof raw !== 'string' &&
				(!Array.isArray(raw) || raw.some(value => typeof value !== 'string'))) {
				throw new InvalidPayloadError(`${ruleLabel} ${field} must be a string or an array of strings`);
			}
			for (const value of matchers[field]) {
				if (!validateCidr(value, { allowSingleIp: field === 'src_ip_cidr' })) {
					throw new InvalidPayloadError(`${ruleLabel} has invalid ${field}: ${JSON.stringify(value)}`);
				}
			}
		}
		if (!name) {
			if (Object.values(matchers).every(values => values.length === 0)) continue;
			if (requireName) throw new InvalidPayloadError(`${ruleLabel} requires a name`);
		}
		normalizedRules.push({ name, ...matchers });
	}

	const ipTags = new Set(normalizedRules.flatMap(rule => rule.ip.map(ip => `${ip}-ip`)));
	const conflictingTag = normalizedRules.flatMap(rule => rule.site)
		.find(site => BUILT_IN_IP_TAGS.has(site) || ipTags.has(site))
		?? [...ipTags].find(tag => BUILT_IN_SITE_TAGS.has(tag));
	if (conflictingTag !== undefined) {
		throw new InvalidPayloadError(`Invalid customRules: rule-set tag "${conflictingTag}" is used by both a site and an IP rule set`);
	}
	return normalizedRules;
}

function resolveRuleSelection(selection) {
	if (selection == null || selection === '') return PREDEFINED_RULE_SETS.balanced;
	if (typeof selection === 'string' && Object.hasOwn(PREDEFINED_RULE_SETS, selection)) {
		return PREDEFINED_RULE_SETS[selection];
	}
	return Array.isArray(selection) ? selection : [];
}

export function getOutbounds(selectedRules) {
	const selectedRuleNames = resolveRuleSelection(selectedRules);
	return UNIFIED_RULES
		.filter(rule => selectedRuleNames.includes(rule.name))
		.map(rule => rule.name);
}

// Helper function to generate rules based on selected rule names
export function generateRules(selectedRules, customRules = []) {
	const selectedRuleNames = resolveRuleSelection(selectedRules);
	const rules = normalizeCustomRules(customRules).map(({ name, site, ip, ...matchers }) => ({
		site_rules: site,
		ip_rules: ip,
		...matchers,
		outbound: name
	}));
	rules.push(SYSTEM_REJECT_RULE, SYSTEM_DIRECT_RULE);

	UNIFIED_RULES.forEach(rule => {
		if (selectedRuleNames.includes(rule.name)) {
			rules.push({
				site_rules: rule.site_rules,
				ip_rules: rule.ip_rules,
				domain: rule?.domain,
				domain_suffix: rule?.domain_suffix,
				ip_cidr: rule?.ip_cidr,
				outbound: rule.name
			});
		}
	});

	return rules;
}

export function getRuleBatches(rules) {
	// Keep override priority across matcher types and let predefined inline matches precede rule sets.
	const systemDirectIndex = rules.indexOf(SYSTEM_DIRECT_RULE);
	if (systemDirectIndex === -1) return rules.map(rule => [rule]);
	const predefinedStart = systemDirectIndex + 1;
	return [...rules.slice(0, predefinedStart).map(rule => [rule]), rules.slice(predefinedStart)];
}

export const hasProtocolCondition = rule => Array.isArray(rule.protocol) && rule.protocol.length > 0;

export const hasCustomRuleMatcher = ({ name, ...matchers }) => Object.values(matchers).some(values => values.length > 0);

function collectRuleSetIds(selectedRules, normalizedRules, requiredSites = SYSTEM_DIRECT_RULE.site_rules, includeSystemPrivateIp = true) {
	const selectedRulesSet = new Set(resolveRuleSelection(selectedRules));

	const siteRuleSets = new Set();
	const ipRuleSets = new Set();

	UNIFIED_RULES.forEach(rule => {
		if (selectedRulesSet.has(rule.name)) {
			rule.site_rules.forEach(siteRule => siteRuleSets.add(siteRule));
			rule.ip_rules.forEach(ipRule => ipRuleSets.add(ipRule));
		}
	});

	requiredSites.forEach(site => siteRuleSets.add(site));
	if (includeSystemPrivateIp) SYSTEM_DIRECT_RULE.ip_rules.forEach(ip => ipRuleSets.add(ip));
	for (const rule of normalizedRules) {
		rule.site.forEach(site => siteRuleSets.add(site));
		rule.ip.forEach(ip => ipRuleSets.add(ip));
	}
	return { siteRuleSets, ipRuleSets };
}

export function generateRuleSets(selectedRules, customRules = [], {
	requiredDnsSites = DEFAULT_DNS_RULE_SET_TAGS,
	includeSystemPrivateIp = false
} = {}) {
	const normalizedRules = normalizeCustomRules(customRules, { requireName: false });
	const { siteRuleSets, ipRuleSets } = collectRuleSetIds(selectedRules, normalizedRules,
		[...requiredDnsSites, ...SYSTEM_DIRECT_RULE.site_rules], includeSystemPrivateIp);

	const site_rule_sets = Array.from(siteRuleSets).map(rule => ({
		tag: rule,
		type: 'remote',
		format: 'binary',
		url: `${SITE_RULE_SET_BASE_URL}${rule}.srs`,
	}));

	const ip_rule_sets = Array.from(ipRuleSets).map(rule => ({
		tag: `${rule}-ip`,
		type: 'remote',
		format: 'binary',
		url: `${IP_RULE_SET_BASE_URL}${rule}.srs`,
	}));

	return { site_rule_sets, ip_rule_sets };
}

// Generate rule sets for Clash using .mrs format
export function generateClashRuleSets(selectedRules, customRules = [], useMrs = true) {
	// Determine format based on client compatibility
	const format = useMrs ? 'mrs' : 'yaml';
	const ext = useMrs ? '.mrs' : '.yaml';

	const normalizedRules = normalizeCustomRules(customRules, { requireName: false });
	const { siteRuleSets, ipRuleSets } = collectRuleSetIds(selectedRules,
		normalizedRules.filter(rule => !hasProtocolCondition(rule)));
	const provider = (tag, url, behavior) => [tag, {
		type: 'http',
		format,
		behavior,
		url: `${url}${ext}`,
		path: `./ruleset/${tag}${ext}`,
		interval: 86400
	}];
	return {
		site_rule_providers: Object.fromEntries([...siteRuleSets].map(site =>
			provider(site, `${CLASH_SITE_RULE_SET_BASE_URL}${site}`, 'domain'))),
		ip_rule_providers: Object.fromEntries([...ipRuleSets].map(ip =>
			provider(`${ip}-ip`, `${CLASH_IP_RULE_SET_BASE_URL}${ip}`, 'ipcidr')))
	};
}
