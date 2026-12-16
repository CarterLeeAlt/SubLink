/**
 * Rule Generators
 * Functions for generating rules and rule sets
 */

import { UNIFIED_RULES, PREDEFINED_RULE_SETS, SYSTEM_DIRECT_DOMAINS, SYSTEM_REJECT_DOMAINS } from './rules.js';
import { SITE_RULE_SET_BASE_URL, IP_RULE_SET_BASE_URL, CLASH_SITE_RULE_SET_BASE_URL, CLASH_IP_RULE_SET_BASE_URL } from './ruleUrls.js';

const SYSTEM_DIRECT_RULE = {
	site_rules: [],
	ip_rules: [],
	...SYSTEM_DIRECT_DOMAINS,
	outbound: 'DIRECT'
};

const SYSTEM_REJECT_RULE = {
	site_rules: [],
	ip_rules: [],
	...SYSTEM_REJECT_DOMAINS,
	outbound: 'REJECT'
};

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
	return toStringArray(values).filter(v => SAFE_RULE_ID_RE.test(v) && !v.includes('..'));
}

function resolveRuleSelection(selection) {
	if (selection == null || selection === '') return PREDEFINED_RULE_SETS.minimal;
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

	const rules = [];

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

	rules.unshift(SYSTEM_DIRECT_RULE);
	rules.unshift(SYSTEM_REJECT_RULE);

	[...customRules].reverse().forEach((rule) => {
		rules.unshift({
			site_rules: sanitizeRuleIds(rule.site),
			ip_rules: sanitizeRuleIds(rule.ip),
			domain: toStringArray(rule.domain),
			domain_suffix: toStringArray(rule.domain_suffix),
			domain_keyword: toStringArray(rule.domain_keyword),
			ip_cidr: toStringArray(rule.ip_cidr),
			src_ip_cidr: toStringArray(rule.src_ip_cidr),
			protocol: toStringArray(rule.protocol),
			outbound: rule.name
		});
	});

	return rules;
}

export function getDomainRuleBatches(rules) {
	// Keep overrides ordered across matcher types and predefined inline domains ahead of rule sets.
	const predefinedStart = rules.indexOf(SYSTEM_DIRECT_RULE) + 1;
	return [...rules.slice(0, predefinedStart).map(rule => [rule]), rules.slice(predefinedStart)];
}

export function generateRuleSets(selectedRules, customRules = []) {
	const selectedRulesSet = new Set(resolveRuleSelection(selectedRules));

	const siteRuleSets = new Set();
	const ipRuleSets = new Set();

	UNIFIED_RULES.forEach(rule => {
		if (selectedRulesSet.has(rule.name)) {
			rule.site_rules.forEach(siteRule => siteRuleSets.add(siteRule));
			rule.ip_rules.forEach(ipRule => ipRuleSets.add(ipRule));
		}
	});

	// DNS rules require these sets even when their routing rules are not selected.
	['geolocation-cn', 'cn', 'private', 'geolocation-!cn'].forEach(rule => siteRuleSets.add(rule));

	if (customRules) {
		customRules.forEach(rule => {
			sanitizeRuleIds(rule.site).forEach(site => siteRuleSets.add(site));
			sanitizeRuleIds(rule.ip).forEach(ip => ipRuleSets.add(ip));
		});
	}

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

	const selectedRulesSet = new Set(resolveRuleSelection(selectedRules));

	const siteRuleSets = new Set();
	const ipRuleSets = new Set();

	UNIFIED_RULES.forEach(rule => {
		if (selectedRulesSet.has(rule.name)) {
			rule.site_rules.forEach(siteRule => siteRuleSets.add(siteRule));
			rule.ip_rules.forEach(ipRule => ipRuleSets.add(ipRule));
		}
	});

	const site_rule_providers = {};
	const ip_rule_providers = {};

	Array.from(siteRuleSets).forEach(rule => {
		site_rule_providers[rule] = {
			type: 'http',
			format: format,
			behavior: 'domain',
			url: `${CLASH_SITE_RULE_SET_BASE_URL}${rule}${ext}`,
			path: `./ruleset/${rule}${ext}`,
			interval: 86400
		};
	});

	Array.from(ipRuleSets).forEach(rule => {
		ip_rule_providers[`${rule}-ip`] = {
			type: 'http',
			format: format,
			behavior: 'ipcidr',
			url: `${CLASH_IP_RULE_SET_BASE_URL}${rule}${ext}`,
			path: `./ruleset/${rule}-ip${ext}`,
			interval: 86400
		};
	});

	// Add custom rules
	if (customRules) {
		customRules.forEach(rule => {
			sanitizeRuleIds(rule.site).forEach(site => {
				site_rule_providers[site] = {
					type: 'http',
					format: format,
					behavior: 'domain',
					url: `${CLASH_SITE_RULE_SET_BASE_URL}${site}${ext}`,
					path: `./ruleset/${site}${ext}`,
					interval: 86400
				};
			});
			sanitizeRuleIds(rule.ip).forEach(ip => {
				ip_rule_providers[`${ip}-ip`] = {
					type: 'http',
					format: format,
					behavior: 'ipcidr',
					url: `${CLASH_IP_RULE_SET_BASE_URL}${ip}${ext}`,
					path: `./ruleset/${ip}-ip${ext}`,
					interval: 86400
				};
			});
		});
	}

	return { site_rule_providers, ip_rule_providers };
}
