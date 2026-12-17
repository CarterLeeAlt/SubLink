/**
 * Subconverter Configuration Generator
 * Generates subconverter external config file (INI format) from unified rules
 */

import { createTranslator } from '../i18n/index.js';
import { generateRules, getRuleBatches, hasProtocolCondition, toCidr } from './ruleGenerators.js';
import { emitSurgeRules } from '../builders/helpers/surgeProtocolUtils.js';
import { InvalidPayloadError } from '../services/errors.js';
import { buildCountryNameFilter, COUNTRY_DATA } from '../utils.js';
import { DIRECT_DEFAULT_RULES } from './rules.js';

const SPEED_TEST_URL = 'http://www.gstatic.com/generate_204';

/**
 * Build the member list suffix for a proxy group that references country groups.
 * Used by Node Select and rule outbound groups when groupByCountry is enabled.
 */
function buildCountryGroupRefs(countryGroupNames) {
	return countryGroupNames.map(name => `[]${name}`).join('`');
}

function emitClashSubconverterRules(rules, getGroupName, emit) {
	const supportedRules = rules.filter(rule => !hasProtocolCondition(rule));
	const add = (rule, line) => emit(rule, getGroupName(rule), line);
	for (const rule of supportedRules) {
		rule.src_ip_cidr?.forEach(cidr => {
			if (cidr) add(rule, `SRC-IP-CIDR,${toCidr(cidr)}`);
		});
	}

	const batches = getRuleBatches(supportedRules);
	const domainMatchers = [
		['domain', 'DOMAIN'],
		['domain_suffix', 'DOMAIN-SUFFIX'],
		['domain_keyword', 'DOMAIN-KEYWORD'],
		['site_rules', 'GEOSITE']
	];
	for (const batch of batches) {
		for (const [field, type] of domainMatchers) {
			batch.forEach(rule => {
				rule[field]?.forEach(value => add(rule, `${type},${value}`));
			});
		}
	}

	for (const batch of batches) {
		batch.forEach(rule => {
			rule.ip_cidr?.forEach(cidr => {
				const type = cidr.includes(':') ? 'IP-CIDR6' : 'IP-CIDR';
				add(rule, `${type},${cidr},no-resolve`);
			});
		});
		batch.forEach(rule => {
			rule.ip_rules.forEach(ip => add(rule, `GEOIP,${ip},no-resolve`));
		});
	}
}

export function generateSubconverterConfig({
	selectedRules, customRules = [], lang = 'zh-CN', includeAutoSelect = false, groupByCountry = false, target = 'clash'
} = {}) {
	if (target !== 'clash' && target !== 'surge') {
		throw new InvalidPayloadError('Invalid target: expected clash or surge');
	}
	const t = createTranslator(lang);
	const rules = generateRules(selectedRules, customRules);
	const getGroupName = rule => rule.outbound === 'DIRECT' || rule.outbound === 'REJECT'
		? rule.outbound
		: t(`outboundNames.${rule.outbound}`);
	const lines = ['[custom]'];
	const emittedRules = new Set();
	const emit = (rule, groupName, line) => {
		lines.push(`ruleset=${groupName},[]${line}`);
		emittedRules.add(rule);
	};
	if (target === 'surge') emitSurgeRules(rules, getGroupName, emit, { inline: true });
	else emitClashSubconverterRules(rules, getGroupName, emit);

	// FINAL rule
	const fallBackName = t('outboundNames.Fall Back');
	lines.push(`ruleset=${fallBackName},[]FINAL`);

	// --- Proxy group lines ---
	lines.push('');

	const nodeSelectName = t('outboundNames.Node Select');
	const autoSelectName = t('outboundNames.Auto Select');
	const manualSwitchName = t('outboundNames.Manual Switch');

	// Pre-compute country group names and lines if groupByCountry is enabled
	const countryGroupNames = [];
	const countryGroupLines = [];

	if (groupByCountry) {
		Object.values(COUNTRY_DATA).forEach(country => {
			const groupName = `${country.emoji} ${country.name}`;
			countryGroupNames.push(groupName);
			countryGroupLines.push(`custom_proxy_group=${groupName}\`url-test\`${buildCountryNameFilter(country)}\`${SPEED_TEST_URL}\`300,,50`);
		});
	}

	// Node Select group (top-level selector)
	if (groupByCountry) {
		const refs = buildCountryGroupRefs(countryGroupNames);
		if (includeAutoSelect) {
			lines.push(`custom_proxy_group=${nodeSelectName}\`select\`[]${autoSelectName}\`[]${manualSwitchName}\`${refs}\`[]DIRECT`);
		} else {
			lines.push(`custom_proxy_group=${nodeSelectName}\`select\`[]${manualSwitchName}\`${refs}\`[]DIRECT`);
		}
	} else {
		if (includeAutoSelect) {
			lines.push(`custom_proxy_group=${nodeSelectName}\`select\`[]${autoSelectName}\`[]DIRECT\`.*`);
		} else {
			lines.push(`custom_proxy_group=${nodeSelectName}\`select\`.*\`[]DIRECT`);
		}
	}

	// Auto Select group
	if (includeAutoSelect) {
		lines.push(`custom_proxy_group=${autoSelectName}\`url-test\`.*\`${SPEED_TEST_URL}\`300,,50`);
	}

	// Manual Switch group (when groupByCountry, provides access to all individual nodes)
	if (groupByCountry) {
		lines.push(`custom_proxy_group=${manualSwitchName}\`select\`.*`);
	}

	// Country groups (url-test per country with regex matching)
	countryGroupLines.forEach(line => lines.push(line));

	// Rule outbound groups
	const processedGroups = new Set([nodeSelectName, 'DIRECT', 'REJECT']);
	if (includeAutoSelect) processedGroups.add(autoSelectName);
	if (groupByCountry) {
		processedGroups.add(manualSwitchName);
		countryGroupNames.forEach(name => processedGroups.add(name));
	}

	rules.forEach(rule => {
		if (!emittedRules.has(rule)) return;
		const groupName = getGroupName(rule);
		if (processedGroups.has(groupName)) return;
		processedGroups.add(groupName);

		if (DIRECT_DEFAULT_RULES.has(rule.outbound)) {
			lines.push(`custom_proxy_group=${groupName}\`select\`[]DIRECT\`[]${nodeSelectName}`);
		} else {
			if (groupByCountry) {
				const refs = buildCountryGroupRefs(countryGroupNames);
				if (includeAutoSelect) {
					lines.push(`custom_proxy_group=${groupName}\`select\`[]${nodeSelectName}\`[]${autoSelectName}\`[]${manualSwitchName}\`${refs}\`[]DIRECT`);
				} else {
					lines.push(`custom_proxy_group=${groupName}\`select\`[]${nodeSelectName}\`[]${manualSwitchName}\`${refs}\`[]DIRECT`);
				}
			} else {
				if (includeAutoSelect) {
					lines.push(`custom_proxy_group=${groupName}\`select\`[]${nodeSelectName}\`[]${autoSelectName}\`[]DIRECT\`.*`);
				} else {
					lines.push(`custom_proxy_group=${groupName}\`select\`[]${nodeSelectName}\`[]DIRECT\`.*`);
				}
			}
		}
	});

	// Fall Back group (if not already created by a rule)
	if (!processedGroups.has(fallBackName)) {
		if (groupByCountry) {
			const refs = buildCountryGroupRefs(countryGroupNames);
			if (includeAutoSelect) {
				lines.push(`custom_proxy_group=${fallBackName}\`select\`[]${nodeSelectName}\`[]${autoSelectName}\`[]${manualSwitchName}\`${refs}\`[]DIRECT`);
			} else {
				lines.push(`custom_proxy_group=${fallBackName}\`select\`[]${nodeSelectName}\`[]${manualSwitchName}\`${refs}\`[]DIRECT`);
			}
		} else {
			if (includeAutoSelect) {
				lines.push(`custom_proxy_group=${fallBackName}\`select\`[]${nodeSelectName}\`[]${autoSelectName}\`[]DIRECT\`.*`);
			} else {
				lines.push(`custom_proxy_group=${fallBackName}\`select\`[]${nodeSelectName}\`[]DIRECT\`.*`);
			}
		}
	}

	// Config flags
	lines.push('');
	lines.push('enable_rule_generator=true');
	lines.push('overwrite_original_rules=true');

	return lines.join('\n');
}
