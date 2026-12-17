/**
 * Rule Definitions
 * Contains unified rule structure and predefined rule sets
 */

export const CUSTOM_RULES = [];

export const CONNECTIVITY_CHECK_DOMAINS = {
	domain: ['captive.apple.com'],
	domain_suffix: ['msftconnecttest.com', 'msftncsi.com']
};

const SYSTEM_NTP_DOMAINS = ['time.apple.com', 'time-ios.apple.com', 'time.windows.com'];

export const SYSTEM_DIRECT_DOMAINS = {
	domain: [...CONNECTIVITY_CHECK_DOMAINS.domain, ...SYSTEM_NTP_DOMAINS],
	domain_suffix: [...CONNECTIVITY_CHECK_DOMAINS.domain_suffix]
};

// Reject vendor update checks for every generated config so clients do not
// depend on local hosts files or routing rules to block them.
export const SYSTEM_REJECT_DOMAINS = {
	domain: ['version.dessci.com'],
	domain_suffix: []
};

export const UNIFIED_RULES = [
	{
		name: 'Youtube',
		site_rules: ['youtube'],
		ip_rules: []
	},
	{
		name: 'Google',
		site_rules: ['google'],
		ip_rules: ['google']
	},
	{
		name: 'Meta',
		site_rules: ['meta'],
		// Muse artifact/VM hosts not yet covered by upstream geosite:meta.
		domain_suffix: [
			'ecto1usercontent.com',
			'willow606.com',
			'meta-agents-apps.workers.dev'
		],
		ip_rules: []
	},
	{
		name: 'X Corp',
		site_rules: ['x'],
		// Grok asset/sandbox hosts and the x.ai -> spacexsi.com redirect targets
		// are not yet covered by upstream geosite:x.
		domain_suffix: [
			'grokusercontent.com',
			'grok-sandbox.com',
			'groktpcontent.com',
			'grok.me',
			'spacexsi.com'
		],
		ip_rules: []
	},
	{
		name: 'AI Services',
		site_rules: ['category-ai-!cn'],
		ip_rules: []
	},
	{
		name: 'Private',
		site_rules: ['private'],
		ip_rules: ['private']
	},
	{
		name: 'Location:CN',
		site_rules: ['geolocation-cn', 'cn'],
		ip_rules: ['cn']
	},
	{
		name: 'Telegram',
		site_rules: [],
		ip_rules: ['telegram']
	},
	{
		name: 'Github',
		site_rules: ['github', 'gitlab'],
		ip_rules: []
	},
	{
		name: 'Microsoft',
		site_rules: ['microsoft'],
		ip_rules: []
	},
	{
		name: 'Apple',
		site_rules: ['apple'],
		ip_rules: []
	},
	{
		name: 'Social Media',
		site_rules: ['tiktok', 'linkedin'],
		ip_rules: []
	},
	{
		name: 'Streaming',
		site_rules: ['netflix', 'hulu', 'disney', 'hbo', 'amazon', 'bahamut'],
		ip_rules: []
	},
	{
		name: 'Gaming',
		site_rules: ['steam', 'epicgames', 'ea', 'ubisoft', 'blizzard'],
		ip_rules: []
	},
	{
		name: 'Education',
		site_rules: ['coursera', 'edx', 'udemy', 'khanacademy', 'category-scholar-!cn'],
		ip_rules: []
	},
	{
		name: 'Financial',
		site_rules: ['paypal', 'visa', 'mastercard', 'stripe', 'wise', 'binance', 'bybit', 'kraken'],
		// Crypto exchanges and stablecoin neobanks have no upstream geosite list,
		// so they are inlined rather than waiting for a rule-set update.
		domain_suffix: [
			'binance.click',
			'bitget.com',
			'bitget.cloud',
			'kast.xyz',
			'kastfinance.com',
			'plasma.org',
			'plasma.to',
			'plasma-one.tech',
			'privy.io',
			'payward.com',
			'krak.app'
		],
		ip_rules: []
	},
	{
		name: 'Cloud Services',
		site_rules: ['aws', 'azure', 'digitalocean', 'heroku', 'dropbox'],
		ip_rules: []
	},
	{
		name: 'Non-China',
		site_rules: ['geolocation-!cn'],
		ip_rules: []
	}
];

// Rule names that should default to DIRECT instead of Node Select
export const DIRECT_DEFAULT_RULES = new Set(['Private', 'Location:CN']);

export const PREDEFINED_RULE_SETS = {
	minimal: ['Location:CN', 'Private', 'Non-China'],
	balanced: ['Location:CN', 'Private', 'Non-China', 'Github', 'Google', 'Youtube', 'Meta', 'X Corp', 'AI Services', 'Telegram', 'Microsoft', 'Apple', 'Social Media', 'Streaming', 'Financial'],
	comprehensive: UNIFIED_RULES.map(rule => rule.name)
};

// Generate SITE_RULE_SETS and IP_RULE_SETS from UNIFIED_RULES
export const SITE_RULE_SETS = UNIFIED_RULES.reduce((acc, rule) => {
	rule.site_rules.forEach(site_rule => {
		acc[site_rule] = `${site_rule}.srs`;
	});
	return acc;
}, {});

export const IP_RULE_SETS = UNIFIED_RULES.reduce((acc, rule) => {
	rule.ip_rules.forEach(ip_rule => {
		acc[ip_rule] = `${ip_rule}.srs`;
	});
	return acc;
}, {});

// Generate CLASH_SITE_RULE_SETS and CLASH_IP_RULE_SETS for .mrs format
export const CLASH_SITE_RULE_SETS = UNIFIED_RULES.reduce((acc, rule) => {
	rule.site_rules.forEach(site_rule => {
		acc[site_rule] = `${site_rule}.mrs`;
	});
	return acc;
}, {});

export const CLASH_IP_RULE_SETS = UNIFIED_RULES.reduce((acc, rule) => {
	rule.ip_rules.forEach(ip_rule => {
		acc[ip_rule] = `${ip_rule}.mrs`;
	});
	return acc;
}, {});
