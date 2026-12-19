/**
 * Rule Definitions
 * Contains unified rule structure and predefined rule sets
 */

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
		name: 'OpenAI',
		site_rules: ['openai'],
		ip_rules: []
	},
	{
		name: 'Anthropic',
		site_rules: ['anthropic'],
		ip_rules: []
	},
	{
		name: 'AI Services',
		site_rules: ['category-ai-!cn'],
		ip_rules: []
	},
	{
		name: 'Education',
		site_rules: ['coursera', 'edx', 'udemy', 'khanacademy', 'category-scholar-!cn'],
		ip_rules: []
	},
	{
		name: 'Location:CN',
		site_rules: ['geolocation-cn', 'cn'],
		ip_rules: ['cn']
	},
	{
		name: 'Telegram',
		site_rules: ['telegram'],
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
		site_rules: ['netflix', 'disney', 'hbo', 'primevideo', 'bahamut'],
		ip_rules: []
	},
	{
		name: 'Gaming',
		site_rules: ['steam', 'epicgames', 'ea', 'ubisoft', 'blizzard'],
		ip_rules: []
	},
	{
		name: 'Financial',
		site_rules: ['paypal', 'visa', 'mastercard', 'stripe', 'wise', 'binance', 'bybit', 'kraken'],
		// Match service-specific hosts exactly when the parent domain is shared or its scope is unknown.
		domain: [
			'dquery.sintral.io',
			'dquery.sintral.me',
			'img.bgstatic.com',
			'static.bgbstatic.com',
			'api-web.bitkeep.fun',
			'bopenapi.bgwapi.io',
			'cdn.jjdsn.site',
			'bitgetwallet.onelink.me',
			'kastfinance.app.link'
		],
		// Cover financial services and aliases missing from the upstream rule sets.
		domain_suffix: [
			'binance.click',
			'bitget.com',
			'bitget.cloud',
			'bitget.site',
			'bitgetapp.com',
			'bitgetapps.com',
			'bitkeep.com',
			'bitkeep.top',
			'bitkeep.vip',
			'bgw.live',
			'bwb.global',
			'bwb.online',
			'kast.xyz',
			'kast.finance',
			'kastcard.com',
			'kastfinance.com',
			'kastapi.com',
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
		name: 'Non-China',
		site_rules: ['geolocation-!cn'],
		ip_rules: []
	}
];

// Rule names that should default to DIRECT instead of Node Select
export const DIRECT_DEFAULT_RULES = new Set(['Education', 'Location:CN']);

export const PREDEFINED_RULE_SETS = {
	minimal: ['Location:CN', 'Non-China'],
	balanced: ['Location:CN', 'Non-China', 'Github', 'Google', 'Youtube', 'Meta', 'X Corp', 'OpenAI', 'Anthropic', 'AI Services', 'Telegram', 'Microsoft', 'Apple', 'Social Media', 'Streaming', 'Financial'],
	comprehensive: UNIFIED_RULES.map(rule => rule.name)
};
