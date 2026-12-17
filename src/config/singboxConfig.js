/**
 * Sing-box Configuration
 * Base configuration template for Sing-box client
 */

import { CONNECTIVITY_CHECK_DOMAINS } from './rules.js';

const DIRECT_DNS_RULES = [
	{ clash_mode: 'direct', server: 'dns_direct' },
	{ rule_set: ['private'], server: 'dns_local' },
	{ rule_set: ['geolocation-cn', 'cn'], server: 'dns_direct' },
	// Only connectivity checks need real IPs; NTP stays on Fake-IP so TUN
	// restores the queried hostname instead of a CNAME target.
	{ domain: [...CONNECTIVITY_CHECK_DOMAINS.domain], server: 'dns_direct' },
	{ domain_suffix: [...CONNECTIVITY_CHECK_DOMAINS.domain_suffix], server: 'dns_direct' }
];

const FAKE_IP_SCOPE = { rule_set: 'geolocation-!cn' };
const FAKE_IP_RULE = { ...FAKE_IP_SCOPE, query_type: ['A'], server: 'dns_fakeip' };
const NOERROR = { action: 'predefined', rcode: 'NOERROR' };
const LEGACY_NOERROR = { server: 'dns_noerror', disable_cache: true };

export const SING_BOX_CONFIG = {
	dns: {
		strategy: 'ipv4_only',
		servers: [
			{
				type: "tls",
				tag: "dns_proxy",
				server: "1.1.1.1",
				detour: "🚀 节点选择"
			},
			{
				type: "https",
				tag: "dns_direct",
				server: "dns.alidns.com",
				domain_resolver: "dns_resolver"
			},
			{ type: 'local', tag: 'dns_local' },
			{
				type: "udp",
				tag: "dns_resolver",
				server: "223.5.5.5"
			},
			{
				type: "fakeip",
				tag: "dns_fakeip",
				inet4_range: "198.18.0.0/15"
			}
		],
		rules: [
			{ query_type: ['AAAA'], ...NOERROR },
			...DIRECT_DNS_RULES,
			{ ...FAKE_IP_SCOPE, query_type: ['HTTPS', 'SVCB'], ...NOERROR },
			FAKE_IP_RULE
		],
		final: "dns_proxy",
		// Keep dns_resolver bootstrap/NTP lookups isolated from dns_fakeip in sing-box 1.12.
		independent_cache: true
	},
	ntp: {
		enabled: true,
		server: 'time.apple.com',
		server_port: 123,
		interval: '30m'
	},
	inbounds: [
		{ type: 'mixed', tag: 'mixed-in', listen: '0.0.0.0', listen_port: 2080 },
		{ type: 'tun', tag: 'tun-in', address: '172.19.0.1/30', auto_route: true, strict_route: true }
	],
	outbounds: [
		{ type: 'direct', tag: 'DIRECT', domain_resolver: 'dns_direct' }
	],
	route: {
		default_domain_resolver: "dns_resolver",
		rule_set: [],
		rules: []
	},
	experimental: {
		cache_file: {
			enabled: true,
			store_fakeip: true
		}
	}
};

export const SING_BOX_CONFIG_V1_11 = {
	dns: {
		strategy: 'ipv4_only',
		servers: [
			{
				tag: "dns_proxy",
				address: "tls://1.1.1.1",
				detour: "🚀 节点选择"
			},
			{
				tag: "dns_direct",
				address: "https://dns.alidns.com/dns-query",
				detour: "DIRECT",
				address_resolver: "dns_resolver"
			},
			{ tag: 'dns_local', address: 'local', detour: 'DIRECT' },
			{ tag: 'dns_noerror', address: 'rcode://success' },
			{
				tag: "dns_resolver",
				address: "223.5.5.5",
				detour: "DIRECT"
			},
			{
				tag: "dns_fakeip",
				address: "fakeip"
			}
		],
		rules: [
			// Node bootstrap must not recurse through the proxy DNS that depends on it.
			{
				outbound: "any",
				server: "dns_resolver"
			},
			{ query_type: ['AAAA'], ...LEGACY_NOERROR },
			...DIRECT_DNS_RULES,
			{ ...FAKE_IP_SCOPE, query_type: ['HTTPS', 'SVCB'], ...LEGACY_NOERROR },
			FAKE_IP_RULE
		],
		final: "dns_proxy",
		independent_cache: true,
		fakeip: {
			enabled: true,
			inet4_range: "198.18.0.0/15"
		}
	},
	ntp: {
		enabled: true,
		server: 'time.apple.com',
		server_port: 123,
		interval: '30m'
	},
	inbounds: [
		{ type: 'mixed', tag: 'mixed-in', listen: '0.0.0.0', listen_port: 2080 },
		{ type: 'tun', tag: 'tun-in', address: '172.19.0.1/30', auto_route: true, strict_route: true }
	],
	outbounds: [
		{ type: "direct", tag: 'DIRECT' }
	],
	route: {
		"rule_set": [],
		rules: []
	},
	experimental: {
		cache_file: {
			enabled: true,
			store_fakeip: true
		}
	}
};
