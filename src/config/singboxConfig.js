/**
 * Sing-box Configuration
 * Base configuration template for Sing-box client
 */

import { CONNECTIVITY_CHECK_DOMAINS } from './rules.js';

const DIRECT_DNS_RULES = [
	{ rule_set: ['geolocation-cn', 'cn', 'private'], query_type: ['A', 'AAAA', 'CNAME'], server: 'dns_direct' },
	// Only connectivity checks need real IPs; NTP stays on Fake-IP so TUN
	// restores the queried hostname instead of a CNAME target.
	{ domain: [...CONNECTIVITY_CHECK_DOMAINS.domain], query_type: ['A', 'AAAA', 'CNAME'], server: 'dns_direct' },
	{ domain_suffix: [...CONNECTIVITY_CHECK_DOMAINS.domain_suffix], query_type: ['A', 'AAAA', 'CNAME'], server: 'dns_direct' }
];

export const SING_BOX_CONFIG = {
	dns: {
		servers: [
			{
				type: "tcp",
				tag: "dns_proxy",
				server: "1.1.1.1",
				detour: "🚀 节点选择",
				domain_resolver: "dns_resolver"
			},
			{
				type: "https",
				tag: "dns_direct",
				server: "dns.alidns.com",
				domain_resolver: "dns_resolver"
			},
			{
				type: "udp",
				tag: "dns_resolver",
				server: "223.5.5.5"
			},
			{
				type: "fakeip",
				tag: "dns_fakeip",
				inet4_range: "198.18.0.0/15",
				inet6_range: "fc00::/18"
			}
		],
		rules: [
			// Direct mode must not depend on a proxy node for DNS resolution.
			{
				clash_mode: "direct",
				query_type: [
					"A",
					"AAAA",
					"CNAME"
				],
				server: "dns_direct"
			},
			...DIRECT_DNS_RULES,
			// Unclassified domains need real IPs so private/custom CIDR routing can match.
			{
				rule_set: "geolocation-!cn",
				query_type: [
					"A",
					"AAAA"
				],
				server: "dns_fakeip"
			},
			{
				query_type: ["A", "AAAA", "CNAME"],
				server: "dns_proxy"
			},
			{
				query_type: [
					"A",
					"AAAA",
					"CNAME"
				],
				invert: true,
				action: "predefined",
				rcode: "REFUSED"
			}
		],
		final: "dns_direct",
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
		{ type: "direct", tag: 'DIRECT' }
	],
	route: {
		default_domain_resolver: "dns_resolver",
		"rule_set": [
			{
				"tag": "geosite-geolocation-!cn",
				"type": "local",
				"format": "binary",
				"path": "geosite-geolocation-!cn.srs"
			}
		],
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
			// Direct mode must not depend on a proxy node for DNS resolution.
			{
				clash_mode: "direct",
				query_type: [
					"A",
					"AAAA",
					"CNAME"
				],
				server: "dns_direct"
			},
			...DIRECT_DNS_RULES,
			// Unclassified domains need real IPs so private/custom CIDR routing can match.
			{
				rule_set: "geolocation-!cn",
				query_type: [
					"A",
					"AAAA"
				],
				server: "dns_fakeip"
			},
			{
				query_type: ["A", "AAAA", "CNAME"],
				server: "dns_proxy"
			},
			{
				query_type: [
					"A",
					"AAAA",
					"CNAME"
				],
				invert: true,
				server: "dns_direct",
				disable_cache: true
			}
		],
		final: "dns_direct",
		strategy: "prefer_ipv4",
		independent_cache: true,
		fakeip: {
			enabled: true,
			inet4_range: "198.18.0.0/15",
			inet6_range: "fc00::/18"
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
