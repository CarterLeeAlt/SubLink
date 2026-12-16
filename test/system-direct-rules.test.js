import { describe, expect, it } from 'vitest';
import yaml from 'js-yaml';
import { ClashConfigBuilder } from '../src/builders/ClashConfigBuilder.js';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';
import { SurgeConfigBuilder } from '../src/builders/SurgeConfigBuilder.js';
import {
    CLASH_CONFIG, SING_BOX_CONFIG, SING_BOX_CONFIG_V1_11, SYSTEM_DIRECT_DOMAINS,
    SYSTEM_REJECT_DOMAINS,
    SURGE_SITE_RULE_SET_BASEURL, SURGE_IP_RULE_SET_BASEURL,
    generateRules, generateSubconverterConfig
} from '../src/config/index.js';
import { createTranslator } from '../src/i18n/index.js';

const input = 'ss://YWVzLTEyOC1nY206dGVzdA@example.com:443#Test-Node';
const lang = 'en-US';
const t = createTranslator(lang);
const privateGroup = t('outboundNames.Private');
const selectedRules = ['Private', 'Microsoft', 'Apple', 'Non-China'];
const customRules = Object.freeze([
    { name: 'ProbeOverride', src_ip_cidr: '192.168.1.10/32', domain_suffix: 'apple.com' },
    { name: 'ClockOverride', domain: ' time.windows.com, ', domain_suffix: ['clock.example'], protocol: 'tls' },
    { name: 'MicrosoftOverride', site: 'microsoft' }
]);
const exactDomains = ['captive.apple.com', 'time.apple.com', 'time-ios.apple.com', 'time.windows.com'];
const suffixDomains = ['msftconnecttest.com', 'msftncsi.com'];
const domesticDoH = ['https://223.5.5.5/dns-query#DIRECT', 'https://223.6.6.6/dns-query#DIRECT'];
const domainLines = [
    ...exactDomains.map(host => `DOMAIN,${host}`),
    ...suffixDomains.map(host => `DOMAIN-SUFFIX,${host}`)
];

describe('system direct rules', () => {
    it('gives each Mihomo domestic DNS setting its own resolver list with an explicit direct dialer', () => {
        const dns = CLASH_CONFIG.dns;
        const [systemPolicy, domesticPolicy] = Object.values(dns['nameserver-policy']);
        const lists = [dns['proxy-server-nameserver'], systemPolicy, domesticPolicy, dns['direct-nameserver']];

        expect(new Set(lists).size).toBe(lists.length);
        lists.forEach(list => expect(list).toEqual(domesticDoH));
    });

    it('keeps the domain list, custom order and normalized exact matches at the rule source', () => {
        expect(SYSTEM_DIRECT_DOMAINS).toEqual({ domain: exactDomains, domain_suffix: suffixDomains });
        expect(SYSTEM_REJECT_DOMAINS).toEqual({ domain: ['version.dessci.com'], domain_suffix: [] });
        const rules = generateRules(selectedRules, customRules);
        expect(rules.map(rule => rule.outbound)).toEqual([
            'ProbeOverride', 'ClockOverride', 'MicrosoftOverride', 'REJECT', 'DIRECT', ...selectedRules
        ]);
        expect(rules[1].domain).toEqual(['time.windows.com']);
        expect(rules[3]).toEqual({ site_rules: [], ip_rules: [], outbound: 'REJECT', ...SYSTEM_REJECT_DOMAINS });
        expect(rules[4]).toEqual({ site_rules: [], ip_rules: [], outbound: 'DIRECT', ...SYSTEM_DIRECT_DOMAINS });
        expect(generateRules(selectedRules, customRules)).toEqual(rules);
    });

    it('emits Mihomo direct routes, private providers and domestic DNS exceptions', async () => {
        const config = yaml.load(await new ClashConfigBuilder(input, selectedRules, customRules, null, lang).build());
        const expectedPrefix = [
            'SRC-IP-CIDR,192.168.1.10/32,ProbeOverride',
            'DOMAIN-SUFFIX,apple.com,ProbeOverride',
            'DOMAIN,time.windows.com,ClockOverride',
            'DOMAIN-SUFFIX,clock.example,ClockOverride',
            'RULE-SET,microsoft,MicrosoftOverride',
            'DOMAIN,version.dessci.com,REJECT',
            ...domainLines.map(line => `${line},DIRECT`),
            `RULE-SET,private,${privateGroup}`
        ];
        expect(config.rules.slice(0, expectedPrefix.length)).toEqual(expectedPrefix);
        expect(config.rules).toContain(`RULE-SET,private-ip,${privateGroup},no-resolve`);
        expect(config['rule-providers'].private).toMatchObject({ behavior: 'domain', format: 'mrs' });
        expect(config['rule-providers']['private-ip'].behavior).toBe('ipcidr');
        expect(config['proxy-groups'].map(group => group.name)).not.toContain('DIRECT');

        const patterns = [...exactDomains, ...suffixDomains.map(host => `+.${host}`)];
        const filter = config.dns['fake-ip-filter'];
        expect(filter).toEqual(expect.arrayContaining([
            ...patterns, 'localhost', 'localhost.*', '+.lan', '+.local', '+.home.arpa', '+.in-addr.arpa', '+.ip6.arpa',
            'time.*.apple.com', 'time1.cloud.tencent.com', 'ntp.aliyun.com'
        ]));
        expect(new Set(filter).size).toBe(filter.length);
        const foreignDns = ['tcp://1.1.1.1', 'tcp://8.8.8.8', 'https://9.9.9.9/dns-query'];
        expect(config.dns.nameserver).toEqual(foreignDns);
        const policy = Object.entries(config.dns['nameserver-policy']);
        expect(policy).toEqual([
            [[...patterns, 'time.*.apple.com'].join(','), domesticDoH],
            ['geosite:cn,private', domesticDoH],
            ['geosite:geolocation-!cn', foreignDns]
        ]);
    });

    it.each([
        ['1.11', SING_BOX_CONFIG_V1_11], ['1.12', SING_BOX_CONFIG], ['1.14', SING_BOX_CONFIG]
    ])('emits distinct route and DNS matches for sing-box %s', async (version, baseConfig) => {
        const config = await new SingboxConfigBuilder(
            input, selectedRules, customRules, baseConfig, lang, null, false, false, null, null, version
        ).build();
        const expectedRoutes = [
            { source_ip_cidr: ['192.168.1.10/32'], outbound: 'ProbeOverride' },
            { domain_suffix: ['apple.com'], outbound: 'ProbeOverride' },
            { domain: ['time.windows.com'], outbound: 'ClockOverride', protocol: ['tls'] },
            { domain_suffix: ['clock.example'], outbound: 'ClockOverride', protocol: ['tls'] },
            { rule_set: ['microsoft'], outbound: 'MicrosoftOverride' },
            { domain: ['version.dessci.com'], action: 'reject' },
            { domain: exactDomains, outbound: 'DIRECT' },
            { domain_suffix: suffixDomains, outbound: 'DIRECT' },
            { rule_set: ['private'], outbound: privateGroup },
            { rule_set: ['microsoft'], outbound: t('outboundNames.Microsoft') },
            { rule_set: ['apple'], outbound: t('outboundNames.Apple') },
            { rule_set: ['geolocation-!cn'], outbound: t('outboundNames.Non-China') },
            { rule_set: ['private-ip'], outbound: privateGroup }
        ];
        expect(config.route.rules.slice(4)).toEqual(expectedRoutes);
        expect(config.dns.reverse_mapping).toBeUndefined();
        expect(config.dns.independent_cache).toBe(true);
        const fakeIpIndex = config.dns.rules.findIndex(rule => rule.server === 'dns_fakeip');
        expect(fakeIpIndex).toBeGreaterThan(2);
        expect(config.dns.rules.slice(fakeIpIndex - 3, fakeIpIndex)).toEqual([
            { rule_set: ['geolocation-cn', 'cn', 'private'], query_type: ['A', 'AAAA', 'CNAME'], server: 'dns_direct' },
            { domain: ['captive.apple.com'], query_type: ['A', 'AAAA', 'CNAME'], server: 'dns_direct' },
            { domain_suffix: suffixDomains, query_type: ['A', 'AAAA', 'CNAME'], server: 'dns_direct' }
        ]);
        expect(config.route.rule_set.map(rule => rule.tag)).toEqual(expect.arrayContaining(['private', 'private-ip']));
        expect(config.outbounds.filter(outbound => outbound.tag === 'DIRECT')).toEqual([
            expect.objectContaining({ type: 'direct' })
        ]);
    });

    it('emits Surge direct rules and keeps NTP outside the real IP exceptions', async () => {
        const config = await new SurgeConfigBuilder(input, selectedRules, customRules, null, lang).build();
        const [preRules, rules] = config.split('\n[Rule]\n');
        const expectedPrefix = [
            'SRC-IP,192.168.1.10,ProbeOverride',
            'DOMAIN-SUFFIX,apple.com,ProbeOverride',
            'DOMAIN,time.windows.com,ClockOverride',
            'DOMAIN-SUFFIX,clock.example,ClockOverride',
            `RULE-SET,${SURGE_SITE_RULE_SET_BASEURL}microsoft.conf,MicrosoftOverride`,
            'DOMAIN,version.dessci.com,REJECT',
            ...domainLines.map(line => `${line},DIRECT`),
            `RULE-SET,${SURGE_SITE_RULE_SET_BASEURL}private.conf,${privateGroup}`
        ];
        expect(rules.split('\n').slice(0, expectedPrefix.length)).toEqual(expectedPrefix);
        expect(rules).toContain(`RULE-SET,${SURGE_IP_RULE_SET_BASEURL}private.txt,${privateGroup},no-resolve`);
        expect(preRules.split('\n[Proxy Group]\n')[1]).not.toMatch(/^DIRECT\s*=/m);
        const realIp = preRules.match(/^always-real-ip = (.*)$/m)[1].split(', ');
        expect(realIp).toEqual(expect.arrayContaining([
            'captive.apple.com', ...suffixDomains.flatMap(host => [host, `*.${host}`]),
            '*.srv.nintendo.net', '*.stun.playstation.net', 'xbox.*.microsoft.com', '*.xboxlive.com',
            '*.logon.battlenet.com.cn', '*.logon.battle.net', 'stun.l.google.com', 'easy-login.10099.com.cn',
            '*-update.xoyocdn.com', '*.prod.cloud.netflix.com', 'appboot.netflix.com', '*-appboot.netflix.com'
        ]));
        expect(realIp.filter(host => ['time.apple.com', 'time-ios.apple.com', 'time.windows.com'].includes(host))).toEqual([]);
        expect(new Set(realIp).size).toBe(realIp.length);
    });

    it('emits Subconverter rules with built-in outbound names and no corresponding groups', () => {
        const config = generateSubconverterConfig({
            selectedRules, lang,
            customRules: [...customRules, { name: 'REJECT', domain: ['deny.example'] }]
        });
        const expectedPrefix = [
            'ruleset=ProbeOverride,[]SRC-IP-CIDR,192.168.1.10/32',
            'ruleset=ProbeOverride,[]DOMAIN-SUFFIX,apple.com',
            'ruleset=ClockOverride,[]DOMAIN,time.windows.com',
            'ruleset=ClockOverride,[]DOMAIN-SUFFIX,clock.example',
            'ruleset=MicrosoftOverride,[]GEOSITE,microsoft',
            'ruleset=REJECT,[]DOMAIN,deny.example',
            'ruleset=REJECT,[]DOMAIN,version.dessci.com',
            ...domainLines.map(line => `ruleset=DIRECT,[]${line}`),
            `ruleset=${privateGroup},[]GEOSITE,private`
        ];
        expect(config.split('\n').slice(1, expectedPrefix.length + 1)).toEqual(expectedPrefix);
        expect(config).toContain(`ruleset=${privateGroup},[]GEOIP,private`);
        expect(config).not.toMatch(/^custom_proxy_group=(DIRECT|REJECT)`/m);
    });
});
