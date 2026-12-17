import { BaseConfigBuilder } from './BaseConfigBuilder.js';
import { deepCopy, groupProxiesByCountry, normalizeHysteria2PortRanges, parseArray, parseBandwidthMbps } from '../utils.js';
import { SURGE_CONFIG, generateRules, getOutbounds, normalizeCustomRules, DIRECT_DEFAULT_RULES } from '../config/index.js';
import { hasCustomRuleMatcher } from '../config/ruleGenerators.js';
import { emitSurgeRules, hasUnsupportedSurgeProtocol } from './helpers/surgeProtocolUtils.js';
import { isConfigMapping } from './helpers/clashConfigUtils.js';
import { addProxyWithDedup, durationSeconds } from './helpers/proxyHelpers.js';
import { buildSelectorMembers, buildNodeSelectMembers, buildCustomRuleMembers, uniqueNames } from './helpers/groupBuilder.js';
import { addCycleFreeMembers, buildGroupMemberGraph, normalizeGroupName } from './helpers/groupNameUtils.js';
import { formatSurgeGroupListOption, hasSurgeExternalMembers, parseSurgeGroupListOption, parseSurgeProxyGroupLine } from '../parsers/subscription/subscriptionContentParser.js';
import { InvalidConfigError } from '../services/errors.js';
import { splitSurgeParts, stripSurgeComment } from '../utils/surgeConfigParser.js';

function getWebSocketOptions(transport) {
    const headers = Object.entries(transport.headers ?? {}).flatMap(([key, values]) => {
        const name = key.trim();
        const value = [values].flat()
            .filter(entry => ['string', 'number', 'boolean'].includes(typeof entry))
            .map(entry => String(entry).trim())
            .find(Boolean);
        if (!name || !value) return [];
        return [`${name.toLowerCase() === 'host' ? 'Host' : name}:${value}`];
    });
    const path = transport.path ? `, ws-path=${quoteSurgeOption(transport.path)}` : '';
    return `, ws=true${path}${headers.length ? `, ws-headers=${quoteSurgeOption(headers.join('|'))}` : ''}`;
}

const SURGE_BUILTIN_POLICIES = new Set(['DIRECT', 'REJECT', 'REJECT-TINYGIF', 'REJECT-DROP', 'REJECT-NO-DROP', 'COMPATIBLE']);
const quoteSurgeOption = value => /[,;"]/.test(value) ? `"${value.replace(/["\\]/g, '\\$&')}"` : value;
const unquoteSurgeOption = value => typeof value === 'string' ? value.trim().replace(/^"(.*)"$/, '$1') : undefined;
const underlyingOption = /^\s*underlying-proxy\s*=\s*(.*)$/;
const getGroupMembers = group => Array.isArray(group?.proxies) ? group.proxies : [];
const getIncludeTargets = group => parseSurgeGroupListOption(group?.surgeOptions?.['include-other-group']);
const getGroupDetour = group => unquoteSurgeOption(group?.surgeOptions?.['underlying-proxy']);

function buildSurgeGroupGraph(groups) {
    return buildGroupMemberGraph(groups.map(group => ({
        name: group?.name,
        proxies: [...getGroupMembers(group), ...getIncludeTargets(group)]
    })));
}

export class SurgeConfigBuilder extends BaseConfigBuilder {
    constructor(inputString, selectedRules = undefined, customRules, baseConfig, lang, userAgent, groupByCountry, includeAutoSelect = false) {
        const resolvedBaseConfig = baseConfig ?? SURGE_CONFIG;
        super(inputString, resolvedBaseConfig, lang, userAgent, groupByCountry, includeAutoSelect, selectedRules);
        this.config['proxy-groups'] ||= [];
        this.customRules = normalizeCustomRules(customRules);
        this.subscriptionUrl = null;
        this.countryGroupNames = [];
        this.manualGroupName = null;
        this.baseRules = Array.isArray(this.config.rules) ? [...this.config.rules] : [];
        const rulesets = resolvedBaseConfig.rulesets;
        this.baseRulesets = isConfigMapping(rulesets) ? Object.entries(rulesets)
            .filter(([, entries]) => Array.isArray(entries)).map(([name, entries]) => [name, deepCopy(entries)]) : [];
        delete this.config.rules;
        delete this.config.rulesets;
    }

    getSupportedConfigFormat() {
        return 'surgeConfig';
    }

    applyConfigOverrides(overrides, sourceType = null, source) {
        const mergeHosts = (sourceType == null || sourceType === this.getSupportedConfigFormat()) && Array.isArray(overrides?.host);
        const existingHosts = Array.isArray(this.config.host) ? this.config.host : [];
        super.applyConfigOverrides(overrides, sourceType, source);
        if (mergeHosts) {
            const byHostname = new Map();
            for (const line of [...existingHosts, ...this.config.host]) {
                if (typeof line === 'string') byHostname.set(line.split('=', 1)[0].trim().toLowerCase(), line);
            }
            // Surge [Host] matches top-down, so concrete hostnames must precede * and ? wildcard entries.
            const concrete = [];
            const wildcards = [];
            for (const [host, line] of byHostname.entries()) {
                (/[*?]/.test(host) ? wildcards : concrete).push(line);
            }
            this.config.host = [...concrete, ...wildcards];
        }
    }

    setSubscriptionUrl(url) {
        this.subscriptionUrl = url;
        return this;
    }

    getProxies() {
        return this.config.proxies || [];
    }

    /**
     * Get only valid proxies (filter out comment lines for unsupported types)
     * @returns {string[]} Array of valid proxy strings (excluding comments)
     */
    getValidProxies() {
        return this.getProxies().filter(proxy => {
            const line = typeof proxy === 'string' ? proxy.trim() : '';
            return line && !/^[#;]/.test(line) &&
                !/^[^=]+=\s*(?:direct|reject)(?:\s*,|\s*$)/i.test(line);
        });
    }

    /**
     * Override getProxyList to exclude unsupported proxy comments from groups
     * Fixes issue #299: comment strings were incorrectly added to proxy groups
     */
    getProxyList() {
        return this.getValidProxies().map(proxy => this.getProxyName(proxy));
    }

    getProxyName(proxy) {
        return proxy.split('=')[0].trim();
    }

    normalizeSourceProxyName(name) {
        return String(name).trim();
    }

    pruneSourceGroupMembers(group, isDropped) {
        const members = super.pruneSourceGroupMembers(group, isDropped);
        const includeTargets = getIncludeTargets(group);
        const remaining = includeTargets.filter(name => !isDropped(name));
        if (remaining.length !== includeTargets.length) {
            if (remaining.length > 0) group.surgeOptions['include-other-group'] = formatSurgeGroupListOption(remaining);
            else delete group.surgeOptions['include-other-group'];
        }
        return {
            hadStaticMembers: members.hadStaticMembers || includeTargets.length > 0,
            hasStaticMembers: members.hasStaticMembers || remaining.length > 0
        };
    }

    hasSourceGroupDynamicMembers(group) {
        return hasSurgeExternalMembers(group);
    }

    skipProxy(tag, type) {
        if (type) (this.config.proxies ??= []).push(`# ${tag} - Unsupported proxy type: ${type}`);
    }

    getProxyDetour(proxy) {
        if (!proxy.includes('underlying-proxy')) return undefined;
        const fields = splitSurgeParts(proxy.slice(proxy.indexOf('=') + 1));
        return unquoteSurgeOption(fields.slice(3).find(field => underlyingOption.test(field))?.match(underlyingOption)?.[1]);
    }

    rewriteProxyDetour(proxy, detour) {
        if (!detour || detour === this.getProxyDetour(proxy)) return proxy;
        const equals = proxy.indexOf('=');
        const fields = splitSurgeParts(proxy.slice(equals + 1));
        return proxy.slice(0, equals + 1) + fields.map((field, index) =>
            index >= 3 && underlyingOption.test(field) ? ` underlying-proxy=${quoteSurgeOption(detour)}` : field
        ).join(',');
    }

    rewriteSourceReferences(source, resolveName) {
        super.rewriteSourceReferences(source, name => resolveName(typeof name === 'string' ? name.trim() : name));
        for (const group of source.groups ?? []) {
            const detour = getGroupDetour(group);
            if (detour) group.surgeOptions['underlying-proxy'] = quoteSurgeOption(resolveName(detour));
        }
    }

    convertProxy(proxy) {
        let surgeProxy;
        const detour = typeof proxy.detour === 'string' ? proxy.detour.trim() : '';
        switch (proxy.type) {
            case 'shadowsocks':
                surgeProxy = `${proxy.tag} = ss, ${proxy.server}, ${proxy.server_port}, encrypt-method=${proxy.method}, password=${proxy.password}`;
                if ((proxy.plugin === 'obfs' || proxy.plugin === 'simple-obfs') && proxy.plugin_opts?.mode) {
                    const { mode, host, path } = proxy.plugin_opts;
                    surgeProxy += `, obfs=${mode}`;
                    if (host) surgeProxy += `, obfs-host=${host}`;
                    if (mode === 'http' && path) surgeProxy += `, obfs-uri=${path}`;
                }
                break;
            case 'vmess':
                surgeProxy = `${proxy.tag} = vmess, ${proxy.server}, ${proxy.server_port}, username=${proxy.uuid}`;
                if (proxy.alter_id == 0) {
                    surgeProxy += ', vmess-aead=true';
                }
                if (proxy.tls?.enabled) {
                    surgeProxy += ', tls=true';
                    if (proxy.tls.server_name) {
                        surgeProxy += `, sni=${proxy.tls.server_name}`;
                    }
                    if (proxy.tls.insecure) {
                        surgeProxy += ', skip-cert-verify=true';
                    }
                }
                if (proxy.transport?.type === 'ws') {
                    surgeProxy += getWebSocketOptions(proxy.transport);
                } else if (proxy.transport?.type === 'grpc') {
                    surgeProxy += `, grpc-service-name=${proxy.transport.service_name}`;
                }
                break;
            case 'trojan':
                surgeProxy = `${proxy.tag} = trojan, ${proxy.server}, ${proxy.server_port}, password=${proxy.password}`;
                if (proxy.tls?.server_name) {
                    surgeProxy += `, sni=${proxy.tls.server_name}`;
                }
                if (proxy.tls?.insecure) {
                    surgeProxy += ', skip-cert-verify=true';
                }
                if (proxy.transport?.type === 'ws') {
                    surgeProxy += getWebSocketOptions(proxy.transport);
                } else if (proxy.transport?.type === 'grpc') {
                    surgeProxy += `, grpc-service-name=${proxy.transport.service_name}`;
                }
                break;
            case 'hysteria2': {
                const ports = normalizeHysteria2PortRanges(proxy.ports ?? proxy.server_ports);
                const port = proxy.server_port ?? (ports ? Number(ports.split(/[-,]/, 1)[0]) : undefined);
                surgeProxy = `${proxy.tag} = hysteria2, ${proxy.server}, ${port}, password=${proxy.password}`;
                if (proxy.obfs?.type === 'salamander' && proxy.obfs.password) {
                    surgeProxy += `, salamander-password=${proxy.obfs.password}`;
                }
                if (proxy.tls?.server_name) {
                    surgeProxy += `, sni=${proxy.tls.server_name}`;
                }
                if (proxy.tls?.insecure) {
                    surgeProxy += ', skip-cert-verify=true';
                }
                if (/^[0-9a-f]{64}$/i.test(proxy.tls?.cert_fingerprint)) {
                    surgeProxy += `, server-cert-fingerprint-sha256=${proxy.tls.cert_fingerprint}`;
                }
                const down = parseBandwidthMbps(proxy.down ?? proxy.down_mbps);
                if (down !== undefined) {
                    surgeProxy += `, download-bandwidth=${down}`;
                }
                if (ports && !detour) {
                    surgeProxy += `, port-hopping=${ports.replaceAll(',', ';')}`;
                    const interval = durationSeconds(proxy.hop_interval);
                    if (interval !== undefined) surgeProxy += `, port-hopping-interval=${interval}`;
                }
                break;
            }
            case 'tuic':
                if (![proxy.uuid, proxy.password].every(value => typeof value === 'string' && value.trim())) return null;
                surgeProxy = `${proxy.tag} = tuic-v5, ${proxy.server}, ${proxy.server_port}, password=${proxy.password}, uuid=${proxy.uuid}`;
                if (proxy.tls?.server_name) {
                    surgeProxy += `, sni=${proxy.tls.server_name}`;
                }
                if (proxy.tls?.insecure) {
                    surgeProxy += ', skip-cert-verify=true';
                }
                if (proxy.congestion_control) {
                    surgeProxy += `, congestion-controller=${proxy.congestion_control}`;
                }
                if (proxy.udp_relay_mode) {
                    surgeProxy += `, udp-relay-mode=${proxy.udp_relay_mode}`;
                }
                break;
            default:
                return null;
        }
        const alpn = parseArray(proxy.tls?.alpn || proxy.alpn);
        if (alpn?.length) surgeProxy += `, alpn=${quoteSurgeOption(alpn.join(','))}`;
        if (detour) surgeProxy += `, underlying-proxy=${quoteSurgeOption(detour)}`;
        return surgeProxy;
    }

    addProxyToConfig(proxy) {
        this.config.proxies = this.config.proxies || [];
        return addProxyWithDedup(this.config.proxies, proxy, {
            getName: (item) => this.getProxyName(item),
            setName: (value, name) => {
                const equalsPos = typeof value === 'string' ? value.indexOf('=') : -1;
                if (equalsPos > 0) {
                    return `${name}${value.substring(equalsPos)}`;
                }
                return value;
            },
            isSame: (existing, incoming) => {
                if (typeof existing !== 'string' || typeof incoming !== 'string') return false;
                const existingSuffix = existing.substring(existing.indexOf('='));
                const incomingSuffix = incoming.substring(incoming.indexOf('='));
                return existingSuffix === incomingSuffix;
            }
        });
    }

    hasProxyGroup(name) {
        const target = typeof name === 'string' ? name.trim() : name;
        if (!target) return false;
        return (this.config['proxy-groups'] || []).some(group => {
            // Handle both Surge string format and Clash object format
            let existing;
            if (typeof group === 'string') {
                existing = this.getProxyName(group)?.trim();
            } else if (group && typeof group === 'object') {
                existing = (group.name || '').trim();
            }
            return existing === target;
        });
    }

    /**
     * Get group name from either string or object format
     * @param {string|object} group - Surge string or Clash object format group
     * @returns {string|undefined}
     */
    getGroupName(group) {
        if (typeof group === 'string') {
            return this.getProxyName(group);
        } else if (group && typeof group === 'object') {
            return group.name;
        }
        return undefined;
    }

    /**
     * Convert Clash object-format proxy-group to Surge string format
     * @param {object} group - Clash format group {name, type, proxies, url?, interval?}
     * @returns {string} - Surge format string like "Name = type, proxy1, proxy2, url=..., interval=..."
     */
    convertObjectGroupToSurgeString(group) {
        if (!group || !group.name || !group.type) {
            return null;
        }

        const type = group.surgeType ?? (['url-test', 'fallback'].includes(group.type) ? group.type : 'select');
        const proxies = Array.isArray(group.proxies) ? group.proxies : [];
        const options = { ...group.surgeOptions };

        if (type === 'url-test') {
            options.url ??= group.url || 'http://www.gstatic.com/generate_204';
            options.interval ??= group.interval || 300;
        } else if (type === 'fallback') {
            if (group.url != null) options.url ??= group.url;
            if (group.interval != null) options.interval ??= group.interval;
        }

        const extraConfig = Object.entries(options).map(([key, value]) => `, ${key}=${value}`).join('');
        return this.createProxyGroup(group.name, type, proxies, extraConfig);
    }

    createProxyGroup(name, type, options = [], extraConfig = '') {
        const sanitized = this.sanitizeOptions(options);
        const optionsPart = sanitized.length > 0 ? `, ${sanitized.join(', ')}` : '';
        return `${name} = ${type}${optionsPart}${extraConfig}`;
    }

    sanitizeOptions(options = []) {
        return uniqueNames(options);
    }

    buildNodeSelectOptions(proxyList = []) {
        return buildNodeSelectMembers({
            proxyList,
            translator: this.t,
            groupByCountry: false,
            manualGroupName: this.manualGroupName,
            countryGroupNames: this.countryGroupNames,
            includeAutoSelect: this.includeAutoSelect
        });
    }

    buildAggregatedOptions(proxyList = []) {
        return buildSelectorMembers({
            proxyList,
            translator: this.t,
            groupByCountry: this.groupByCountry,
            manualGroupName: this.manualGroupName,
            countryGroupNames: this.countryGroupNames,
            includeAutoSelect: this.includeAutoSelect
        });
    }

    addAutoSelectGroup(proxyList) {
        if (!this.includeAutoSelect) return;
        const name = this.t('outboundNames.Auto Select');
        if (this.hasProxyGroup(name)) return;
        this.config['proxy-groups'].push(
            this.createProxyGroup(
                name,
                'url-test',
                this.sanitizeOptions(proxyList),
                ', url=http://www.gstatic.com/generate_204, interval=300'
            )
        );
    }

    addNodeSelectGroup(proxyList) {
        const options = this.buildNodeSelectOptions(proxyList);
        if (this.hasProxyGroup(this.t('outboundNames.Node Select'))) return;
        this.config['proxy-groups'].push(
            this.createProxyGroup(this.t('outboundNames.Node Select'), 'select', options)
        );
    }

    addOutboundGroups(outbounds, proxyList) {
        outbounds.forEach(outbound => {
            if (outbound !== this.t('outboundNames.Node Select')) {
                const name = this.t(`outboundNames.${outbound}`);
                if (this.hasProxyGroup(name)) {
                    return;
                }
                let options = this.buildAggregatedOptions(this.filterCyclicGroupMembers(name, proxyList));
                // For rules that should default to DIRECT, move DIRECT to the front
                if (DIRECT_DEFAULT_RULES.has(outbound)) {
                    options = ['DIRECT', ...options.filter(p => p !== 'DIRECT')];
                }
                this.config['proxy-groups'].push(
                    this.createProxyGroup(name, 'select', options)
                );
            }
        });
    }

    getCustomRuleGroupNames() {
        return this.customRules
            .filter(rule => !hasUnsupportedSurgeProtocol(rule) && hasCustomRuleMatcher(rule))
            .filter(({ name }) => !['DIRECT', 'REJECT'].includes(name))
            .map(({ name }) => this.t(`outboundNames.${name}`));
    }

    addCustomRuleGroups(proxyList) {
        for (const name of this.getCustomRuleGroupNames()) {
            if (this.hasProxyGroup(name)) continue;
            const options = buildCustomRuleMembers({
                proxyList: this.filterCyclicGroupMembers(name, proxyList),
                translator: this.t,
                manualGroupName: this.manualGroupName,
                includeAutoSelect: this.includeAutoSelect
            });
            this.config['proxy-groups'].push(this.createProxyGroup(name, 'select', options));
        }
    }

    addFallBackGroup(proxyList) {
        const name = this.t('outboundNames.Fall Back');
        if (this.hasProxyGroup(name)) return;
        const options = this.buildAggregatedOptions(this.filterCyclicGroupMembers(name, proxyList));
        this.config['proxy-groups'].push(
            this.createProxyGroup(name, 'select', options)
        );
    }

    addCountryGroups() {
        const proxies = this.getValidProxies();
        const countryGroups = groupProxiesByCountry(proxies, {
            getName: proxy => this.getProxyName(proxy)
        });

        const existing = new Set((this.config['proxy-groups'] || [])
            .map(g => this.getGroupName(g)?.trim())
            .filter(Boolean));

        const manualProxyNames = proxies.map(p => this.getProxyName(p)).filter(Boolean);
        const manualGroupName = manualProxyNames.length > 0 ? this.t('outboundNames.Manual Switch') : null;
        if (manualGroupName) {
            const manualNorm = manualGroupName.trim();
            if (!existing.has(manualNorm)) {
                this.config['proxy-groups'].push(
                    this.createProxyGroup(manualGroupName, 'select', this.sanitizeOptions(manualProxyNames))
                );
                existing.add(manualNorm);
            }
        }

        const countries = Object.keys(countryGroups).sort((a, b) => a.localeCompare(b)).map(country => countryGroups[country]);
        const countryGroupNames = countries.map(({ emoji, name }) => `${emoji} ${name}`);
        const nodeSelectName = this.t('outboundNames.Node Select');
        const nodeSelectGroupIndex = this.config['proxy-groups'].findIndex(g => this.getGroupName(g) === nodeSelectName);
        if (nodeSelectGroupIndex > -1) {
            const options = buildNodeSelectMembers({
                proxyList: [],
                translator: this.t,
                groupByCountry: true,
                manualGroupName,
                countryGroupNames,
                includeAutoSelect: this.includeAutoSelect
            });
            this.config['proxy-groups'][nodeSelectGroupIndex] = this.createProxyGroup(nodeSelectName, 'select', options);
        }

        const groups = this.config['proxy-groups'];
        const { graph, droppedGroups } = this.addCountryUserGroupDependencies(
            buildSurgeGroupGraph(groups.map(group => typeof group === 'string' ? parseSurgeProxyGroupLine(group) : group)),
            groups, new Set([...existing].map(normalizeGroupName)), countryGroupNames
        );

        countries.forEach(({ proxies }, index) => {
            const groupName = countryGroupNames[index];
            if (!existing.has(groupName.trim())) {
                const members = this.selectCountryGroupMembers(graph, groupName, proxies, droppedGroups);
                this.config['proxy-groups'].push(
                    this.createProxyGroup(groupName, 'url-test', members.length ? members : ['DIRECT'], ', url=https://www.gstatic.com/generate_204, interval=300')
                );
                existing.add(groupName.trim());
            }
        });

        this.countryGroupNames = countryGroupNames;
        this.manualGroupName = manualGroupName;
    }

    mergeUserProxyGroups(userGroups, { groups = this.config['proxy-groups'], graph } = {}) {
        if (!Array.isArray(userGroups)) return;

        const parsedGroups = groups.map(group => typeof group === 'string' ? parseSurgeProxyGroupLine(group) : group);
        graph ??= this.addProxyDependencies(buildSurgeGroupGraph(parsedGroups));
        const namedGroups = parsedGroups.map(group => group?.name).filter(Boolean);
        const names = ['DIRECT', 'REJECT', ...this.getProxyList(), ...namedGroups];
        const validRefs = new Map(names.map(name => [normalizeGroupName(name), name]));
        const validGroups = new Map(namedGroups.map(name => [normalizeGroupName(name), name]));
        const resolveMembers = group => getGroupMembers(group).map(member => validRefs.get(normalizeGroupName(member))).filter(Boolean);
        const resolveIncludeOtherGroups = group => uniqueNames(getIncludeTargets(group).map(member => validGroups.get(normalizeGroupName(member))));

        // Keep each group's path to a usable member before accepting optional forward references.
        let previousSize;
        do {
            previousSize = validRefs.size;
            for (const group of userGroups) {
                const name = normalizeGroupName(group?.name);
                if (!name || validRefs.has(name)) continue;
                const members = addCycleFreeMembers(graph, name, resolveMembers(group));
                const includeTargets = addCycleFreeMembers(graph, name, resolveIncludeOtherGroups(group));
                if (members.length > 0 || includeTargets.length > 0 || hasSurgeExternalMembers(group)) {
                    validRefs.set(name, group.name);
                    validGroups.set(name, group.name);
                }
            }
        } while (validRefs.size > previousSize);

        for (const userGroup of userGroups) {
            const name = normalizeGroupName(userGroup?.name);
            if (!name) continue;
            const members = addCycleFreeMembers(graph, name, resolveMembers(userGroup));
            const index = parsedGroups.findIndex(group => normalizeGroupName(group?.name) === name);
            const existing = parsedGroups[index];
            const group = { ...(existing ?? userGroup), proxies: [...getGroupMembers(existing), ...members] };
            if (existing && userGroup.surgeType) {
                const keepsType = userGroup.surgeType === (existing.surgeType ?? existing.type);
                group.type = userGroup.type;
                group.surgeType = userGroup.surgeType;
                group.surgeOptions = { ...(keepsType ? existing.surgeOptions : {}), ...userGroup.surgeOptions };
                group.url = userGroup.url ?? (keepsType ? existing.url : undefined);
                group.interval = userGroup.interval ?? (keepsType ? existing.interval : undefined);
            } else if (existing && ['url-test', 'fallback'].includes(group.surgeType ?? group.type)) {
                group.surgeOptions = { ...group.surgeOptions };
                if (userGroup.url != null) group.surgeOptions.url = userGroup.url;
                if (userGroup.interval != null) group.surgeOptions.interval = userGroup.interval;
            }

            const includeTargets = addCycleFreeMembers(graph, name, resolveIncludeOtherGroups(group));
            // Keep an existing group's valid include-other-group if dropping it would leave an empty group.
            const effectiveIncludeTargets = existing && includeTargets.length === 0 &&
                group.proxies.length === 0 && !hasSurgeExternalMembers(group)
                ? resolveIncludeOtherGroups(existing)
                : includeTargets;
            group.surgeOptions = { ...group.surgeOptions };
            if (effectiveIncludeTargets.length > 0) {
                group.surgeOptions['include-other-group'] = formatSurgeGroupListOption(effectiveIncludeTargets);
            } else {
                delete group.surgeOptions['include-other-group'];
            }

            if (!existing && members.length === 0 && includeTargets.length === 0 && !hasSurgeExternalMembers(group)) continue;
            const serialized = this.convertObjectGroupToSurgeString(group);
            if (!serialized) continue;
            if (existing) {
                parsedGroups[index] = group;
                groups[index] = serialized;
            } else {
                parsedGroups.push(group);
                groups.push(serialized);
            }
        }

        // Validate against the groups that survived merging and include all effective membership edges.
        const finalGraph = this.addProxyDependencies(buildSurgeGroupGraph(parsedGroups));
        const finalRefs = new Map([...names, ...parsedGroups.map(group => group?.name).filter(Boolean)]
            .map(name => [normalizeGroupName(name), name]));
        parsedGroups.forEach((group, index) => {
            if (!Object.hasOwn(group?.surgeOptions ?? {}, 'underlying-proxy')) return;
            const target = finalRefs.get(normalizeGroupName(getGroupDetour(group)));
            const surgeOptions = { ...group.surgeOptions };
            if (target && addCycleFreeMembers(finalGraph, group.name, [target]).length > 0) {
                surgeOptions['underlying-proxy'] = quoteSurgeOption(target);
            } else {
                delete surgeOptions['underlying-proxy'];
            }
            groups[index] = this.convertObjectGroupToSurgeString({ ...group, surgeOptions });
        });
        return finalGraph;
    }

    formatConfig() {
        if (this.getValidProxies().length === 0) {
            throw new InvalidConfigError('No valid proxy source: refusing a direct-only subscription');
        }
        const rules = generateRules(this.selectedRules, this.customRules);
        const getOutbound = rule => rule.outbound === 'DIRECT' || rule.outbound === 'REJECT'
            ? rule.outbound
            : this.t(`outboundNames.${rule.outbound}`);
        let finalConfig = [];

        if (this.subscriptionUrl) {
            finalConfig.push(`#!MANAGED-CONFIG ${this.subscriptionUrl} interval=43200 strict=false`);
            finalConfig.push('');  // 添加一个空行
        }

        finalConfig.push('[General]');
        if (this.config.general) {
            Object.entries(this.config.general).forEach(([key, value]) => {
                finalConfig.push(`${key} = ${value}`);
            });
        }

        if (this.config.replica) {
            finalConfig.push('\n[Replica]');
            Object.entries(this.config.replica).forEach(([key, value]) => {
                finalConfig.push(`${key} = ${value}`);
            });
        }

        if (Array.isArray(this.config.host) && this.config.host.length > 0) {
            finalConfig.push('\n[Host]', ...this.config.host);
        }

        finalConfig.push('\n[Proxy]');
        finalConfig.push('DIRECT = direct');
        if (this.config.proxies) {
            finalConfig.push(...this.config.proxies);
        }

        finalConfig.push('\n[Proxy Group]');
        const groupStrings = (this.config['proxy-groups'] ?? [])
            .map(group => typeof group === 'string' ? group : this.convertObjectGroupToSurgeString(group))
            .filter(group => group != null);
        finalConfig.push(...groupStrings);

        const baseRules = [];
        let baseFinalRule;
        let baseFinalTarget;
        for (const line of this.baseRules) {
            if (typeof line !== 'string') continue;
            const rule = stripSurgeComment(line);
            if (!rule || rule.startsWith('#')) continue;
            if (/^FINAL\s*,/i.test(rule)) {
                baseFinalRule = line;
                baseFinalTarget = unquoteSurgeOption(splitSurgeParts(rule)[1])?.trim();
            } else {
                baseRules.push(line);
            }
        }

        finalConfig.push('\n[Rule]');

        emitSurgeRules(rules, getOutbound, (_rule, _outbound, line) => finalConfig.push(line), {
            afterSystemDomain: baseRules.length > 0 ? () => finalConfig.push(...baseRules) : undefined,
            onUnsupported: (rule, protocols) => {
                const details = `${protocols.join(',')} (${rule.outbound})`.replace(/[\r\n]+/g, ' ');
                finalConfig.push(`# Unsupported protocol for Surge, skipped: ${details}`);
            }
        });

        const finalTargets = new Set([...this.getProxyList(),
            ...groupStrings.map(line => parseSurgeProxyGroupLine(line)?.name).filter(Boolean)]);
        const hasValidFinal = finalTargets.has(baseFinalTarget) || SURGE_BUILTIN_POLICIES.has(baseFinalTarget?.toUpperCase());
        finalConfig.push(hasValidFinal ? baseFinalRule : `FINAL,${this.t('outboundNames.Fall Back')}`);

        for (const [name, entries] of this.baseRulesets) {
            if (entries.length > 0) finalConfig.push(`\n[Ruleset ${name}]`, ...entries);
        }

        return finalConfig.join('\n');
    }

    getCurrentUrl() {
        try {
            if (typeof self !== 'undefined' && self.location) {
                return self.location.href;
            }
            return null;
        } catch (error) {
            console.error('Error getting current URL:', error);
            return null;
        }
    }
}
