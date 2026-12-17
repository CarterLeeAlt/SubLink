import { ProxyParser } from '../parsers/index.js';
import { createStableProviderName, deepCopy, groupProxiesByCountry, tryDecodeBase64, tryDecodeSubscriptionLines } from '../utils.js';
import { createTranslator } from '../i18n/index.js';
import { generateRules, getOutbounds } from '../config/index.js';
import { InvalidConfigError } from '../services/errors.js';
import { addCycleFreeMembers, normalizeGroupName } from './helpers/groupNameUtils.js';
import { getClashFakeIpFilterMergeState, getRemoteClashOverrides, isConfigMapping, isValidClashProxy } from './helpers/clashConfigUtils.js';

export class BaseConfigBuilder {
    constructor(inputString, baseConfig, lang, userAgent, groupByCountry = false, includeAutoSelect = false, selectedRules = undefined) {
        this.inputString = inputString;
        this.config = deepCopy(baseConfig);
        delete this.config?.__directOutbounds;
        this.customRules = [];
        this.selectedRules = selectedRules;
        this.t = createTranslator(lang);
        this.userAgent = userAgent;
        this.appliedOverrideKeys = new Set();
        this.groupByCountry = groupByCountry;
        this.includeAutoSelect = includeAutoSelect;
        this.providerUrls = [];  // URLs to use as providers (auto-sync)
        this.providerNodeNames = [];  // node names from provider subscriptions, for country enumeration only
        this.autoProviderDescriptors = undefined;
        this.subscriptionUserinfo = undefined;
        this.strictInput = false;
        this.subscriptionTarget = null;
        this.proxySources = new WeakMap();
        this.configSources = [];
        this.protectedProviderNames = new Set(Object.keys(this.config?.['proxy-providers'] ?? {}));
        this.protectedProxyGroupNames = (this.config?.['proxy-groups'] ?? [])
            .filter(group => typeof group?.name === 'string')
            .map(group => group.name);
    }

    async build() {
        const customItems = await this.parseCustomItems();
        this.addCustomItems(customItems);
        this.addSelectors();
        return this.formatConfig();
    }

    async parseCustomItems() {
        const input = this.inputString || '';
        const parsedItems = [];
        const addItem = (item, source) => {
            this.proxySources.set(item, source);
            parsedItems.push(item);
        };
        const addConfig = (result, overrides = result.config) => {
            const source = { type: result.type, droppedNames: new Set(result.droppedNames) };
            this.configSources.push(source);
            if (result.type !== this.getSupportedConfigFormat()) {
                for (const outbound of result.config?.__directOutbounds ?? []) {
                    if (outbound.tag !== 'DIRECT') source.droppedNames.add(outbound.tag);
                }
            }
            this.applyConfigOverrides(overrides, result.type, source);
            for (const proxy of result.proxies ?? []) {
                if (proxy?.tag) addItem(proxy, source);
            }
            return parsedItems.length > 0 || Object.keys(result.config?.['proxy-providers'] || {}).length > 0;
        };

        // Import the content parser for direct input parsing
        const { parseSubscriptionContent } = await import('../parsers/subscription/subscriptionContentParser.js');

        // Try to parse the entire input as a config format (Sing-Box JSON or Clash YAML)
        const parseOptions = { target: this.subscriptionTarget };
        const linkOptions = { strict: this.strictInput };
        const directResult = parseSubscriptionContent(input, parseOptions);
        if (directResult?.type && addConfig(directResult)) return parsedItems;

        const decodedResult = parseSubscriptionContent(tryDecodeBase64(input), parseOptions);
        if (decodedResult?.type && addConfig(decodedResult)) return parsedItems;

        const addList = async (items, source, invalidInput) => {
            for (const item of items) {
                if (item?.tag) {
                    addItem(item, source);
                } else if (typeof item === 'string') {
                    const proxy = await ProxyParser.parse(item, this.userAgent, linkOptions);
                    if (proxy) addItem(proxy, source);
                    else if (this.strictInput) throw new InvalidConfigError(invalidInput);
                }
            }
        };

        // Otherwise, line-by-line processing (URLs, subscription content, remote lists, etc.)
        const urls = input.split('\n').filter(url => url.trim() !== '');
        let uriSource = {};
        for (const url of urls) {
            let processedUrls = tryDecodeSubscriptionLines(url);
            if (!Array.isArray(processedUrls)) {
                processedUrls = [processedUrls];
            }

            for (const processedUrl of processedUrls) {
                const trimmedUrl = typeof processedUrl === 'string' ? processedUrl.trim() : '';

                // Check if it's an HTTP(S) URL - may use as provider if format matches
                if (/^https?:\/\//i.test(trimmedUrl)) {
                    uriSource = {};
                    const { fetchSubscriptionWithFormat } = await import('../parsers/subscription/httpSubscriptionFetcher.js');

                    try {
                        const fetchResult = await fetchSubscriptionWithFormat(trimmedUrl, this.userAgent);
                        if (!fetchResult && this.strictInput) throw new InvalidConfigError('An upstream subscription could not be downloaded or decoded');
                        if (fetchResult) {
                            const { content, format, url: originalUrl, subscriptionUserinfo } = fetchResult;

                            if (subscriptionUserinfo && !this.subscriptionUserinfo) {
                                this.subscriptionUserinfo = subscriptionUserinfo;
                            }

                            // If format is compatible with target client, use as provider
                            if (this.isCompatibleProviderFormat(format)) {
                                this.providerUrls.push(originalUrl);
                                // Content is already fetched; keep node names so country
                                // groups can be built over provider members later.
                                await this.collectProviderNodeNames(content);
                                continue;  // Skip parsing, will be used as provider
                            }

                            // Otherwise parse the content as usual
                            const result = parseSubscriptionContent(content, parseOptions);
                            if (this.strictInput && Array.isArray(result) && result.length === 0) {
                                throw new InvalidConfigError('Upstream subscription has no valid nodes');
                            }
                            if (result?.type) {
                                const overrides = result.type === 'yamlConfig' && this.subscriptionTarget === 'mihomo'
                                    ? getRemoteClashOverrides(result, {
                                        protectedProviderNames: this.protectedProviderNames,
                                        protectedProxyGroupNames: this.protectedProxyGroupNames
                                    })
                                    : result.config;
                                addConfig(result, overrides);
                            } else if (Array.isArray(result)) {
                                await addList(result, {}, 'Unsupported node in upstream subscription');
                            }
                        }
                    } catch (error) {
                        if (this.strictInput) throw new InvalidConfigError(`Upstream subscription processing failed: ${error instanceof InvalidConfigError ? error.message : 'invalid response'}`);
                        console.error('Error processing HTTP subscription:', error);
                    }
                    continue;
                }

                // Non-HTTP URLs (protocol URIs like ss://, vmess://, etc.)
                const result = await ProxyParser.parse(processedUrl, this.userAgent, linkOptions);
                if (!result && this.strictInput) throw new InvalidConfigError('Unsupported or invalid subscription input');
                // Handle yamlConfig, singboxConfig, and surgeConfig types (they have the same structure)
                if (Array.isArray(result?.proxies)) {
                    addConfig(result);
                    uriSource = {};
                } else if (Array.isArray(result)) {
                    await addList(result, uriSource, 'Unsupported node in subscription input');
                } else if (result) {
                    addItem(result, uriSource);
                }
            }
        }

        return parsedItems;
    }

    /**
     * Check if subscription format is compatible for use as a provider
     * Override in child classes to enable provider support
     * @param {'clash'|'singbox'|'unknown'} format - Detected subscription format
     * @returns {boolean} - True if format can be used as provider
     */
    isCompatibleProviderFormat(format) {
        return false;  // Default: no provider support
    }

    /**
     * Extract node names from an already-fetched provider subscription.
     * Names are only used to enumerate countries for group filters; the nodes
     * themselves stay remote. Strict targets also require a usable proxy source.
     */
    async collectProviderNodeNames(content) {
        try {
            const { parseSubscriptionContent } = await import('../parsers/subscription/subscriptionContentParser.js');
            const result = parseSubscriptionContent(content, { target: this.subscriptionTarget });
            let proxies = result?.proxies ?? [];
            if (this.subscriptionTarget === 'mihomo') proxies = proxies.filter(proxy => isValidClashProxy(proxy.node));
            if (this.strictInput && proxies.length === 0) throw new InvalidConfigError('Upstream proxy provider has no valid nodes');
            proxies.forEach(proxy => {
                const name = proxy?.tag ?? proxy?.name;
                if (typeof name === 'string' && name.trim()) {
                    this.providerNodeNames.push(name.trim());
                }
            });
        } catch (error) { if (this.strictInput) throw error; }
    }

    getAutoProviderDescriptors(reservedNames = []) {
        if (this.autoProviderDescriptors) {
            return this.autoProviderDescriptors;
        }

        const usedNames = new Set(reservedNames);
        const providerNamesByUrl = new Map();
        const descriptors = [];

        for (const url of this.providerUrls) {
            if (typeof url !== 'string' || url.trim() === '') {
                throw new Error('Provider URL must be a non-empty string');
            }

            const normalizedUrl = url.trim();
            if (providerNamesByUrl.has(normalizedUrl)) {
                continue;
            }

            const baseName = createStableProviderName(normalizedUrl);
            let name = baseName;
            let suffix = 2;

            while (usedNames.has(name)) {
                name = `${baseName}_${suffix}`;
                suffix += 1;
            }

            usedNames.add(name);
            providerNamesByUrl.set(normalizedUrl, name);
            descriptors.push({ name, url: normalizedUrl });
        }

        this.autoProviderDescriptors = descriptors;
        return descriptors;
    }

    getSupportedConfigFormat() {
        return null;
    }

    applyConfigOverrides(overrides, sourceType = null, source) {
        if (!overrides || typeof overrides !== 'object') {
            return;
        }

        // Parsers normalize proxy groups for every target, but other settings are format-specific.
        if (Array.isArray(overrides['proxy-groups'])) {
            this.pendingUserProxyGroups ??= [];
            this.pendingUserProxyGroups.push(...overrides['proxy-groups']);
            if (source) source.groups = overrides['proxy-groups'];
        }
        if (sourceType != null && sourceType !== this.getSupportedConfigFormat()) return;

        // Block keys that are handled specially:
        // - 'proxies': handled by dedicated parser
        // - 'rules', 'rulesets', 'rule-providers': handled by the individual builders
        // - 'proxy-groups': stored for later intelligent merge (not direct override)
        // - '__directOutbounds': consumed only by the sing-box builder
        const blacklistedKeys = new Set(['proxies', 'rules', 'rulesets', 'rule-providers', 'proxy-groups', '__directOutbounds']);

        Object.entries(overrides).forEach(([key, value]) => {
            if (blacklistedKeys.has(key)) {
                return;
            }
            if (value === undefined) {
                delete this.config[key];
                this.appliedOverrideKeys.add(key);
            } else if (key === 'dns' && isConfigMapping(value)) {
                this.config[key] = this.mergeDnsConfig(this.config[key], value, source);
                this.appliedOverrideKeys.add(key);
            } else if (key === 'proxy-providers' && isConfigMapping(value)) {
                const existing = this.config[key] ?? {};
                const accepted = Object.entries(value).flatMap(([name, provider]) =>
                    this.protectedProviderNames.has(name) && Object.hasOwn(existing, name) ? [] : [[name, deepCopy(provider)]]);
                this.config[key] = { ...existing, ...Object.fromEntries(accepted) };
                this.appliedOverrideKeys.add(key);
            } else {
                this.config[key] = deepCopy(value);
                this.appliedOverrideKeys.add(key);
            }
        });
    }

    /**
     * Merge DNS configuration from an incoming subscription.
     *
     * `nameserver` and `fallback` decide where queries are sent, so appending an
     * incoming list to the base list makes every resolver a candidate winner: one
     * domestic entry next to foreign ones leaks queries to the domestic server.
     * The incoming value therefore replaces the base value, and the subscriber
     * stays authoritative for its own DNS. `fake-ip-filter` and
     * `nameserver-policy` stay additive because more entries only narrow what
     * gets a fake IP or route more names to an explicit resolver.
     * @param {object} existing - Existing DNS config
     * @param {object} incoming - Incoming DNS config to merge
     * @returns {object} - Merged DNS config
     */
    mergeDnsConfig(existing, incoming) {
        const result = isConfigMapping(existing) ? deepCopy(existing) : {};
        const replacingArrayKeys = new Set(['nameserver', 'fallback']);
        const mergingArrayKeys = new Set(['fake-ip-filter']);
        const { modeChanged, replaceFilter } = getClashFakeIpFilterMergeState(result, incoming);

        Object.entries(incoming).forEach(([key, value]) => {
            if (replacingArrayKeys.has(key) && Array.isArray(value)) {
                // Keep primary resolvers available when the incoming list is empty.
                if (value.length > 0) {
                    result[key] = [...new Set(value)];
                }
            } else if (mergingArrayKeys.has(key) && Array.isArray(value)) {
                if (!replaceFilter && Array.isArray(result[key])) {
                    // Merge arrays and deduplicate
                    result[key] = [...new Set([...result[key], ...value])];
                } else {
                    result[key] = deepCopy(value);
                }
            } else if (key === 'nameserver-policy' && typeof value === 'object' && !Array.isArray(value)) {
                // Merge nameserver-policy object
                result[key] = { ...(result[key] || {}), ...deepCopy(value) };
            } else {
                result[key] = deepCopy(value);
            }
        });

        if (modeChanged && (!Object.hasOwn(incoming, 'fake-ip-filter') || incoming['fake-ip-filter'] == null)) {
            // Emit an explicit empty list so Mihomo overrides DefaultRawConfig().DNS.FakeIPFilter instead of loading bare hostnames in rule/whitelist mode.
            result['fake-ip-filter'] = [];
        }

        if (Array.isArray(incoming.fallback) && incoming.fallback.length === 0 &&
            Array.isArray(result.nameserver) && result.nameserver.length > 0) {
            result.fallback = [];
        }
        return result;
    }

    hasConfigOverride(key) {
        return this.appliedOverrideKeys?.has(key);
    }

    getSubscriptionUserinfo() {
        return this.subscriptionUserinfo;
    }

    getOutboundsList() {
        return getOutbounds(this.selectedRules);
    }

    getCustomRuleGroupNames() {
        return (Array.isArray(this.customRules) ? this.customRules : [])
            .map(rule => rule?.name)
            .filter(name => typeof name === 'string' && name.trim() && !['DIRECT', 'REJECT'].includes(name))
            .map(name => this.t(`outboundNames.${name}`));
    }

    getRuleGroupNames() {
        return [
            ...this.getOutboundsList().map(rule => this.t(`outboundNames.${rule}`)),
            ...this.getCustomRuleGroupNames(),
            this.t('outboundNames.Fall Back')
        ];
    }

    getProxyList() {
        return this.getProxies().map(proxy => this.getProxyName(proxy));
    }

    getProxies() {
        throw new Error('getProxies must be implemented in child class');
    }

    getProxyName(proxy) {
        throw new Error('getProxyName must be implemented in child class');
    }

    convertProxy(proxy) {
        throw new Error('convertProxy must be implemented in child class');
    }

    addProxyToConfig(proxy) {
        throw new Error('addProxyToConfig must be implemented in child class');
    }

    addAutoSelectGroup(proxyList) {
        throw new Error('addAutoSelectGroup must be implemented in child class');
    }

    addNodeSelectGroup(proxyList) {
        throw new Error('addNodeSelectGroup must be implemented in child class');
    }

    addOutboundGroups(outbounds, proxyList) {
        throw new Error('addOutboundGroups must be implemented in child class');
    }

    addCustomRuleGroups(proxyList) {
        throw new Error('addCustomRuleGroups must be implemented in child class');
    }

    addFallBackGroup(proxyList) {
        throw new Error('addFallBackGroup must be implemented in child class');
    }

    addCountryGroups() {
        throw new Error('addCountryGroups must be implemented in child class');
    }

    addCustomItems(customItems) {
        const defaultSource = {};
        const batches = new Map();
        for (const source of this.configSources) {
            if (source.droppedNames?.size) batches.set(source, []);
        }
        for (const item of customItems) {
            if (!item) continue;
            const source = this.proxySources.get(item) ?? defaultSource;
            const proxy = this.convertProxy(item, source.type);
            if (!item.tag) continue;
            if (!batches.has(source)) batches.set(source, []);
            if (!proxy) {
                (source.droppedNames ??= new Set()).add(item.tag);
                this.skipProxy(item.tag, item.type);
                continue;
            }
            batches.get(source).push(proxy);
        }

        const batchEntries = [...batches.entries()];
        for (let batchIndex = 0; batchIndex < batchEntries.length; batchIndex++) {
            const [source, converted] = batchEntries[batchIndex];
            const otherProxyNames = [
                ...this.getProxyList(),
                ...batchEntries.slice(batchIndex + 1).flatMap(([, list]) => list.map(proxy => this.getProxyName(proxy)))
            ];
            const proxies = this.pruneSourceChains(converted, source, otherProxyNames);
            const byName = new Map(proxies.map(proxy => [this.getProxyName(proxy), proxy]));
            const renameMap = new Map();
            const resolveName = name => renameMap.get(name) ?? name;
            const visited = new Set();
            const added = new Map();
            const add = proxy => {
                if (visited.has(proxy)) return;
                visited.add(proxy);
                const detour = this.getProxyDetour(proxy);
                const target = byName.get(detour);
                // Resolve the entry first; equal exit settings can still dial through different entries.
                if (target) add(target);
                const resolvedDetour = resolveName(detour);
                const result = this.addProxyToConfig(this.rewriteProxyDetour(proxy, resolvedDetour));
                if (result.originalName && result.finalName && result.originalName !== result.finalName) {
                    renameMap.set(result.originalName, result.finalName);
                }
                if (result.action !== 'deduped') added.set(proxy, { index: added.size, detour });
            };
            // Keep the first definition of an entry even if an exit appears earlier and references its alias.
            for (const proxy of proxies) {
                if (!this.getProxyDetour(proxy)) add(proxy);
            }
            proxies.forEach(add);

            // Restore subscription order because the first selector member can be its default.
            if (added.size > 0) {
                const collection = this.getProxyCollection();
                const offset = collection.length - added.size;
                const appended = collection.slice(offset);
                let index = offset;
                for (const proxy of proxies) {
                    const entry = added.get(proxy);
                    if (!entry) continue;
                    collection[index++] = this.rewriteProxyDetour(appended[entry.index], resolveName(entry.detour));
                }
            }
            if (renameMap.size > 0) this.rewriteSourceReferences(source, resolveName);
        }
    }

    pruneSourceChains(proxies, source, otherProxyNames = []) {
        if (!source.droppedNames?.size) return proxies;
        const normalizeName = name => this.normalizeSourceProxyName(name);
        const dropped = new Set([...source.droppedNames].map(normalizeName));
        let groups = source.groups ?? [];
        const systemNames = new Set([
            'DIRECT', 'REJECT', ...['Node Select', 'Auto Select', 'Manual Switch'].map(name => this.t(`outboundNames.${name}`)),
            ...this.getRuleGroupNames()
        ].map(normalizeName));
        const hasSystemCountryGroup = normalized => {
            if (!this.groupByCountry) return false;
            const countryGroups = groupProxiesByCountry(
                [...proxies.map(proxy => this.getProxyName(proxy)), ...otherProxyNames, ...this.providerNodeNames],
                { getName: name => name }
            );
            return Object.values(countryGroups).some(({ emoji, name }) => normalizeName(`${emoji} ${name}`) === normalized);
        };
        // A surviving definition in this subscription takes precedence over a skipped duplicate.
        const nameCounts = new Map();
        const names = [...proxies.map(proxy => this.getProxyName(proxy)), ...groups.map(group => group?.name)];
        for (const name of names.filter(Boolean)) {
            const normalized = normalizeName(name);
            nameCounts.set(normalized, (nameCounts.get(normalized) ?? 0) + 1);
            dropped.delete(normalized);
        }
        const dropName = name => {
            const normalized = normalizeName(name);
            const remaining = nameCounts.get(normalized) - 1;
            nameCounts.set(normalized, remaining);
            if (remaining === 0 && !systemNames.has(normalized) && !hasSystemCountryGroup(normalized)) dropped.add(normalized);
        };
        const isDropped = name => name && dropped.has(normalizeName(name));
        const removedGroups = new Set();

        let changed;
        do {
            changed = false;
            proxies = proxies.filter(proxy => {
                if (!isDropped(this.getProxyDetour(proxy))) return true;
                dropName(this.getProxyName(proxy));
                changed = true;
                return false;
            });
            groups = groups.filter(group => {
                if (!group?.name) return true;
                const { hadStaticMembers, hasStaticMembers } = this.pruneSourceGroupMembers(group, isDropped);
                if (!hadStaticMembers || hasStaticMembers || this.hasSourceGroupDynamicMembers(group)) return true;
                dropName(group.name);
                removedGroups.add(group);
                changed = true;
                return false;
            });
        } while (changed);

        if (removedGroups.size > 0) {
            source.groups = groups;
            this.pendingUserProxyGroups = this.pendingUserProxyGroups.filter(group => !removedGroups.has(group));
        }
        for (const name of dropped) this.skipProxy(name);
        return proxies;
    }

    pruneSourceGroupMembers(group, isDropped) {
        const members = Array.isArray(group.proxies) ? group.proxies : [];
        const remaining = members.filter(name => !isDropped(name));
        if (remaining.length !== members.length) group.proxies = remaining;
        return { hadStaticMembers: members.length > 0, hasStaticMembers: remaining.length > 0 };
    }

    hasSourceGroupDynamicMembers() {
        return false;
    }

    normalizeSourceProxyName(name) {
        return name;
    }

    getProxyCollection() {
        return this.getProxies();
    }

    skipProxy() {}

    getProxyDetour(proxy) {
        return proxy?.[this.proxyDetourField];
    }

    rewriteProxyDetour(proxy, detour) {
        if (detour && detour !== this.getProxyDetour(proxy)) proxy[this.proxyDetourField] = detour;
        return proxy;
    }

    rewriteSourceReferences(source, resolveName) {
        for (const group of source.groups ?? []) {
            if (Array.isArray(group?.proxies)) group.proxies = group.proxies.map(resolveName);
        }
    }

    addProxyDependencies(graph) {
        for (const proxy of this.getProxies()) {
            const detour = this.getProxyDetour(proxy);
            if (!detour) continue;
            const name = normalizeGroupName(this.getProxyName(proxy));
            if (!graph.has(name)) graph.set(name, new Set());
            graph.get(name).add(normalizeGroupName(detour));
        }
        return graph;
    }

    addCountryRuleDependencies(graph, existingNames, countryGroupNames) {
        // Rule selectors are emitted after country groups, but will also contain them.
        const reservedNames = new Set([...existingNames, ...countryGroupNames.map(normalizeGroupName)]);
        const proxies = [this.t('outboundNames.Node Select'), ...countryGroupNames];
        const dependencies = proxies.map(normalizeGroupName);
        const ruleGroups = [];
        for (const name of this.getRuleGroupNames()) {
            const normalized = normalizeGroupName(name);
            if (reservedNames.has(normalized)) continue;
            reservedNames.add(normalized);
            graph.set(normalized, new Set([...(graph.get(normalized) ?? []), ...dependencies]));
            ruleGroups.push({ name, proxies });
        }
        return ruleGroups;
    }

    filterCyclicGroupMembers(groupName, candidates) {
        return addCycleFreeMembers(this.addProxyDependencies(new Map()), groupName, candidates);
    }

    addCountryUserGroupDependencies(graph, groups, existingNames, countryGroupNames, createGroup = group => ({ ...group, type: 'select' })) {
        this.addProxyDependencies(graph);
        const ruleGroups = this.addCountryRuleDependencies(graph, existingNames, countryGroupNames);
        // Country groups need the same valid references and merge order as the final output.
        const futureGroups = countryGroupNames.filter(name => !existingNames.has(normalizeGroupName(name)))
            .map(name => ({ name, proxies: [] }));
        const previewGroups = [
            ...groups.map(group => group && typeof group === 'object' ? { ...group } : group),
            ...[...futureGroups, ...ruleGroups].map(createGroup)
        ];
        const previewGraph = this.mergeUserProxyGroups(this.pendingUserProxyGroups ?? [], { groups: previewGroups, graph }) ?? graph;
        const survivingGroups = new Set(previewGroups.map(group => normalizeGroupName(
            typeof group === 'string' ? group.split('=')[0] : (group?.name ?? group?.tag)
        )).filter(Boolean));
        const droppedGroups = new Set((this.pendingUserProxyGroups ?? [])
            .map(group => normalizeGroupName(group?.name))
            .filter(name => name && !survivingGroups.has(name)));
        return { graph: previewGraph, droppedGroups };
    }

    selectCountryGroupMembers(graph, groupName, candidates, droppedGroups = new Set()) {
        const reachesDropped = candidate => {
            if (!droppedGroups.size) return false;
            const pending = [normalizeGroupName(candidate)];
            const visited = new Set();
            while (pending.length > 0) {
                const current = pending.pop();
                if (droppedGroups.has(current)) return true;
                if (visited.has(current)) continue;
                visited.add(current);
                for (const target of graph.get(current) ?? []) pending.push(target);
            }
            return false;
        };
        return addCycleFreeMembers(graph, groupName, candidates.filter(candidate => !reachesDropped(candidate)));
    }

    addSelectors() {
        this.addSystemGroups();
        this.mergeUserProxyGroups(this.pendingUserProxyGroups ?? []);
    }

    addSystemGroups() {
        const outbounds = this.getOutboundsList();
        const proxyList = this.getProxyList();

        this.addAutoSelectGroup(proxyList);
        this.addNodeSelectGroup(proxyList);
        if (this.groupByCountry) {
            this.addCountryGroups();
        }
        this.addOutboundGroups(outbounds, proxyList);
        this.addCustomRuleGroups(proxyList);
        this.addFallBackGroup(proxyList);
    }

    /**
     * Merge user-defined proxy groups with system-generated ones
     * Override in child classes to implement format-specific merge logic
     * @param {Array} userGroups - User-defined proxy groups
     */
    mergeUserProxyGroups(userGroups) {
        // Default: no-op. Child classes implement format-specific merge.
    }

    generateRules() {
        return generateRules(this.selectedRules, this.customRules);
    }

    formatConfig() {
        throw new Error('formatConfig must be implemented in child class');
    }
}
