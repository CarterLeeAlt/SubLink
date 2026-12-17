import { parseSurgeConfigInput } from '../utils/surgeConfigParser.js';
import { tryDecodeBase64 } from '../utils.js';

const SHORT_SUBSCRIPTION_PATH = /^\/[bcxs]\/[a-zA-Z0-9_-]+$/;
const FULL_SUBSCRIPTION_PATH = /^\/(singbox|clash|xray|surge)$/;

function readJsonArray(value, fallback) {
    if (!value) return fallback;
    try {
        const parsed = JSON.parse(value);
        return Array.isArray(parsed) ? parsed : fallback;
    } catch {
        return fallback;
    }
}

function isPlainStructuredConfig(input) {
    if (/^[\t ]*\[[\t ]*(Proxy|General)[\t ]*\][\t ]*(?:(?:;|\/\/).*)?\r?$/mi.test(input)) {
        return true;
    }

    const content = input.trim();
    if (content.startsWith('{')) {
        try {
            const config = JSON.parse(content);
            if (config && typeof config === 'object' &&
                ['outbounds', 'inbounds', 'route'].some(key => Object.hasOwn(config, key))) return true;
        } catch { }
    }

    try {
        const config = window.jsyaml?.load(content);
        return !!config && typeof config === 'object' &&
            (Object.hasOwn(config, 'proxies') || Object.hasOwn(config, 'proxy-providers'));
    } catch {
        return false;
    }
}

function isStructuredConfig(input) {
    if (!input || typeof input !== 'string') return false;
    if (isPlainStructuredConfig(input)) return true;
    const decoded = tryDecodeBase64(input);
    return decoded ? isPlainStructuredConfig(decoded) : false;
}

export const formLogicFn = () => {
    window.formData = function () {

        const requireConfigObject = (config) => {
            if (!config || typeof config !== 'object' || Object.getPrototypeOf(config) !== Object.prototype) {
                throw new Error('Config must be a plain object');
            }
            return config;
        };

        return {
            input: '',
            showAdvanced: false,
            // Accordion states for each section (二级手风琴状态)
            accordionSections: {
                rules: true,        // 规则选择 - 默认展开
                customRules: false, // 自定义规则
                general: false,     // 通用设置
                baseConfig: false,  // 基础配置
                ua: false          // User Agent
            },
            selectedRules: [],
            selectedPredefinedRule: 'balanced',
            customRules: [],
            customRulesValid: true,
            subconverterTarget: 'clash',
            subconverterCopied: false,
            groupByCountry: false,
            includeAutoSelect: false,
            enableClashUI: false,
            externalController: '',
            externalUiDownloadUrl: '',
            configType: 'singbox',
            configEditor: '',
            savingConfig: false,
            currentConfigId: '',
            saveConfigText: '',
            savingConfigText: '',
            configContentRequiredText: '',
            configSaveFailedText: '',
            configValidationState: '',
            configValidationMessage: '',
            customUA: '',
            loading: false,
            generatedLinks: null,
            shortenedLinks: null,
            shortening: false,
            customShortCode: '',
            parsingUrl: false,
            populatedInput: null,
            parseDebounceTimer: null,
            pendingParsePromise: null,
            pendingParseText: null,
            parseRequestSeq: 0,
            submitRequestSeq: 0,
            shortenRequestSeq: 0,
            configSaveRequestSeq: 0,
            // These will be populated from window.APP_TRANSLATIONS
            processingText: '',
            convertText: '',
            shortenLinksText: '',
            shorteningText: '',
            showFullLinksText: '',

            init() {
                // Load translations
                if (window.APP_TRANSLATIONS) {
                    this.processingText = window.APP_TRANSLATIONS.processing;
                    this.convertText = window.APP_TRANSLATIONS.convert;
                    this.shortenLinksText = window.APP_TRANSLATIONS.shortenLinks;
                    this.shorteningText = window.APP_TRANSLATIONS.shortening;
                    this.showFullLinksText = window.APP_TRANSLATIONS.showFullLinks;
                    this.saveConfigText = window.APP_TRANSLATIONS.saveConfig;
                    this.savingConfigText = window.APP_TRANSLATIONS.savingConfig;
                    this.configContentRequiredText = window.APP_TRANSLATIONS.configContentRequired;
                    this.configSaveFailedText = window.APP_TRANSLATIONS.configSaveFailed;
                }

                // Load saved data
                this.input = localStorage.getItem('inputTextarea') || '';
                this.showAdvanced = localStorage.getItem('advancedToggle') === 'true';
                this.groupByCountry = localStorage.getItem('groupByCountry') === 'true';
                this.includeAutoSelect = localStorage.getItem('includeAutoSelect') === 'true';
                this.enableClashUI = localStorage.getItem('enableClashUI') === 'true';
                this.externalController = localStorage.getItem('externalController') || '';
                this.externalUiDownloadUrl = localStorage.getItem('externalUiDownloadUrl') || '';
                this.customUA = localStorage.getItem('userAgent') || '';
                this.configEditor = localStorage.getItem('configEditor') || '';
                this.configType = localStorage.getItem('configType') || 'singbox';
                this.subconverterTarget = localStorage.getItem('subconverterTarget') === 'surge' ? 'surge' : 'clash';
                const initialUrlParams = new URLSearchParams(window.location.search);
                this.currentConfigId = initialUrlParams.get('configId') || '';

                // Load accordion states
                const savedAccordion = localStorage.getItem('accordionSections');
                if (savedAccordion) {
                    try {
                        this.accordionSections = JSON.parse(savedAccordion);
                    } catch (e) {
                        // If parsing fails, keep defaults
                    }
                }

                // Initialize rules
                this.applyPredefinedRule();
                this.$el?.addEventListener('custom-rules-changed', ({ detail }) => {
                    this.customRules = detail.rules;
                    this.customRulesValid = detail.valid;
                });

                // Watchers to save state
                this.$watch('input', val => {
                    localStorage.setItem('inputTextarea', val);
                    this.handleInputChange(val);
                });
                this.$watch('showAdvanced', val => localStorage.setItem('advancedToggle', val));
                this.$watch('groupByCountry', val => localStorage.setItem('groupByCountry', val));
                this.$watch('includeAutoSelect', val => localStorage.setItem('includeAutoSelect', val));
                this.$watch('enableClashUI', val => localStorage.setItem('enableClashUI', val));
                this.$watch('externalController', val => localStorage.setItem('externalController', val));
                this.$watch('externalUiDownloadUrl', val => localStorage.setItem('externalUiDownloadUrl', val));
                this.$watch('customUA', val => localStorage.setItem('userAgent', val));
                this.$watch('configEditor', val => {
                    localStorage.setItem('configEditor', val);
                    this.cancelPendingConfigSave();
                    this.resetConfigValidation();
                });
                this.$watch('configType', val => {
                    localStorage.setItem('configType', val);
                    this.cancelPendingConfigSave();
                    this.resetConfigValidation();
                });
                this.$watch('subconverterTarget', val => localStorage.setItem('subconverterTarget', val === 'surge' ? 'surge' : 'clash'));
                this.$watch('accordionSections', val => localStorage.setItem('accordionSections', JSON.stringify(val)), { deep: true });
            },

            toggleAccordion(section) {
                this.accordionSections[section] = !this.accordionSections[section];
            },

            applyPredefinedRule() {
                if (this.selectedPredefinedRule === 'custom') return;

                // PREDEFINED_RULE_SETS will be injected globally
                const rules = window.PREDEFINED_RULE_SETS;
                if (rules && Object.hasOwn(rules, this.selectedPredefinedRule)) {
                    this.selectedRules = [...rules[this.selectedPredefinedRule]];
                }
            },

            getSubconverterUrl() {
                if (!this.customRulesValid) return '';
                const origin = window.location.origin;
                const params = new URLSearchParams();

                // Use preset name directly if a predefined rule set is selected
                if (this.selectedPredefinedRule && this.selectedPredefinedRule !== 'custom') {
                    params.append('selectedRules', this.selectedPredefinedRule);
                } else if (this.selectedPredefinedRule === 'custom') {
                    params.append('selectedRules', JSON.stringify(this.selectedRules));
                }

                if (this.customRules.length > 0) {
                    params.append('customRules', JSON.stringify(this.customRules));
                }

                if (this.includeAutoSelect) {
                    params.append('include_auto_select', 'true');
                }

                if (this.groupByCountry) {
                    params.append('group_by_country', 'true');
                }

                if (this.subconverterTarget === 'surge') {
                    params.append('target', 'surge');
                }

                params.append('lang', window.APP_LANG || 'zh-CN');
                return `${origin}/subconverter?${params}`;
            },

            copySubconverterUrl() {
                const url = this.getSubconverterUrl();
                if (!url) return;
                navigator.clipboard.writeText(url).then(() => {
                    this.subconverterCopied = true;
                    setTimeout(() => this.subconverterCopied = false, 2000);
                }).catch(() => {});
            },

            resetConfigValidation() {
                this.configValidationState = '';
                this.configValidationMessage = '';
            },

            async saveBaseConfig() {
                const content = (this.configEditor || '').trim();
                if (!content) {
                    alert(this.configContentRequiredText || window.APP_TRANSLATIONS.configContentRequired);
                    return;
                }

                let payloadContent = this.configEditor;
                if (this.configType === 'surge') {
                    try {
                        const { configObject } = parseSurgeConfigInput(this.configEditor);
                        payloadContent = JSON.stringify(requireConfigObject(configObject));
                    } catch (parseError) {
                        const prefix = window.APP_TRANSLATIONS.configValidationError || 'Config validation error:';
                        alert(`${prefix} ${parseError?.message || ''}`.trim());
                        return;
                    }
                }

                this.savingConfig = true;
                const requestSeq = ++this.configSaveRequestSeq;
                const isCurrent = () => requestSeq === this.configSaveRequestSeq;
                try {
                    const response = await fetch('/config', {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json'
                        },
                        body: JSON.stringify({
                            type: this.configType,
                            content: payloadContent
                        })
                    });
                    if (!isCurrent()) return;
                    const responseText = await response.text();
                    if (!isCurrent()) return;
                    if (!response.ok) {
                        throw new Error(responseText || response.statusText || 'Request failed');
                    }
                    const configId = responseText.trim();
                    if (!configId) {
                        throw new Error('Missing config ID');
                    }
                    if (this.generatedLinks && configId !== this.currentConfigId) {
                        this.resetLinkResults();
                    }
                    this.currentConfigId = configId;
                    this.updateConfigIdInUrl(configId);

                    const successMessage = window.APP_TRANSLATIONS.saveConfigSuccess || 'Configuration saved successfully!';
                    alert(`${successMessage}\nID: ${configId}`);
                } catch (error) {
                    if (!isCurrent()) return;
                    console.error('Failed to save base config:', error);
                    const errorPrefix = this.configSaveFailedText || window.APP_TRANSLATIONS.configSaveFailed || 'Failed to save configuration';
                    alert(`${errorPrefix}: ${error?.message || 'Unknown error'}`);
                } finally {
                    if (requestSeq === this.configSaveRequestSeq) this.savingConfig = false;
                }
            },

            validateBaseConfig() {
                const content = (this.configEditor || '').trim();
                if (!content) {
                    this.configValidationState = 'error';
                    this.configValidationMessage = this.configContentRequiredText || window.APP_TRANSLATIONS.configContentRequired;
                    return;
                }

                try {
                    const isClash = this.configType === 'clash';
                    let parsed;
                    if (isClash) {
                        if (!window.jsyaml || !window.jsyaml.load) {
                            throw new Error(window.APP_TRANSLATIONS.parserUnavailable || 'Parser unavailable. Please refresh and try again.');
                        }
                        parsed = window.jsyaml.load(content);
                    } else if (this.configType === 'surge') {
                        parsed = parseSurgeConfigInput(this.configEditor).configObject;
                    } else {
                        parsed = JSON.parse(content);
                    }
                    requireConfigObject(parsed);
                    this.configValidationState = 'success';
                    this.configValidationMessage = isClash
                        ? window.APP_TRANSLATIONS.validYamlConfig || 'YAML config is valid'
                        : window.APP_TRANSLATIONS.validJsonConfig || 'JSON config is valid';
                } catch (error) {
                    this.configValidationState = 'error';
                    const prefix = window.APP_TRANSLATIONS.configValidationError || 'Config validation error: ';
                    this.configValidationMessage = `${prefix}${error?.message || ''}`;
                }
            },

            clearBaseConfig() {
                if (confirm(window.APP_TRANSLATIONS.confirmClearConfig)) {
                    this.cancelPendingConfigSave();
                    this.configEditor = '';
                    localStorage.removeItem('configEditor');
                    this.currentConfigId = '';
                    this.updateConfigIdInUrl(null);
                }
            },

            clearAll() {
                if (confirm(window.APP_TRANSLATIONS.confirmClearAll)) {
                    this.cancelPendingParse();
                    this.resetLinkResults();
                    this.input = '';
                    this.customShortCode = '';
                }
            },

            cancelPendingConfigSave() {
                this.configSaveRequestSeq++;
                this.savingConfig = false;
            },

            cancelPendingParse() {
                this.parseRequestSeq++;
                this.submitRequestSeq++;
                clearTimeout(this.parseDebounceTimer);
                this.parseDebounceTimer = null;
                this.pendingParsePromise = null;
                this.pendingParseText = null;
                this.parsingUrl = false;
                this.loading = false;
            },

            resetLinkResults() {
                this.shortenRequestSeq++;
                this.generatedLinks = null;
                this.shortenedLinks = null;
                this.shortening = false;
            },

            updateConfigIdInUrl(configId) {
                const url = new URL(window.location.href);
                if (configId) {
                    url.searchParams.set('configId', configId);
                } else {
                    url.searchParams.delete('configId');
                }
                window.history.replaceState({}, '', `${url.pathname}${url.search}${url.hash}`);
            },

            async submitForm() {
                if (!this.customRulesValid) {
                    alert(window.APP_TRANSLATIONS.customRulesInvalid);
                    return;
                }

                const submitSeq = ++this.submitRequestSeq;
                const isCurrentSubmit = () => submitSeq === this.submitRequestSeq;
                const trimmedInput = (this.input || '').trim();
                if (this.isSubscriptionUrl(trimmedInput)) {
                    clearTimeout(this.parseDebounceTimer);
                    this.parseDebounceTimer = null;
                    this.loading = true;
                    try {
                        const pending = this.pendingParsePromise && this.pendingParseText === trimmedInput
                            ? this.pendingParsePromise
                            : this.tryParseSubscriptionUrl(trimmedInput);
                        const status = await pending;
                        if (!isCurrentSubmit() || status === 'stale') return;
                        if (status !== 'populated' || !this.input.trim()) {
                            alert(window.APP_TRANSLATIONS.errorGeneratingLinks);
                            return;
                        }
                    } finally {
                        if (isCurrentSubmit()) this.loading = false;
                    }
                } else {
                    this.cancelPendingParse();
                }

                this.resetLinkResults();
                this.loading = true;
                try {
                    // Construct URLs
                    const origin = window.location.origin;
                    const params = new URLSearchParams();
                    params.append('config', this.input);
                    params.append('ua', this.customUA);
                    params.append('selectedRules', JSON.stringify(this.selectedRules));
                    params.append('customRules', JSON.stringify(this.customRules));
                    params.append('lang', window.APP_LANG || 'zh-CN');

                    if (this.groupByCountry) params.append('group_by_country', 'true');
                    if (this.includeAutoSelect) params.append('include_auto_select', 'true');
                    if (this.enableClashUI === true) {
                        params.append('enable_clash_ui', 'true');
                        if (this.externalController) params.append('external_controller', this.externalController);
                        if (this.externalUiDownloadUrl) params.append('external_ui_download_url', this.externalUiDownloadUrl);
                    }

                    if (this.currentConfigId) {
                        params.append('configId', this.currentConfigId);
                    }

                    const queryString = params.toString();

                    this.generatedLinks = {
                        ...(!isStructuredConfig(this.input) && { xray: origin + '/xray?' + queryString }),
                        singbox: origin + '/singbox?' + queryString,
                        clash: origin + '/clash?' + queryString,
                        surge: origin + '/surge?' + queryString
                    };

                    // Scroll to results
                    setTimeout(() => {
                        this.$el?.querySelector('#subscription-results')?.scrollIntoView({ behavior: 'smooth' });
                    }, 100);

                } catch (error) {
                    console.error('Error generating links:', error);
                    alert(window.APP_TRANSLATIONS.errorGeneratingLinks);
                } finally {
                    this.loading = false;
                }
            },

            async shortenLinks() {
                // Check if links are already shortened
                if (this.shortenedLinks) {
                    alert(window.APP_TRANSLATIONS.alreadyShortened);
                    return;
                }

                if (!this.generatedLinks || this.shortening) {
                    return;
                }

                this.shortening = true;
                const requestSeq = ++this.shortenRequestSeq;
                const input = this.input;
                const isCurrent = () => requestSeq === this.shortenRequestSeq && input === this.input;
                try {
                    const origin = window.location.origin;
                    const url = this.generatedLinks.singbox;
                    const supportsXray = Boolean(this.generatedLinks.xray);
                    const shortCode = this.customShortCode.trim();
                    const response = await fetch(`${origin}/shorten-v2`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(shortCode ? { url, shortCode } : { url })
                    });
                    if (!isCurrent()) return;
                    const returnedCode = (await response.text()).trim();
                    if (!isCurrent()) return;
                    if (!response.ok || !returnedCode) {
                        throw new Error(returnedCode || response.statusText || 'Missing short code');
                    }

                    this.shortenedLinks = {
                        ...(supportsXray && { xray: `${origin}/x/${returnedCode}` }),
                        singbox: `${origin}/b/${returnedCode}`,
                        clash: `${origin}/c/${returnedCode}`,
                        surge: `${origin}/s/${returnedCode}`
                    };
                } catch (error) {
                    if (!isCurrent()) return;
                    console.error('Error shortening links:', error);
                    alert(`${window.APP_TRANSLATIONS.shortenFailed}: ${error.message}`);
                } finally {
                    if (requestSeq === this.shortenRequestSeq) this.shortening = false;
                }
            },

            // Handle input change with debounce
            handleInputChange(val) {
                if (this.populatedInput !== null && val === this.populatedInput) {
                    this.populatedInput = null;
                    return;
                }
                this.populatedInput = null;
                this.cancelPendingParse();
                this.resetLinkResults();

                // If input is empty, don't try to parse
                if (!val || !val.trim()) {
                    return;
                }

                // Debounce for 500ms
                this.parseDebounceTimer = setTimeout(() => {
                    this.tryParseSubscriptionUrl(val.trim());
                }, 500);
            },

            // Check if input looks like a subscription URL
            isSubscriptionUrl(text) {
                // Check if it's a single line URL (not multiple lines)
                if (text.includes('\n')) {
                    return false;
                }

                try {
                    const url = new URL(text);
                    if (url.protocol !== 'https:' && url.protocol !== 'http:') return false;
                    return (url.origin === window.location.origin && SHORT_SUBSCRIPTION_PATH.test(url.pathname)) ||
                        (FULL_SUBSCRIPTION_PATH.test(url.pathname) && Boolean(url.searchParams.get('config')));
                } catch {
                    return false;
                }
            },

            // Try to parse subscription URL
            tryParseSubscriptionUrl(text) {
                if (text !== this.input.trim() || !this.isSubscriptionUrl(text)) {
                    return Promise.resolve('ignored');
                }

                this.parsingUrl = true;
                const requestSeq = ++this.parseRequestSeq;
                const isCurrent = () => requestSeq === this.parseRequestSeq && text === this.input.trim();
                const promise = (async () => {
                    try {
                        let urlToParse = new URL(text);

                        if (SHORT_SUBSCRIPTION_PATH.test(urlToParse.pathname)) {
                            // It's a short link, resolve it first
                            const response = await fetch(`/resolve?url=${encodeURIComponent(text)}`);
                            if (!isCurrent()) return 'stale';
                            if (!response.ok) {
                                console.warn('Failed to resolve short URL');
                                return 'failed';
                            }

                            const data = await response.json();
                            if (!isCurrent()) return 'stale';
                            if (!data.originalUrl) {
                                console.warn('No original URL returned');
                                return 'failed';
                            }

                            urlToParse = new URL(data.originalUrl);
                        }

                        // Now parse the full URL and populate form
                        this.populateFormFromUrl(urlToParse);

                        // Show a success message
                        const message = window.APP_TRANSLATIONS?.urlParsedSuccess || '已成功解析订阅链接配置';
                        console.log(message);
                        return 'populated';

                    } catch (error) {
                        if (isCurrent()) console.error('Error parsing subscription URL:', error);
                        return isCurrent() ? 'failed' : 'stale';
                    } finally {
                        if (requestSeq === this.parseRequestSeq) {
                            this.parsingUrl = false;
                            this.pendingParsePromise = null;
                            this.pendingParseText = null;
                        }
                    }
                })();
                this.pendingParsePromise = promise;
                this.pendingParseText = text;
                return promise;
            },

            // Populate form fields from parsed URL
            populateFormFromUrl(url) {
                this.resetLinkResults();
                this.customShortCode = '';
                const params = url.searchParams;

                // Extract config (the original subscription URLs)
                const config = params.get('config');
                if (config && config !== this.input) {
                    this.populatedInput = config;
                    this.input = config;
                }

                const selection = params.get('selectedRules');
                const selectedRules = readJsonArray(selection, null);
                if (selectedRules) {
                    const availableRules = Array.isArray(window.PREDEFINED_RULE_SETS?.comprehensive)
                        ? new Set(window.PREDEFINED_RULE_SETS.comprehensive)
                        : null;
                    this.selectedPredefinedRule = 'custom';
                    // Drop removed legacy built-in names (e.g. Private, Bilibili) when restoring old links.
                    this.selectedRules = availableRules
                        ? [...new Set(selectedRules.filter(name => typeof name === 'string' && availableRules.has(name)))]
                        : selectedRules;
                } else {
                    this.selectedPredefinedRule = Object.hasOwn(window.PREDEFINED_RULE_SETS, selection) ? selection : 'balanced';
                    this.applyPredefinedRule();
                }

                const customRules = readJsonArray(params.get('customRules'), []);
                this.customRules = customRules;
                this.customRulesValid = true;
                window.dispatchEvent(new CustomEvent('restore-custom-rules', { detail: { rules: customRules } }));

                // Extract other parameters
                this.groupByCountry = params.get('group_by_country') === 'true';
                this.includeAutoSelect = params.get('include_auto_select') === 'true';
                this.externalController = params.get('external_controller') || '';
                this.externalUiDownloadUrl = params.get('external_ui_download_url') || '';
                const explicitClashUi = params.get('enable_clash_ui');
                this.enableClashUI = explicitClashUi === 'true' ||
                    (explicitClashUi === null && Boolean(this.externalController || this.externalUiDownloadUrl));

                this.customUA = params.get('ua') || '';
                this.currentConfigId = params.get('configId') || '';
                this.updateConfigIdInUrl(this.currentConfigId || null);

                this.showAdvanced = this.selectedPredefinedRule !== 'balanced' || customRules.length > 0 ||
                    this.groupByCountry || this.includeAutoSelect || this.enableClashUI ||
                    Boolean(this.customUA || this.currentConfigId);
            }
        }
    }
};
