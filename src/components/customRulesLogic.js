export function customRulesData() {
    return {
        mode: 'form',
        rules: [],
        jsonContent: '[]',
        jsonError: null,
        jsonValid: false,

        init() {
            this.$watch('rules', () => {
                if (this.mode === 'form') {
                    this.jsonContent = JSON.stringify(this.rules, null, 2);
                    this.publishRules();
                }
            });
            this.$watch('jsonContent', () => {
                if (this.mode === 'json') this.validateJson();
            });
        },

        publishRules() {
            this.$dispatch('custom-rules-changed', { rules: this.rules, valid: !this.jsonError });
        },

        setMode(mode) {
            if (this.mode === mode || this.jsonError) return;

            this.jsonContent = JSON.stringify(this.rules, null, 2);
            this.jsonValid = false;
            this.mode = mode;
        },

        restoreRules(rules) {
            this.mode = rules.length > 0 ? 'json' : 'form';
            this.rules = rules;
            this.jsonContent = JSON.stringify(rules, null, 2);
            this.jsonError = null;
            this.jsonValid = false;
            this.publishRules();
        },

        addRule() {
            this.rules.push({
                name: '',
                domain_suffix: '',
                domain_keyword: '',
                src_ip_cidr: '',
                ip_cidr: '',
                protocol: '',
                site: '',
                ip: '',
                outbound: ''
            });
        },

        removeRule(index) {
            this.rules.splice(index, 1);
        },

        clearAll() {
            if (confirm(window.APP_TRANSLATIONS.confirmClearAllRules)) this.rules = [];
        },

        validateJson() {
            this.jsonError = null;
            this.jsonValid = false;

            if (!this.jsonContent.trim()) {
                this.rules = [];
            } else {
                try {
                    const parsed = JSON.parse(this.jsonContent);
                    if (!Array.isArray(parsed)) throw new Error(window.APP_TRANSLATIONS.mustBeArray);
                    this.rules = parsed;
                    this.jsonValid = true;
                } catch (error) {
                    this.jsonError = error.message;
                }
            }

            this.publishRules();
        }
    };
}
