import { generateWebPath } from '../utils.js';
import { ConflictError, InvalidPayloadError, MissingDependencyError } from './errors.js';

export const SHORT_CODE_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
export const SHORT_LINK_KEY_PREFIX = 'sl:';

export class ShortLinkService {
    constructor(kv, options = {}) {
        this.kv = kv;
        this.options = options;
    }

    ensureKv() {
        if (!this.kv) {
            throw new MissingDependencyError('Short link service requires a KV store');
        }
        return this.kv;
    }

    async createShortLink(queryString, providedCode) {
        if (typeof queryString !== 'string' || !new URLSearchParams(queryString).get('config')?.trim()) {
            throw new InvalidPayloadError('Missing config parameter');
        }
        if (providedCode !== undefined && (typeof providedCode !== 'string' || !SHORT_CODE_PATTERN.test(providedCode))) {
            throw new InvalidPayloadError('Invalid shortCode parameter');
        }

        const kv = this.ensureKv();
        const ttl = this.options.shortLinkTtlSeconds;
        const putOptions = ttl ? { expirationTtl: ttl } : undefined;
        const supportsConditionalWrite = typeof kv.putIfAbsent === 'function';

        for (let attempt = 0; attempt < 5; attempt++) {
            const shortCode = providedCode ?? generateWebPath();
            const key = SHORT_LINK_KEY_PREFIX + shortCode;
            if (supportsConditionalWrite) {
                if (await kv.putIfAbsent(key, queryString, putOptions)) return shortCode;
                if (providedCode === undefined) continue;
            }

            const existing = await kv.get(key);
            if (!supportsConditionalWrite && existing === null) {
                await kv.put(key, queryString, putOptions);
                return shortCode;
            }
            if (providedCode !== undefined) {
                if (existing === queryString) return shortCode;
                throw new ConflictError('Short code already exists');
            }
        }
        throw new ConflictError('Could not generate an unused short code');
    }

    async resolveShortCode(code) {
        if (typeof code !== 'string' || !SHORT_CODE_PATTERN.test(code)) return null;
        const kv = this.ensureKv();
        return kv.get(SHORT_LINK_KEY_PREFIX + code);
    }
}
