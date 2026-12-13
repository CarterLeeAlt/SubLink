import yaml from 'js-yaml';
import { generateWebPath } from '../utils.js';
import { InvalidPayloadError, MissingDependencyError } from './errors.js';

const CONFIG_KEY_PREFIX = 'cfg:';
const ALLOWED_CONFIG_TYPES = new Set(['clash', 'singbox', 'surge']);

function requireConfigObject(config) {
    if (!config || typeof config !== 'object' || Object.getPrototypeOf(config) !== Object.prototype) {
        throw new InvalidPayloadError('Config must be a plain object');
    }
    return config;
}

export class ConfigStorageService {
    constructor(kv, options = {}) {
        this.kv = kv;
        this.options = options;
    }

    ensureKv() {
        if (!this.kv) {
            throw new MissingDependencyError('Config storage requires a KV store');
        }
        return this.kv;
    }

    async getConfigById(configId) {
        const kv = this.ensureKv();
        const stored = await kv.get(CONFIG_KEY_PREFIX + configId);
        if (stored === null) return null;
        let parsed;
        try {
            parsed = JSON.parse(stored);
        } catch {
            throw new InvalidPayloadError('Stored config is not valid JSON');
        }
        return requireConfigObject(parsed);
    }

    async saveConfig(type, content) {
        if (!ALLOWED_CONFIG_TYPES.has(type)) {
            throw new InvalidPayloadError('Config type must be clash, singbox or surge');
        }

        const kv = this.ensureKv();
        const configString = this.serializeConfig(type, content);
        const configId = `${type}_${generateWebPath(8)}`;
        const ttlSeconds = this.options.configTtlSeconds;
        const putOptions = ttlSeconds ? { expirationTtl: ttlSeconds } : undefined;
        await kv.put(CONFIG_KEY_PREFIX + configId, configString, putOptions);
        return configId;
    }

    serializeConfig(type, content) {
        let parsed = content;
        if (typeof content === 'string') {
            try {
                parsed = type === 'clash' ? yaml.load(content) : JSON.parse(content);
            } catch {
                throw new InvalidPayloadError(type === 'clash' ? 'Config is not valid YAML' : 'Config is not valid JSON');
            }
        }
        requireConfigObject(parsed);
        try {
            return JSON.stringify(parsed);
        } catch {
            throw new InvalidPayloadError('Config cannot be serialized as JSON');
        }
    }
}
