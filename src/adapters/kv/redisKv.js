export class RedisKVAdapter {
    constructor(options = {}) {
        const { prefix, client, manageConnection = false } = options;
        if (!client) {
            throw new Error('Redis KV adapter requires an active Redis client instance');
        }
        this.prefix = prefix ? `${prefix}:` : '';
        this.client = client;
        this.manageConnection = manageConnection;
    }

    formatKey(key) {
        return `${this.prefix}${key}`;
    }

    async get(key) {
        const value = await this.client.get(this.formatKey(key));
        return value ?? null;
    }

    async put(key, value, options = {}) {
        await this.client.set(this.formatKey(key), value, ...expirationArgs(options.expirationTtl));
    }

    async putIfAbsent(key, value, options = {}) {
        const result = await this.client.set(this.formatKey(key), value, ...expirationArgs(options.expirationTtl), 'NX');
        return result === 'OK';
    }

    async delete(key) {
        await this.client.del(this.formatKey(key));
    }

    async disconnect() {
        if (this.manageConnection && this.client) {
            await this.client.quit();
        }
    }
}

function expirationArgs(ttl) {
    const ttlSeconds = Math.floor(Number(ttl));
    return Number.isFinite(ttlSeconds) && ttlSeconds > 0 ? ['EX', ttlSeconds] : [];
}
