import { cloudflareTest } from '@cloudflare/vitest-pool-workers';
import { configDefaults, defineConfig } from 'vitest/config';

const nodeTests = [
    'test/batch4a-assets-runtime-ops.test.js',
    'test/batch4b-frontend-i18n-rules.test.js',
    'test/formLogic.test.js'
];

export default defineConfig({
    test: {
        projects: [
            {
                plugins: [cloudflareTest({ wrangler: { configPath: './wrangler.toml' } })],
                test: { name: 'workers', exclude: [...configDefaults.exclude, ...nodeTests] }
            },
            {
                test: { name: 'node', include: nodeTests }
            }
        ]
    }
});
