import { describe, it, expect } from 'vitest';
import { SingboxConfigBuilder } from '../src/builders/SingboxConfigBuilder.js';
import { InvalidConfigError } from '../src/services/errors.js';

describe('Issue #366 - refuse empty direct-only output when no proxies are parsed', () => {
    it('throws InvalidConfigError instead of emitting an empty urltest or direct-only config', async () => {
        const builder = new SingboxConfigBuilder(
            'not-a-valid-subscription',
            ['Apple', 'Microsoft', 'Streaming'],
            [],
            null,
            'zh-CN',
            'SFI/1.14.0 (20; sing-box 1.13.0; language zh_CN)',
            false, false, null, null, '1.12', true
        );

        await expect(builder.build()).rejects.toThrow(InvalidConfigError);
    });
});
