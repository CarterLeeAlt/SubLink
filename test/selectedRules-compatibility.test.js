import { describe, it, expect } from 'vitest';
import { PREDEFINED_RULE_SETS, UNIFIED_RULES } from '../src/config/index.js';
import { parseSelectedRules } from '../src/app/createApp.jsx';
import { InvalidPayloadError } from '../src/services/errors.js';

describe('selectedRules backward compatibility', () => {
    it('should accept "minimal" preset name', () => {
        const result = parseSelectedRules('minimal');
        expect(result).toEqual(['Location:CN', 'Non-China']);
    });

    it('should accept "balanced" preset name', () => {
        const result = parseSelectedRules('balanced');
        expect(result).toEqual(PREDEFINED_RULE_SETS.balanced);
        expect(result.length).toBeGreaterThan(PREDEFINED_RULE_SETS.minimal.length);
    });

    it('should accept "comprehensive" preset name', () => {
        const result = parseSelectedRules('comprehensive');
        expect(result).toEqual(PREDEFINED_RULE_SETS.comprehensive);
        expect(result.length).toBeGreaterThanOrEqual(PREDEFINED_RULE_SETS.balanced.length);
    });

    it('should parse valid JSON array', () => {
        const jsonArray = JSON.stringify(['Google', 'Youtube', 'Github']);
        const result = parseSelectedRules(jsonArray);
        expect(result).toEqual(['Google', 'Youtube', 'Github']);
    });

    it.each(['', undefined, null])('defaults absent selection %s to balanced', (raw) => {
        expect(parseSelectedRules(raw)).toEqual(PREDEFINED_RULE_SETS.balanced);
    });

    it('keeps an explicitly empty selection', () => {
        expect(parseSelectedRules('[]')).toEqual([]);
    });

    it('accepts all current rule names and the historical Private name', () => {
        const names = [...UNIFIED_RULES.map(rule => rule.name), 'Private'];
        expect(parseSelectedRules(JSON.stringify(names))).toEqual(names);
    });

    it('rejects misspelled and unknown names even alongside a valid selection', () => {
        const selected = '["Google","Gooogle","Unknown"]';
        expect(() => parseSelectedRules(selected)).toThrow(InvalidPayloadError);
        expect(() => parseSelectedRules(selected)).toThrow('Invalid selectedRules names: "Gooogle", "Unknown"');
    });

    it.each(['invalid-json-{[', 'unknown-preset', '{}', 'null', '["Google",1]'])('rejects %s', raw => {
        expect(() => parseSelectedRules(raw)).toThrow(InvalidPayloadError);
        expect(() => parseSelectedRules(raw)).toThrow('Valid presets: minimal, balanced, comprehensive');
    });
});
