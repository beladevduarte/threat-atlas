import { ago, attackUrl, looksLikeSingleValue, splitValues, toDate } from './format';

describe('format', () => {
  const now = new Date('2026-12-17T12:00:00Z');

  it('lê datas da API como UTC', () => {
    expect(toDate('2026-12-17T09:00:00').toISOString()).toBe('2026-12-17T09:00:00.000Z');
    expect(toDate('2026-12-17T09:00:00+00:00').toISOString()).toBe('2026-12-17T09:00:00.000Z');
  });

  it('descreve há quanto tempo', () => {
    expect(ago(null, now)).toBe('nunca');
    expect(ago('2026-12-17T11:45:00', now)).toBe('há 15 min');
    expect(ago('2026-12-13T12:00:00', now)).toBe('há 4 d');
  });

  it('separa a lista colada sem repetir', () => {
    expect(splitValues('a.example, 203.0.113.4\n a.example;x')).toEqual(['a.example', '203.0.113.4', 'x']);
  });

  it('distingue valor único de texto corrido', () => {
    expect(looksLikeSingleValue(' hxxp://a[.]example/x ')).toBe(true);
    expect(looksLikeSingleValue('o C2 fica em 203.0.113.4')).toBe(false);
  });

  it('monta o link do ATT&CK com subtécnica', () => {
    expect(attackUrl('T1566.002')).toBe('https://attack.mitre.org/techniques/T1566/002/');
  });
});
