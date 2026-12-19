import { HttpParams } from '@angular/common/http';
import snapshot from '../../demo-data/snapshot.json';
import { Extracted, IndicatorDetail } from '../core/models';
import { DemoBackend, refang } from './demo-backend';

const backend = new DemoBackend(JSON.stringify(snapshot));
const none = new HttpParams();

describe('DemoBackend', () => {
  it('desfaz o desarme', () => {
    expect(refang('hxxps://Site[.]example')).toBe('https://site.example');
  });

  it('consulta um indicador gravado, armado ou não', () => {
    const r = backend.handle('POST', '/lookup', none, { value: '203[.]0[.]113[.]45' }).body as IndicatorDetail;
    expect(r.value).toBe('203.0.113.45');
    expect(r.verdict).toBe('malicious');
    expect(() => backend.handle('POST', '/lookup', none, { value: '8.8.8.8' })).toThrow('só conhece');
  });

  it('acha no texto só valores inteiros', () => {
    const found = (text: string) =>
      (backend.handle('POST', '/extract', none, { text }).body as Extracted[]).map((f) => f.value);
    expect(found('conexão para 203.0.113.45:443 às 10h')).toEqual(['203.0.113.45']);
    expect(found('versão 1203.0.113.456')).toEqual([]);
  });

  it('responde o grafo gravado para cada profundidade e recusa escrita', () => {
    const id = snapshot.indicators[0].id;
    const at = (depth: number) => backend.handle('GET', `/indicators/${id}/graph`, new HttpParams({ fromObject: { depth } }), null);
    expect(at(2).body).toBeDefined();
    expect(() => backend.handle('POST', '/campaigns', none, {})).toThrow('só de leitura');
  });
});
