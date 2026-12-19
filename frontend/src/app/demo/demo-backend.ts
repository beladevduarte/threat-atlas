import { HttpParams } from '@angular/common/http';
import { Extracted, Indicator, IndicatorDetail } from '../core/models';

export interface Snapshot {
  indicators: Indicator[];
  responses: Record<string, unknown>;
  lookups: Record<string, IndicatorDetail>;
}

export interface DemoReply {
  body: unknown;
  headers?: Record<string, string>;
}

export class DemoError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** Desfaz o desarme (hxxp, [.]) para comparar com o valor guardado. */
export function refang(text: string): string {
  return text
    .replace(/hxxp/gi, 'http')
    .replace(/\[\.\]|\(\.\)|\[dot\]/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[@\]|\[at\]/gi, '@')
    .toLowerCase();
}

const inWord = (c: string | undefined) => !!c && /[a-z0-9-]/.test(c);

/** Faz o papel da API no navegador. Só conhece os indicadores gravados e não grava nada. */
export class DemoBackend {
  private readonly data: Snapshot;

  constructor(text: string) {
    this.data = JSON.parse(text);
  }

  handle(method: string, path: string, params: HttpParams, body: unknown): DemoReply {
    if (method === 'POST' && path === '/lookup') return { body: this.lookup((body as { value: string }).value) };
    if (method === 'POST' && path === '/extract') return { body: this.extract((body as { text: string }).text) };
    if (method === 'POST' && path === '/bulk') return { body: this.bulk((body as { text: string }).text) };
    if (method !== 'GET') {
      throw new DemoError(403, 'A demonstração é só de leitura. Para gravar, rode o projeto com Docker.');
    }
    if (path === '/indicators') return { body: this.search(params) };
    const query = params.toString();
    const recorded = this.data.responses[query ? `${path}?${query}` : path];
    if (recorded === undefined) throw new DemoError(404, 'não encontrado');
    return { body: recorded };
  }

  private lookup(raw: string): IndicatorDetail {
    const value = refang(raw.trim());
    const hit = this.data.indicators.find((i) => i.value.toLowerCase() === value);
    if (!hit) throw new DemoError(404, 'A demonstração só conhece os indicadores gravados. A lista está em Indicadores.');
    return this.data.lookups[hit.id];
  }

  /** Indicadores gravados que aparecem inteiros no texto. */
  private mentioned(text: string): Indicator[] {
    const plain = refang(text);
    return this.data.indicators.filter((i) => {
      const value = i.value.toLowerCase();
      for (let at = plain.indexOf(value); at >= 0; at = plain.indexOf(value, at + 1)) {
        if (!inWord(plain[at - 1]) && !inWord(plain[at + value.length])) return true;
      }
      return false;
    });
  }

  private extract(text: string): Extracted[] {
    return this.mentioned(text).map((i) => ({
      type: i.type,
      value: i.value,
      defanged: i.defanged,
      private: false,
      known: i,
    }));
  }

  private bulk(text: string) {
    const results = this.mentioned(text).sort((a, b) => b.score - a.score);
    return { count: results.length, results };
  }

  private search(params: HttpParams) {
    const p = (k: string) => params.get(k) ?? '';
    const text = p('q').trim().toLowerCase();
    const all = this.data.indicators
      .filter((i) => !text || i.value.toLowerCase().includes(text))
      .filter((i) => !p('type') || i.type === p('type'))
      .filter((i) => !p('verdict') || i.verdict === p('verdict'))
      .filter((i) => !p('family') || i.families.includes(p('family')));
    const offset = Number(p('offset')) || 0;
    return { total: all.length, items: all.slice(offset, offset + (Number(p('limit')) || 50)) };
  }
}
