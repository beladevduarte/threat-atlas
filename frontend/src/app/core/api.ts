import { HttpClient, HttpHeaders, HttpParams } from '@angular/common/http';
import { Injectable, inject, signal } from '@angular/core';
import { Observable } from 'rxjs';
import {
  Campaign,
  CampaignDetail,
  Extracted,
  Graph,
  Indicator,
  IndicatorDetail,
  MatrixColumn,
  Software,
  Source,
  Stats,
  Tlp,
} from './models';

const KEY = 'atlas.key';

/** Chave de escrita da API. Fica só na aba aberta. */
@Injectable({ providedIn: 'root' })
export class ApiKey {
  readonly value = signal(sessionStorage.getItem(KEY) ?? '');

  set(key: string): void {
    sessionStorage.setItem(KEY, key);
    this.value.set(key);
  }
}

@Injectable({ providedIn: 'root' })
export class Api {
  private readonly http = inject(HttpClient);
  private readonly key = inject(ApiKey);
  private readonly base = '/api/v1';

  private headers(): HttpHeaders {
    return this.key.value() ? new HttpHeaders({ 'X-Api-Key': this.key.value() }) : new HttpHeaders();
  }

  private get<T>(path: string, params: Record<string, string | number | undefined> = {}): Observable<T> {
    let p = new HttpParams();
    for (const [k, v] of Object.entries(params)) if (v !== '' && v !== undefined) p = p.set(k, String(v));
    return this.http.get<T>(this.base + path, { params: p });
  }

  private send<T>(method: 'POST' | 'PATCH' | 'DELETE', path: string, body: unknown = {}): Observable<T> {
    return this.http.request<T>(method, this.base + path, { body, headers: this.headers() });
  }

  stats() { return this.get<Stats>('/stats'); }
  sources() { return this.get<Source[]>('/sources'); }
  extract(text: string) { return this.send<Extracted[]>('POST', '/extract', { text }); }
  lookup(value: string, force = false) { return this.send<IndicatorDetail>('POST', '/lookup', { value, force }); }
  bulk(text: string) { return this.send<{ count: number; results: Indicator[] }>('POST', '/bulk', { text }); }

  indicators(f: { q?: string; type?: string; verdict?: string; family?: string; offset?: number }) {
    return this.get<{ total: number; items: Indicator[] }>('/indicators', { ...f, limit: 50 });
  }
  indicator(id: number) { return this.get<IndicatorDetail>(`/indicators/${id}`); }
  graph(id: number, depth = 2) { return this.get<Graph>(`/indicators/${id}/graph`, { depth }); }
  patchIndicator(id: number, body: { tlp?: Tlp; note?: string }) {
    return this.send<IndicatorDetail>('PATCH', `/indicators/${id}`, body);
  }
  addSighting(id: number, body: { malicious: boolean; confidence: number; family: string; summary: string }) {
    return this.send<IndicatorDetail>('POST', `/indicators/${id}/sightings`, body);
  }
  indicatorStix(id: number) { return this.get<object>(`/indicators/${id}/stix`); }

  campaigns() { return this.get<Campaign[]>('/campaigns'); }
  campaign(id: number) { return this.get<CampaignDetail>(`/campaigns/${id}`); }
  createCampaign(body: { name: string; description: string; actor: string; tlp: Tlp }) {
    return this.send<CampaignDetail>('POST', '/campaigns', body);
  }
  patchCampaign(id: number, body: Partial<Pick<Campaign, 'description' | 'actor' | 'status' | 'tlp' | 'techniques'>>) {
    return this.send<CampaignDetail>('PATCH', `/campaigns/${id}`, body);
  }
  addToCampaign(id: number, values: string[], enrich: boolean) {
    return this.send<CampaignDetail>('POST', `/campaigns/${id}/indicators`, { values, enrich });
  }
  removeFromCampaign(id: number, indicatorId: number) {
    return this.send<CampaignDetail>('DELETE', `/campaigns/${id}/indicators/${indicatorId}`);
  }
  navigator(id: number) { return this.get<object>(`/campaigns/${id}/navigator`); }
  campaignStix(id: number) { return this.get<object>(`/campaigns/${id}/stix`); }

  matrix(campaignId?: number) {
    return this.get<{ tactics: MatrixColumn[]; total: number }>('/attack/matrix', { campaign_id: campaignId });
  }
  software() { return this.get<Software[]>('/attack/software'); }
  syncFeed(name: string) { return this.send<{ feed: string; entries: number; imported: number }>('POST', `/feeds/${name}/sync`); }
}

/** Salva um objeto como arquivo .json no navegador. */
export function saveJson(name: string, data: unknown): void {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}
