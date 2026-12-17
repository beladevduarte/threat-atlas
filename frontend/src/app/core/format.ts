import { HttpErrorResponse } from '@angular/common/http';
import { Verdict } from './models';

/** A API devolve UTC sem fuso; sem o Z o navegador leria como hora local. */
export function toDate(iso: string): Date {
  return new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(iso) ? iso : iso + 'Z');
}

export function ago(iso: string | null, now = new Date()): string {
  if (!iso) return 'nunca';
  const s = Math.round((now.getTime() - toDate(iso).getTime()) / 1000);
  if (s < 60) return 'agora';
  if (s < 3600) return `há ${Math.floor(s / 60)} min`;
  if (s < 86400) return `há ${Math.floor(s / 3600)} h`;
  return `há ${Math.floor(s / 86400)} d`;
}

export function day(iso: string | null): string {
  if (!iso) return '—';
  return toDate(iso).toLocaleDateString('pt-BR', { day: '2-digit', month: 'short', year: 'numeric', timeZone: 'UTC' });
}

export const VERDICT_LABEL: Record<Verdict, string> = {
  malicious: 'Malicioso',
  suspicious: 'Suspeito',
  low: 'Risco baixo',
  clean: 'Sem registro de abuso',
  unknown: 'Sem informação',
  internal: 'Interno',
};

export const TYPE_LABEL: Record<string, string> = {
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  domain: 'Domínio',
  url: 'URL',
  md5: 'MD5',
  sha1: 'SHA-1',
  sha256: 'SHA-256',
  email: 'E-mail',
  cve: 'CVE',
};

export const SOURCE_STATUS: Record<string, string> = {
  hit: 'encontrou',
  miss: 'sem registro',
  cached: 'cache',
  skipped: 'não consultada',
  error: 'falhou',
};

export const RELATION_LABEL: Record<string, string> = {
  hosted_on: 'hospedada em',
  resolves_to: 'aponta para',
  drops: 'entrega',
  downloaded_from: 'baixado de',
  hosts: 'hospeda',
  same_file: 'mesmo arquivo',
  sent_from: 'enviado de',
};

export function attackUrl(id: string): string {
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
}

/** Texto colado vira lista de valores: aceita quebra de linha, vírgula e espaço. */
export function splitValues(text: string): string[] {
  return [...new Set(text.split(/[\s,;]+/).map((v) => v.trim()).filter(Boolean))];
}

/** Um valor só (sem espaço) é consulta direta; texto corrido passa pela extração. */
export function looksLikeSingleValue(text: string): boolean {
  const t = text.trim();
  return t.length > 0 && !/\s/.test(t);
}

export function errorMessage(err: unknown): string {
  if (err instanceof HttpErrorResponse) {
    if (err.status === 401) return 'Esta ação precisa da chave da API (canto superior direito).';
    if (err.status === 0) return 'A API não respondeu.';
    const detail = (err.error as { detail?: unknown } | null)?.detail;
    if (typeof detail === 'string') return detail;
  }
  return 'Não foi possível concluir a ação.';
}
