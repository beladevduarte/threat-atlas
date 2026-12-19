import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api } from '../core/api';
import { TYPE_LABEL, VERDICT_LABEL, ago, errorMessage, looksLikeSingleValue } from '../core/format';
import { Extracted, Indicator, Stats } from '../core/models';
import { ScoreBar, VerdictChip } from '../shared/verdict';

@Component({
  selector: 'app-lookup',
  imports: [FormsModule, RouterLink, VerdictChip, ScoreBar],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="ask">
      <h1>Consultar indicador</h1>
      <p class="lede">
        Um IP, domínio, URL, hash, e-mail ou CVE vai direto às fontes. Um trecho de relatório, e-mail ou log
        passa antes pela extração, que aceita IOCs desarmados como <span class="mono">hxxp://exemplo[.]com</span>.
      </p>
      <textarea rows="4" [(ngModel)]="text" (keydown.control.enter)="go()"
        placeholder="203.0.113.45  ou cole aqui o texto do alerta" aria-label="Indicador ou texto"></textarea>
      <div class="row">
        <button class="btn primary" (click)="go()" [disabled]="busy() || !text.trim()">
          {{ busy() ? 'Consultando…' : single() ? 'Consultar' : 'Extrair indicadores' }}
        </button>
        <span class="muted small">Ctrl+Enter também envia. IPs internos nunca saem para as fontes.</span>
      </div>
      @if (error()) { <p class="err">{{ error() }}</p> }
    </section>

    @if (found().length) {
      <section class="panel">
        <div class="panel-head">
          <h2>{{ found().length }} indicador(es) no texto</h2>
          <button class="btn" (click)="enrichAll()" [disabled]="busy() || !selected().length">
            Consultar {{ selected().length }} selecionado(s)
          </button>
        </div>
        <table>
          <thead><tr><th></th><th>Tipo</th><th>Valor (desarmado)</th><th>Já conhecido</th></tr></thead>
          <tbody>
            @for (f of found(); track f.value) {
              <tr [class.dim]="f.private">
                <td><input type="checkbox" [checked]="picked().has(f.value)" [disabled]="f.private" (change)="toggle(f.value)"
                  [attr.aria-label]="'Selecionar ' + f.defanged" /></td>
                <td>{{ types[f.type] ?? f.type }}</td>
                <td class="mono">{{ f.defanged }}</td>
                <td>
                  @if (f.private) { <span class="muted">interno, não consultado</span> }
                  @else if (f.known; as k) { <a [routerLink]="['/indicadores', k.id]"><app-verdict [verdict]="k.verdict" /></a> }
                  @else { <span class="muted">novo</span> }
                </td>
              </tr>
            }
          </tbody>
        </table>
      </section>
    }

    @if (results().length) {
      <section class="panel">
        <h2>Resultado, do maior risco para o menor</h2>
        <table>
          <thead><tr><th>Indicador</th><th>Veredito</th><th>Risco</th><th>Famílias</th></tr></thead>
          <tbody>
            @for (r of results(); track r.id) {
              <tr>
                <td><a class="mono" [routerLink]="['/indicadores', r.id]">{{ r.defanged }}</a></td>
                <td><app-verdict [verdict]="r.verdict" /></td>
                <td><app-score [score]="r.score" /></td>
                <td>{{ r.families.join(', ') || '—' }}</td>
              </tr>
            }
          </tbody>
        </table>
      </section>
    }

    @if (stats(); as s) {
      <div class="grid">
        <section class="panel">
          <h2>Base de conhecimento</h2>
          <p class="big">{{ s.indicators }} <span>indicadores</span> · {{ s.campaigns }} <span>{{ s.campaigns === 1 ? 'campanha' : 'campanhas' }}</span></p>
          <ul class="verdicts">
            @for (v of verdictOrder; track v) {
              @if (s.by_verdict[v]) { <li><app-verdict [verdict]="v" /> <strong>{{ s.by_verdict[v] }}</strong></li> }
            }
          </ul>
          <h3>Avistamentos nos últimos 30 dias</h3>
          <div class="spark" aria-hidden="true">
            @for (d of s.sightings_per_day; track d.day) {
              <span [style.height.%]="peak() ? (100 * d.count) / peak() : 0" [title]="d.day + ': ' + d.count"></span>
            }
          </div>
        </section>
        <section class="panel">
          <h2>Famílias mais vistas</h2>
          <ol class="rank">
            @for (f of s.top_families; track f.name) {
              <li><a routerLink="/indicadores" [queryParams]="{ family: f.name }">{{ f.name }}</a><span>{{ f.indicators }}</span></li>
            } @empty { <li class="muted">Nada ainda.</li> }
          </ol>
          <h2>Técnicas mais associadas</h2>
          <ol class="rank">
            @for (t of s.top_techniques; track t.id) {
              <li><span><span class="mono muted">{{ t.id }}</span> {{ t.name }}</span><span>{{ t.count }}</span></li>
            }
          </ol>
        </section>
        <section class="panel">
          <h2>Consultados por último</h2>
          <ul class="recent">
            @for (r of s.recent; track r.id) {
              <li>
                <a class="mono" [routerLink]="['/indicadores', r.id]">{{ r.defanged }}</a>
                <span><app-verdict [verdict]="r.verdict" /> <span class="muted small">{{ ago(r.enriched_at) }}</span></span>
              </li>
            } @empty { <li class="muted">Nenhuma consulta ainda.</li> }
          </ul>
        </section>
      </div>
    }
  `,
  styles: `
    .ask { max-width: 860px; margin-bottom: 2rem; }
    .ask textarea { width: 100%; font-family: var(--mono); font-size: 0.95rem; }
    .row { display: flex; align-items: center; gap: 1rem; margin-top: 0.6rem; }
    .grid { display: grid; grid-template-columns: minmax(0, 1.1fr) minmax(0, 1fr) minmax(0, 1fr); gap: 1.2rem; }
    .big { font-family: var(--serif); font-size: 1.6rem; margin: 0.2rem 0 0.8rem; }
    .big span { font-family: var(--sans); font-size: 0.9rem; color: var(--ink-2); }
    .verdicts { list-style: none; padding: 0; display: flex; flex-wrap: wrap; gap: 0.6rem 1rem; }
    .verdicts li, .recent li > span { display: flex; align-items: center; gap: 0.45rem; white-space: nowrap; }
    .spark { display: flex; align-items: flex-end; gap: 2px; height: 56px; border-bottom: 1px solid var(--rule); }
    .spark span { flex: 1; background: var(--ink-2); min-height: 1px; }
    .rank { padding: 0; list-style: none; margin: 0 0 1.2rem; }
    .rank li, .recent li { display: flex; justify-content: space-between; gap: 0.8rem; padding: 0.35rem 0; border-bottom: 1px dotted var(--rule); }
    .recent { list-style: none; padding: 0; margin: 0; }
    .recent a { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    tr.dim td { color: var(--ink-3); }
    @media (max-width: 1000px) { .grid { grid-template-columns: minmax(0, 1fr); } }
  `,
})
export class LookupPage {
  private readonly api = inject(Api);
  private readonly router = inject(Router);

  protected text = '';
  protected readonly busy = signal(false);
  protected readonly error = signal('');
  protected readonly found = signal<Extracted[]>([]);
  protected readonly picked = signal(new Set<string>());
  protected readonly results = signal<Indicator[]>([]);
  protected readonly stats = signal<Stats | null>(null);
  protected readonly selected = computed(() => [...this.picked()]);
  protected readonly peak = computed(() => Math.max(0, ...(this.stats()?.sightings_per_day ?? []).map((d) => d.count)));
  protected readonly types = TYPE_LABEL;
  protected readonly verdictOrder = Object.keys(VERDICT_LABEL) as (keyof typeof VERDICT_LABEL)[];
  protected readonly ago = ago;

  constructor() {
    this.api.stats().subscribe((s) => this.stats.set(s));
  }

  protected single(): boolean {
    return looksLikeSingleValue(this.text);
  }

  protected toggle(value: string): void {
    const next = new Set(this.picked());
    if (next.has(value)) next.delete(value);
    else next.add(value);
    this.picked.set(next);
  }

  async go(): Promise<void> {
    if (!this.text.trim() || this.busy()) return;
    this.error.set('');
    this.results.set([]);
    this.busy.set(true);
    try {
      if (this.single()) {
        const ind = await firstValueFrom(this.api.lookup(this.text.trim()));
        await this.router.navigate(['/indicadores', ind.id]);
      } else {
        const found = await firstValueFrom(this.api.extract(this.text));
        this.found.set(found);
        this.picked.set(new Set(found.filter((f) => !f.private).map((f) => f.value)));
        if (!found.length) this.error.set('Nenhum indicador reconhecido no texto.');
      }
    } catch (err) {
      this.error.set(errorMessage(err));
    } finally {
      this.busy.set(false);
    }
  }

  async enrichAll(): Promise<void> {
    this.busy.set(true);
    this.error.set('');
    try {
      const r = await firstValueFrom(this.api.bulk(this.selected().join('\n')));
      this.results.set(r.results);
      this.api.stats().subscribe((s) => this.stats.set(s));
    } catch (err) {
      this.error.set(errorMessage(err));
    } finally {
      this.busy.set(false);
    }
  }
}
