import { ChangeDetectionStrategy, Component, effect, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { Api } from '../core/api';
import { TYPE_LABEL, VERDICT_LABEL, ago } from '../core/format';
import { Indicator } from '../core/models';
import { ScoreBar, VerdictChip } from '../shared/verdict';

@Component({
  selector: 'app-indicators',
  imports: [FormsModule, RouterLink, VerdictChip, ScoreBar],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="page-head">
      <h1>Indicadores</h1>
      <span class="muted">{{ total() }} no total</span>
    </div>
    <form class="filters" (ngSubmit)="apply()">
      <input [(ngModel)]="f.q" name="q" placeholder="Buscar valor" aria-label="Buscar valor" />
      <select [(ngModel)]="f.type" name="type" aria-label="Tipo">
        <option value="">Todos os tipos</option>
        @for (t of typeKeys; track t) { <option [value]="t">{{ types[t] }}</option> }
      </select>
      <select [(ngModel)]="f.verdict" name="verdict" aria-label="Veredito">
        <option value="">Todos os vereditos</option>
        @for (v of verdictKeys; track v) { <option [value]="v">{{ verdicts[v] }}</option> }
      </select>
      <input [(ngModel)]="f.family" name="family" placeholder="Família (ex.: QakBot)" aria-label="Família" />
      <button class="btn">Filtrar</button>
    </form>
    <table>
      <thead><tr><th>Indicador</th><th>Tipo</th><th>Veredito</th><th>Risco</th><th>Famílias</th><th>Último registro</th></tr></thead>
      <tbody>
        @for (i of items(); track i.id) {
          <tr>
            <td class="val"><a class="mono" [routerLink]="['/indicadores', i.id]">{{ i.defanged }}</a></td>
            <td>{{ types[i.type] ?? i.type }}</td>
            <td><app-verdict [verdict]="i.verdict" /></td>
            <td><app-score [score]="i.score" /></td>
            <td>{{ i.families.join(', ') || '—' }}</td>
            <td class="muted">{{ ago(i.last_seen) }}</td>
          </tr>
        } @empty {
          <tr><td colspan="6" class="muted">Nenhum indicador com esses filtros.</td></tr>
        }
      </tbody>
    </table>
    @if (total() > items().length || offset() > 0) {
      <div class="pager">
        <button class="btn ghost" [disabled]="offset() === 0" (click)="page(-50)">Anteriores</button>
        <span class="muted">{{ offset() + 1 }}–{{ offset() + items().length }} de {{ total() }}</span>
        <button class="btn ghost" [disabled]="offset() + items().length >= total()" (click)="page(50)">Próximos</button>
      </div>
    }
  `,
  styles: `
    .filters { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 1rem; }
    .filters input { min-width: 14rem; }
    .val { max-width: 28rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .pager { display: flex; gap: 1rem; align-items: center; justify-content: center; margin-top: 1rem; }
  `,
})
export class IndicatorsPage {
  private readonly api = inject(Api);
  private readonly router = inject(Router);
  readonly q = input('');
  readonly type = input('');
  readonly verdict = input('');
  readonly family = input('');

  protected f = { q: '', type: '', verdict: '', family: '' };
  protected readonly items = signal<Indicator[]>([]);
  protected readonly total = signal(0);
  protected readonly offset = signal(0);
  protected readonly types = TYPE_LABEL;
  protected readonly typeKeys = Object.keys(TYPE_LABEL);
  protected readonly verdicts = VERDICT_LABEL;
  protected readonly verdictKeys = Object.keys(VERDICT_LABEL) as (keyof typeof VERDICT_LABEL)[];
  protected readonly ago = ago;

  constructor() {
    // Os filtros vivem na URL: dá para compartilhar o link de uma busca.
    effect(() => {
      this.f = { q: this.q() ?? '', type: this.type() ?? '', verdict: this.verdict() ?? '', family: this.family() ?? '' };
      this.offset.set(0);
      this.fetch();
    });
  }

  private fetch(): void {
    this.api.indicators({ ...this.f, offset: this.offset() }).subscribe((r) => {
      this.items.set(r.items);
      this.total.set(r.total);
    });
  }

  protected apply(): void {
    const params = Object.fromEntries(Object.entries(this.f).filter(([, v]) => v));
    void this.router.navigate(['/indicadores'], { queryParams: params });
  }

  protected page(delta: number): void {
    this.offset.set(Math.max(0, this.offset() + delta));
    this.fetch();
  }
}
