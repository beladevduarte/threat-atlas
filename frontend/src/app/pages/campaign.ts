import { ChangeDetectionStrategy, Component, effect, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api, saveJson } from '../core/api';
import { TYPE_LABEL, day, errorMessage, splitValues } from '../core/format';
import { CampaignDetail, MatrixColumn } from '../core/models';
import { MatrixView } from '../shared/matrix';
import { ScoreBar, VerdictChip } from '../shared/verdict';

@Component({
  selector: 'app-campaign',
  imports: [FormsModule, RouterLink, VerdictChip, ScoreBar, MatrixView],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (c(); as c) {
      <a routerLink="/campanhas" class="back">← Campanhas</a>
      <header class="head">
        <div>
          <div class="kicker">TLP:{{ c.tlp.toUpperCase() }} · {{ c.actor || 'ator não atribuído' }} · {{ day(c.first_seen) }} a {{ day(c.last_seen) }}</div>
          <h1>{{ c.name }}</h1>
          <p class="desc">{{ c.description }}</p>
        </div>
        <div class="acts">
          <select [ngModel]="c.status" (ngModelChange)="setStatus(c.id, $event)" aria-label="Situação">
            <option value="active">Ativa</option><option value="dormant">Dormente</option><option value="closed">Encerrada</option>
          </select>
          <button class="btn" (click)="exportNavigator(c.id, c.name)">Camada do Navigator</button>
          <button class="btn ghost" (click)="exportStix(c.id, c.name)">STIX 2.1</button>
        </div>
      </header>
      @if (error()) { <p class="err">{{ error() }}</p> }

      <section class="panel">
        <div class="panel-head">
          <h2>Técnicas ATT&amp;CK</h2>
          <span class="muted small">Contagem por indicador da campanha, mais as marcadas à mão. A camada exportada abre no
            <a href="https://mitre-attack.github.io/attack-navigator/" target="_blank" rel="noopener">ATT&amp;CK Navigator</a>.</span>
        </div>
        @if (matrix(); as m) { <app-matrix [tactics]="m" /> }
      </section>

      <div class="cols">
        <div class="main">
          <section class="panel">
            <h2>Indicadores ({{ c.indicators.length }})</h2>
            <table>
              <thead><tr><th>Indicador</th><th>Tipo</th><th>Veredito</th><th>Risco</th><th></th></tr></thead>
              <tbody>
                @for (i of c.indicators; track i.id) {
                  <tr>
                    <td class="val"><a class="mono" [routerLink]="['/indicadores', i.id]">{{ i.defanged }}</a></td>
                    <td>{{ types[i.type] ?? i.type }}</td>
                    <td><app-verdict [verdict]="i.verdict" /></td>
                    <td><app-score [score]="i.score" /></td>
                    <td><button class="link" (click)="remove(c.id, i.id)" [attr.aria-label]="'Tirar ' + i.defanged + ' da campanha'">tirar</button></td>
                  </tr>
                }
              </tbody>
            </table>
            <h3>Adicionar</h3>
            <textarea rows="3" [(ngModel)]="toAdd" placeholder="Um por linha; aceita formato desarmado"></textarea>
            <div class="row">
              <label class="check"><input type="checkbox" [(ngModel)]="enrich" /> Consultar as fontes ao adicionar</label>
              <button class="btn" (click)="add(c.id)" [disabled]="busy() || !toAdd.trim()">{{ busy() ? 'Adicionando…' : 'Adicionar' }}</button>
            </div>
            @if (rejected().length) { <p class="err">Não reconhecidos: {{ rejected().join(', ') }}</p> }
          </section>
        </div>
        <aside>
          <section class="panel">
            <h2>Linha do tempo</h2>
            <ol class="timeline">
              @for (e of c.timeline; track $index) {
                <li>
                  <span class="mono muted">{{ day(e.at) }}</span>
                  <div>
                    <a class="mono small" [routerLink]="['/indicadores', e.indicator.id]">{{ short(e.indicator.value) }}</a>
                    <p>{{ e.summary }} <span class="muted">({{ e.source }})</span></p>
                  </div>
                </li>
              } @empty { <li class="muted">Sem avistamentos.</li> }
            </ol>
          </section>
        </aside>
      </div>
    }
  `,
  styles: `
    .head { display: flex; justify-content: space-between; gap: 2rem; margin: 0.6rem 0 1.4rem; padding-bottom: 1.2rem; border-bottom: 1px solid var(--rule); }
    .desc { max-width: 52rem; color: var(--ink-2); }
    .acts { display: flex; flex-direction: column; gap: 0.5rem; min-width: 13rem; }
    .val { max-width: 24rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    textarea { width: 100%; font-family: var(--mono); }
    .row { display: flex; justify-content: space-between; align-items: center; margin-top: 0.5rem; }
    @media (max-width: 900px) { .head { flex-direction: column; } }
  `,
})
export class CampaignPage {
  private readonly api = inject(Api);
  readonly id = input.required<string>();
  protected readonly c = signal<CampaignDetail | null>(null);
  protected readonly matrix = signal<MatrixColumn[] | null>(null);
  protected readonly busy = signal(false);
  protected readonly error = signal('');
  protected readonly rejected = signal<string[]>([]);
  protected toAdd = '';
  protected enrich = true;
  protected readonly types = TYPE_LABEL;
  protected readonly day = day;

  constructor() {
    effect(() => {
      const id = Number(this.id());
      this.api.campaign(id).subscribe({ next: (c) => this.show(c), error: (e) => this.error.set(errorMessage(e)) });
    });
  }

  private show(c: CampaignDetail): void {
    this.c.set(c);
    this.api.matrix(c.id).subscribe((m) => this.matrix.set(m.tactics));
  }

  protected short(v: string): string {
    return v.length > 34 ? v.slice(0, 32) + '…' : v;
  }

  private async run(call: Promise<CampaignDetail>): Promise<void> {
    this.busy.set(true);
    this.error.set('');
    try {
      const c = await call;
      this.rejected.set(c.rejected ?? []);
      this.show(c);
    } catch (err) {
      this.error.set(errorMessage(err));
    } finally {
      this.busy.set(false);
    }
  }

  protected async add(id: number): Promise<void> {
    await this.run(firstValueFrom(this.api.addToCampaign(id, splitValues(this.toAdd), this.enrich)));
    if (!this.error()) this.toAdd = '';
  }

  protected remove(id: number, indicatorId: number): void {
    void this.run(firstValueFrom(this.api.removeFromCampaign(id, indicatorId)));
  }

  protected setStatus(id: number, status: CampaignDetail['status']): void {
    void this.run(firstValueFrom(this.api.patchCampaign(id, { status })));
  }

  private slug(name: string): string {
    return name.normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[^a-z0-9]+/gi, '-').toLowerCase();
  }

  protected exportNavigator(id: number, name: string): void {
    this.api.navigator(id).subscribe((layer) => saveJson(`${this.slug(name)}.navigator.json`, layer));
  }

  protected exportStix(id: number, name: string): void {
    this.api.campaignStix(id).subscribe((b) => saveJson(`${this.slug(name)}.stix.json`, b));
  }
}
