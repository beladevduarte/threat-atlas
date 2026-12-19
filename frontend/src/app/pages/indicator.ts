import { ChangeDetectionStrategy, Component, effect, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api, saveJson } from '../core/api';
import { SOURCE_STATUS, TYPE_LABEL, attackUrl, day, errorMessage } from '../core/format';
import { Graph, IndicatorDetail, Tlp } from '../core/models';
import { GraphView } from '../shared/graph';
import { ScoreBar, VerdictChip } from '../shared/verdict';

@Component({
  selector: 'app-indicator',
  imports: [FormsModule, RouterLink, VerdictChip, ScoreBar, GraphView],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (ind(); as i) {
      <a routerLink="/indicadores" class="back">← Indicadores</a>
      <header class="head">
        <div>
          <div class="kicker">{{ types[i.type] ?? i.type }} · visto de {{ day(i.first_seen) }} a {{ day(i.last_seen) }}</div>
          <h1 class="mono value">{{ showRaw() ? i.value : i.defanged }}</h1>
          <div class="tools">
            <button class="link" (click)="showRaw.set(!showRaw())">{{ showRaw() ? 'Mostrar desarmado' : 'Mostrar original' }}</button>
            <button class="link" (click)="copy(i.defanged)">Copiar desarmado</button>
          </div>
        </div>
        <div class="verdict">
          <app-verdict [verdict]="i.verdict" />
          <app-score [score]="i.score" />
          <div class="acts">
            <button class="btn" (click)="refresh(i.value)" [disabled]="busy()">{{ busy() ? 'Consultando…' : 'Consultar de novo' }}</button>
            <button class="btn ghost" (click)="exportStix(i.id, i.value)">STIX 2.1</button>
          </div>
        </div>
      </header>
      @if (error()) { <p class="err">{{ error() }}</p> }

      <div class="cols">
        <div class="main">
          <section class="panel">
            <h2>Por que este risco</h2>
            @if (i.score_breakdown.length) {
              <table>
                <thead><tr><th>Fonte</th><th class="num">Pontos</th><th class="num">Confiab.</th><th class="num">Confiança</th><th class="num">Idade</th><th>O que disse</th></tr></thead>
                <tbody>
                  @for (b of i.score_breakdown; track b.source) {
                    <tr>
                      <td>{{ b.source }}</td>
                      <td class="num mono">+{{ b.points }}</td>
                      <td class="num mono">{{ b.reliability }}</td>
                      <td class="num mono">{{ b.confidence }}%</td>
                      <td class="num mono" [title]="'Fator de decaimento: ' + b.decay">{{ b.decay < 1 ? '×' + b.decay : 'atual' }}</td>
                      <td>{{ b.summary }}</td>
                    </tr>
                  }
                </tbody>
              </table>
              <p class="note">Cada fonte entra uma vez, pela observação mais forte. As contribuições somam como probabilidades
                independentes, e IPs perdem metade do peso a cada 14 dias sem novo registro (domínios, 60 dias; hashes não envelhecem).</p>
            } @else {
              <p class="muted">Nenhuma fonte tem registro malicioso deste indicador.</p>
            }
            @if (i.sources) {
              <ul class="sources">
                @for (s of i.sources; track s.source) {
                  <li [class]="s.status" [title]="s.detail">{{ s.source }}: {{ statusLabel[s.status] }}</li>
                }
              </ul>
            }
          </section>

          <section class="panel">
            <div class="panel-head">
              <h2>Relações</h2>
              <span class="muted small">{{ i.relations }} {{ i.relations === 1 ? 'ligação direta' : 'ligações diretas' }} · clique para navegar</span>
            </div>
            @if (graph(); as g) { <app-graph [graph]="g" (pick)="open($event)" /> }
          </section>

          <section class="panel">
            <h2>Avistamentos</h2>
            <ol class="timeline">
              @for (s of i.sightings; track s.id) {
                <li [class.benign]="!s.malicious">
                  <span class="mono muted">{{ day(s.observed_at) }}</span>
                  <div>
                    <strong>{{ s.source }}</strong>
                    @if (s.family) { <span class="fam">{{ s.family }}</span> }
                    <p>{{ s.summary }}</p>
                    @if (s.link) { <a [href]="s.link" target="_blank" rel="noopener noreferrer" class="small">ver na fonte</a> }
                  </div>
                </li>
              } @empty { <li class="muted">Sem avistamentos.</li> }
            </ol>
          </section>
        </div>

        <aside>
          <section class="panel">
            <h2>ATT&amp;CK</h2>
            @for (t of i.techniques_detail; track t.id) {
              <a class="tech" [href]="attackUrl(t.id)" target="_blank" rel="noopener"><span class="mono">{{ t.id }}</span> {{ t.name }}</a>
            } @empty { <p class="muted small">Sem técnicas associadas. Elas vêm da família de malware ou de tags das fontes.</p> }
          </section>

          <section class="panel">
            <h2>Contexto</h2>
            <dl>
              <dt>Famílias</dt><dd>{{ i.families.join(', ') || '—' }}</dd>
              <dt>Tags</dt><dd>{{ i.tags.join(', ') || '—' }}</dd>
              <dt>Campanhas</dt>
              <dd>
                @for (c of i.campaigns; track c.id) { <a [routerLink]="['/campanhas', c.id]">{{ c.name }}</a> }
                @empty { — }
              </dd>
            </dl>
            @if (i.same_family.length) {
              <h3>Mesma família</h3>
              @for (o of i.same_family; track o.id) {
                <a class="mono rel" [routerLink]="['/indicadores', o.id]">{{ o.defanged }}</a>
              }
            }
          </section>

          <section class="panel">
            <h2>Classificação e notas</h2>
            <label>TLP
              <select [ngModel]="i.tlp" (ngModelChange)="setTlp(i.id, $event)">
                @for (t of tlps; track t) { <option [value]="t">{{ t.toUpperCase() }}</option> }
              </select>
            </label>
            <label>Nota do analista
              <textarea rows="3" [(ngModel)]="note"></textarea>
            </label>
            <button class="btn" (click)="saveNote(i.id)" [disabled]="note === i.note">Salvar nota</button>
          </section>

          <section class="panel">
            <h2>Registrar avistamento próprio</h2>
            <p class="muted small">O que você viu no seu ambiente entra no risco com confiabilidade máxima.</p>
            <textarea rows="2" [(ngModel)]="sighting.summary" placeholder="Ex.: bloqueado no proxy, baixando o ZIP da campanha"></textarea>
            <div class="inline">
              <label>Confiança <input type="number" min="0" max="100" [(ngModel)]="sighting.confidence" /></label>
              <label>Família <input [(ngModel)]="sighting.family" placeholder="opcional" /></label>
            </div>
            <label class="check"><input type="checkbox" [(ngModel)]="sighting.malicious" /> Malicioso</label>
            <button class="btn" (click)="addSighting(i.id)" [disabled]="sighting.summary.trim().length < 3">Registrar</button>
          </section>
        </aside>
      </div>
    } @else if (error()) {
      <p class="err">{{ error() }}</p>
    }
  `,
  styles: `
    .head { display: flex; justify-content: space-between; gap: 2rem; align-items: flex-start; margin: 0.6rem 0 1.4rem; padding-bottom: 1.2rem; border-bottom: 1px solid var(--rule); }
    .value { font-size: 1.45rem; word-break: break-all; margin: 0.2rem 0 0.4rem; font-weight: 500; }
    .tools { display: flex; gap: 1rem; }
    .verdict { display: flex; flex-direction: column; align-items: flex-end; gap: 0.6rem; min-width: 15rem; }
    .acts { display: flex; gap: 0.5rem; }
    .sources { list-style: none; padding: 0; display: flex; flex-wrap: wrap; gap: 0.4rem 1rem; font-size: 0.8rem; color: var(--ink-3); margin: 0.8rem 0 0; }
    .sources .hit { color: var(--bad); } .sources .error { color: var(--warn); }
    .timeline li.benign strong { color: var(--ok); }
    .fam { margin-left: 0.5rem; font-size: 0.8rem; padding: 0 0.4rem; border: 1px solid var(--rule); border-radius: 3px; }
    .tech { display: block; padding: 0.3rem 0; border-bottom: 1px dotted var(--rule); font-size: 0.86rem; color: var(--ink); text-decoration: none; }
    .tech:hover { color: var(--accent); }
    .rel { display: block; font-size: 0.82rem; padding: 0.15rem 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .inline { display: flex; gap: 0.6rem; }
    .inline input { width: 100%; }
    @media (max-width: 900px) { .head { flex-direction: column; } .verdict { align-items: flex-start; } }
  `,
})
export class IndicatorPage {
  private readonly api = inject(Api);
  private readonly router = inject(Router);
  readonly id = input.required<string>();

  protected readonly ind = signal<IndicatorDetail | null>(null);
  protected readonly graph = signal<Graph | null>(null);
  protected readonly busy = signal(false);
  protected readonly error = signal('');
  protected readonly showRaw = signal(false);
  protected note = '';
  protected sighting = { summary: '', confidence: 80, family: '', malicious: true };
  protected readonly tlps: Tlp[] = ['clear', 'green', 'amber', 'amber+strict', 'red'];
  protected readonly types = TYPE_LABEL;
  protected readonly statusLabel = SOURCE_STATUS;
  protected readonly day = day;
  protected readonly attackUrl = attackUrl;

  constructor() {
    effect(() => this.load(Number(this.id())));
  }

  private load(id: number): void {
    this.error.set('');
    this.api.indicator(id).subscribe({
      next: (i) => this.show(i),
      error: (e) => this.error.set(errorMessage(e)),
    });
  }

  private show(i: IndicatorDetail): void {
    this.ind.set(i);
    this.note = i.note;
    this.api.graph(i.id).subscribe((g) => this.graph.set(g));
  }

  protected open(id: number): void {
    void this.router.navigate(['/indicadores', id]);
  }

  protected copy(text: string): void {
    void navigator.clipboard?.writeText(text);
  }

  private async act(call: Promise<IndicatorDetail>): Promise<void> {
    this.busy.set(true);
    this.error.set('');
    try {
      this.show(await call);
    } catch (err) {
      this.error.set(errorMessage(err));
    } finally {
      this.busy.set(false);
    }
  }

  protected refresh(value: string): void {
    void this.act(firstValueFrom(this.api.lookup(value, true)));
  }

  protected setTlp(id: number, tlp: Tlp): void {
    void this.act(firstValueFrom(this.api.patchIndicator(id, { tlp })));
  }

  protected saveNote(id: number): void {
    void this.act(firstValueFrom(this.api.patchIndicator(id, { note: this.note })));
  }

  protected addSighting(id: number): void {
    void this.act(firstValueFrom(this.api.addSighting(id, this.sighting))).then(() => {
      if (!this.error()) this.sighting = { summary: '', confidence: 80, family: '', malicious: true };
    });
  }

  protected exportStix(id: number, value: string): void {
    this.api.indicatorStix(id).subscribe((b) => saveJson(`indicador-${value.replace(/[^a-z0-9.]+/gi, '_').slice(0, 60)}.stix.json`, b));
  }
}
