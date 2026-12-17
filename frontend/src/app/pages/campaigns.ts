import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { Api } from '../core/api';
import { day, errorMessage } from '../core/format';
import { Campaign, Tlp } from '../core/models';

@Component({
  selector: 'app-campaigns',
  imports: [FormsModule, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="page-head">
      <h1>Campanhas</h1>
      <button class="btn" (click)="creating.set(!creating())">{{ creating() ? 'Cancelar' : 'Nova campanha' }}</button>
    </div>

    @if (creating()) {
      <form class="panel form" (ngSubmit)="create()">
        <label>Nome <input [(ngModel)]="draft.name" name="name" required minlength="3" /></label>
        <label>Ator <input [(ngModel)]="draft.actor" name="actor" placeholder="não atribuído" /></label>
        <label>TLP
          <select [(ngModel)]="draft.tlp" name="tlp">
            @for (t of tlps; track t) { <option [value]="t">{{ t.toUpperCase() }}</option> }
          </select>
        </label>
        <label class="wide">Descrição <textarea rows="3" [(ngModel)]="draft.description" name="description"></textarea></label>
        <button class="btn primary" [disabled]="draft.name.trim().length < 3">Criar</button>
        @if (error()) { <p class="err">{{ error() }}</p> }
      </form>
    }

    <div class="cards">
      @for (c of list(); track c.id) {
        <a class="card" [routerLink]="['/campanhas', c.id]">
          <div class="top">
            <span class="status" [class]="'status ' + c.status">{{ statusLabel[c.status] }}</span>
            <span class="tlp">TLP:{{ c.tlp.toUpperCase() }}</span>
          </div>
          <h2>{{ c.name }}</h2>
          <p class="desc">{{ c.description || 'Sem descrição.' }}</p>
          <dl>
            <dt>Indicadores</dt><dd>{{ c.indicator_count }} @if (c.verdicts.malicious) { <span class="bad">· {{ c.verdicts.malicious }} maliciosos</span> }</dd>
            <dt>Famílias</dt><dd>{{ c.families.join(', ') || '—' }}</dd>
            <dt>Período</dt><dd>{{ day(c.first_seen) }} a {{ day(c.last_seen) }}</dd>
          </dl>
        </a>
      } @empty {
        <p class="muted">Nenhuma campanha. Agrupe indicadores relacionados para acompanhar uma operação ao longo do tempo.</p>
      }
    </div>
  `,
  styles: `
    .form { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.8rem; align-items: end; margin-bottom: 1.4rem; }
    .form .wide { grid-column: 1 / -1; }
    .cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(20rem, 1fr)); gap: 1.2rem; }
    .card { display: block; padding: 1.2rem 1.3rem; background: var(--paper); border: 1px solid var(--rule); border-radius: 4px; color: var(--ink); text-decoration: none; }
    .card:hover { border-color: var(--ink-3); }
    .top { display: flex; justify-content: space-between; font-size: 0.75rem; }
    .tlp { font-family: var(--mono); color: var(--ink-2); }
    h2 { font-family: var(--serif); font-size: 1.3rem; margin: 0.5rem 0 0.3rem; }
    .desc { color: var(--ink-2); font-size: 0.88rem; display: -webkit-box; -webkit-line-clamp: 3; -webkit-box-orient: vertical; overflow: hidden; }
    .bad { color: var(--bad); }
  `,
})
export class CampaignsPage {
  private readonly api = inject(Api);
  private readonly router = inject(Router);
  protected readonly list = signal<Campaign[]>([]);
  protected readonly creating = signal(false);
  protected readonly error = signal('');
  protected draft: { name: string; actor: string; description: string; tlp: Tlp } = { name: '', actor: '', description: '', tlp: 'amber' };
  protected readonly tlps: Tlp[] = ['clear', 'green', 'amber', 'amber+strict', 'red'];
  protected readonly statusLabel = { active: 'Ativa', dormant: 'Dormente', closed: 'Encerrada' };
  protected readonly day = day;

  constructor() {
    this.api.campaigns().subscribe((c) => this.list.set(c));
  }

  async create(): Promise<void> {
    this.error.set('');
    try {
      const c = await firstValueFrom(this.api.createCampaign(this.draft));
      await this.router.navigate(['/campanhas', c.id]);
    } catch (err) {
      this.error.set(errorMessage(err));
    }
  }
}
