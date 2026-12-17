import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { Api } from '../core/api';
import { TYPE_LABEL, errorMessage } from '../core/format';
import { Source } from '../core/models';

@Component({
  selector: 'app-sources',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="page-head"><h1>Fontes de inteligência</h1></div>
    <p class="lede">
      A confiabilidade é o peso de cada fonte no risco. Fontes curadas (abuse.ch, CISA) pesam mais que reputação
      comunitária. Fontes sem chave configurada são puladas, nunca consultadas pela metade.
    </p>
    <table>
      <thead><tr><th>Fonte</th><th>Tipos</th><th class="num">Confiabilidade</th><th>Situação</th></tr></thead>
      <tbody>
        @for (s of sources(); track s.name) {
          <tr>
            <td><a [href]="s.homepage" target="_blank" rel="noopener">{{ s.label }}</a></td>
            <td class="small">{{ typeNames(s.types) }}</td>
            <td class="num mono">{{ s.reliability }}</td>
            <td>
              @if (s.configured) { <span class="ok">pronta</span> }
              @else { <span class="muted">falta a chave da API no servidor</span> }
            </td>
          </tr>
        }
      </tbody>
    </table>

    <section class="panel feeds">
      <h2>Importar feeds públicos</h2>
      <p class="muted small">Baixa a lista inteira e registra cada entrada como indicador, já pontuado.</p>
      <div class="row">
        <button class="btn" (click)="sync('feodo')" [disabled]="busy()">Feodo Tracker (C2 de botnets)</button>
        <button class="btn" (click)="sync('cisa_kev')" [disabled]="busy()">CISA KEV (vulnerabilidades exploradas)</button>
      </div>
      @if (message()) { <p>{{ message() }}</p> }
      @if (error()) { <p class="err">{{ error() }}</p> }
    </section>
  `,
  styles: `
    .feeds { margin-top: 1.6rem; }
    .row { display: flex; gap: 0.6rem; flex-wrap: wrap; }
    .ok { color: var(--ok); font-weight: 600; }
  `,
})
export class SourcesPage {
  private readonly api = inject(Api);
  protected readonly sources = signal<Source[]>([]);
  protected readonly busy = signal(false);
  protected readonly message = signal('');
  protected readonly error = signal('');

  constructor() {
    this.api.sources().subscribe((s) => this.sources.set(s));
  }

  protected typeNames(types: string[]): string {
    return types.map((t) => TYPE_LABEL[t] ?? t).join(', ');
  }

  async sync(name: string): Promise<void> {
    this.busy.set(true);
    this.error.set('');
    this.message.set('');
    try {
      const r = await firstValueFrom(this.api.syncFeed(name));
      this.message.set(`${r.imported} de ${r.entries} entradas importadas.`);
    } catch (err) {
      this.error.set(errorMessage(err));
    } finally {
      this.busy.set(false);
    }
  }
}
