import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api } from '../core/api';
import { MatrixColumn, Software } from '../core/models';
import { MatrixView } from '../shared/matrix';

@Component({
  selector: 'app-attack',
  imports: [RouterLink, MatrixView],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="page-head">
      <h1>MITRE ATT&amp;CK</h1>
      <span class="muted">{{ total() }} associações de técnica em toda a base</span>
    </div>
    <p class="lede">
      As técnicas chegam por dois caminhos: a família de malware que as fontes apontam (o ATT&amp;CK documenta o que cada
      uma faz) e IDs citados diretamente nas tags e pulses das fontes.
    </p>
    <section class="panel">
      @if (tactics(); as t) { <app-matrix [tactics]="t" /> }
    </section>
    <section class="panel">
      <h2>Softwares conhecidos</h2>
      <table>
        <thead><tr><th>ID</th><th>Nome</th><th>Tipo</th><th>Também chamado</th><th class="num">Técnicas</th></tr></thead>
        <tbody>
          @for (s of software(); track s.id) {
            <tr>
              <td class="mono"><a [href]="'https://attack.mitre.org/software/' + s.id + '/'" target="_blank" rel="noopener">{{ s.id }}</a></td>
              <td><a routerLink="/indicadores" [queryParams]="{ family: s.name }">{{ s.name }}</a></td>
              <td>{{ s.type === 'tool' ? 'ferramenta' : 'malware' }}</td>
              <td class="muted">{{ s.aliases.join(', ') || '—' }}</td>
              <td class="num mono">{{ s.techniques.length }}</td>
            </tr>
          }
        </tbody>
      </table>
      <p class="muted small">{{ software().length }} softwares carregados{{ software().length < 50 ? ' (recorte de demonstração; o bundle oficial completo pode ser configurado no backend)' : '' }}.</p>
    </section>
  `,
})
export class AttackPage {
  private readonly api = inject(Api);
  protected readonly tactics = signal<MatrixColumn[] | null>(null);
  protected readonly software = signal<Software[]>([]);
  protected readonly total = signal(0);

  constructor() {
    this.api.matrix().subscribe((m) => {
      this.tactics.set(m.tactics);
      this.total.set(m.total);
    });
    this.api.software().subscribe((s) => this.software.set(s));
  }
}
