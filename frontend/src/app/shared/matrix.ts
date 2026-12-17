import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';
import { attackUrl } from '../core/format';
import { MatrixColumn } from '../core/models';

/** Matriz ATT&CK com intensidade pela contagem. "Só usadas" esconde o que não aparece. */
@Component({
  selector: 'app-matrix',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <label class="toggle"><input type="checkbox" [checked]="onlyUsed()" (change)="onlyUsed.set(!onlyUsed())" /> Mostrar só técnicas observadas</label>
    <div class="matrix">
      @for (col of columns(); track col.id) {
        <div class="col">
          <h4 [title]="col.id">{{ col.name }}</h4>
          @for (t of col.techniques; track t.id) {
            <a class="cell" [href]="url(t.id)" target="_blank" rel="noopener" [style.background]="shade(t.count)"
               [class.hot]="t.count / max() > 0.5" [title]="t.id + ' · ' + t.count + ' ocorrência(s)'">
              <span class="id">{{ t.id }}</span>{{ t.name }}
            </a>
          }
        </div>
      }
    </div>
  `,
  styles: `
    .toggle { display: inline-flex; gap: 0.4rem; align-items: center; font-size: 0.85rem; color: var(--ink-2); margin-bottom: 0.8rem; }
    .matrix { display: grid; grid-auto-flow: column; grid-auto-columns: minmax(9.5rem, 1fr); gap: 0.4rem; overflow-x: auto; padding-bottom: 0.5rem; }
    h4 { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--ink-2); margin: 0 0 0.4rem; min-height: 2.2em; }
    .col { display: flex; flex-direction: column; gap: 0.25rem; }
    .cell { display: block; font-size: 0.74rem; line-height: 1.25; padding: 0.35rem 0.45rem; border: 1px solid var(--rule); border-radius: 3px; color: var(--ink); text-decoration: none; }
    .cell.hot { color: #fff; border-color: transparent; }
    .id { display: block; font-family: var(--mono); font-size: 0.66rem; opacity: 0.75; }
  `,
})
export class MatrixView {
  readonly tactics = input.required<MatrixColumn[]>();
  protected readonly onlyUsed = signal(true);
  protected readonly max = computed(() => Math.max(1, ...this.tactics().flatMap((c) => c.techniques.map((t) => t.count))));
  protected readonly columns = computed(() =>
    this.tactics()
      .map((c) => ({ ...c, techniques: this.onlyUsed() ? c.techniques.filter((t) => t.count > 0) : c.techniques }))
      .filter((c) => !this.onlyUsed() || c.techniques.length > 0),
  );

  protected url = attackUrl;

  protected shade(count: number): string {
    if (!count) return 'transparent';
    const t = count / this.max();
    // De areia a ferrugem, na mesma família de cor da camada exportada para o Navigator.
    const mix = (a: number, b: number) => Math.round(a + (b - a) * t);
    return `rgb(${mix(250, 163)}, ${mix(226, 51)}, ${mix(190, 26)})`;
  }
}
