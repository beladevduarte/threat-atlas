import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { VERDICT_LABEL } from '../core/format';
import { Verdict } from '../core/models';

@Component({
  selector: 'app-verdict',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<span class="chip" [class]="'chip v-' + verdict()">{{ label() }}</span>`,
  styles: `
    .chip { display: inline-block; padding: 0.12rem 0.55rem; border-radius: 3px; font-size: 0.78rem; font-weight: 600; white-space: nowrap; border: 1px solid currentColor; }
    .v-malicious { color: var(--bad); background: var(--bad-bg); }
    .v-suspicious { color: var(--warn); background: var(--warn-bg); }
    .v-low { color: var(--ink-2); background: var(--paper-2); }
    .v-clean { color: var(--ok); background: var(--ok-bg); }
    .v-unknown, .v-internal { color: var(--ink-3); background: transparent; border-style: dashed; }
  `,
})
export class VerdictChip {
  readonly verdict = input.required<Verdict>();
  protected readonly label = computed(() => VERDICT_LABEL[this.verdict()] ?? this.verdict());
}

/** Barra de 0 a 100 com as marcas de suspeito (40) e malicioso (75). */
@Component({
  selector: 'app-score',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="score" [attr.aria-label]="'Risco ' + score() + ' de 100'">
      <strong>{{ score() }}</strong>
      <div class="track"><div class="fill" [style.width.%]="score()" [class]="'fill ' + tone()"></div>
        <i style="left: 40%"></i><i style="left: 75%"></i></div>
    </div>
  `,
  styles: `
    .score { display: flex; align-items: center; gap: 0.7rem; min-width: 9rem; }
    strong { font-family: var(--mono); font-size: 0.95rem; width: 2.4rem; text-align: right; }
    .track { position: relative; flex: 1; height: 6px; background: var(--paper-2); border-radius: 3px; }
    .fill { height: 100%; border-radius: 3px; background: var(--ink-3); }
    .fill.bad { background: var(--bad); } .fill.warn { background: var(--warn); }
    i { position: absolute; top: -3px; width: 1px; height: 12px; background: var(--ink-3); opacity: 0.5; }
  `,
})
export class ScoreBar {
  readonly score = input.required<number>();
  protected readonly tone = computed(() => (this.score() >= 75 ? 'bad' : this.score() >= 40 ? 'warn' : ''));
}
