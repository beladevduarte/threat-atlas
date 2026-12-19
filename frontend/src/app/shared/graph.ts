import { ChangeDetectionStrategy, Component, computed, input, output } from '@angular/core';
import { RELATION_LABEL, TYPE_LABEL } from '../core/format';
import { Graph, GraphNode } from '../core/models';

interface Placed extends GraphNode { x: number; y: number; ring: number; label: string }

const W = 720;
const H = 440;
const RINGS = [0, 135, 205];

/** Layout radial: o indicador no centro, vizinhos diretos no 1º anel, os de 2º salto no anel de fora. */
export function layout(g: Graph): { nodes: Placed[]; edges: { a: Placed; b: Placed; kind: string }[] } {
  const root = g.nodes.find((n) => n.root);
  if (!root) return { nodes: [], edges: [] };
  const adj = new Map<number, number[]>();
  for (const e of g.edges) {
    adj.set(e.source, [...(adj.get(e.source) ?? []), e.target]);
    adj.set(e.target, [...(adj.get(e.target) ?? []), e.source]);
  }
  const ring = new Map<number, number>([[root.id, 0]]);
  const parent = new Map<number, number>();
  const queue = [root.id];
  while (queue.length) {
    const id = queue.shift()!;
    for (const n of adj.get(id) ?? []) {
      if (!ring.has(n)) {
        ring.set(n, Math.min(ring.get(id)! + 1, 2));
        parent.set(n, id);
        queue.push(n);
      }
    }
  }
  const placed = new Map<number, Placed>();
  // Corta no meio: o fim da URL e do hash é o que diferencia um nó do outro.
  const label = (n: GraphNode) => {
    const text = n.value.replace(/^https?:\/\//, '');
    return text.length > 26 ? `${text.slice(0, 10)}…${text.slice(-14)}` : text;
  };
  placed.set(root.id, { ...root, x: W / 2, y: H / 2, ring: 0, label: label(root) });

  const first = g.nodes.filter((n) => ring.get(n.id) === 1);
  first.forEach((n, i) => {
    const a = (2 * Math.PI * i) / Math.max(first.length, 1) - Math.PI / 4;
    placed.set(n.id, { ...n, x: W / 2 + RINGS[1] * 1.45 * Math.cos(a), y: H / 2 + RINGS[1] * Math.sin(a), ring: 1, label: label(n) });
  });

  // Filhos de 2º salto em leque em volta do ângulo do pai.
  const children = new Map<number, GraphNode[]>();
  for (const n of g.nodes.filter((n) => ring.get(n.id) === 2)) {
    const p = parent.get(n.id)!;
    children.set(p, [...(children.get(p) ?? []), n]);
  }
  for (const [p, kids] of children) {
    const pp = placed.get(p);
    if (!pp) continue;
    const base = Math.atan2(pp.y - H / 2, (pp.x - W / 2) / 1.45);
    const spread = Math.min(1.3, 0.45 * kids.length);
    kids.forEach((n, i) => {
      const a = base + (kids.length === 1 ? 0 : -spread / 2 + (spread * i) / (kids.length - 1));
      placed.set(n.id, { ...n, x: W / 2 + RINGS[2] * 1.6 * Math.cos(a), y: H / 2 + RINGS[2] * Math.sin(a), ring: 2, label: label(n) });
    });
  }
  // "hospeda" e "hospedado em" são a mesma ligação contada pelas duas pontas: basta uma linha.
  const drawn = new Set<string>();
  const edges = g.edges
    .filter((e) => placed.has(e.source) && placed.has(e.target))
    .filter((e) => {
      const pair = [e.source, e.target].sort((x, y) => x - y).join('-');
      return !drawn.has(pair) && drawn.add(pair);
    })
    .map((e) => ({ a: placed.get(e.source)!, b: placed.get(e.target)!, kind: e.kind }));
  return { nodes: [...placed.values()], edges };
}

@Component({
  selector: 'app-graph',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (laid().nodes.length > 1) {
      <svg [attr.viewBox]="'0 0 ' + w + ' ' + h" role="img" aria-label="Grafo de relações do indicador">
        @for (e of laid().edges; track $index) {
          <line [attr.x1]="e.a.x" [attr.y1]="e.a.y" [attr.x2]="e.b.x" [attr.y2]="e.b.y" />
          <text class="edge" [attr.x]="(e.a.x + e.b.x) / 2" [attr.y]="(e.a.y + e.b.y) / 2 - 3">{{ rel[e.kind] ?? e.kind }}</text>
        }
        @for (n of laid().nodes; track n.id) {
          <g class="node" [class]="'node v-' + n.verdict" [class.root]="n.root" (click)="pick.emit(n.id)" tabindex="0"
             (keyup.enter)="pick.emit(n.id)" [attr.transform]="'translate(' + n.x + ',' + n.y + ')'">
            <circle [attr.r]="n.root ? 11 : 7" />
            <text class="type" y="-12">{{ types[n.type] ?? n.type }}</text>
            <text class="val" y="20" [style.text-anchor]="anchor(n.x)">{{ n.label }}</text>
          </g>
        }
      </svg>
    } @else {
      <p class="muted">Nenhuma relação conhecida ainda. Relações aparecem quando uma fonte liga este indicador a outro.</p>
    }
  `,
  styles: `
    svg { width: 100%; height: auto; display: block; }
    line { stroke: var(--ink-3); stroke-width: 1; opacity: 0.55; }
    text { font-family: var(--mono); text-anchor: middle; paint-order: stroke; stroke: var(--paper); stroke-width: 4px; stroke-linejoin: round; }
    .edge { font-size: 9px; fill: var(--ink-3); }
    .type { font-size: 9px; fill: var(--ink-3); text-transform: uppercase; letter-spacing: 0.04em; }
    .val { font-size: 10.5px; fill: var(--ink); }
    .node { cursor: pointer; }
    .node circle { fill: var(--paper); stroke: var(--ink-3); stroke-width: 1.5; }
    .node:hover .val, .node:focus .val { text-decoration: underline; }
    .v-malicious circle { fill: var(--bad); stroke: var(--bad); }
    .v-suspicious circle { fill: var(--warn); stroke: var(--warn); }
    .v-clean circle { stroke: var(--ok); }
    .root circle { stroke: var(--ink); stroke-width: 3; }
    .root .val { font-weight: 600; }
  `,
})
export class GraphView {
  readonly graph = input.required<Graph>();
  readonly pick = output<number>();
  protected readonly w = W;
  protected readonly h = H;
  protected readonly rel = RELATION_LABEL;
  protected readonly types = TYPE_LABEL;
  /** Perto da borda o texto cresce para dentro do desenho. */
  protected anchor(x: number): string {
    return x < 95 ? 'start' : x > W - 95 ? 'end' : 'middle';
  }
  protected readonly laid = computed(() => layout(this.graph()));
}
